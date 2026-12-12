#include "ril_log.h"
#include "ril_request.h"

#include "ril_handlers.h"
#include "ril_sat.h"
#include "ril_multiclient.h"
#include "ril_registry.h"
#include "ril_rfs.h"
#include "ril_pb.h"
#include "ril_transport.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct pending_request {
    struct pending_request *next;
    int id;
    RIL_Token token;
    struct ril_command command;
    int done;
    int cancelled;
    int error;
    int deadline_reset;
    size_t stage_index;
    uint8_t expected_sequence;
    int have_expected_sequence;
    uint8_t *response;
    size_t response_length;
    /* convertGenCmdError result and raw status of a failing generic reply. */
    int modem_error;
    uint16_t modem_status;
};

static void enqueue_followup(const struct pending_request *finished);

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_work = PTHREAD_COND_INITIALIZER;
static pthread_cond_t g_response = PTHREAD_COND_INITIALIZER;
static pthread_t g_worker;
static int g_started;
static RIL_Env g_env;
static int g_have_env;
static int g_radio_state = RECON_RIL_RADIO_UNAVAILABLE;
static struct pending_request *g_head;
static struct pending_request *g_tail;
static struct pending_request *g_active;
static int g_continuous_dtmf_active;
#define IPC_NOTI_TYPE 3
static int g_power_on_requested; /* blob context 0x10e4 (param_1[0x439]) */
static int g_lpm_done;           /* blob context 0x10e8 (param_1[0x43a]) */
/* RequestInternalRequest() completions are consumed inside the RIL. */
static char g_internal_token;
/* Proactive command received before SIM_READY (blob context 0xe04),
 * replayed by setRadioState 0x24d3c. */
static uint8_t g_pending_proactive[2 + 0x100];
static size_t g_pending_proactive_length;

static void complete(RIL_Token token, int error, void *data, size_t length) {
    RIL_Env env;
    int have_env;
    pthread_mutex_lock(&g_lock);
    env = g_env;
    have_env = g_have_env;
    pthread_mutex_unlock(&g_lock);
    RLOGD_("complete token=%p error=%d len=%zu", token, error, length);
    if (token == (RIL_Token)&g_internal_token) return;
    if (ril_multiclient_complete(token, error, data, length)) return;
    if (have_env && env.OnRequestComplete)
        env.OnRequestComplete(token, error, data, length);
}

static void notify_radio_state(void) {
    RIL_Env env;
    int have_env;
    pthread_mutex_lock(&g_lock);
    env = g_env;
    have_env = g_have_env;
    pthread_mutex_unlock(&g_lock);
    if (have_env && env.OnUnsolicitedResponse)
        env.OnUnsolicitedResponse(RECON_RIL_UNSOL_RESPONSE_RADIO_STATE_CHANGED,
                                  NULL, 0);
}

static void notify_unsolicited(int response) {
    RIL_Env env;
    int have_env;
    pthread_mutex_lock(&g_lock);
    env = g_env;
    have_env = g_have_env;
    pthread_mutex_unlock(&g_lock);
    if (have_env && env.OnUnsolicitedResponse)
        env.OnUnsolicitedResponse(response, NULL, 0);
}

static void notify_unsolicited_data(int response, const void *data,
                                    size_t length) {
    RIL_Env env;
    int have_env;
    pthread_mutex_lock(&g_lock);
    env = g_env;
    have_env = g_have_env;
    pthread_mutex_unlock(&g_lock);
    RLOGD_("unsol %d len=%zu", response, length);
    if (have_env && env.OnUnsolicitedResponse)
        env.OnUnsolicitedResponse(response, (void *)data, length);
}

static void notify_packet_unsolicited(const struct sipc4_packet *packet) {
    _Alignas(8) uint8_t decoded[4096];
    size_t decoded_length = 0;
    int response = 0;
    int result = ril_handler_decode_unsolicited(
        packet, &response, decoded, sizeof(decoded), &decoded_length);
    if (result <= 0) {
        RLOGD_("ipc unsol %u/%u type %u not routed", packet->group,
               packet->index, packet->type);
        return;
    }
    RLOGD_("unsol %d len=%zu from ipc %u/%u", response, decoded_length,
           packet->group, packet->index);
    RIL_Env env;
    int have_env;
    pthread_mutex_lock(&g_lock);
    env = g_env;
    have_env = g_have_env;
    pthread_mutex_unlock(&g_lock);
    if (have_env && env.OnUnsolicitedResponse) {
        env.OnUnsolicitedResponse(response,
                                  decoded_length ? decoded : NULL,
                                  decoded_length);
        /* Stock incoming/waiting call handlers emit CALL_RING followed by
         * CALL_STATE_CHANGED. */
        if (response == RECON_RIL_UNSOL_CALL_RING)
            env.OnUnsolicitedResponse(
                RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED, NULL, 0);
    }
}

static void receive_rfs_command(const uint8_t *frame, size_t length,
                                void *context) {
    (void)context;
    /* ipc_recv_rfs, 0x3ce20, dispatches opcodes 1..21.  Parsing is active;
     * individual EFS/NV operations remain fail-closed until their path and
     * descriptor confinement policy is reconstructed. */
    int rc = ril_rfs_dispatch(frame, length, NULL);
    RLOGW_("rfs frame len=%zu cmd=0x%02x rc=%d (not executed)", length,
           length > 5 ? frame[5] : 0, rc);
}

static int send_request_stage(struct pending_request *request,
                              uint8_t *sequence) {
    if (request->command.stage_count != 0) {
        const struct ril_command_stage *stage =
            &request->command.stages[request->stage_index];
        if (!stage->send) return 0;
        return ril_transport_send(stage->group, stage->index, stage->type,
                                  stage->payload, stage->payload_length,
                                  sequence);
    }
    return ril_transport_send(request->command.group,
                              request->command.index,
                              request->command.type,
                              request->command.payload,
                              request->command.payload_length, sequence);
}

static int map_public_radio_state(int internal_state) {
    switch (internal_state) {
    case RECON_RIL_RADIO_OFF:
        return RECON_RIL_RADIO_OFF;
    case RECON_RIL_RADIO_UNAVAILABLE:
        return RECON_RIL_RADIO_UNAVAILABLE;
    case RECON_RIL_RADIO_SIM_NOT_READY:
    case RECON_RIL_RADIO_SIM_LOCKED_OR_ABSENT:
    case RECON_RIL_RADIO_SIM_READY:
    case RECON_RIL_RADIO_RUIM_NOT_READY:
    case RECON_RIL_RADIO_RUIM_READY:
    case RECON_RIL_RADIO_ON:
        return RECON_RIL_RADIO_ON;
    default:
        return RECON_RIL_RADIO_UNAVAILABLE;
    }
}

static int is_sim_substate(int state) {
    return state == RECON_RIL_RADIO_SIM_NOT_READY ||
           state == RECON_RIL_RADIO_SIM_LOCKED_OR_ABSENT ||
           state == RECON_RIL_RADIO_SIM_READY ||
           state == RECON_RIL_RADIO_RUIM_NOT_READY ||
           state == RECON_RIL_RADIO_RUIM_READY;
}

int ril_request_radio_state(void) {
    pthread_mutex_lock(&g_lock);
    int state = map_public_radio_state(g_radio_state);
    pthread_mutex_unlock(&g_lock);
    return state;
}

int ril_request_internal_radio_state(void) {
    pthread_mutex_lock(&g_lock);
    int state = g_radio_state;
    pthread_mutex_unlock(&g_lock);
    return state;
}

void ril_request_set_radio_state(int state) {
    int internal_changed;
    int public_changed;
    int emit_sim_events = 0;
    pthread_mutex_lock(&g_lock);
    int old_public = map_public_radio_state(g_radio_state);
    int new_public = map_public_radio_state(state);
    internal_changed = g_radio_state != state;
    public_changed = old_public != new_public;
    g_radio_state = state;
    if (internal_changed && is_sim_substate(state))
        emit_sim_events = 1;
    uint8_t replay[sizeof(g_pending_proactive)];
    size_t replay_length = 0;
    if (internal_changed && (state == RECON_RIL_RADIO_SIM_READY ||
                             state == RECON_RIL_RADIO_RUIM_READY) &&
        g_pending_proactive_length) {
        replay_length = g_pending_proactive_length;
        memcpy(replay, g_pending_proactive, replay_length);
        g_pending_proactive_length = 0;
    }
    pthread_mutex_unlock(&g_lock);
    if (public_changed) notify_radio_state();
    if (emit_sim_events) {
        int voice_tech = ril_handler_voice_radio_tech();
        notify_unsolicited_data(RECON_RIL_UNSOL_VOICE_RADIO_TECH_CHANGED,
                                &voice_tech, sizeof(voice_tech));
        notify_unsolicited(RECON_RIL_UNSOL_RESPONSE_SIM_STATUS_CHANGED);
    }
    if (replay_length) ril_request_process_proactive(replay, replay_length);
}

static int allowed_while_off(int request) {
    switch (request) {
    case 23: case 1: case 51: case 38: case 39: case 10021:
    case 98: case 59: case 70: case 61:
    case 103: case 104: case 108: case 109: case 110:
    case 129: case 130: case 138: case 141:
        return 1;
    default:
        return 0;
    }
}

static struct timespec deadline_after(unsigned milliseconds) {
    struct timespec result;
    (void)clock_gettime(CLOCK_REALTIME, &result);
    result.tv_sec += milliseconds / 1000u;
    result.tv_nsec += (long)(milliseconds % 1000u) * 1000000L;
    if (result.tv_nsec >= 1000000000L) {
        ++result.tv_sec;
        result.tv_nsec -= 1000000000L;
    }
    return result;
}

static void destroy_request(struct pending_request *request) {
    if (!request) return;
    free(request->response);
    free(request);
}

static void *worker_main(void *unused) {
    (void)unused;
    for (;;) {
        pthread_mutex_lock(&g_lock);
        while (!g_head) pthread_cond_wait(&g_work, &g_lock);
        struct pending_request *request = g_head;
        g_head = request->next;
        if (!g_head) g_tail = NULL;
        request->next = NULL;
        g_active = request;
        int local_dtmf_stop = request->command.dtmf_operation == 2 &&
                              !g_continuous_dtmf_active;
        int local_completion = request->command.local_complete || local_dtmf_stop;
        pthread_mutex_unlock(&g_lock);

        if (request->command.cb_operation == 91)
            request->command.payload_length = ril_cb_build_activation(
                request->command.payload, sizeof(request->command.payload));
        else if (request->command.cb_operation == 10001)
            request->command.payload_length = ril_cb_set_config(
                request->command.cb_enable, request->command.cb_selection,
                request->command.cb_set_count, request->command.cb_ids,
                request->command.cb_id_bytes, request->command.cb_have_ids,
                request->command.payload, sizeof(request->command.payload));
        uint8_t sequence = 0;
        int sent = local_completion ? 0 : send_request_stage(request, &sequence);
        pthread_mutex_lock(&g_lock);
        if (!local_completion && sent == 0) {
            request->expected_sequence = sequence;
            request->have_expected_sequence = 1;
        }
        if (local_completion && !request->cancelled) {
            request->done = 1;
        } else if (sent == 0 && request->command.no_wait && !request->cancelled) {
            request->done = 1;
        } else if (sent < 0 && !request->cancelled) {
            request->done = 1;
            request->error = RECON_RIL_E_RADIO_NOT_AVAILABLE;
        }
        unsigned initial_timeout = request->command.timeout_ms;
        if (request->command.stage_count != 0)
            initial_timeout = request->command.stages[0].timeout_ms;
        struct timespec deadline = deadline_after(initial_timeout);
        while (!request->done && !request->cancelled) {
            int rc = pthread_cond_timedwait(&g_response, &g_lock, &deadline);
            if (request->deadline_reset) {
                request->deadline_reset = 0;
                deadline = deadline_after(request->command.follow_timeout_ms
                                              ? request->command.follow_timeout_ms
                                              : request->command.timeout_ms);
                continue;
            }
            if (rc == ETIMEDOUT && request->command.stage_count != 0 &&
                request->command.stages[request->stage_index].ignore_error &&
                request->stage_index + 1u < request->command.stage_count) {
                ++request->stage_index;
                const struct ril_command_stage *next =
                    &request->command.stages[request->stage_index];
                request->command.follow_timeout_ms = next->timeout_ms;
                uint8_t next_sequence = 0;
                int next_sent = next->send
                    ? send_request_stage(request, &next_sequence) : 0;
                if (next_sent < 0) {
                    request->error = RECON_RIL_E_RADIO_NOT_AVAILABLE;
                    request->done = 1;
                } else if (next->send) {
                    request->expected_sequence = next_sequence;
                    request->have_expected_sequence = 1;
                }
                deadline = deadline_after(next->timeout_ms);
                continue;
            }
            if (rc == ETIMEDOUT) {
                request->done = 1;
                request->error = RECON_RIL_E_GENERIC_FAILURE;
            }
        }
        g_active = NULL;
        int cancelled = request->cancelled;
        if (!cancelled && sent == 0 && request->command.ignore_modem_error &&
            request->error != RECON_RIL_E_SUCCESS) {
            request->error = RECON_RIL_E_SUCCESS;
            free(request->response);
            request->response = NULL;
            request->response_length = 0;
        }
        int error = cancelled ? RECON_RIL_E_CANCELLED : request->error;
        if (!cancelled && error != RECON_RIL_E_SUCCESS &&
            request->command.failure_as_generic)
            error = RECON_RIL_E_GENERIC_FAILURE;
        if (!cancelled && request->modem_error == 21 &&
            request->command.error_0x15)
            error = request->command.error_0x15;
        if (!cancelled && error == RECON_RIL_E_SUCCESS &&
            request->command.cb_operation == 90)
            error = ril_cb_apply_config(request->command.cb_entries,
                                        request->command.cb_count);
        uint8_t *response = request->response;
        size_t response_length = request->response_length;
        request->response = NULL;
        if (!cancelled && local_completion) {
            error = request->command.local_error;
            response = request->command.local_response;
            response_length = request->command.local_response_length;
        }
        if (!cancelled && error == RECON_RIL_E_SUCCESS) {
            if (request->command.dtmf_operation == 1)
                g_continuous_dtmf_active = 1;
            else if (request->command.dtmf_operation == 2)
                g_continuous_dtmf_active = 0;
        }
        pthread_mutex_unlock(&g_lock);

        _Alignas(8) uint8_t decoded[4096];
        size_t decoded_length = 0;
        if (error == RECON_RIL_E_SUCCESS) {
            if (local_completion) {
                if (response_length > sizeof(decoded)) {
                    error = RECON_RIL_E_GENERIC_FAILURE;
                } else {
                    memcpy(decoded, response, response_length);
                    decoded_length = response_length;
                }
            } else if (ril_handler_decode_response(
                           request->command.response_kind, response,
                           response_length, decoded, sizeof(decoded),
                           &decoded_length) < 0) {
                error = RECON_RIL_E_GENERIC_FAILURE;
            }
        }
        if (error == RECON_RIL_E_SUCCESS && request->command.state_after_success >= 0)
            ril_request_set_radio_state(request->command.state_after_success);
        if (error == RECON_RIL_E_SUCCESS &&
            request->command.local_unsolicited != 0)
            notify_unsolicited(request->command.local_unsolicited);
        if (!cancelled && request->modem_error != 0 &&
            request->command.ss_error_unsol) {
            /* satk_process_SSError 0x5a060: UNSOL 11001 {0x17, 1, 3, 0,
             * two digits '0'+nibble of the status low byte}. */
            static char digits[3];
            uint8_t low = (uint8_t)request->modem_status;
            digits[0] = (char)('0' + (low >> 4));
            digits[1] = (char)('0' + (low & 0x0f));
            digits[2] = '\0';
            struct { int a, b, c, d; char *text; } record = {0x17, 1, 3, 0, digits};
            notify_unsolicited_data(RECON_RIL_UNSOL_RELEASE_COMPLETE_MESSAGE,
                                    &record, sizeof(record));
        }
        if (!cancelled && request->command.no_completion)
            RLOGD_("request %d: stock handler leaves it uncompleted", request->id);
        else
            complete(request->token, error,
                     error == RECON_RIL_E_SUCCESS ? decoded : NULL,
                     error == RECON_RIL_E_SUCCESS ? decoded_length : 0);
        if (!local_completion) free(response);
        if (!cancelled && request->modem_error == 21 &&
            request->command.fdn_call_state) {
            ril_handler_set_last_call_fail(0xf1);
            notify_unsolicited(RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED);
        }
        if (!cancelled && error == RECON_RIL_E_SUCCESS &&
            request->command.followup_group)
            enqueue_followup(request);
        destroy_request(request);
    }
    return NULL;
}

int ril_request_engine_init(const RIL_Env *env) {
    if (!env || !env->OnRequestComplete || !env->OnUnsolicitedResponse) return -1;
    pthread_mutex_lock(&g_lock);
    g_env = *env;
    g_have_env = 1;
    if (g_started) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    g_started = 1;
    int rc = pthread_create(&g_worker, NULL, worker_main, NULL);
    if (rc != 0) g_started = 0;
    else (void)pthread_detach(g_worker);
    pthread_mutex_unlock(&g_lock);
    if (rc != 0) return -1;

    struct ril_transport_callbacks callbacks = {
        .ipc = ril_request_receive_ipc,
        .rfs = receive_rfs_command,
        .event = ril_request_receive_transport_event,
        .context = NULL
    };
    ril_transport_set_callbacks(&callbacks);
    return 0;
}

/* Runs the stock handler's trailing GET as an internal request at the
 * head of the queue, so it goes out before any other queued request, as it
 * would inside the stock handler.  Its completion is discarded. */
static void enqueue_followup(const struct pending_request *finished) {
    struct pending_request *request =
        (struct pending_request *)calloc(1, sizeof(*request));
    if (!request) return;
    request->id = finished->id;
    request->token = (RIL_Token)&g_internal_token;
    request->error = RECON_RIL_E_SUCCESS;
    struct ril_command *command = &request->command;
    command->group = finished->command.followup_group;
    command->index = finished->command.followup_index;
    command->type = 2; /* GET */
    command->expected_group = command->group;
    command->expected_index = command->index;
    command->expected_type = 2;
    command->timeout_ms = finished->command.followup_timeout_ms;
    command->response_kind = RIL_RESPONSE_VOID;
    command->state_after_success = -1;
    pthread_mutex_lock(&g_lock);
    request->next = g_head;
    g_head = request;
    if (!g_tail) g_tail = request;
    pthread_cond_signal(&g_work);
    pthread_mutex_unlock(&g_lock);
}

void ril_request_submit(int request_id, const void *data, size_t length,
                        RIL_Token token) {
    if (!ril_registry_find(request_id)) {
        complete(token, RECON_RIL_E_REQUEST_NOT_SUPPORTED, NULL, 0);
        return;
    }
    if (request_id == 23 && data && length >= sizeof(int)) {
        pthread_mutex_lock(&g_lock);
        if (*(const int *)data != 0) g_power_on_requested = 1;
        else g_lpm_done = 0;
        pthread_mutex_unlock(&g_lock);
    }
    int state = ril_request_radio_state();
    if (request_id == 61 && state <= RECON_RIL_RADIO_UNAVAILABLE) {
        complete(token, RECON_RIL_E_RADIO_NOT_AVAILABLE, NULL, 0);
        return;
    }
    if (state <= RECON_RIL_RADIO_UNAVAILABLE && !allowed_while_off(request_id)) {
        complete(token, RECON_RIL_E_RADIO_NOT_AVAILABLE, NULL, 0);
        return;
    }
    struct pending_request *request =
        (struct pending_request *)calloc(1, sizeof(*request));
    if (!request) {
        complete(token, RECON_RIL_E_GENERIC_FAILURE, NULL, 0);
        return;
    }
    int prepared = ril_handler_prepare(request_id, data, length, &request->command);
    if (prepared != 0) {
        free(request);
        int err = RECON_RIL_E_GENERIC_FAILURE;
        if (prepared == -2) err = RECON_RIL_E_REQUEST_NOT_SUPPORTED;
        else if (prepared == -3) err = RECON_RIL_E_INVALID_ARGUMENTS;
        complete(token, err, NULL, 0);
        return;
    }
    request->id = request_id;
    request->token = token;
    request->error = RECON_RIL_E_SUCCESS;
    pthread_mutex_lock(&g_lock);
    if (g_tail) g_tail->next = request;
    else g_head = request;
    g_tail = request;
    pthread_cond_signal(&g_work);
    pthread_mutex_unlock(&g_lock);
}

void ril_request_cancel(RIL_Token token) {
    struct pending_request *cancelled = NULL;
    pthread_mutex_lock(&g_lock);
    struct pending_request **link = &g_head;
    while (*link) {
        if ((*link)->token == token) {
            cancelled = *link;
            *link = cancelled->next;
            if (g_tail == cancelled) {
                g_tail = g_head;
                while (g_tail && g_tail->next) g_tail = g_tail->next;
            }
            cancelled->next = NULL;
            break;
        }
        link = &(*link)->next;
    }
    if (!cancelled && g_active && g_active->token == token) {
        g_active->cancelled = 1;
        pthread_cond_signal(&g_response);
    }
    pthread_mutex_unlock(&g_lock);
    if (cancelled) {
        complete(cancelled->token, RECON_RIL_E_CANCELLED, NULL, 0);
        destroy_request(cancelled);
    }
}

/* Power/SIM radio-state machine.
 *   0x439 power-on requested  -> g_power_on_requested (requestRadioPower)
 *   0x10e8 LPM->normal done   -> g_lpm_done (RxPWR_LPMtoNormalCompletedNotify)
 * RxPWR_LPMtoNormalCompletedNotify 0x4bfcc: 1/7 NOTI {2} -> SIM_NOT_READY.
 * RxPWR_PowerCompletedNotify 0x4bf7c: 1/1 NOTI -> OFF.
 * RxSEC_ResPinStatus 0x466d4 (NOTI, only once g_lpm_done): 0x82 -> SIM_READY;
 * 0x80/0x84 and PIN/perso locks -> SIM_LOCKED_OR_ABSENT.  The legacy libril
 * derives UNSOL_RESPONSE_SIM_STATUS_CHANGED from these transitions. */

static void apply_state_notification(const struct sipc4_packet *packet) {
    if (packet->type != IPC_NOTI_TYPE) return;
    int state = -1;
    pthread_mutex_lock(&g_lock);
    if (packet->group == 1 && packet->index == 7 && packet->payload_size >= 1 &&
        packet->payload[0] == 2 && g_power_on_requested) {
        g_lpm_done = 1;
        state = RECON_RIL_RADIO_SIM_NOT_READY;
    } else if (packet->group == 1 && packet->index == 1) {
        state = RECON_RIL_RADIO_OFF;
    } else if (packet->group == 5 && packet->index == 1 &&
               packet->payload_size >= 2 && g_lpm_done) {
        uint8_t code = packet->payload[0];
        uint8_t qualifier = packet->payload[1];
        if (code == 0x82) state = RECON_RIL_RADIO_SIM_READY;
        else if (code == 0x80 || code == 0x84) state = RECON_RIL_RADIO_SIM_LOCKED_OR_ABSENT;
        else if (code == 3 && qualifier == 1) state = RECON_RIL_RADIO_SIM_LOCKED_OR_ABSENT;
        else if (code >= 5 && code <= 8) state = RECON_RIL_RADIO_SIM_LOCKED_OR_ABSENT;
    }
    pthread_mutex_unlock(&g_lock);
    if (state >= 0) {
        RLOGI_("radio state -> %d (ipc %u/%u)", state, packet->group, packet->index);
        ril_request_set_radio_state(state);
    }
}

/* RxSAT_ProactiveCommand 0x5a868, type 1 (indication). */
void ril_request_process_proactive(const uint8_t *payload, size_t length) {
    struct ril_sat_action action;
    if (ril_sat_proactive(payload, length, &action) != 0) {
        RLOGW_("stk proactive: malformed payload len=%zu", length);
        return;
    }
    RLOGI_("stk proactive type=0x%02x forward=%d tr=%s", action.command_type,
           action.forward, action.terminal_response ? action.terminal_hex : "-");
    if (action.refresh_reset) {
        RECON_RIL_SimRefreshResponse_v7 refresh = {2, 0, NULL}; /* SIM_RESET */
        notify_unsolicited_data(RECON_RIL_UNSOL_SIM_REFRESH, &refresh,
                                sizeof(refresh));
    }
    if (action.terminal_response)
        ril_request_submit(70, action.terminal_hex,
                           strlen(action.terminal_hex) + 1,
                           (RIL_Token)&g_internal_token);
    if (action.forward)
        notify_unsolicited_data(RECON_RIL_UNSOL_STK_PROACTIVE_COMMAND,
                                action.proactive_hex,
                                strlen(action.proactive_hex));
}

static int handle_sat_packet(const struct sipc4_packet *packet) {
    if (packet->group != 14) return 0;
    if (packet->index == 3 && packet->type == 1) {
        size_t length = packet->payload_size;
        int ready;
        pthread_mutex_lock(&g_lock);
        int lpm_done = g_lpm_done;
        ready = g_radio_state == RECON_RIL_RADIO_SIM_READY ||
                g_radio_state == RECON_RIL_RADIO_RUIM_READY;
        if (lpm_done && !ready) {
            if (length > sizeof(g_pending_proactive))
                length = sizeof(g_pending_proactive);
            memcpy(g_pending_proactive, packet->payload, length);
            g_pending_proactive_length = length;
        }
        pthread_mutex_unlock(&g_lock);
        if (!lpm_done) return 1;
        if (!ready) {
            RLOGI_("stk proactive buffered until SIM ready");
            return 1;
        }
        ril_request_process_proactive(packet->payload, packet->payload_size);
        return 1;
    }
    /* 14/03 RESP and 14/02 envelope NOTI with SW 90 00 end the session. */
    if (((packet->index == 3 && packet->type == 2) ||
         (packet->index == 2 && packet->type == IPC_NOTI_TYPE)) &&
        packet->payload_size >= 2 && packet->payload[0] == 0x90 &&
        packet->payload[1] == 0)
        notify_unsolicited(RECON_RIL_UNSOL_STK_SESSION_END);
    return 0;
}

void ril_request_receive_ipc(const struct sipc4_packet *packet, void *context) {
    (void)context;
    if (!packet) return;
    ril_handler_observe_ipc(packet);
    apply_state_notification(packet);
    if (handle_sat_packet(packet)) return;
    pthread_mutex_lock(&g_lock);
    struct pending_request *request = g_active;
    if (!request || request->done || request->cancelled) {
        pthread_mutex_unlock(&g_lock);
        notify_packet_unsolicited(packet);
        return;
    }

    uint8_t expected_group = request->command.expected_group;
    uint8_t expected_index = request->command.expected_index;
    uint8_t expected_type = request->command.expected_type;
    if (request->command.stage_count != 0) {
        const struct ril_command_stage *stage =
            &request->command.stages[request->stage_index];
        expected_group = stage->expected_group;
        expected_index = stage->expected_index;
        expected_type = stage->expected_type;
    }
    int sequence_matches = packet->aseq == 0 ||
                           !request->have_expected_sequence ||
                           packet->aseq == request->expected_sequence;

    struct sipc4_generic_response generic;
    struct sipc4_packet generic_packet;
    if (sipc4_decode_generic_response(packet, &generic) == 0) {
        if (sequence_matches && generic.group == expected_group &&
            generic.index == expected_index) {
            request->error = sipc4_modem_error_to_ril(generic.modem_error);
            request->modem_error = request->error;
            request->modem_status = generic.modem_error;
            if (request->error != RECON_RIL_E_SUCCESS &&
                request->command.stage_count != 0 &&
                request->command.stages[request->stage_index].ignore_error &&
                request->stage_index + 1u < request->command.stage_count) {
                RLOGD_("request %d: stage %zu error %d ignored", request->id,
                       request->stage_index, request->error);
                request->error = RECON_RIL_E_SUCCESS;
            }
            if (request->error == 22 && request->command.pb_retry_empty &&
                request->command.stage_count == 0) {
                /* requestGetPBEntry 0x68a4a: empty record -> next index. */
                uint8_t *p = request->command.payload;
                int index = p[2] | (p[3] << 8);
                if (ril_pb_index_in_range(index)) {
                    ++index;
                    p[2] = p[4] = (uint8_t)index;
                    p[3] = p[5] = (uint8_t)(index >> 8);
                    request->error = RECON_RIL_E_SUCCESS;
                    request->modem_error = 0;
                    uint8_t sequence = 0;
                    if (send_request_stage(request, &sequence) < 0) {
                        request->error = RECON_RIL_E_RADIO_NOT_AVAILABLE;
                        request->done = 1;
                    } else {
                        request->expected_sequence = sequence;
                        request->have_expected_sequence = 1;
                        request->deadline_reset = 1;
                    }
                    pthread_cond_signal(&g_response);
                    pthread_mutex_unlock(&g_lock);
                    return;
                }
            }
            if (request->command.pb_access_errors &&
                request->error != RECON_RIL_E_SUCCESS) {
                int e = request->error;
                if (e == 11) request->error = 1001;
                else if (!((unsigned)(e - 1) <= 9u ||
                           (unsigned)(e - 1000) <= 6u))
                    request->error = RECON_RIL_E_GENERIC_FAILURE;
            } else
            /* Stock handlers complete with the converted value only when it
             * is 1..10 ("if (9 < err - 1) err = 2"); anything else becomes
             * GENERIC_FAILURE. */
            if (request->error != RECON_RIL_E_SUCCESS &&
                (unsigned)(request->error - 1) > 9u)
                request->error = RECON_RIL_E_GENERIC_FAILURE;
            /* WaitForExpectedCmd (0x2191c): a GEN_PHONE_RES (0x80/0x01)
             * naming the awaited group/index ends the wait with
             * convertGenCmdError(status).  Success therefore satisfies the
             * stage exactly like the command-specific reply; failure
             * completes the request immediately. */
            if (request->error != RECON_RIL_E_SUCCESS) {
                request->done = 1;
                pthread_cond_signal(&g_response);
            } else {
                generic_packet = *packet;
                generic_packet.payload = NULL;
                generic_packet.payload_size = 0;
                packet = &generic_packet;
                goto matched;
            }
        }
        pthread_mutex_unlock(&g_lock);
        return;
    }

    if (sequence_matches && packet->group == expected_group &&
        packet->index == expected_index && packet->type == expected_type) {
matched:
        if (request->command.stage_count != 0 &&
            request->stage_index + 1u < request->command.stage_count) {
            ++request->stage_index;
            const struct ril_command_stage *next =
                &request->command.stages[request->stage_index];
            request->command.follow_timeout_ms = next->timeout_ms;
            request->deadline_reset = 1;
            int must_send = next->send;
            uint8_t sequence = 0;
            int sent = must_send ? send_request_stage(request, &sequence) : 0;
            if (sent < 0) {
                request->error = RECON_RIL_E_RADIO_NOT_AVAILABLE;
                request->done = 1;
            } else if (must_send) {
                request->expected_sequence = sequence;
                request->have_expected_sequence = 1;
            }
            pthread_cond_signal(&g_response);
            pthread_mutex_unlock(&g_lock);
            return;
        }
        if (request->command.follow_type) {
            request->command.expected_group = request->command.follow_group;
            request->command.expected_index = request->command.follow_index;
            request->command.expected_type = request->command.follow_type;
            if (request->command.stage_count != 0) {
                /* Staged commands match against the current stage. */
                struct ril_command_stage *stage =
                    &request->command.stages[request->stage_index];
                stage->expected_group = request->command.follow_group;
                stage->expected_index = request->command.follow_index;
                stage->expected_type = request->command.follow_type;
            }
            request->command.follow_type = 0;
            request->deadline_reset = 1;
            pthread_cond_signal(&g_response);
            pthread_mutex_unlock(&g_lock);
            return;
        }
        request->error = ril_handler_response_error(
            request->command.response_kind, packet->payload,
            packet->payload_size);
        if (request->error == RECON_RIL_E_SUCCESS && packet->payload_size) {
            request->response = (uint8_t *)malloc(packet->payload_size);
            if (!request->response) request->error = RECON_RIL_E_GENERIC_FAILURE;
            else {
                memcpy(request->response, packet->payload, packet->payload_size);
                request->response_length = packet->payload_size;
            }
        }
        request->done = 1;
        pthread_cond_signal(&g_response);
        pthread_mutex_unlock(&g_lock);
        return;
    }
    pthread_mutex_unlock(&g_lock);
    notify_packet_unsolicited(packet);
}

void ril_request_receive_transport_event(enum ril_transport_event event,
                                         void *context) {
    (void)context;
    switch (event) {
    case RIL_TRANSPORT_CONNECTED:
    case RIL_TRANSPORT_PHONE_OFF:
        ril_request_set_radio_state(RECON_RIL_RADIO_OFF);
        break;
    case RIL_TRANSPORT_DISCONNECTED:
    case RIL_TRANSPORT_PHONE_RESET:
        pthread_mutex_lock(&g_lock);
        if (g_active && !g_active->done && !g_active->cancelled) {
            g_active->error = RECON_RIL_E_RADIO_NOT_AVAILABLE;
            g_active->done = 1;
            pthread_cond_signal(&g_response);
        }
        pthread_mutex_unlock(&g_lock);
        ril_request_set_radio_state(RECON_RIL_RADIO_UNAVAILABLE);
        break;
    }
}
