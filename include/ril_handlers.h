#pragma once
#include "ril_cb.h"
#include <stddef.h>
#include <stdint.h>

enum ril_response_kind {
    RIL_RESPONSE_VOID,
    RIL_RESPONSE_CARD_STATUS_V6,
    RIL_RESPONSE_INT_BYTE,
    RIL_RESPONSE_IMSI,
    RIL_RESPONSE_IDENTITY,
    RIL_RESPONSE_DEVICE_IDENTITY,
    RIL_RESPONSE_SMSC_HEX,
    RIL_RESPONSE_SMS_PDU_HEX,
    RIL_RESPONSE_SIGNAL_STRENGTH,
    RIL_RESPONSE_BAND_MODE,
    RIL_RESPONSE_PLMN_SELECTION_MODE,
    RIL_RESPONSE_NETWORK_MODE,
    RIL_RESPONSE_TTY_MODE,
    RIL_RESPONSE_SMS_STORED_COUNT,
    RIL_RESPONSE_CLIP_STATUS,
    RIL_RESPONSE_CALL_WAITING,
    RIL_RESPONSE_CLIR_STATUS,
    RIL_RESPONSE_STK_PROFILE,
    RIL_RESPONSE_STK_ENVELOPE_HEX,
    RIL_RESPONSE_PHONEBOOK_CAPA,
    RIL_RESPONSE_BASEBAND_VERSION,
    RIL_RESPONSE_SMS_SEND,
    RIL_RESPONSE_CURRENT_CALLS,
    RIL_RESPONSE_VOICE_REGISTRATION,
    RIL_RESPONSE_DATA_REGISTRATION,
    RIL_RESPONSE_OPERATOR,
    RIL_RESPONSE_AVAILABLE_NETWORKS,
    RIL_RESPONSE_CB_CONFIG,
    RIL_RESPONSE_PREFERRED_NETWORK_LIST,
    RIL_RESPONSE_PB_STORAGE,
    RIL_RESPONSE_PB_ENTRY,
    RIL_RESPONSE_PB_ACCESS,
    RIL_RESPONSE_DATA_CALL_LIST,
    RIL_RESPONSE_DATA_CALL_SETUP,
    RIL_RESPONSE_LOCK_INFO,
    RIL_RESPONSE_SIM_IO,
    RIL_RESPONSE_CALL_FORWARD,
    RIL_RESPONSE_CALL_BARRING,
    RIL_RESPONSE_PHONE_LOCK
};

#define RIL_COMMAND_PAYLOAD_MAX 804u
#define RIL_COMMAND_STAGE_MAX 6u

struct ril_command_stage {
    uint8_t send;
    uint8_t group;
    uint8_t index;
    uint8_t type;
    uint8_t expected_group;
    uint8_t expected_index;
    uint8_t expected_type;
    /* A failed or timed-out wait still advances to the next stage
     * (requestDial ignores the TxSS_SetUUSString result). */
    uint8_t ignore_error;
    uint8_t payload[RIL_COMMAND_PAYLOAD_MAX];
    size_t payload_length;
    unsigned timeout_ms;
};

/* Android 4.2 RIL_SMS_Response.  The natural pointer width is intentional:
 * it is 12 bytes in the ARM32 vendor build and remains usable by host tests.
 */
struct recon_ril_sms_response {
    int message_ref;
    char *ack_pdu;
    int error_code;
};

struct recon_ril_call {
    int state;
    int index;
    int toa;
    char is_mpty;
    char is_mt;
    char als;
    char is_voice;
    char is_voice_privacy;
    char *number;
    int number_presentation;
    char *name;
    int name_presentation;
    void *uus_info;
};

/* RIL v12 RIL_Data_Call_Response_v11. */
struct recon_ril_data_call_response {
    int status;
    int suggested_retry_time;
    int cid;
    int active;
    char *type;
    char *ifname;
    char *addresses;
    char *dnses;
    char *gateways;
    char *pcscf;
    int mtu;
};

struct ril_command {
    uint8_t group;
    uint8_t index;
    uint8_t type;
    uint8_t expected_group;
    uint8_t expected_index;
    uint8_t expected_type;
    uint8_t follow_group;
    uint8_t follow_index;
    uint8_t follow_type;
    uint8_t payload[RIL_COMMAND_PAYLOAD_MAX];
    size_t payload_length;
    unsigned timeout_ms;
    unsigned follow_timeout_ms;
    enum ril_response_kind response_kind;
    int state_after_success;
    /* 1=start, 2=stop.  The request engine reproduces the blob's normal
     * continuous-DTMF state transition, including local success for an idle
     * stop request.
     */
    int dtmf_operation;
    int local_complete;
    /* The stock handler never calls RIL_onRequestComplete (request 26). */
    int no_completion;
    /* Any failure completes with GENERIC_FAILURE (requestSMSAcknowledge). */
    int failure_as_generic;
    int local_error;
    int local_unsolicited;
    /* requestSetGsmBroadcastSmsConfig ignores the WaitForExpectedCmd result
     * and completes with success once the exchange finishes or times out. */
    int ignore_modem_error;
    /* 90: apply cb_entries after the 4/14 exchange; 91: build the 4/14 SET
     * payload from the cell-broadcast state when the request becomes active. */
    int cb_operation;
    struct ril_cb_entry cb_entries[32];
    size_t cb_count;
    _Alignas(8) uint8_t local_response[256];
    size_t local_response_length;
    /* Multi-command requests such as requestSetupDataCall use this table.
     * A stage may only wait (send == 0), which models the final asynchronous
     * call-status notification after the activation acknowledgement. */
    struct ril_command_stage stages[RIL_COMMAND_STAGE_MAX];
    size_t stage_count;
    /* After a successful completion the stock handler sends one more GET
     * and waits for its reply without completing anything (request 48:
     * TxNET_GetAcquisitionOrder 8/0b after the PLMN list). */
    uint8_t followup_group;
    uint8_t followup_index;
    unsigned followup_timeout_ms;
    /* Send, then complete with success without waiting (requestSimIintEvent). */
    int no_wait;
    /* RIL error used when convertGenCmdError yields 0x15 (status 0x800d);
     * 0 keeps the normal mapping. */
    int error_0x15;
    /* On a modem error, emit Samsung UNSOL 11001 like satk_process_SSError. */
    int ss_error_unsol;
    /* requestDialVideoCall: error 0x15 sets the last call fail cause to 0xf1
     * and sends CALL_STATE_CHANGED after the completion. */
    int fdn_call_state;
    /* 10001: Samsung cell-broadcast configuration applied when active. */
    uint8_t cb_enable, cb_selection, cb_set_count, cb_have_ids;
    uint8_t cb_ids[200];
    size_t cb_id_bytes;
    /* requestGetPBEntry: modem status 0x15 (record empty) inside the cached
     * index range asks for the next index; payload[2..5] hold the index. */
    int pb_retry_empty;
    /* requestAccessPBEntry error map: 1..10 and 1000..1006 kept, 11 -> 1001,
     * others -> GENERIC_FAILURE. */
    int pb_access_errors;
};

void ril_handler_set_last_call_fail(int cause);
int ril_handler_voice_radio_tech(void);

/* Returns 0 only for request paths whose transmit and framework response
 * formats have both been recovered. Registered-but-incomplete requests return
 * -2 so the caller can reject without touching the modem; invalid arguments
 * return -3 (RIL_E_INVALID_ARGUMENTS).
 */
int ril_handler_prepare(int request, const void *data, size_t length,
                        struct ril_command *out);
int ril_handler_decode_response(enum ril_response_kind kind,
                                const uint8_t *payload, size_t payload_length,
                                void *output, size_t output_capacity,
                                size_t *output_length);
int ril_handler_response_error(enum ril_response_kind kind,
                               const uint8_t *payload, size_t payload_length);
struct sipc4_packet;
void ril_handler_observe_ipc(const struct sipc4_packet *packet);
int ril_handler_decode_unsolicited(const struct sipc4_packet *packet,
                                   int *response, void *output,
                                   size_t output_capacity,
                                   size_t *output_length);
