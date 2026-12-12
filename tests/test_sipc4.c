#include "legacy_ril_abi.h"
#include "ril_handlers.h"
#include "ril_cb.h"
#include "ril_pb.h"
#include "ril_sat.h"
#include "ril_multiclient.h"
#include <sys/socket.h>
#include <unistd.h>
#include "ril_request.h"
#include "ril_registry.h"
#include "ril_rfs.h"
#include "ril_transport.h"
#include "sipc4.h"
#include "xmm6260_hsic.h"

#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/select.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int packet_count;
static void got_packet(const struct sipc4_packet *packet, void *ctx) {
    (void)ctx;
    ++packet_count;
    assert(packet->group == 0x08 && packet->index == 0x05);
    assert(packet->payload_size == 3 && packet->payload[0] == 1);
}

static int rfs_count;
static void got_rfs(const uint8_t *frame, size_t length, void *ctx) {
    (void)ctx;
    ++rfs_count;
    assert(length == 8 && frame[4] == 0xaa && frame[7] == 0xdd);
}

static pthread_mutex_t callback_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t callback_condition = PTHREAD_COND_INITIALIZER;
static int callback_count;
static int callback_status = -1;
static RIL_Token callback_token;
static int callback_integer;
static size_t callback_length;
static uint8_t callback_data[512];
static int callback_sms_message_ref;
static int callback_sms_error_code;
static char callback_sms_ack[256];
static int callback_call_count;
static struct recon_ril_call callback_first_call;
static char callback_first_number[96];
static int callback_string_count;
static char callback_strings[16][32];
static struct recon_ril_data_call_response callback_first_data_call;
static char callback_data_type[16];
static char callback_data_ifname[16];
static char callback_data_addresses[128];
static int unsolicited_count;
static int unsolicited_id;
static void complete(RIL_Token token, int error, void *data, size_t length) {
    pthread_mutex_lock(&callback_lock);
    ++callback_count;
    callback_status = error;
    callback_token = token;
    callback_length = length;
    memset(callback_data, 0, sizeof(callback_data));
    if (data && length <= sizeof(callback_data))
        memcpy(callback_data, data, length);
    if (data && length >= sizeof(callback_integer))
        memcpy(&callback_integer, data, sizeof(callback_integer));
    if (data && length == sizeof(struct recon_ril_sms_response) &&
        token != (void *)0x76) { /* 0x76: 10002 reply of the same size */
        const struct recon_ril_sms_response *sms =
            (const struct recon_ril_sms_response *)data;
        callback_sms_message_ref = sms->message_ref;
        callback_sms_error_code = sms->error_code;
        memset(callback_sms_ack, 0, sizeof(callback_sms_ack));
        if (sms->ack_pdu)
            strncpy(callback_sms_ack, sms->ack_pdu,
                    sizeof(callback_sms_ack) - 1u);
    }
    if (token == (void *)22 && data && length != 0 &&
        length % sizeof(struct recon_ril_call *) == 0) {
        struct recon_ril_call *const *calls =
            (struct recon_ril_call *const *)data;
        callback_call_count = (int)(length / sizeof(*calls));
        if (callback_call_count > 0 && calls[0]) {
            callback_first_call = *calls[0];
            memset(callback_first_number, 0, sizeof(callback_first_number));
            if (calls[0]->number)
                strncpy(callback_first_number, calls[0]->number,
                        sizeof(callback_first_number) - 1u);
        }
    }
    if (token == (void *)0x78 && data &&
        length == sizeof(struct ril_pb_entry)) {
        const struct ril_pb_entry *entry = (const struct ril_pb_entry *)data;
        memset(callback_first_number, 0, sizeof(callback_first_number));
        if (entry->number[0])
            strncpy(callback_first_number, entry->number[0],
                    sizeof(callback_first_number) - 1u);
    }
    if ((token == (void *)23 || token == (void *)24 || token == (void *)25) &&
        data && length % sizeof(char *) == 0) {
        char *const *values = (char *const *)data;
        callback_string_count = (int)(length / sizeof(*values));
        memset(callback_strings, 0, sizeof(callback_strings));
        for (int i = 0; i < callback_string_count && i < 16; ++i)
            if (values[i])
                strncpy(callback_strings[i], values[i],
                        sizeof(callback_strings[i]) - 1u);
    }
    if ((token == (void *)26 || token == (void *)27) && data &&
        (length == 3 * sizeof(struct recon_ril_data_call_response) ||
         length == sizeof(struct recon_ril_data_call_response))) {
        const struct recon_ril_data_call_response *calls =
            (const struct recon_ril_data_call_response *)data;
        callback_first_data_call = calls[0];
        memset(callback_data_type, 0, sizeof(callback_data_type));
        memset(callback_data_ifname, 0, sizeof(callback_data_ifname));
        memset(callback_data_addresses, 0, sizeof(callback_data_addresses));
        if (calls[0].type)
            strncpy(callback_data_type, calls[0].type,
                    sizeof(callback_data_type) - 1u);
        if (calls[0].ifname)
            strncpy(callback_data_ifname, calls[0].ifname,
                    sizeof(callback_data_ifname) - 1u);
        if (calls[0].addresses)
            strncpy(callback_data_addresses, calls[0].addresses,
                    sizeof(callback_data_addresses) - 1u);
    }
    pthread_cond_signal(&callback_condition);
    pthread_mutex_unlock(&callback_lock);
}

static int make_raw_pty(char *path, size_t capacity) {
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    assert(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0);
    const char *name = ptsname(master);
    assert(name && strlen(name) + 1 <= capacity);
    memcpy(path, name, strlen(name) + 1);
    int slave = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    assert(slave >= 0);
    struct termios settings;
    assert(tcgetattr(slave, &settings) == 0);
    cfmakeraw(&settings);
    assert(tcsetattr(slave, TCSANOW, &settings) == 0);
    close(slave);
    return master;
}

static void read_exact(int fd, uint8_t *buffer, size_t length) {
    size_t used = 0;
    while (used < length) {
        fd_set reads;
        FD_ZERO(&reads);
        FD_SET(fd, &reads);
        struct timeval timeout = {2, 0};
        assert(select(fd + 1, &reads, NULL, NULL, &timeout) == 1);
        ssize_t count = read(fd, buffer + used, length - used);
        assert(count > 0);
        used += (size_t)count;
    }
}

static size_t read_ipc_frame(int fd, uint8_t *buffer, size_t capacity) {
    read_exact(fd, buffer, 2);
    size_t length = (size_t)buffer[0] | ((size_t)buffer[1] << 8);
    assert(length >= SIPC4_HEADER_SIZE && length <= capacity);
    read_exact(fd, buffer + 2, length - 2);
    return length;
}

static int readable_within(int fd, long microseconds) {
    fd_set reads;
    FD_ZERO(&reads);
    FD_SET(fd, &reads);
    struct timeval timeout = {
        .tv_sec = microseconds / 1000000,
        .tv_usec = microseconds % 1000000
    };
    return select(fd + 1, &reads, NULL, NULL, &timeout);
}

static void inject_ipc_frame(int fd, uint8_t group, uint8_t index, uint8_t type,
                             const uint8_t *payload, size_t payload_length) {
    uint8_t frame[1024];
    struct sipc4_packet packet = {
        .group = group, .index = index, .type = type,
        .payload = payload, .payload_size = payload_length
    };
    int length = sipc4_encode(frame, sizeof(frame), &packet);
    assert(length > 0 && write(fd, frame, (size_t)length) == length);
}

static void inject_ipc_frame_seq(int fd, uint8_t mseq, uint8_t aseq,
                                 uint8_t group, uint8_t index, uint8_t type,
                                 const uint8_t *payload,
                                 size_t payload_length) {
    uint8_t frame[1024];
    struct sipc4_packet packet = {
        .mseq = mseq, .aseq = aseq, .group = group, .index = index, .type = type,
        .payload = payload, .payload_size = payload_length
    };
    int length = sipc4_encode(frame, sizeof(frame), &packet);
    assert(length > 0 && write(fd, frame, (size_t)length) == length);
}
static void unsol(int id, const void *data, size_t length) {
    (void)data; (void)length;
    pthread_mutex_lock(&callback_lock);
    ++unsolicited_count;
    unsolicited_id = id;
    pthread_mutex_unlock(&callback_lock);
}

static void wait_for_callbacks(int target) {
    struct timespec deadline;
    assert(clock_gettime(CLOCK_REALTIME, &deadline) == 0);
    ++deadline.tv_sec;
    pthread_mutex_lock(&callback_lock);
    while (callback_count < target)
        assert(pthread_cond_timedwait(&callback_condition, &callback_lock,
                                     &deadline) == 0);
    pthread_mutex_unlock(&callback_lock);
}

static void test_ipc_codec(void) {
    uint8_t payload[] = {1, 2, 3};
    struct sipc4_packet source = {
        .mseq = 0xff, .aseq = 0xfe, .group = 8, .index = 5, .type = 3,
        .payload = payload, .payload_size = sizeof(payload)
    };
    uint8_t buffer[128];
    int encoded = sipc4_encode(buffer, sizeof(buffer), &source);
    assert(encoded == 10 && buffer[0] == 10 && buffer[1] == 0);
    struct sipc4_packet decoded;
    assert(sipc4_decode(buffer, (size_t)encoded, &decoded) == 0);
    assert(decoded.payload_size == 3 && decoded.payload[2] == 3);
    assert(sipc4_decode(buffer, (size_t)encoded - 1, &decoded) != 0);
    assert(sipc4_encode(buffer, 9, &source) < 0);

    struct sipc4_stream stream = {0};
    assert(sipc4_stream_feed(&stream, buffer, 1, got_packet, NULL) == 0);
    assert(sipc4_stream_feed(&stream, buffer + 1, 3, got_packet, NULL) == 0);
    assert(sipc4_stream_feed(&stream, buffer + 4, 6, got_packet, NULL) == 0);
    assert(packet_count == 1 && stream.accepted == 1);
    uint8_t both[20];
    memcpy(both, buffer, 10); memcpy(both + 10, buffer, 10);
    assert(sipc4_stream_feed(&stream, both, sizeof(both), got_packet, NULL) == 0);
    assert(packet_count == 3);
    uint8_t invalid[] = {1, 0};
    assert(sipc4_stream_feed(&stream, invalid, 2, got_packet, NULL) == -1);
    assert(stream.rejected == 1 && stream.used == 0);
}

static void test_rfs_codec(void) {
    uint8_t frame[] = {8, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd};
    struct sipc4_rfs_stream stream;
    sipc4_rfs_stream_init(&stream);
    assert(sipc4_rfs_stream_feed(&stream, frame, 3, got_rfs, NULL) == 0);
    assert(sipc4_rfs_stream_feed(&stream, frame + 3, 5, got_rfs, NULL) == 0);
    assert(rfs_count == 1 && stream.accepted == 1);
    uint8_t both[16];
    memcpy(both, frame, 8); memcpy(both + 8, frame, 8);
    assert(sipc4_rfs_stream_feed(&stream, both, sizeof(both), got_rfs, NULL) == 0);
    assert(rfs_count == 3);
    uint8_t bad[] = {1, 0, 8, 0};
    assert(sipc4_rfs_stream_feed(&stream, bad, sizeof(bad), got_rfs, NULL) < 0);
    assert(stream.rejected == 1);
    sipc4_rfs_stream_destroy(&stream);

    uint8_t request_frame[] = {10, 0, 0, 0, 18, 0x5a, 1, 2, 3, 4};
    struct ril_rfs_request request;
    assert(ril_rfs_dispatch(request_frame, sizeof(request_frame), &request) == 1);
    assert(request.command == RIL_RFS_FTRUNCATE_FILE &&
           request.sequence == 0x5a && request.payload_length == 4 &&
           request.payload[0] == 1 && request.payload[3] == 4);
    request_frame[4] = 22;
    assert(ril_rfs_dispatch(request_frame, sizeof(request_frame), &request) == 0);
    request_frame[0] = 9;
    assert(ril_rfs_dispatch(request_frame, sizeof(request_frame), &request) < 0);
    struct ril_rfs_dispatch_stats stats;
    ril_rfs_get_dispatch_stats(&stats);
    assert(stats.commands[RIL_RFS_FTRUNCATE_FILE] == 1 &&
           stats.unknown == 1 && stats.malformed == 1);
}

static void test_sequence_and_errors(void) {
    uint8_t sequence = 0;
    assert(sipc4_sequence_next(&sequence) == 1);
    sequence = 0xfd;
    assert(sipc4_sequence_next(&sequence) == 0xfe);
    assert(sipc4_sequence_next(&sequence) == 0);
    assert(sipc4_modem_error_to_ril(0x8000) == 0);
    assert(sipc4_modem_error_to_ril(0x8004) == 8);
    assert(sipc4_modem_error_to_ril(111) == 26);
    assert(sipc4_modem_error_to_ril(0x1234) == 9999);

    uint8_t payload[] = {9, 2, 0, 4, 0x80};
    struct sipc4_packet packet = {
        .group = 0x80, .index = 1, .payload = payload,
        .payload_size = sizeof(payload)
    };
    struct sipc4_generic_response response;
    assert(sipc4_decode_generic_response(&packet, &response) == 0);
    assert(response.group == 9 && response.index == 2 &&
           response.modem_error == 0x8004);
}

static void test_handlers(void) {
    struct ril_command command;
    assert(ril_handler_prepare(20, NULL, 0, &command) == 0);
    assert(command.group == 8 && command.index == 5 && command.type == 2 &&
           command.payload_length == 2 && command.payload[0] == 0xff &&
           command.payload[1] == 2 &&
           command.response_kind == RIL_RESPONSE_VOICE_REGISTRATION);
    assert(ril_handler_prepare(21, NULL, 0, &command) == 0 &&
           command.payload[1] == 3 &&
           command.response_kind == RIL_RESPONSE_DATA_REGISTRATION);
    assert(ril_handler_prepare(22, NULL, 0, &command) == 0 &&
           command.group == 8 && command.index == 3 && command.type == 2);
    uint8_t registration_reply[] = {
        3, 3, 2, 0, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 3, 0
    };
    _Alignas(void *) uint8_t registration_output[256];
    size_t registration_length = 0;
    assert(ril_handler_decode_response(RIL_RESPONSE_DATA_REGISTRATION,
                                       registration_reply,
                                       sizeof(registration_reply),
                                       registration_output,
                                       sizeof(registration_output),
                                       &registration_length) == 0);
    char **registration = (char **)registration_output;
    assert(registration_length == 6 * sizeof(char *) &&
           strcmp(registration[0], "1") == 0 &&
           strcmp(registration[1], "1234") == 0 &&
           strcmp(registration[2], "12345678") == 0 &&
           strcmp(registration[3], "2") == 0 &&
           registration[4] == NULL &&
           strcmp(registration[5], "3") == 0);
    uint8_t operator_reply[] = {0, 0, 0, '3', '1', '0', '2', '6', '#'};
    assert(ril_handler_decode_response(RIL_RESPONSE_OPERATOR, operator_reply,
                                       sizeof(operator_reply),
                                       registration_output,
                                       sizeof(registration_output),
                                       &registration_length) == 0);
    registration = (char **)registration_output;
    assert(registration_length == 3 * sizeof(char *) &&
           registration[0] == NULL && registration[1] == NULL &&
           strcmp(registration[2], "31026") == 0);
    assert(ril_handler_prepare(56, NULL, 0, &command) == 0 &&
           command.local_complete == 1 &&
           command.local_response_length == sizeof(int));
    int last_pdp_cause;
    memcpy(&last_pdp_cause, command.local_response, sizeof(last_pdp_cause));
    assert(last_pdp_cause == 0xffff);
    assert(ril_handler_prepare(57, NULL, 0, &command) == 0 &&
           command.group == 13 && command.index == 4 && command.type == 2 &&
           command.response_kind == RIL_RESPONSE_DATA_CALL_LIST);
    uint8_t ip_configuration[] = {
        1, 1, 0, 10, 0, 0, 2, 8, 8, 8, 8, 1, 1, 1, 1
    };
    struct sipc4_packet ip_packet = {
        .group = 13, .index = 9, .type = 3,
        .payload = ip_configuration,
        .payload_size = sizeof(ip_configuration)
    };
    ril_handler_observe_ipc(&ip_packet);
    uint8_t data_list_reply[] = {1, 1, 2};
    _Alignas(void *) uint8_t data_list_output[1024];
    size_t data_list_length = 0;
    assert(ril_handler_decode_response(RIL_RESPONSE_DATA_CALL_LIST,
                                       data_list_reply,
                                       sizeof(data_list_reply),
                                       data_list_output,
                                       sizeof(data_list_output),
                                       &data_list_length) == 0);
    struct recon_ril_data_call_response *data_calls =
        (struct recon_ril_data_call_response *)data_list_output;
    assert(data_list_length == 3 * sizeof(*data_calls) &&
           data_calls[0].status == 0 &&
           data_calls[0].suggested_retry_time == -1 &&
           data_calls[0].cid == 1 && data_calls[0].active == 2 &&
           strcmp(data_calls[0].type, "IP") == 0 &&
           strcmp(data_calls[0].ifname, "rmnet0") == 0 &&
           strcmp(data_calls[0].addresses, "10.0.0.2") == 0 &&
           strcmp(data_calls[0].dnses, "8.8.8.8 1.1.1.1") == 0 &&
           strcmp(data_calls[0].gateways, "10.0.0.1") == 0 &&
           data_calls[1].cid == 2 && data_calls[1].active == 0 &&
           data_calls[1].type == NULL &&
           strcmp(data_calls[1].ifname, "rmnet1") == 0);
    const char *setup[] = {
        "1", "0", "internet", "alice", "secret", "3", "IPV4V6"
    };
    assert(ril_handler_prepare(27, setup, sizeof(setup), &command) == 0);
    assert(command.response_kind == RIL_RESPONSE_DATA_CALL_SETUP &&
           command.stage_count == 4);
    assert(command.stages[0].send == 1 && command.stages[0].group == 13 &&
           command.stages[0].index == 17 && command.stages[0].type == 3 &&
           command.stages[0].expected_type == 2 &&
           command.stages[0].payload_length == 804 &&
           command.stages[0].payload[0] == 2 &&
           command.stages[0].payload[1] == 4 &&
           command.stages[0].payload[2] == 22 &&
           command.stages[0].payload[4] == 23 &&
           command.stages[0].payload[6] == 135 &&
           command.stages[0].payload[8] == 0xbd &&
           command.stages[0].payload[9] == 1);
    assert(command.stages[1].index == 1 &&
           command.stages[1].payload_length == 127 &&
           command.stages[1].payload[0] == 1 &&
           command.stages[1].payload[1] == 2 &&
           command.stages[1].payload[2] == 2 &&
           memcmp(command.stages[1].payload + 3, "internet", 8) == 0);
    assert(command.stages[2].index == 4 &&
           command.stages[2].payload_length == 104 &&
           command.stages[2].payload[0] == 1 &&
           command.stages[2].payload[1] == 2 &&
           command.stages[2].payload[2] == 0x13 &&
           memcmp(command.stages[2].payload + 6, "alice", 5) == 0 &&
           memcmp(command.stages[2].payload + 38, "secret", 6) == 0 &&
           command.stages[2].payload[102] == 3);
    assert(command.stages[3].send == 0 &&
           command.stages[3].expected_group == 13 &&
           command.stages[3].expected_index == 16 &&
           command.stages[3].expected_type == 3);
    uint8_t setup_status[] = {2, 1, 0};
    struct sipc4_packet setup_packet = {
        .group = 13, .index = 16, .type = 3,
        .payload = setup_status, .payload_size = sizeof(setup_status)
    };
    ril_handler_observe_ipc(&setup_packet);
    assert(ril_handler_decode_response(RIL_RESPONSE_DATA_CALL_SETUP,
                                       setup_status, sizeof(setup_status),
                                       data_list_output,
                                       sizeof(data_list_output),
                                       &data_list_length) == 0);
    data_calls = (struct recon_ril_data_call_response *)data_list_output;
    assert(data_list_length == sizeof(*data_calls) && data_calls[0].cid == 2 &&
           data_calls[0].active == 2 && strcmp(data_calls[0].type, "IP") == 0 &&
           strcmp(data_calls[0].ifname, "rmnet1") == 0);
    assert(ril_handler_prepare(9, NULL, 0, &command) == 0);
    assert(command.group == 2 && command.index == 6 && command.type == 2 &&
           command.response_kind == RIL_RESPONSE_CURRENT_CALLS);
    uint8_t call_list[] = {
        1, 0x00, 0x01, 7, 1, 3, 1, 5, 0,
        '+', '1', '2', '3', '4'
    };
    _Alignas(void *) uint8_t call_output[256];
    size_t call_output_length = 0;
    assert(ril_handler_decode_response(RIL_RESPONSE_CURRENT_CALLS, call_list,
                                       sizeof(call_list), call_output,
                                       sizeof(call_output),
                                       &call_output_length) == 0);
    assert(call_output_length == sizeof(struct recon_ril_call *));
    struct recon_ril_call *decoded_call =
        *(struct recon_ril_call **)call_output;
    assert(decoded_call->state == 2 && decoded_call->index == 1 &&
           decoded_call->toa == 0x91 && decoded_call->is_mpty == 1 &&
           decoded_call->is_mt == 0 && decoded_call->is_voice == 1 &&
           strcmp(decoded_call->number, "+1234") == 0);
    struct recon_ril_dial_test {
        const char *address;
        int clir;
        const void *uus_info;
    } dial = {"+601234/9", 2, NULL};
    assert(ril_handler_prepare(10, &dial, sizeof(dial), &command) == 0);
    assert(command.group == 2 && command.index == 1 && command.type == 1 &&
           command.payload_length == 92 && command.payload[0] == 0 &&
           command.payload[1] == 1 && command.payload[2] == 2 &&
           command.payload[3] == 7 && command.payload[4] == 0x11 &&
           memcmp(command.payload + 5, "+601234", 7) == 0 &&
           command.payload[91] == 9 && command.expected_type == 2 &&
           command.follow_type == 3);
    /* libsecril-shim always passes a zeroed RIL_UUS_Info: UUS SET first
     * (result ignored), then the originate stage. */
    struct { int type, dcs, length; const char *data; } uus = {0, 0, 0, NULL};
    dial.uus_info = &uus;
    dial.clir = 0;
    assert(ril_handler_prepare(10, &dial, sizeof(dial), &command) == 0);
    assert(command.stage_count == 3 && command.stages[2].send == 0 &&
           command.stages[2].expected_group == 2 &&
           command.stages[2].expected_index == 5 &&
           command.stages[2].expected_type == 3 &&
           command.stages[2].timeout_ms == 65000 && command.follow_type == 0);
    assert(command.stages[0].group == 12 &&
           command.stages[0].index == 11 && command.stages[0].type == 3 &&
           command.stages[0].ignore_error && command.stages[0].payload_length == 132 &&
           command.stages[0].payload[0] == 1 && command.stages[0].timeout_ms == 35000 &&
           command.stages[1].group == 2 && command.stages[1].index == 1 &&
           command.stages[1].type == 1 && command.stages[1].payload_length == 92 &&
           command.stages[1].payload[2] == 0 &&
           memcmp(command.stages[1].payload + 5, "+601234", 7) == 0);

    /* OEM_HOOK_RAW sound commands from libsecril-client. */
    const uint8_t volume[6] = {8, 3, 0, 6, 0x01, 4};
    assert(ril_handler_prepare(59, volume, sizeof(volume), &command) == 0 &&
           command.group == 9 && command.index == 1 && command.type == 3 &&
           command.payload_length == 2 && command.payload[0] == 1 &&
           command.payload[1] == 4 && command.expected_type == 2);
    const uint8_t path[6] = {8, 5, 0, 6, 0x01, 0};
    assert(ril_handler_prepare(59, path, sizeof(path), &command) == 0 &&
           command.group == 9 && command.index == 3);
    const uint8_t clock[5] = {8, 10, 0, 5, 1};
    assert(ril_handler_prepare(59, clock, sizeof(clock), &command) == 0 &&
           command.group == 9 && command.index == 9 && command.type == 1 &&
           command.payload[0] == 1);
    const uint8_t twomic[6] = {8, 13, 0, 6, 1, 0};
    assert(ril_handler_prepare(59, twomic, sizeof(twomic), &command) == 0 &&
           command.index == 11);
    const uint8_t bad_len[6] = {8, 3, 0, 7, 1, 4};
    assert(ril_handler_prepare(59, bad_len, sizeof(bad_len), &command) == -1);
    const uint8_t svcmode[4] = {1, 1, 0, 4};
    assert(ril_handler_prepare(59, svcmode, sizeof(svcmode), &command) == -2);

    /* Multiclient record -> reply Parcel {0, token, error}. */
    {
        int sv[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        uint8_t record[12 + 8] = {0};
        int32_t fields[3] = {59, 7, 4};
        memcpy(record, fields, sizeof(fields));
        const uint8_t loopback[4] = {8, 8, 0, 4}; /* unsupported sub-command */
        memcpy(record + 12, loopback, 4);
        assert(ril_multiclient_handle_record(sv[0], record, 16) == 0);
        uint8_t reply[32];
        ssize_t n = read(sv[1], reply, sizeof(reply));
        assert(n == 16 && reply[3] == 12);
        int32_t parcel[3];
        memcpy(parcel, reply + 4, sizeof(parcel));
        assert(parcel[0] == 0 && parcel[1] == 7 &&
               parcel[2] == RECON_RIL_E_REQUEST_NOT_SUPPORTED);
        fields[0] = 60;
        memcpy(record, fields, sizeof(fields));
        assert(ril_multiclient_handle_record(sv[0], record, 16) == -1);
        close(sv[0]);
        close(sv[1]);
    }

    int hangup_index = 1;
    assert(ril_handler_prepare(12, &hangup_index, sizeof(hangup_index),
                               &command) == 0);
    assert(command.group == 12 && command.index == 7 && command.type == 3 &&
           command.payload[0] == 3 && command.payload[1] == 7 &&
           command.follow_group == 2 && command.follow_index == 5 &&
           command.follow_type == 3);
    assert(ril_handler_prepare(13, NULL, 0, &command) == 0 &&
           command.payload[0] == 1 && command.payload[1] == 0 &&
           command.expected_group == 12 && command.expected_index == 7 &&
           command.expected_type == 2 && command.follow_group == 2 &&
           command.follow_index == 5 && command.follow_type == 3);
    assert(ril_handler_prepare(14, NULL, 0, &command) == 0 &&
           command.payload[0] == 2 && command.follow_type == 3);
    assert(ril_handler_prepare(52, &hangup_index, sizeof(hangup_index),
                               &command) == 0 &&
           command.payload[0] == 5 && command.payload[1] == 7 &&
           command.follow_type == 0);
    uint8_t call_status[] = {0x00, 0x01, 7, 0, 1, 4};
    struct sipc4_packet call_status_packet = {
        .group = 2, .index = 5, .type = 3,
        .payload = call_status, .payload_size = sizeof(call_status)
    };
    ril_handler_observe_ipc(&call_status_packet);
    assert(ril_handler_prepare(18, NULL, 0, &command) == 0 &&
           command.local_complete == 1 &&
           command.local_response_length == sizeof(int));
    int call_cause;
    memcpy(&call_cause, command.local_response, sizeof(call_cause));
    assert(call_cause == 0xf0);
    const char *send_sms[] = {"029121", "41000B911234567890F10000AA00"};
    assert(ril_handler_prepare(25, send_sms, sizeof(send_sms), &command) == 0);
    assert(command.group == 4 && command.index == 1 && command.type == 1 &&
           command.expected_type == 2 && command.follow_type == 3 &&
           command.payload[0] == 2 && command.payload[1] == 2 &&
           command.payload[2] == 0 && command.payload[3] == 17 &&
           command.payload_length == 21 && command.payload[4] == 0x02 &&
           command.payload[5] == 0x91 && command.payload[6] == 0x21 &&
           command.response_kind == RIL_RESPONSE_SMS_SEND);
    const char *send_sms_no_smsc[] = {NULL, "01020304"};
    assert(ril_handler_prepare(25, send_sms_no_smsc,
                               sizeof(send_sms_no_smsc), &command) == 0);
    assert(command.payload_length == 11 && command.payload[3] == 7 &&
           command.payload[4] == 2 && command.payload[7] == 1 &&
           command.payload[10] == 4);
    uint8_t send_reply[] = {0, 0, 0, 37, 2, 0xde, 0xad};
    uint8_t send_output[128];
    size_t send_output_length = 0;
    assert(ril_handler_response_error(RIL_RESPONSE_SMS_SEND, send_reply,
                                      sizeof(send_reply)) == 0);
    assert(ril_handler_decode_response(RIL_RESPONSE_SMS_SEND, send_reply,
                                       sizeof(send_reply), send_output,
                                       sizeof(send_output),
                                       &send_output_length) == 0);
    struct recon_ril_sms_response *send_response =
        (struct recon_ril_sms_response *)send_output;
    assert(send_output_length == sizeof(*send_response) &&
           send_response->message_ref == 37 &&
           send_response->error_code == 0 &&
           strcmp(send_response->ack_pdu, "DEAD") == 0);
    send_reply[1] = 0x1b; send_reply[2] = 0x80;
    assert(ril_handler_response_error(RIL_RESPONSE_SMS_SEND, send_reply,
                                      sizeof(send_reply)) ==
           RECON_RIL_E_SMS_SEND_FAIL_RETRY);
    assert(ril_handler_prepare(11, NULL, 0, &command) == 0);
    assert(command.group == 10 && command.index == 2 && command.type == 2);
    assert(ril_handler_prepare(38, NULL, 0, &command) == 0);
    assert(command.group == 10 && command.index == 3 &&
           command.payload_length == 1 && command.payload[0] == 1);
    assert(ril_handler_prepare(39, NULL, 0, &command) == 0);
    assert(command.local_complete == 1 &&
           command.local_error == RECON_RIL_E_REQUEST_NOT_SUPPORTED);
    assert(ril_handler_prepare(10021, NULL, 0, &command) == 0);
    assert(command.local_complete == 1 && command.local_error == 0 &&
           command.local_response_length == 16 &&
           command.local_response[0] == 0x11 &&
           command.local_response[1] == 0x11 &&
           command.local_response[2] == 0 && command.local_response[3] == 0x10 &&
           command.local_response[4] == 'r' && command.local_response[15] == 0);
    assert(ril_handler_prepare(10022, NULL, 0, &command) == 0);
    assert(command.local_response[1] == 0x12 &&
           command.local_response_length == 16);
    assert(ril_handler_prepare(10023, NULL, 0, &command) == 0);
    assert(command.local_response[1] == 0x13 &&
           command.local_response_length == 16);
    static const int stock_unsupported[] = {
        58, 60, 62, 75, 76, 77, 95, 10031, 10032, 10033
    };
    for (size_t i = 0;
         i < sizeof(stock_unsupported) / sizeof(stock_unsupported[0]); ++i)
        assert(ril_handler_prepare(stock_unsupported[i], NULL, 0,
                                   &command) == -2);
    int mute = 1;
    assert(ril_handler_prepare(53, &mute, sizeof(mute), &command) == 0);
    assert(command.group == 9 && command.index == 2 && command.type == 3 &&
           command.payload[0] == 1);
    int power = 0;
    assert(ril_handler_prepare(23, &power, sizeof(power), &command) == 0);
    assert(command.group == 1 && command.index == 7 && command.type == 1 &&
           command.payload[0] == 1 && command.payload[1] == 1);
    assert(command.expected_type == 2 && command.follow_type == 0);
    assert(ril_handler_prepare(1, NULL, 0, &command) == 0);
    assert(command.group == 5 && command.index == 1 && command.type == 2);
    const char *pin[] = {"1234", NULL};
    assert(ril_handler_prepare(2, pin, sizeof(pin), &command) == 0);
    assert(command.group == 5 && command.index == 1 && command.type == 3 &&
           command.payload_length == 19 && command.payload[0] == 3 &&
           command.payload[1] == 4 && command.payload[2] == 0 &&
           memcmp(command.payload + 3, "1234", 4) == 0);
    const char *puk[] = {"12345678", "4321"};
    assert(ril_handler_prepare(3, puk, sizeof(puk), &command) == 0);
    assert(command.payload[0] == 3 && command.payload[1] == 4 &&
           command.payload[2] == 8 &&
           memcmp(command.payload + 3, "4321", 4) == 0 &&
           memcmp(command.payload + 11, "12345678", 8) == 0);
    const char *change_pin[] = {"1234", "5678"};
    assert(ril_handler_prepare(7, change_pin, sizeof(change_pin), &command) == 0);
    assert(command.group == 5 && command.index == 3 && command.type == 3 &&
           command.payload_length == 81 && command.payload[0] == 9 &&
           command.payload[1] == 4 && command.payload[2] == 4 &&
           memcmp(command.payload + 3, "1234", 4) == 0 &&
           memcmp(command.payload + 42, "5678", 4) == 0);
    int stk_call = 1;
    assert(ril_handler_prepare(71, &stk_call, sizeof(stk_call), &command) == 0);
    assert(command.local_complete == 1 && command.payload_length == 0 &&
           command.response_kind == RIL_RESPONSE_VOID);
    assert(ril_handler_prepare(67, NULL, 0, &command) == 0);
    assert(command.group == 14 && command.index == 1 && command.type == 2 &&
           command.payload_length == 0 && command.expected_type == 2 &&
           command.response_kind == RIL_RESPONSE_STK_PROFILE);
    char stk_profile[] = "0123456789";
    assert(ril_handler_prepare(68, stk_profile, sizeof(stk_profile),
                               &command) == 0);
    assert(command.group == 14 && command.index == 1 && command.type == 3 &&
           command.payload_length == 21 && command.payload[0] == 1 &&
           memcmp(command.payload + 1, stk_profile, 10) == 0 &&
           command.expected_type == 2);
    char envelope[] = "D3070102";
    assert(ril_handler_prepare(69, envelope, sizeof(envelope), &command) == 0);
    assert(command.group == 14 && command.index == 2 && command.type == 1 &&
           command.payload_length == 257 && command.payload[0] == 4 &&
           command.payload[1] == 0xd3 && command.payload[2] == 0x07 &&
           command.payload[3] == 0x01 && command.payload[4] == 0x02 &&
           command.payload[256] == 0 && command.expected_type == 2 &&
           command.follow_type == 3 && command.timeout_ms == 5000 &&
           command.follow_timeout_ms == 10000);
    char terminal[] = "01030000";
    assert(ril_handler_prepare(70, terminal, sizeof(terminal), &command) == 0);
    assert(command.group == 14 && command.index == 3 && command.type == 2 &&
           command.payload_length == 513 && command.payload[0] == 4 &&
           command.payload[1] == 1 && command.payload[2] == 3 &&
           command.payload[3] == 0 && command.payload[4] == 0 &&
           command.payload[512] == 0 && command.expected_type == 2 &&
           command.timeout_ms == 100000);
    char bad_terminal[] = "0102";
    assert(ril_handler_prepare(70, bad_terminal, sizeof(bad_terminal),
                               &command) < 0);
    assert(ril_handler_prepare(10013, NULL, 0, &command) == 0);
    assert(command.group == 6 && command.index == 5 && command.type == 2 &&
           command.payload_length == 1 && command.payload[0] == 1 &&
           command.expected_type == 2 && command.timeout_ms == 100000 &&
           command.response_kind == RIL_RESPONSE_PHONEBOOK_CAPA);
    char tone = '5';
    assert(ril_handler_prepare(24, &tone, sizeof(tone), &command) == 0);
    assert(command.group == 2 && command.index == 7 && command.type == 1 &&
           command.payload_length == 84 && command.payload[0] == 1 &&
           command.payload[1] == 1 && command.payload[2] == '5' &&
           command.expected_type == 2 && command.follow_type == 3);
    assert(ril_handler_prepare(49, &tone, sizeof(tone), &command) == 0);
    assert(command.group == 2 && command.index == 8 && command.type == 3 &&
           command.payload_length == 2 && command.payload[0] == 1 &&
           command.payload[1] == '5' && command.expected_type == 2 &&
           command.dtmf_operation == 1);
    assert(ril_handler_prepare(50, NULL, 0, &command) == 0);
    assert(command.group == 2 && command.index == 8 && command.type == 3 &&
           command.payload_length == 2 && command.payload[0] == 2 &&
           command.payload[1] == 0 && command.expected_type == 2 &&
           command.dtmf_operation == 2);
    assert(ril_handler_prepare(10019, NULL, 0, &command) == 0);
    assert(command.group == 2 && command.index == 10 && command.type == 2 &&
           command.payload_length == 0 && command.expected_type == 2 &&
           command.response_kind == RIL_RESPONSE_INT_BYTE);
    int line_id = 2;
    assert(ril_handler_prepare(10020, &line_id, sizeof(line_id), &command) == 0);
    assert(command.group == 2 && command.index == 10 && command.type == 3 &&
           command.payload_length == 1 && command.payload[0] == 2 &&
           command.expected_type == 2);
    static const struct { int request; uint8_t operation; } manage_calls[] = {
        {17, 1}, {15, 4}, {16, 6}, {72, 7}
    };
    for (size_t i = 0; i < sizeof(manage_calls) / sizeof(manage_calls[0]); ++i) {
        assert(ril_handler_prepare(manage_calls[i].request, NULL, 0,
                                   &command) == 0);
        assert(command.group == 12 && command.index == 7 && command.type == 3);
        assert(command.payload_length == 85 && command.payload[0] ==
               manage_calls[i].operation && command.payload[1] == 0);
        assert(command.timeout_ms == 20000 && command.expected_group == 12 &&
               command.expected_index == 7 && command.expected_type == 2);
        for (size_t j = 1; j < command.payload_length; ++j)
            assert(command.payload[j] == 0);
    }
    assert(ril_handler_prepare(30, NULL, 0, &command) == 0);
    assert(command.group == 12 && command.index == 8 && command.type == 1 &&
           command.payload_length == 185 && command.payload[0] == 3 &&
           command.payload[184] == 0 && command.expected_type == 2 &&
           command.timeout_ms == 35000);
    char ussd[] = "*123#";
    static const uint8_t packed_ussd[] = {0xaa, 0x98, 0x6c, 0x36, 0x02};
    assert(ril_handler_prepare(29, ussd, sizeof(ussd), &command) == 0);
    assert(command.group == 12 && command.index == 8 && command.type == 1 &&
           command.payload_length == 185 && command.payload[0] == 1 &&
           command.payload[1] == 15 && command.payload[2] == 5 &&
           memcmp(command.payload + 3, packed_ussd,
                  sizeof(packed_ussd)) == 0 &&
           command.payload[184] == 0 && command.expected_type == 2 &&
           command.timeout_ms == 35000);
    const char *deactivate[] = {"2", "0"};
    assert(ril_handler_prepare(41, deactivate, sizeof(deactivate), &command) == 0);
    assert(command.group == 13 && command.index == 4 && command.type == 3 &&
           command.payload_length == 104 && command.payload[0] == 0 &&
           command.payload[1] == 2 && command.payload[2] == 0 &&
           command.expected_type == 2 && command.follow_index == 16 &&
           command.follow_type == 3 && command.timeout_ms == 160000);
    int sms_slot = 7;
    assert(ril_handler_prepare(64, &sms_slot, sizeof(sms_slot), &command) == 0);
    assert(command.group == 4 && command.index == 5 && command.type == 1 &&
           command.payload_length == 3 && command.payload[0] == 10 &&
           command.payload[1] == 6 && command.payload[2] == 0 &&
           command.expected_type == 2 && command.follow_type == 3 &&
           command.timeout_ms == 5000 && command.follow_timeout_ms == 15000);
    uint8_t memory_available = 0;
    assert(ril_handler_prepare(102, &memory_available, 1, &command) == 0);
    assert(command.group == 4 && command.index == 12 && command.type == 3 &&
           command.payload_length == 1 && command.payload[0] == 2 &&
           command.expected_type == 2 && command.timeout_ms == 43000);
    char smsc_set[] = "07912143";
    assert(ril_handler_prepare(101, smsc_set, sizeof(smsc_set), &command) == 0);
    assert(command.group == 4 && command.index == 10 && command.type == 3 &&
           command.payload_length == 12 && command.payload[0] == 0x07 &&
           command.payload[1] == 0x91 && command.payload[2] == 0x21 &&
           command.payload[3] == 0x43 && command.expected_type == 2);
    char bad_smsc[] = "0xz1";
    assert(ril_handler_prepare(101, bad_smsc, sizeof(bad_smsc), &command) < 0);
    assert(ril_handler_prepare(81, NULL, 0, &command) == 0);
    assert(command.group == 15 && command.index == 5 && command.type == 2 &&
           command.payload_length == 0 && command.expected_type == 2 &&
           command.response_kind == RIL_RESPONSE_TTY_MODE);
    int tty = 1;
    assert(ril_handler_prepare(80, &tty, sizeof(tty), &command) == 0);
    assert(command.group == 15 && command.index == 5 && command.type == 3 &&
           command.payload_length == 1 && command.payload[0] == 3 &&
           command.expected_type == 2);
    assert(ril_handler_prepare(10017, NULL, 0, &command) == 0);
    assert(command.group == 4 && command.index == 9 && command.type == 2 &&
           command.payload_length == 1 && command.payload[0] == 2 &&
           command.expected_type == 2 && command.timeout_ms == 30000);
    uint16_t read_sms_slot = 7;
    assert(ril_handler_prepare(10012, &read_sms_slot, sizeof(read_sms_slot),
                               &command) == 0);
    assert(command.group == 4 && command.index == 3 && command.type == 2 &&
           command.payload_length == 3 && command.payload[0] == 2 &&
           command.payload[1] == 6 && command.payload[2] == 0 &&
           command.timeout_ms == 5000 && command.expected_type == 2 &&
           command.response_kind == RIL_RESPONSE_SMS_PDU_HEX);
    read_sms_slot = 0;
    assert(ril_handler_prepare(10012, &read_sms_slot, sizeof(read_sms_slot),
                               &command) < 0);
    struct {
        int status;
        const char *pdu;
        const char *smsc;
        int index;
    } write_sms = {0, "0011", "07912143", 7};
    assert(ril_handler_prepare(63, &write_sms, sizeof(write_sms), &command) == 0);
    static const uint8_t saved_sms[] = {
        2, 6, 0, 1, 6, 0x07, 0x91, 0x21, 0x43, 0x00, 0x11
    };
    assert(command.group == 4 && command.index == 4 && command.type == 1 &&
           command.payload_length == sizeof(saved_sms) &&
           memcmp(command.payload, saved_sms, sizeof(saved_sms)) == 0 &&
           command.timeout_ms == 25000 && command.follow_timeout_ms == 50000 &&
           command.expected_type == 2 && command.follow_type == 3);
    write_sms.smsc = "class2";
    write_sms.index = 255;
    assert(ril_handler_prepare(63, &write_sms, sizeof(write_sms), &command) == 0);
    assert(command.payload_length == 7 && command.payload[0] == 2 &&
           command.payload[1] == 0xff && command.payload[2] == 0xff &&
           command.payload[3] == 1 && command.payload[4] == 2 &&
           command.payload[5] == 0 && command.payload[6] == 0x11);
    assert(ril_handler_prepare(55, NULL, 0, &command) == 0);
    assert(command.group == 12 && command.index == 2 && command.type == 2 &&
           command.payload_length == 1 && command.payload[0] == 1 &&
           command.response_kind == RIL_RESPONSE_CLIP_STATUS);
    int waiting_class = 1;
    assert(ril_handler_prepare(35, &waiting_class, sizeof(waiting_class),
                               &command) == 0);
    assert(command.group == 12 && command.index == 1 && command.type == 2 &&
           command.payload_length == 1 && command.payload[0] == 17 &&
           command.response_kind == RIL_RESPONSE_CALL_WAITING);
    int set_waiting[] = {1, 4};
    assert(ril_handler_prepare(36, set_waiting, sizeof(set_waiting),
                               &command) == 0);
    assert(command.group == 12 && command.index == 1 && command.type == 3 &&
           command.payload_length == 2 && command.payload[0] == 19 &&
           command.payload[1] == 3 && command.expected_type == 2);
    assert(ril_handler_prepare(31, NULL, 0, &command) == 0);
    assert(command.group == 12 && command.index == 2 && command.type == 2 &&
           command.payload_length == 1 && command.payload[0] == 2 &&
           command.response_kind == RIL_RESPONSE_CLIR_STATUS);
    int clir_setting = 1;
    assert(ril_handler_prepare(32, &clir_setting, sizeof(clir_setting),
                               &command) == 0);
    assert(command.local_complete == 1 && command.payload_length == 0 &&
           command.response_kind == RIL_RESPONSE_VOID);

    uint8_t output[128];
    size_t output_length;
    uint8_t imsi[] = {15, '3','1','0','2','6','0','0','0','0','0','0','0','0','0','1'};
    assert(ril_handler_decode_response(RIL_RESPONSE_IMSI, imsi, sizeof(imsi),
                                       output, sizeof(output), &output_length) == 0);
    assert(output_length == 16 && memcmp(output, "310260000000001", 15) == 0);
    uint8_t identity[] = {1, 4, '1', '2', '3', '4'};
    assert(ril_handler_decode_response(RIL_RESPONSE_IDENTITY, identity,
                                       sizeof(identity), output, sizeof(output),
                                       &output_length) == 0);
    assert(output_length == 5 && strcmp((const char *)output, "1234") == 0);
    uint8_t long_identity[] = {
        1, 17, '1','2','3','4','5','6','7','8','9','0','1','2','3','4','5',
        '0','7'
    };
    assert(ril_handler_decode_response(RIL_RESPONSE_IDENTITY, long_identity,
                                       sizeof(long_identity), output,
                                       sizeof(output), &output_length) == 0);
    assert(output_length == 16 && strcmp((const char *)output, "123456789012345") == 0);
    assert(ril_handler_prepare(39, NULL, 0, &command) == 0);
    assert(command.local_complete == 1 && command.local_error == 0 &&
           command.local_response_length == 3 &&
           strcmp((const char *)command.local_response, "07") == 0);
    int lock_query[] = {3, 7};
    assert(ril_handler_prepare(10014, lock_query, sizeof(lock_query),
                               &command) == 0);
    assert(command.group == 5 && command.index == 8 && command.type == 2 &&
           command.payload_length == 2 && command.payload[0] == 3 &&
           command.payload[1] == 7 && command.timeout_ms == 30000 &&
           command.response_kind == RIL_RESPONSE_LOCK_INFO);
    uint8_t lock_reply[] = {3, 7, 2, 5};
    assert(ril_handler_decode_response(RIL_RESPONSE_LOCK_INFO, lock_reply,
                                       sizeof(lock_reply), output,
                                       sizeof(output), &output_length) == 0);
    assert(output_length == 4 * sizeof(int) && ((int *)output)[0] == 3 &&
           ((int *)output)[1] == 7 && ((int *)output)[2] == 2 &&
           ((int *)output)[3] == 5);
    uint8_t envelope_response[] = {0xd1, 0, 3, 0x01, 0xab, 0xff};
    assert(ril_handler_decode_response(RIL_RESPONSE_STK_ENVELOPE_HEX,
                                       envelope_response,
                                       sizeof(envelope_response), output,
                                       sizeof(output), &output_length) == 0);
    assert(output_length == 6 && memcmp(output, "01abff", 6) == 0 &&
           output[6] == 0);
    uint8_t phonebook_capa[] = {
        1, 1, 3, 0x34, 0x12, 0x78, 0x56, 0xbc, 0x9a
    };
    uint8_t phonebook_output[208];
    assert(ril_handler_decode_response(RIL_RESPONSE_PHONEBOOK_CAPA,
                                       phonebook_capa,
                                       sizeof(phonebook_capa),
                                       phonebook_output,
                                       sizeof(phonebook_output),
                                       &output_length) == 0);
    assert(output_length == 208 && ((int *)phonebook_output)[0] == 3 &&
           ((int *)phonebook_output)[1] == 0x1234 &&
           ((int *)phonebook_output)[2] == 0x5678 &&
           ((int *)phonebook_output)[3] == 0x9abc &&
           ((int *)phonebook_output)[4] == 0);
    uint8_t smsc[] = {2, 0x91, 0x21};
    assert(ril_handler_decode_response(RIL_RESPONSE_SMSC_HEX, smsc, sizeof(smsc),
                                       output, sizeof(output), &output_length) == 0);
    assert(output_length == 6 && memcmp(output, "029121", 6) == 0);
    uint8_t read_sms[] = {2, 6, 0, 1, 3, 0xde, 0xad, 0xbe};
    assert(ril_handler_decode_response(RIL_RESPONSE_SMS_PDU_HEX, read_sms,
                                       sizeof(read_sms), output,
                                       sizeof(output), &output_length) == 0);
    assert(output_length == 6 && memcmp(output, "DEADBE", 6) == 0 &&
           output[6] == 0);
    read_sms[4] = 4;
    assert(ril_handler_decode_response(RIL_RESPONSE_SMS_PDU_HEX, read_sms,
                                       sizeof(read_sms), output,
                                       sizeof(output), &output_length) < 0);
    read_sms[4] = 3;
    uint8_t tty_vco[] = {3};
    assert(ril_handler_decode_response(RIL_RESPONSE_TTY_MODE, tty_vco,
                                       sizeof(tty_vco), output, sizeof(output),
                                       &output_length) == 0);
    assert(output_length == sizeof(int) && *(int *)output == 1);
    uint8_t stored_count[] = {2, 0x34, 0x12, 0x33, 0x12};
    assert(ril_handler_decode_response(RIL_RESPONSE_SMS_STORED_COUNT,
                                       stored_count, sizeof(stored_count),
                                       output, sizeof(output),
                                       &output_length) == 0);
    assert(output_length == 2 * sizeof(int) && ((int *)output)[0] == 1 &&
           ((int *)output)[1] == 0x1234);
    uint8_t clip[] = {1, 4};
    assert(ril_handler_decode_response(RIL_RESPONSE_CLIP_STATUS, clip,
                                       sizeof(clip), output, sizeof(output),
                                       &output_length) == 0);
    assert(output_length == sizeof(int) && *(int *)output == 2);
    uint8_t waiting[] = {2, 17, 1, 19, 2};
    assert(ril_handler_decode_response(RIL_RESPONSE_CALL_WAITING, waiting,
                                       sizeof(waiting), output, sizeof(output),
                                       &output_length) == 0);
    assert(output_length == 2 * sizeof(int) && ((int *)output)[0] == 1 &&
           ((int *)output)[1] == 4);
    uint8_t clir[] = {2, 4};
    assert(ril_handler_decode_response(RIL_RESPONSE_CLIR_STATUS, clir,
                                       sizeof(clir), output, sizeof(output),
                                       &output_length) == 0);
    assert(output_length == 2 * sizeof(int) && ((int *)output)[0] == 1 &&
           ((int *)output)[1] == 4);
    uint8_t stk_response[21] = {1};
    memcpy(stk_response + 1, "12345678901234567890", 20);
    assert(ril_handler_decode_response(RIL_RESPONSE_STK_PROFILE, stk_response,
                                       sizeof(stk_response), output,
                                       sizeof(output), &output_length) == 0);
    assert(output_length == 20 &&
           memcmp(output, "12345678901234567890", 20) == 0);
    uint8_t pin_ready[] = {0, 1};
    assert(ril_handler_decode_response(RIL_RESPONSE_CARD_STATUS_V6, pin_ready,
                                       sizeof(pin_ready), output, sizeof(output),
                                       &output_length) < 0);
    RECON_RIL_CardStatus_v6 card;
    assert(ril_handler_decode_response(RIL_RESPONSE_CARD_STATUS_V6, pin_ready,
                                       sizeof(pin_ready), &card, sizeof(card),
                                       &output_length) == 0);
    assert(output_length == sizeof(card) && card.card_state == 1 &&
           card.gsm_umts_subscription_app_index == 0 &&
           card.cdma_subscription_app_index == -1 &&
           card.ims_subscription_app_index == -1 &&
           card.num_applications == 1 &&
           card.applications[0].app_state == 5);
    uint8_t strength[] = {1, 2};
    RECON_RIL_SignalStrength_v10 sig10;
    assert(ril_handler_decode_response(RIL_RESPONSE_SIGNAL_STRENGTH, strength,
                                       sizeof(strength), &sig10, sizeof(sig10),
                                       &output_length) == 0);
    assert(output_length == sizeof(RECON_RIL_SignalStrength_v10) &&
           sig10.GW_SignalStrength.signalStrength == 4 &&
           sig10.GW_SignalStrength.bitErrorRate == 99 &&
           sig10.CDMA_SignalStrength.dbm == INT_MAX &&
           sig10.LTE_SignalStrength.signalStrength == 99 &&
           sig10.TD_SCDMA_SignalStrength.rscp == INT_MAX);
    int band = 0;
    uint8_t band_response[] = {2, 0x20};
    assert(ril_handler_decode_response(RIL_RESPONSE_BAND_MODE, band_response,
                                       sizeof(band_response), &band, sizeof(band),
                                       &output_length) == 0);
    assert(output_length == sizeof(band) && band == 1);
    assert(ril_handler_prepare(45, NULL, 0, &command) == 0);
    assert(command.group == 8 && command.index == 2 && command.type == 2 &&
           command.response_kind == RIL_RESPONSE_PLMN_SELECTION_MODE);
    assert(ril_handler_prepare(46, NULL, 0, &command) == 0);
    assert(command.group == 8 && command.index == 2 && command.type == 3 &&
           command.payload_length == 8 && command.payload[0] == 2 &&
           command.payload[7] == 0xff && command.expected_type == 2);
    char manual_plmn[] = "310260";
    assert(ril_handler_prepare(47, manual_plmn, sizeof(manual_plmn),
                               &command) == 0);
    assert(command.group == 8 && command.index == 2 && command.type == 3 &&
           command.payload_length == 8 && command.payload[0] == 3 &&
           memcmp(command.payload + 1, "310260", 6) == 0 &&
           command.payload[7] == 0xff && command.expected_type == 2 &&
           command.timeout_ms == 140000);
    char short_plmn[] = "00101";
    assert(ril_handler_prepare(47, short_plmn, sizeof(short_plmn),
                               &command) == 0);
    assert(memcmp(command.payload + 1, "00101#", 6) == 0);
    char bad_plmn[] = "31026A";
    assert(ril_handler_prepare(47, bad_plmn, sizeof(bad_plmn),
                               &command) < 0);
    assert(ril_handler_prepare(51, NULL, 0, &command) == 0);
    assert(command.group == 10 && command.index == 1 && command.type == 2 &&
           command.payload_length == 1 && command.payload[0] == 0xff &&
           command.expected_type == 2 && command.timeout_ms == 40000 &&
           command.response_kind == RIL_RESPONSE_BASEBAND_VERSION);
    uint8_t version_response[33] = {0x3f};
    memcpy(version_response + 1, "N8000XXUDNE4", 13);
    assert(ril_handler_decode_response(RIL_RESPONSE_BASEBAND_VERSION,
                                       version_response,
                                       sizeof(version_response), output,
                                       sizeof(output), &output_length) == 0);
    assert(output_length == 13 && strcmp((const char *)output, "N8000XXUDNE4") == 0);
    int screen_state = 1;
    assert(ril_handler_prepare(61, &screen_state, sizeof(screen_state),
                               &command) == 0);
    assert(command.local_complete == 1 && command.local_error == 0 &&
           command.local_unsolicited ==
               RECON_RIL_UNSOL_RESPONSE_VOICE_NETWORK_STATE_CHANGED &&
           command.payload_length == 0);
    screen_state = 0;
    assert(ril_handler_prepare(61, &screen_state, sizeof(screen_state),
                               &command) == 0);
    assert(command.local_complete == 1 && command.local_unsolicited == 0);
    int network_mode = 11;
    assert(ril_handler_prepare(73, &network_mode, sizeof(network_mode), &command) == 0);
    assert(command.group == 8 && command.index == 10 && command.type == 3 &&
           command.payload[0] == 4 && command.expected_type == 2);
    assert(ril_handler_prepare(74, NULL, 0, &command) == 0);
    uint8_t ipc_mode[] = {4};
    network_mode = -1;
    assert(ril_handler_decode_response(RIL_RESPONSE_NETWORK_MODE, ipc_mode,
                                       sizeof(ipc_mode), &network_mode,
                                       sizeof(network_mode), &output_length) == 0);
    assert(network_mode == 11);
    uint8_t plmn_mode[] = {3};
    assert(ril_handler_decode_response(RIL_RESPONSE_PLMN_SELECTION_MODE, plmn_mode,
                                       sizeof(plmn_mode), &network_mode,
                                       sizeof(network_mode), &output_length) == 0);
    assert(network_mode == 1);
}

static void test_registry_and_abi(void) {
    assert(ril_registry_count() == 120);
    assert(ril_registry_find(1) != NULL);
    assert(strcmp(ril_registry_find(1)->handler_name, "requestGetSIMStatus") == 0);
    assert(ril_registry_find(15) != NULL);
    assert(ril_registry_find(98) != NULL);
    assert(ril_registry_find(109) != NULL);
    assert(ril_registry_find(130) != NULL);
    assert(ril_registry_find(12345678) == NULL);
    assert(offsetof(RIL_RadioFunctions, onRequest) == sizeof(int) || sizeof(void *) != 4);

    RIL_Env environment = {complete, unsol, NULL, NULL};
    const RIL_RadioFunctions *functions = RIL_Init(&environment, 0, NULL);
    assert(functions != NULL && functions->version == 12);
    assert(functions->supports(1) == 1);
    assert(functions->onStateRequest() == RECON_RIL_RADIO_UNAVAILABLE);
    assert(strstr(functions->getVersion(), "Samsung RIL(IPC) v2.0") != NULL);

    functions->onRequest(54, NULL, 0, (void *)1);
    wait_for_callbacks(1);
    assert(callback_status == RECON_RIL_E_RADIO_NOT_AVAILABLE);
    functions->onRequest(1, NULL, 0, (void *)2);
    wait_for_callbacks(2);
    assert(callback_status == RECON_RIL_E_RADIO_NOT_AVAILABLE);
    functions->onRequest(123456, NULL, 0, (void *)3);
    wait_for_callbacks(3);
    assert(callback_status == RECON_RIL_E_REQUEST_NOT_SUPPORTED);
    int screen = 1;
    functions->onRequest(61, &screen, sizeof(screen), (void *)20);
    wait_for_callbacks(4);
    assert(callback_status == RECON_RIL_E_RADIO_NOT_AVAILABLE &&
           callback_token == (void *)20);
}

static void test_async_request_engine(void) {
    char ipc_path[128];
    char rfs_path[128];
    int ipc_master = make_raw_pty(ipc_path, sizeof(ipc_path));
    int rfs_master = make_raw_pty(rfs_path, sizeof(rfs_path));
    assert(setenv("RIL_RECON_IPC_DEVICE", ipc_path, 1) == 0);
    assert(setenv("RIL_RECON_RFS_DEVICE", rfs_path, 1) == 0);
    assert(ril_transport_start() == 0);
    for (int i = 0; i < 200 && !ril_transport_is_connected(); ++i)
        usleep(10000);
    assert(ril_transport_is_connected());

    RIL_Env environment = {complete, unsol, NULL, NULL};
    const RIL_RadioFunctions *functions = RIL_Init(&environment, 0, NULL);
    assert(functions != NULL);
    ril_request_set_radio_state(RECON_RIL_RADIO_SIM_READY);
    assert(functions->onStateRequest() == RECON_RIL_RADIO_ON);
    assert(ril_request_internal_radio_state() == RECON_RIL_RADIO_SIM_READY);

    uint8_t frame[1024];
    struct sipc4_packet packet;
    int base = callback_count;
    functions->onRequest(10021, NULL, 0, (void *)11);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)11 && callback_length == 16 &&
           callback_data[0] == 0x11 && callback_data[1] == 0x11 &&
           callback_data[4] == 'r' && readable_within(ipc_master, 100000) == 0);

    base = callback_count;
    functions->onRequest(39, NULL, 0, (void *)12);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)12 && callback_length == 3 &&
           strcmp((const char *)callback_data, "07") == 0 &&
           readable_within(ipc_master, 100000) == 0);

    base = callback_count;
    functions->onRequest(54, NULL, 0, (void *)4);
    size_t length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 9 && packet.index == 2 && packet.type == 2);
    uint8_t mute = 1;
    inject_ipc_frame(ipc_master, 9, 2, 2, &mute, 1);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS && callback_token == (void *)4 &&
           callback_length == sizeof(int) && callback_integer == 1);

    base = callback_count;
    functions->onRequest(51, NULL, 0, (void *)16);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 8 && sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 10 && packet.index == 1 && packet.type == 2 &&
           packet.payload_size == 1 && packet.payload[0] == 0xff);
    uint8_t version_reply[33] = {0x3f};
    memcpy(version_reply + 1, "N8000XXUDNE4", 13);
    inject_ipc_frame(ipc_master, 10, 1, 2, version_reply,
                     sizeof(version_reply));
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)16 && callback_length == 13 &&
           strcmp((const char *)callback_data, "N8000XXUDNE4") == 0);

    /* 48: 8/04 GET -> list (duplicate PLMN merged) -> trailing 8/0b GET. */
    base = callback_count;
    functions->onRequest(48, NULL, 0, (void *)0x71);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 7 && sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 8 && packet.index == 4 && packet.type == 2);
    const uint8_t plmns[31] = {3,
        2, '5', '0', '2', '1', '9', '#', 1, 0x34, 0x12,
        3, '5', '0', '2', '1', '9', '#', 2, 0x34, 0x12,
        4, '5', '0', '2', '1', '6', '3', 0, 0x01, 0x00};
    inject_ipc_frame(ipc_master, 8, 4, 2, plmns, sizeof(plmns));
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)0x71 &&
           callback_length == 2u * 4u * sizeof(char *));
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 7 && sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 8 && packet.index == 11 && packet.type == 2);
    const uint8_t order = 1;
    inject_ipc_frame(ipc_master, 8, 11, 2, &order, 1);
    base = callback_count;
    functions->onRequest(54, NULL, 0, (void *)0x72);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 9 &&
           packet.index == 2);
    inject_ipc_frame(ipc_master, 9, 2, 2, &mute, 1);
    wait_for_callbacks(base + 1);
    assert(callback_token == (void *)0x72);

    /* 10018: 14/0d EVENT, completed without waiting. */
    base = callback_count;
    functions->onRequest(10018, NULL, 0, (void *)0x73);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 7 && sipc4_decode(frame, length, &packet) == 0 &&
           packet.group == 14 && packet.index == 13 && packet.type == 5);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS && callback_token == (void *)0x73);

    /* 10005: encoded USSD; status 0x800d -> FDN_CHECK_FAILURE and UNSOL 11001. */
    {
        const uint8_t ussd_bytes[3] = {0xaa, 0x98, 0x0c};
        struct { const uint8_t *bytes; int length; int dcs; } ussd =
            {ussd_bytes, 3, 0x0f};
        base = callback_count;
        int unsol_before = unsolicited_count;
        functions->onRequest(10005, &ussd, sizeof(ussd), (void *)0x74);
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 12 &&
               packet.index == 8 && packet.type == 1 && packet.payload_size == 185 &&
               packet.payload[0] == 1 && packet.payload[1] == 0x0f &&
               packet.payload[2] == 3 && packet.payload[3] == 0xaa);
        const uint8_t fdn[5] = {12, 8, 1, 0x0d, 0x80};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, fdn, sizeof(fdn));
        wait_for_callbacks(base + 1);
        assert(callback_status == 14 && callback_token == (void *)0x74);
        pthread_mutex_lock(&callback_lock);
        assert(unsolicited_count == unsol_before + 1 && unsolicited_id == 11001);
        pthread_mutex_unlock(&callback_lock);
    }

    /* 10010: video call originate type 0x0300; 0x800d -> GENERIC_FAILURE
     * plus CALL_STATE_CHANGED. */
    {
        struct { const char *address; int clir; } video = {"+60123/7", 2};
        base = callback_count;
        int unsol_before = unsolicited_count;
        functions->onRequest(10010, &video, sizeof(video), (void *)0x75);
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 2 &&
               packet.index == 1 && packet.type == 1 && packet.payload_size == 92 &&
               packet.payload[0] == 0 && packet.payload[1] == 3 &&
               packet.payload[2] == 2 && packet.payload[3] == 6 &&
               packet.payload[4] == 0x11 && memcmp(packet.payload + 5, "+60123", 6) == 0 &&
               packet.payload[91] == 7);
        const uint8_t fdn[5] = {2, 1, 1, 0x0d, 0x80};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, fdn, sizeof(fdn));
        wait_for_callbacks(base + 1);
        assert(callback_status == RECON_RIL_E_GENERIC_FAILURE &&
               callback_token == (void *)0x75);
        for (int i = 0; i < 100; ++i) {
            pthread_mutex_lock(&callback_lock);
            int seen = unsolicited_count;
            pthread_mutex_unlock(&callback_lock);
            if (seen > unsol_before) break;
            usleep(10000);
        }
        pthread_mutex_lock(&callback_lock);
        assert(unsolicited_count == unsol_before + 1 &&
               unsolicited_id == RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED);
        pthread_mutex_unlock(&callback_lock);
    }

    /* 10002: 4/0e GET -> {4 ints, "%04x" list}. */
    base = callback_count;
    functions->onRequest(10002, NULL, 0, (void *)0x76);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 4 &&
           packet.index == 14 && packet.type == 2);
    {
        const uint8_t cb_reply[8] = {1, 2, 3, 2, 0x34, 0x12, 0xff, 0x00};
        inject_ipc_frame(ipc_master, 4, 14, 2, cb_reply, sizeof(cb_reply));
        wait_for_callbacks(base + 1);
        struct { int v[4]; char *ids; } reply;
        assert(callback_status == RECON_RIL_E_SUCCESS &&
               callback_token == (void *)0x76 && callback_length == sizeof(reply));
        memcpy(&reply, callback_data, sizeof(reply));
        assert(reply.v[0] == 1 && reply.v[1] == 2 && reply.v[2] == 3 &&
               reply.v[3] == 2);
    }

    /* 10007: FDN storage 3 -> 6/02 SET, 6/04 GET (cached), 6/02 GET. */
    {
        int file_id = 0x6f3b;
        base = callback_count;
        functions->onRequest(10007, &file_id, sizeof(file_id), (void *)0x77);
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 6 &&
               packet.index == 2 && packet.type == 3 &&
               packet.payload_size == 1 && packet.payload[0] == 3);
        const uint8_t ok[5] = {6, 2, 3, 0, 0x80};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, ok, sizeof(ok));
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 6 &&
               packet.index == 4 && packet.type == 2 && packet.payload[0] == 3);
        const uint8_t info[10] = {3, 0, 1, 0, 3, 0, 20, 0, 40, 0};
        inject_ipc_frame(ipc_master, 6, 4, 2, info, sizeof(info));
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 6 &&
               packet.index == 2 && packet.type == 2 && packet.payload[0] == 3);
        const uint8_t storage[6] = {3, 0, 10, 0, 2, 0};
        inject_ipc_frame(ipc_master, 6, 2, 2, storage, sizeof(storage));
        wait_for_callbacks(base + 1);
        int32_t v[5];
        assert(callback_status == RECON_RIL_E_SUCCESS &&
               callback_token == (void *)0x77 && callback_length == sizeof(v));
        memcpy(v, callback_data, sizeof(v));
        assert(v[0] == 10 && v[1] == 2 && v[2] == 1 && v[3] == 40 && v[4] == 20);
    }

    /* 10008: index 1 empty (0x15) -> retried at index 2 inside 1..3. */
    {
        int words[4] = {0, 0x6f3b, 0, 1};
        base = callback_count;
        functions->onRequest(10008, words, sizeof(words), (void *)0x78);
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 6 &&
               packet.index == 1 && packet.type == 2 && packet.payload_size == 6 &&
               packet.payload[0] == 1 && packet.payload[1] == 3 &&
               packet.payload[2] == 1 && packet.payload[4] == 1);
        const uint8_t empty[5] = {6, 1, 2, 0x15, 0x00};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, empty, sizeof(empty));
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 6 &&
               packet.index == 1 && packet.type == 2 &&
               packet.payload[2] == 2 && packet.payload[4] == 2);
        /* 2G record: {1, 3(storage)...} index 2, next 3, number "123",
         * alpha "AB" (dcs 0); numbers are ASCII. */
        const uint8_t record[] = {1, 0, 3, 2, 0, 3, 0, 3, 0x81, '1', '2', '3',
                                  2, 0, 'A', 'B'};
        inject_ipc_frame(ipc_master, 6, 1, 2, record, sizeof(record));
        wait_for_callbacks(base + 1);
        struct ril_pb_entry entry;
        assert(callback_status == RECON_RIL_E_SUCCESS &&
               callback_token == (void *)0x78 &&
               callback_length == sizeof(entry));
        memcpy(&entry, callback_data, sizeof(entry));
        assert(entry.index == 2 && entry.next_index == 3 &&
               strcmp(callback_first_number, "123") == 0);
    }

    /* 10009: add on FDN without PIN2 -> 6/02 SET, 6/01 EXEC, reply,
     * then the 6/01 NOTI index completes. */
    {
        char number[] = "5551";
        const uint8_t alpha[] = {'B', 'o', 'b'};
        struct ril_pb_access access;
        memset(&access, 0, sizeof(access));
        access.command = 1;
        access.file_id = 0x6f3b;
        access.alpha = alpha;
        access.alpha_length = 3;
        access.number = number;
        base = callback_count;
        functions->onRequest(10009, &access, sizeof(access), (void *)0x79);
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 6 &&
               packet.index == 2 && packet.type == 3 && packet.payload[0] == 3);
        const uint8_t ok[5] = {6, 2, 3, 0, 0x80};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, ok, sizeof(ok));
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 6 &&
               packet.index == 1 && packet.type == 1 &&
               packet.payload[0] == 1 && packet.payload[1] == 1 &&
               packet.payload[2] == 3 && packet.payload[3] == 0xff &&
               packet.payload[4] == 0xff);
        const uint8_t written[5] = {6, 1, 1, 0, 0x80};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, written, sizeof(written));
        const uint8_t noti[5] = {1, 1, 3, 7, 0};
        inject_ipc_frame(ipc_master, 6, 1, 3, noti, sizeof(noti));
        wait_for_callbacks(base + 1);
        assert(callback_status == RECON_RIL_E_SUCCESS &&
               callback_token == (void *)0x79 && callback_integer == 7);

        /* Modem 0x800d (converted 21) on the select -> GENERIC_FAILURE via
         * the access error map; 11 would become 1001. */
        base = callback_count;
        functions->onRequest(10009, &access, sizeof(access), (void *)0x79);
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 && packet.group == 6 &&
               packet.index == 2);
        const uint8_t fail[5] = {6, 2, 3, 0x0d, 0x80};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, fail, sizeof(fail));
        wait_for_callbacks(base + 1);
        assert(callback_status == RECON_RIL_E_GENERIC_FAILURE);
    }

    int screen_on = 1;
    int unsol_base;
    pthread_mutex_lock(&callback_lock);
    unsol_base = unsolicited_count;
    pthread_mutex_unlock(&callback_lock);
    base = callback_count;
    functions->onRequest(61, &screen_on, sizeof(screen_on), (void *)18);
    wait_for_callbacks(base + 1);
    pthread_mutex_lock(&callback_lock);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)18 && callback_length == 0 &&
           unsolicited_count == unsol_base + 1 &&
           unsolicited_id ==
               RECON_RIL_UNSOL_RESPONSE_VOICE_NETWORK_STATE_CHANGED);
    pthread_mutex_unlock(&callback_lock);
    assert(readable_within(ipc_master, 100000) == 0);

    int slot = 2;
    base = callback_count;
    functions->onRequest(64, &slot, sizeof(slot), (void *)5);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 4 && packet.index == 5 && packet.type == 1);
    inject_ipc_frame(ipc_master, 4, 5, 2, NULL, 0);
    usleep(30000);
    pthread_mutex_lock(&callback_lock);
    assert(callback_count == base);
    pthread_mutex_unlock(&callback_lock);
    inject_ipc_frame(ipc_master, 4, 5, 3, NULL, 0);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS && callback_token == (void *)5);

    char envelope[] = "D3070102";
    base = callback_count;
    functions->onRequest(69, envelope, sizeof(envelope), (void *)10);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 264 && sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 14 && packet.index == 2 && packet.type == 1 &&
           packet.payload_size == 257 && packet.payload[0] == 4 &&
           packet.payload[1] == 0xd3);
    inject_ipc_frame(ipc_master, 14, 2, 2, NULL, 0);
    usleep(30000);
    pthread_mutex_lock(&callback_lock);
    assert(callback_count == base);
    pthread_mutex_unlock(&callback_lock);
    uint8_t envelope_reply[] = {0xd1, 0, 2, 0x90, 0x00};
    inject_ipc_frame(ipc_master, 14, 2, 3, envelope_reply,
                     sizeof(envelope_reply));
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)10 && callback_length == 4 &&
           memcmp(callback_data, "9000", 4) == 0);

    char ussd_request[] = "*123#";
    base = callback_count;
    functions->onRequest(29, ussd_request, sizeof(ussd_request), (void *)19);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 192 && sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 12 && packet.index == 8 && packet.type == 1 &&
           packet.payload_size == 185 && packet.payload[0] == 1 &&
           packet.payload[1] == 15 && packet.payload[2] == 5 &&
           memcmp(packet.payload + 3, "\xaa\x98\x6c\x36\x02", 5) == 0);
    inject_ipc_frame(ipc_master, 12, 8, 2, NULL, 0);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)19 && callback_length == 0);

    char continuous_tone = '8';
    base = callback_count;
    functions->onRequest(49, &continuous_tone, sizeof(continuous_tone), (void *)7);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 2 && packet.index == 8 && packet.type == 3 &&
           packet.payload_size == 2 && packet.payload[0] == 1 &&
           packet.payload[1] == '8');
    inject_ipc_frame(ipc_master, 2, 8, 2, NULL, 0);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS && callback_token == (void *)7);

    base = callback_count;
    functions->onRequest(50, NULL, 0, (void *)8);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 2 && packet.index == 8 && packet.type == 3 &&
           packet.payload_size == 2 && packet.payload[0] == 2 &&
           packet.payload[1] == 0);
    inject_ipc_frame(ipc_master, 2, 8, 2, NULL, 0);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS && callback_token == (void *)8);

    base = callback_count;
    functions->onRequest(50, NULL, 0, (void *)9);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS && callback_token == (void *)9);
    assert(readable_within(ipc_master, 100000) == 0);

    uint16_t read_slot = 3;
    base = callback_count;
    functions->onRequest(10012, &read_slot, sizeof(read_slot), (void *)13);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 10 && sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 4 && packet.index == 3 && packet.type == 2 &&
           packet.payload_size == 3 && packet.payload[0] == 2 &&
           packet.payload[1] == 2 && packet.payload[2] == 0);
    uint8_t read_reply[] = {2, 2, 0, 1, 2, 0xde, 0xad};
    inject_ipc_frame(ipc_master, 4, 3, 2, read_reply, sizeof(read_reply));
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)13 && callback_length == 4 &&
           memcmp(callback_data, "DEAD", 4) == 0);

    struct {
        int status;
        const char *pdu;
        const char *smsc;
        int index;
    } async_write = {0, "0011", NULL, 4};
    base = callback_count;
    functions->onRequest(63, &async_write, sizeof(async_write), (void *)14);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 4 && packet.index == 4 && packet.type == 1 &&
           packet.payload_size == 8 && packet.payload[0] == 2 &&
           packet.payload[1] == 3 && packet.payload[2] == 0 &&
           packet.payload[3] == 1 && packet.payload[4] == 3 &&
           packet.payload[5] == 0 && packet.payload[6] == 0 &&
           packet.payload[7] == 0x11);
    inject_ipc_frame(ipc_master, 4, 4, 2, NULL, 0);
    inject_ipc_frame(ipc_master, 4, 4, 3, NULL, 0);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)14 && callback_length == 0);

    base = callback_count;
    functions->onRequest(16, NULL, 0, (void *)15);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 92 && sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 12 && packet.index == 7 && packet.type == 3 &&
           packet.payload_size == 85 && packet.payload[0] == 6);
    inject_ipc_frame(ipc_master, 12, 7, 2, NULL, 0);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)15 && callback_length == 0);

    char plmn[] = "310260";
    base = callback_count;
    functions->onRequest(47, plmn, sizeof(plmn), (void *)17);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 15 && sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 8 && packet.index == 2 && packet.type == 3 &&
           packet.payload_size == 8 && packet.payload[0] == 3 &&
           memcmp(packet.payload + 1, "310260", 6) == 0 &&
           packet.payload[7] == 0xff);
    inject_ipc_frame(ipc_master, 8, 2, 2, NULL, 0);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)17 && callback_length == 0);

    base = callback_count;
    functions->onRequest(21, NULL, 0, (void *)23);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0 &&
           packet.group == 8 && packet.index == 5 && packet.type == 2 &&
           packet.payload_size == 2 && packet.payload[0] == 0xff &&
           packet.payload[1] == 3);
    uint8_t async_registration[] = {
        3, 3, 2, 0, 0xcd, 0xab, 0x44, 0x33, 0x22, 0x11, 3, 0
    };
    inject_ipc_frame(ipc_master, 8, 5, 2, async_registration,
                     sizeof(async_registration));
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)23 && callback_string_count == 6 &&
           strcmp(callback_strings[0], "1") == 0 &&
           strcmp(callback_strings[1], "abcd") == 0 &&
           strcmp(callback_strings[2], "11223344") == 0 &&
           strcmp(callback_strings[3], "2") == 0 &&
           strcmp(callback_strings[5], "3") == 0);

    base = callback_count;
    functions->onRequest(57, NULL, 0, (void *)26);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0 &&
           packet.group == 13 && packet.index == 4 && packet.type == 2 &&
           packet.payload_size == 0);
    uint8_t async_data_list[] = {1, 1, 2};
    inject_ipc_frame(ipc_master, 13, 4, 2, async_data_list,
                     sizeof(async_data_list));
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)26 &&
           callback_length == 3 * sizeof(struct recon_ril_data_call_response) &&
           callback_first_data_call.cid == 1 &&
           callback_first_data_call.active == 2 &&
           strcmp(callback_data_type, "IP") == 0 &&
           strcmp(callback_data_ifname, "rmnet0") == 0 &&
           strcmp(callback_data_addresses, "10.0.0.2") == 0);

    const char *async_setup[] = {
        "1", "0", "internet", "alice", "secret", "3", "IPV4V6"
    };
    base = callback_count;
    functions->onRequest(27, async_setup, sizeof(async_setup), (void *)27);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 811 && sipc4_decode(frame, length, &packet) == 0 &&
           packet.group == 13 && packet.index == 17 && packet.type == 3 &&
           packet.payload_size == 804);
    uint8_t port_sequence = packet.mseq;
    inject_ipc_frame_seq(ipc_master, 1, (uint8_t)(port_sequence + 1u),
                         13, 17, 2, NULL, 0);
    assert(readable_within(ipc_master, 50000) == 0);
    inject_ipc_frame_seq(ipc_master, 1, port_sequence, 13, 17, 2, NULL, 0);

    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 134 && sipc4_decode(frame, length, &packet) == 0 &&
           packet.group == 13 && packet.index == 1 && packet.type == 3 &&
           packet.payload_size == 127 && packet.payload[0] == 1 &&
           packet.payload[1] == 2 && packet.payload[2] == 2 &&
           memcmp(packet.payload + 3, "internet", 8) == 0);
    inject_ipc_frame_seq(ipc_master, 1, packet.mseq, 13, 1, 2, NULL, 0);

    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(length == 111 && sipc4_decode(frame, length, &packet) == 0 &&
           packet.group == 13 && packet.index == 4 && packet.type == 3 &&
           packet.payload_size == 104 && packet.payload[0] == 1 &&
           packet.payload[1] == 2 && packet.payload[2] == 0x13 &&
           memcmp(packet.payload + 6, "alice", 5) == 0 &&
           memcmp(packet.payload + 38, "secret", 6) == 0 &&
           packet.payload[102] == 3);
    inject_ipc_frame_seq(ipc_master, 1, packet.mseq, 13, 4, 2, NULL, 0);
    uint8_t setup_ip[] = {
        2, 1, 0, 10, 23, 42, 7, 9, 9, 9, 9, 1, 0, 0, 1
    };
    inject_ipc_frame(ipc_master, 13, 9, 3, setup_ip, sizeof(setup_ip));
    uint8_t setup_call_status[] = {2, 1, 0};
    inject_ipc_frame(ipc_master, 13, 16, 3, setup_call_status,
                     sizeof(setup_call_status));
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)27 &&
           callback_length == sizeof(struct recon_ril_data_call_response) &&
           callback_first_data_call.cid == 2 &&
           callback_first_data_call.active == 2 &&
           strcmp(callback_data_type, "IP") == 0 &&
           strcmp(callback_data_ifname, "rmnet1") == 0 &&
           strcmp(callback_data_addresses, "10.23.42.7") == 0);

    pthread_mutex_lock(&callback_lock);
    unsol_base = unsolicited_count;
    pthread_mutex_unlock(&callback_lock);
    uint8_t incoming_call[] = {0, 1, 0, 1};
    inject_ipc_frame(ipc_master, 2, 2, 3, incoming_call,
                     sizeof(incoming_call));
    usleep(30000);
    pthread_mutex_lock(&callback_lock);
    assert(unsolicited_count == unsol_base + 2 &&
           unsolicited_id == RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED);
    unsol_base = unsolicited_count;
    pthread_mutex_unlock(&callback_lock);
    uint8_t network_change[] = {3, 3, 2};
    inject_ipc_frame(ipc_master, 8, 5, 3, network_change,
                     sizeof(network_change));
    usleep(30000);
    pthread_mutex_lock(&callback_lock);
    assert(unsolicited_count == unsol_base + 1 &&
           unsolicited_id == RECON_RIL_UNSOL_RESPONSE_VOICE_NETWORK_STATE_CHANGED);
    unsol_base = unsolicited_count;
    pthread_mutex_unlock(&callback_lock);
    uint8_t incoming_sms[] = {2, 1, 0, 0, 0, 3, 0xde, 0xad, 0xbe};
    inject_ipc_frame(ipc_master, 4, 2, 3, incoming_sms,
                     sizeof(incoming_sms));
    usleep(30000);
    pthread_mutex_lock(&callback_lock);
    assert(unsolicited_count == unsol_base + 1 &&
           unsolicited_id == RECON_RIL_UNSOL_RESPONSE_NEW_SMS);
    unsol_base = unsolicited_count;
    pthread_mutex_unlock(&callback_lock);
    uint8_t data_change[] = {2, 0, 4};
    inject_ipc_frame(ipc_master, 13, 16, 3, data_change,
                     sizeof(data_change));
    usleep(30000);
    pthread_mutex_lock(&callback_lock);
    assert(unsolicited_count == unsol_base + 1 &&
           unsolicited_id == RECON_RIL_UNSOL_RESPONSE_DATA_CALL_LIST_CHANGED);
    pthread_mutex_unlock(&callback_lock);

    base = callback_count;
    functions->onRequest(9, NULL, 0, (void *)22);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0 &&
           packet.group == 2 && packet.index == 6 && packet.type == 2);
    uint8_t async_call_list[] = {
        1, 0x00, 0x01, 9, 2, 1, 0, 4, 0,
        '5', '5', '5', '5'
    };
    inject_ipc_frame(ipc_master, 2, 6, 2, async_call_list,
                     sizeof(async_call_list));
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)22 && callback_call_count == 1 &&
           callback_first_call.state == 0 && callback_first_call.is_mt == 1 &&
           strcmp(callback_first_number, "5555") == 0);

    base = callback_count;
    const char *async_sms[] = {"029121", "41000B911234567890F10000AA00"};
    functions->onRequest(25, async_sms, sizeof(async_sms), (void *)21);
    length = read_ipc_frame(ipc_master, frame, sizeof(frame));
    assert(sipc4_decode(frame, length, &packet) == 0);
    assert(packet.group == 4 && packet.index == 1 && packet.type == 1 &&
           packet.payload_size == 21 && packet.payload[0] == 2 &&
           packet.payload[3] == 17);
    inject_ipc_frame(ipc_master, 4, 1, 2, NULL, 0);
    usleep(30000);
    pthread_mutex_lock(&callback_lock);
    assert(callback_count == base);
    pthread_mutex_unlock(&callback_lock);
    uint8_t async_sms_reply[] = {0, 0, 0, 42, 2, 0xca, 0xfe};
    inject_ipc_frame(ipc_master, 4, 1, 3, async_sms_reply,
                     sizeof(async_sms_reply));
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_SUCCESS &&
           callback_token == (void *)21 &&
           callback_length == sizeof(struct recon_ril_sms_response) &&
           callback_sms_message_ref == 42 && callback_sms_error_code == 0 &&
           strcmp(callback_sms_ack, "CAFE") == 0);

    base = callback_count;
    functions->onRequest(54, NULL, 0, (void *)6);
    (void)read_ipc_frame(ipc_master, frame, sizeof(frame));
    functions->onCancel((void *)6);
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_CANCELLED && callback_token == (void *)6);

    /* GT-N7000 trace: SET_PREFERRED_NETWORK_TYPE is acknowledged only by a
     * GEN_PHONE_RES 0x80/0x01 {8,10,3,0x8000}; WaitForExpectedCmd treats a
     * matching successful general response as the awaited reply. */
    {
        int mode = 0;
        base = callback_count;
        functions->onRequest(73, &mode, sizeof(mode), (void *)40);
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 &&
               packet.group == 8 && packet.index == 10 && packet.type == 3);
        const uint8_t ack[5] = {8, 10, 3, 0x00, 0x80};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, ack, sizeof(ack));
        wait_for_callbacks(base + 1);
        assert(callback_status == RECON_RIL_E_SUCCESS &&
               callback_token == (void *)40);
    }
    /* GSM_SET_BROADCAST_CONFIG: invalid service range fails locally;
     * a valid one completes successfully even when the 4/14 query fails. */
    {
        int bad[5] = {0, 7001, 0, 0, 1};
        const int *bad_list[1] = {bad};
        base = callback_count;
        functions->onRequest(90, bad_list, sizeof(bad_list), (void *)41);
        /* The blob queries 4/14 first and validates while applying. */
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 &&
               packet.group == 4 && packet.index == 14);
        const uint8_t cb_config[8] = {1, 0, 2, 1, 0x32, 0x00, 0, 0};
        inject_ipc_frame(ipc_master, 4, 14, 2, cb_config, sizeof(cb_config));
        wait_for_callbacks(base + 1);
        assert(callback_status == RECON_RIL_E_GENERIC_FAILURE &&
               callback_token == (void *)41);
        int good[5] = {0, 999, 0, 255, 1};
        const int *good_list[1] = {good};
        base = callback_count;
        functions->onRequest(90, good_list, sizeof(good_list), (void *)42);
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 &&
               packet.group == 4 && packet.index == 14 && packet.type == 2 &&
               packet.payload_size == 0);
        const uint8_t nack[5] = {4, 14, 2, 0x01, 0x80};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, nack, sizeof(nack));
        wait_for_callbacks(base + 1);
        assert(callback_status == RECON_RIL_E_SUCCESS &&
               callback_token == (void *)42);
        /* Activation after {0..999 selected}: both bitmaps are filled with
         * 0xff, so the ETWS bits win -> enable 1, selection 1, and every
         * list slot up to max=2 is 0xffff. */
        int activate = 0;
        base = callback_count;
        functions->onRequest(91, &activate, sizeof(activate), (void *)43);
        length = read_ipc_frame(ipc_master, frame, sizeof(frame));
        assert(sipc4_decode(frame, length, &packet) == 0 &&
               packet.group == 4 && packet.index == 14 && packet.type == 3 &&
               packet.payload_size == 7 && packet.payload[0] == 1 &&
               packet.payload[1] == 1 && packet.payload[2] == 2 &&
               packet.payload[3] == 0xff && packet.payload[6] == 0xff);
        const uint8_t ok[5] = {4, 14, 3, 0x00, 0x80};
        inject_ipc_frame(ipc_master, 0x80, 1, 2, ok, sizeof(ok));
        wait_for_callbacks(base + 1);
        assert(callback_status == RECON_RIL_E_SUCCESS &&
               callback_token == (void *)43);
    }

    base = callback_count;
    functions->onRequest(54, NULL, 0, (void *)28);
    (void)read_ipc_frame(ipc_master, frame, sizeof(frame));
    close(ipc_master);
    ipc_master = -1;
    wait_for_callbacks(base + 1);
    assert(callback_status == RECON_RIL_E_RADIO_NOT_AVAILABLE &&
           callback_token == (void *)28 &&
           functions->onStateRequest() == RECON_RIL_RADIO_UNAVAILABLE);

    ril_transport_stop();
    if (ipc_master >= 0) close(ipc_master);
    close(rfs_master);
    unsetenv("RIL_RECON_IPC_DEVICE");
    unsetenv("RIL_RECON_RFS_DEVICE");
}

static void test_n7000_trace_fixtures(void) {
    uint8_t out[512];
    size_t out_length = 0;
    /* 8/5 replies captured from a GT-N7000 (no SIM): 11-byte payloads. */
    const uint8_t voice[11] = {0x01, 0x02, 0x04, 0x00, 0xfa, 0x5d, 0xf2, 0x2f,
                               0x00, 0x00, 0x00};
    const uint8_t data[11] = {0x01, 0x03, 0x01, 0x00, 0xfa, 0x5d, 0xf2, 0x2f,
                              0x00, 0x00, 0xff};
    assert(ril_handler_decode_response(RIL_RESPONSE_VOICE_REGISTRATION, voice,
                                       sizeof(voice), out, sizeof(out),
                                       &out_length) == 0);
    assert(out_length == 15 * sizeof(char *)); /* RIL v12 requires 15 entries */
    assert(strcmp(((char **)out)[0], "13") == 0); /* REG_DENIED_EM */
    assert(strcmp(((char **)out)[1], "5dfa") == 0);
    assert(ril_handler_decode_response(RIL_RESPONSE_DATA_REGISTRATION, data,
                                       sizeof(data), out, sizeof(out),
                                       &out_length) == 0);
    assert(out_length == 6 * sizeof(char *));
    assert(strcmp(((char **)out)[5], "3") == 0);
    assert(ril_handler_decode_response(RIL_RESPONSE_DATA_REGISTRATION, data, 10,
                                       out, sizeof(out), &out_length) < 0);

    /* 7/6 RSSI (0x60 = -96 dBm) then 7/1 icon bars -> UNSOL_SIGNAL_STRENGTH (v10). */
    const uint8_t rssi = 0x60;
    struct sipc4_packet packet = {.group = 7, .index = 6, .type = 3,
                                  .payload = &rssi, .payload_size = 1};
    int response = 0;
    assert(ril_handler_decode_unsolicited(&packet, &response, out, sizeof(out),
                                          &out_length) == 1);
    assert(response == RECON_RIL_UNSOL_SIGNAL_STRENGTH &&
           out_length == sizeof(RECON_RIL_SignalStrength_v10));
    RECON_RIL_SignalStrength_v10 sig;
    memcpy(&sig, out, sizeof(sig));
    assert(sig.GW_SignalStrength.signalStrength == 8 &&
           sig.GW_SignalStrength.bitErrorRate == 99 &&
           sig.CDMA_SignalStrength.dbm == INT_MAX &&
           sig.LTE_SignalStrength.signalStrength == 99 &&
           sig.TD_SCDMA_SignalStrength.rscp == INT_MAX);
    const uint8_t icon[4] = {0xff, 0x02, 0x00, 0x05};
    packet.index = 1; packet.payload = icon; packet.payload_size = 4;
    assert(ril_handler_decode_unsolicited(&packet, &response, out, sizeof(out),
                                          &out_length) == 1);
    assert(out_length == sizeof(RECON_RIL_SignalStrength_v10));
    memcpy(&sig, out, sizeof(sig));
    assert(sig.GW_SignalStrength.signalStrength == 8 &&
           sig.CDMA_SignalStrength.dbm == INT_MAX);

    /* SIM_IO: EF_ICCID FCP template -> 15-byte GSM GET RESPONSE (lowercase). */
    {
        const uint8_t fcp[3 + 27] = {0x90, 0x00, 27,
            0x62, 0x19, 0x82, 0x02, 0x41, 0x21, 0x83, 0x02, 0x2f, 0xe2,
            0xa5, 0x03, 0x80, 0x01, 0x71, 0x8a, 0x01, 0x05, 0x8b, 0x03,
            0x2f, 0x06, 0x03, 0x80, 0x02, 0x00, 0x0a};
        _Alignas(16) uint8_t io_out[1024];
        assert(ril_handler_decode_response(RIL_RESPONSE_SIM_IO, fcp, sizeof(fcp),
                                           io_out, sizeof(io_out),
                                           &out_length) == 0);
        const struct { int sw1, sw2; char *response; } *io = (const void *)io_out;
        assert(io->sw1 == 0x90 && io->sw2 == 0 && io->response);
        assert(strcmp(io->response, "0000000a2fe2040000ffff01020002") == 0);
        const uint8_t plain[5] = {0x90, 0x00, 2, 0xAB, 0x01};
        assert(ril_handler_decode_response(RIL_RESPONSE_SIM_IO, plain, 5, io_out,
                                           sizeof(io_out), &out_length) == 0);
        assert(strcmp(io->response, "ab01") == 0);
        const uint8_t sw_only[3] = {0x6a, 0x82, 0};
        assert(ril_handler_decode_response(RIL_RESPONSE_SIM_IO, sw_only, 3, io_out,
                                           sizeof(io_out), &out_length) == 0);
        assert(io->sw1 == 0x6a && io->response == NULL);
        struct { int command, fileid; const char *path; int p1, p2, p3;
                 const char *data, *pin2, *aid; } req =
            {0xb0, 0x2fe2, "3F00", 0, 0, 10, NULL, NULL, NULL};
        struct ril_command cmd;
        assert(ril_handler_prepare(28, &req, sizeof(req), &cmd) == 0);
        assert(cmd.group == 5 && cmd.index == 5 && cmd.type == 2 &&
               cmd.payload_length == 6 && cmd.payload[0] == 0xb0 &&
               cmd.payload[1] == 0xe2 && cmd.payload[2] == 0x2f &&
               cmd.payload[5] == 10);
        const char *sc[4] = {"SC", "", "7", NULL};
        assert(ril_handler_prepare(42, sc, sizeof(sc), &cmd) == 0);
        assert(cmd.group == 5 && cmd.index == 2 && cmd.payload[0] == 3);

        /* Call barring query/set, facility lock set, CF, barring password. */
        const char *ao[3] = {"AO", "", "1"};
        assert(ril_handler_prepare(42, ao, sizeof(ao), &cmd) == 0);
        assert(cmd.group == 12 && cmd.index == 3 && cmd.type == 2 &&
               cmd.payload_length == 2 && cmd.payload[0] == 1 &&
               cmd.payload[1] == 17 && cmd.timeout_ms == 40000 &&
               cmd.response_kind == RIL_RESPONSE_CALL_BARRING);
        const uint8_t barring[] = {1, 2, 17, 2, 18, 1};
        int mask = -1;
        size_t len = 0;
        assert(ril_handler_decode_response(RIL_RESPONSE_CALL_BARRING, barring,
                                           sizeof(barring), &mask, sizeof(mask),
                                           &len) == 0 && len == 4 && mask == 1);
        const char *set_ai[4] = {"AI", "1", "0000", "1"};
        assert(ril_handler_prepare(43, set_ai, sizeof(set_ai), &cmd) == 0);
        assert(cmd.group == 12 && cmd.index == 3 && cmd.type == 3 &&
               cmd.payload_length == 7 && cmd.payload[0] == 4 &&
               cmd.payload[1] == 3 && cmd.payload[2] == 17 &&
               memcmp(cmd.payload + 3, "0000", 4) == 0);
        const char *set_sc[4] = {"SC", "0", "1234", "0"};
        assert(ril_handler_prepare(43, set_sc, sizeof(set_sc), &cmd) == 0);
        assert(cmd.group == 5 && cmd.index == 2 && cmd.type == 3 &&
               cmd.payload_length == 42 && cmd.payload[0] == 3 &&
               cmd.payload[1] == 0 && cmd.payload[2] == 4 &&
               memcmp(cmd.payload + 3, "1234", 4) == 0);
        const char *set_fd[4] = {"FD", "1", "5678", "0"};
        assert(ril_handler_prepare(43, set_fd, sizeof(set_fd), &cmd) == 0);
        assert(cmd.stage_count == 2 && cmd.stages[0].group == 5 &&
               cmd.stages[0].index == 1 && cmd.stages[0].payload[0] == 9 &&
               cmd.stages[0].payload[1] == 4 && cmd.stages[1].index == 2 &&
               cmd.stages[1].payload[0] == 4 && cmd.stages[1].payload[1] == 1);
        const char *set_pn[4] = {"PN", "1", "0000", "0"};
        assert(ril_handler_prepare(43, set_pn, sizeof(set_pn), &cmd) == 0 &&
               cmd.local_complete);
        struct { int status, reason, service_class, toa;
                 const char *number; int time_seconds; }
            cf = {3, 0, 1, 0x91, "+60123", 20};
        assert(ril_handler_prepare(34, &cf, sizeof(cf), &cmd) == 0);
        assert(cmd.group == 12 && cmd.index == 5 && cmd.type == 3 &&
               cmd.payload_length == 88 && cmd.payload[0] == 1 &&
               cmd.payload[1] == 1 && cmd.payload[2] == 17 &&
               cmd.payload[3] == 20 && cmd.payload[4] == 6 &&
               cmd.payload[5] == 0x91 && memcmp(cmd.payload + 6, "+60123", 6) == 0);
        cf.status = 2;
        assert(ril_handler_prepare(34, &cf, sizeof(cf), &cmd) == -1);
        cf.status = 2; cf.reason = 2; cf.service_class = 0;
        assert(ril_handler_prepare(33, &cf, sizeof(cf), &cmd) == 0);
        assert(cmd.group == 12 && cmd.index == 5 && cmd.type == 2 &&
               cmd.payload[0] == 3 && cmd.payload[1] == 255);
        /* Two inactive classes without a number merge; one active differs. */
        uint8_t cfr[2 + 3 * 0x57] = {3, 3};
        uint8_t *e0 = cfr + 2, *e1 = e0 + 0x57, *e2 = e1 + 0x57;
        e0[0] = 17; e0[1] = 1; e0[2] = 20;
        e1[0] = 19; e1[1] = 0; e1[2] = 20; e1[3] = 5; e1[4] = 0x11;
        memcpy(e1 + 5, "60123", 5);
        e2[0] = 18; e2[1] = 1; e2[2] = 20;
        static uint8_t out_cf[4096] __attribute__((aligned(16)));
        assert(ril_handler_decode_response(RIL_RESPONSE_CALL_FORWARD, cfr,
                                           sizeof(cfr), out_cf, sizeof(out_cf),
                                           &len) == 0);
        struct cfi { int status, reason, service_class, toa; char *number;
                     int time_seconds; } **cfl = (struct cfi **)out_cf;
        assert(len == 2 * sizeof(void *));
        assert(cfl[0]->status == 0 && cfl[0]->reason == 2 &&
               cfl[0]->service_class == 3 && cfl[0]->toa == 0x81 &&
               cfl[0]->number[0] == 0 && cfl[0]->time_seconds == 20);
        assert(cfl[1]->status == 1 && cfl[1]->service_class == 4 &&
               cfl[1]->toa == 0x91 && strcmp(cfl[1]->number, "+60123") == 0);
        const char *pwd[3] = {"AB", "1111", "2222"};
        assert(ril_handler_prepare(44, pwd, sizeof(pwd), &cmd) == 0);
        assert(cmd.group == 12 && cmd.index == 4 && cmd.type == 3 &&
               cmd.payload_length == 12 && memcmp(cmd.payload, "111122222222", 12) == 0);

        /* SMS acknowledge: nothing pending -> local success; after a 4/2
         * incoming notification the TP id is reported with RP-ERROR 0x806f. */
        int ack[2] = {0, 0xff};
        assert(ril_handler_prepare(37, ack, sizeof(ack), &cmd) == 0 && cmd.local_complete);
        const uint8_t incoming[8] = {2, 1, 0, 0, 0x2a, 2, 0x00, 0x11};
        struct sipc4_packet in = {0};
        in.group = 4; in.index = 2; in.type = 3;
        in.payload = incoming; in.payload_size = sizeof(incoming);
        ril_handler_observe_ipc(&in);
        assert(ril_handler_prepare(37, ack, sizeof(ack), &cmd) == 0 &&
               !cmd.local_complete && cmd.group == 4 && cmd.index == 6 &&
               cmd.type == 1 && cmd.payload_length == 5 &&
               cmd.payload[0] == 2 && cmd.payload[1] == 0x6f &&
               cmd.payload[2] == 0x80 && cmd.payload[3] == 0x2a &&
               cmd.failure_as_generic && cmd.follow_type == 3);
        assert(ril_handler_prepare(37, ack, sizeof(ack), &cmd) == 0 && cmd.local_complete);
        const char *sms_more[2] = {NULL, "01020304"};
        assert(ril_handler_prepare(26, sms_more, sizeof(sms_more), &cmd) == 0 &&
               !cmd.local_complete && !cmd.no_completion &&
               cmd.group == 4 && cmd.index == 1 && cmd.type == 1);
    }

    /* NITZ 10/05: 2026-12-04 03:05:09, tz +32 quarters, dst 0, MCC 502. */
    {
        const uint8_t nitz[18] = {1, 1, 26, 12, 4, 3, 5, 9, 32, 0, 0, 0,
                                  '5', '0', '2', '1', '3', '#'};
        packet.group = 10; packet.index = 5; packet.type = 3;
        packet.payload = nitz; packet.payload_size = sizeof(nitz);
        assert(ril_handler_decode_unsolicited(&packet, &response, out,
                                              sizeof(out), &out_length) == 1);
        assert(response == RECON_RIL_UNSOL_NITZ_TIME_RECEIVED && out_length == 65);
        assert(strcmp((char *)out, "26/12/04,03:05:09+32,00,Asia!Kuala_Lumpur") == 0);
    }

    /* STK proactive commands (RxSAT_ProactiveCommand). */
    {
        struct ril_sat_action a;
        const uint8_t menu[] = {17, 0, 0xd0, 0x0f, 0x81, 0x03, 0x01, 0x25, 0x00,
                                0x82, 0x02, 0x81, 0x82, 0x85, 0x04, 'M', 'e',
                                'n', 'u'};
        assert(ril_sat_proactive(menu, sizeof(menu), &a) == 0);
        assert(a.forward && !a.terminal_response && a.command_type == 0x25);
        assert(strcmp(a.proactive_hex, "d00f81030125008202818285044d656e75") == 0);
        const uint8_t more[] = {11, 0, 0xd0, 0x09, 0x81, 0x03, 0x01, 0x02, 0x00,
                                0x82, 0x02, 0x81, 0x82};
        assert(ril_sat_proactive(more, sizeof(more), &a) == 0);
        assert(!a.forward && strcmp(a.terminal_hex, "810301020082028281830100") == 0);
        uint8_t bad[sizeof(menu)];
        memcpy(bad, menu, sizeof(bad));
        bad[3] = 0x10;
        assert(ril_sat_proactive(bad, sizeof(bad), &a) == 0);
        assert(!a.forward && strcmp(a.terminal_hex, "810301250082028281830132") == 0);
        uint8_t bip[sizeof(more)];
        memcpy(bip, more, sizeof(bip));
        bip[7] = 0x40;
        assert(ril_sat_proactive(bip, sizeof(bip), &a) == 0);
        assert(!a.forward && strcmp(a.terminal_hex, "810301400082028281830130") == 0);
        const uint8_t icon[] = {15, 0, 0xd0, 0x0d, 0x81, 0x03, 0x01, 0x21, 0x80,
                                0x82, 0x02, 0x81, 0x02, 0x9e, 0x02, 0x01, 0x01};
        assert(ril_sat_proactive(icon, sizeof(icon), &a) == 0);
        assert(!a.forward && strcmp(a.terminal_hex, "810301218082028281830132") == 0);
        uint8_t refresh[sizeof(more)];
        memcpy(refresh, more, sizeof(refresh));
        refresh[7] = 0x01; refresh[8] = 0x04;
        assert(ril_sat_proactive(refresh, sizeof(refresh), &a) == 0);
        assert(a.forward && a.refresh_reset && !a.terminal_response);
        uint8_t evt[sizeof(more)];
        memcpy(evt, more, sizeof(evt));
        evt[7] = 0x05;
        assert(ril_sat_proactive(evt, sizeof(evt), &a) == 0);
        assert(!a.forward && !a.terminal_response);
    }

    /* 5/7 SIM card type 0 (no card): RIL_CardStatus_v6 ABSENT has 0 apps and -1 indices. */
    const uint8_t sim_type = 0;
    packet.group = 5; packet.index = 7; packet.payload = &sim_type;
    packet.payload_size = 1;
    assert(ril_handler_decode_unsolicited(&packet, &response, out, sizeof(out),
                                          &out_length) == 0);
    const uint8_t absent[2] = {0x80, 0x00};
    RECON_RIL_CardStatus_v6 card_absent;
    assert(ril_handler_decode_response(RIL_RESPONSE_CARD_STATUS_V6, absent, 2,
                                       &card_absent, sizeof(card_absent),
                                       &out_length) == 0);
    assert(out_length == sizeof(card_absent) && card_absent.card_state == 0 &&
           card_absent.num_applications == 0 &&
           card_absent.gsm_umts_subscription_app_index == -1 &&
           card_absent.cdma_subscription_app_index == -1 &&
           card_absent.ims_subscription_app_index == -1);

    /* 9/0a ringback tone start -> UNSOL_RINGBACK_TONE int 1. */
    _Alignas(8) uint8_t aligned[256];
    const uint8_t ringback = 1;
    packet.group = 9; packet.index = 10; packet.type = 3;
    packet.payload = &ringback; packet.payload_size = 1;
    assert(ril_handler_decode_unsolicited(&packet, &response, aligned,
                                          sizeof(aligned), &out_length) == 1);
    int32_t tone;
    memcpy(&tone, aligned, 4);
    assert(response == RECON_RIL_UNSOL_RINGBACK_TONE && out_length == 4 &&
           tone == 1);

    /* 12/06 code 4 (MO "call is waiting") -> {0, 2}. */
    const uint8_t mo[2] = {0x04, 0x00};
    packet.group = 12; packet.index = 6; packet.payload = mo;
    packet.payload_size = sizeof(mo);
    assert(ril_handler_decode_unsolicited(&packet, &response, aligned,
                                          sizeof(aligned), &out_length) == 1);
    const RECON_RIL_SuppSvcNotification *ss =
        (const RECON_RIL_SuppSvcNotification *)aligned;
    assert(response == RECON_RIL_UNSOL_SUPP_SVC_NOTIFICATION &&
           out_length == sizeof(*ss) && ss->notificationType == 0 &&
           ss->code == 2 && ss->number && ss->number[0] == '\0');
    /* 12/06 code 0x35 MT with a 3-digit number, TON 0x81. */
    const uint8_t mt[9] = {0x35, 0x00, 0, 0, 3, 0x81, '1', '2', '3'};
    packet.payload = mt; packet.payload_size = sizeof(mt);
    assert(ril_handler_decode_unsolicited(&packet, &response, aligned,
                                          sizeof(aligned), &out_length) == 1);
    assert(ss->notificationType == 1 && ss->code == 9 && ss->type == 0x81 &&
           strcmp(ss->number, "123") == 0);
    /* Codes 1, 3, 0x31, 0x34 and unknown ones are not reported. */
    const uint8_t quiet[] = {0x01, 0x03, 0x31, 0x34, 0x40};
    for (size_t i = 0; i < sizeof(quiet); ++i) {
        packet.payload = &quiet[i]; packet.payload_size = 1;
        assert(ril_handler_decode_unsolicited(&packet, &response, aligned,
                                              sizeof(aligned),
                                              &out_length) == 0);
    }
    /* 0x32 hold/retrieve -> CALL_STATE_CHANGED. */
    const uint8_t hold[2] = {0x32, 0x01};
    packet.payload = hold; packet.payload_size = 2;
    assert(ril_handler_decode_unsolicited(&packet, &response, aligned,
                                          sizeof(aligned), &out_length) == 1);
    assert(response == RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED &&
           out_length == 0);

    /* 48 decode: duplicates merged, '#' trimmed, status strings, 4 pointers per network. */
    {
        _Alignas(8) uint8_t list[1024];
        const uint8_t plmns[31] = {3,
            2, '5', '0', '2', '1', '9', '#', 1, 0x34, 0x12,
            3, '5', '0', '2', '1', '9', '#', 2, 0x34, 0x12,
            4, '5', '0', '2', '1', '6', '3', 0, 0x01, 0x00};
        size_t list_length = 0;
        assert(ril_handler_decode_response(RIL_RESPONSE_AVAILABLE_NETWORKS,
                                           plmns, sizeof(plmns), list,
                                           sizeof(list), &list_length) == 0);
        char **v = (char **)list;
        assert(list_length == 8u * sizeof(char *));
        assert(strcmp(v[0], "50219") == 0 && strcmp(v[1], "50219") == 0 &&
               strcmp(v[2], "50219") == 0 && strcmp(v[3], "available") == 0);
        assert(strcmp(v[4], "502163") == 0 && strcmp(v[5], "502163") == 0 &&
               strcmp(v[6], "502163") == 0 && strcmp(v[7], "forbidden") == 0);
        assert(ril_handler_decode_response(RIL_RESPONSE_AVAILABLE_NETWORKS,
                                           plmns, 1, list, sizeof(list),
                                           &list_length) == -1);
        const uint8_t none = 0;
        assert(ril_handler_decode_response(RIL_RESPONSE_AVAILABLE_NETWORKS,
                                           &none, 1, list, sizeof(list),
                                           &list_length) == 0 &&
               list_length == 0);
        struct ril_command scan;
        assert(ril_handler_prepare(48, NULL, 0, &scan) == 0);
        assert(scan.group == 8 && scan.index == 4 && scan.type == 2 &&
               scan.timeout_ms == 210000 && scan.followup_group == 8 &&
               scan.followup_index == 11 && scan.followup_timeout_ms == 140000);
    }

    /* convertGenCmdError 0x800d -> 0x15. */
    assert(sipc4_modem_error_to_ril(0x800d) == 21);

    /* 8: perso lock code cached from 5/01 NOTI, then 5/02 SET unlock. */
    {
        const uint8_t perso = 5;
        struct sipc4_packet pin = {.group = 5, .index = 1, .type = 3,
                                   .payload = &perso, .payload_size = 1};
        ril_handler_observe_ipc(&pin);
        const char *key[1] = {"12345678"};
        struct ril_command c;
        assert(ril_handler_prepare(8, key, sizeof(key), &c) == 0);
        assert(c.group == 5 && c.index == 2 && c.type == 3 &&
               c.payload_length == 42 && c.payload[0] == 5 && c.payload[1] == 0 &&
               c.payload[2] == 8 && memcmp(c.payload + 3, "12345678", 8) == 0 &&
               c.timeout_ms == 30000);
    }
    /* 10011: 12/07 SET {8, 0, len, number}. */
    {
        struct ril_command c;
        assert(ril_handler_prepare(10011, "0123", 5, &c) == 0);
        assert(c.group == 12 && c.index == 7 && c.type == 3 &&
               c.payload_length == 85 && c.payload[0] == 8 && c.payload[2] == 4 &&
               memcmp(c.payload + 3, "0123", 4) == 0 && c.failure_as_generic);
    }
    /* 10050: 8/01 SET {mode, index-1, plmn + '#', act}. */
    {
        struct { int index; const char *name; const char *plmn;
                 int gsm, compact, utran, mode; } pref =
            {3, "x", "50219", 1, 0, 1, 1};
        struct ril_command c;
        assert(ril_handler_prepare(10050, &pref, sizeof(pref), &c) == 0);
        assert(c.group == 8 && c.index == 1 && c.type == 3 &&
               c.payload_length == 9 && c.payload[0] == 1 && c.payload[1] == 2 &&
               memcmp(c.payload + 2, "50219#", 6) == 0 && c.payload[8] == 5);
        pref.mode = 3; pref.plmn = NULL;
        assert(ril_handler_prepare(10050, &pref, sizeof(pref), &c) == 0 &&
               c.payload[0] == 3);
        pref.index = -1;
        assert(ril_handler_prepare(10050, &pref, sizeof(pref), &c) == 0 &&
               c.payload[0] == 0 && c.payload[1] == 0);
    }
    /* 10051 decode: pointer array to 7-field records. */
    {
        _Alignas(8) uint8_t list[512];
        const uint8_t pref[21] = {2,
            0, '5', '0', '2', '1', '9', '#', 0x25, 0, 0,
            1, '5', '0', '2', '1', '6', '3', 0xff, 0, 0};
        size_t list_length = 0;
        assert(ril_handler_decode_response(RIL_RESPONSE_PREFERRED_NETWORK_LIST,
                                           pref, sizeof(pref), list, sizeof(list),
                                           &list_length) == 0);
        assert(list_length == 2u * sizeof(void *));
        struct { int index; char *name; char *plmn; int gsm, compact, utran, mode; }
            *e0 = *(void **)list, *e1 = ((void **)list)[1];
        assert(e0->index == 1 && strcmp(e0->plmn, "50219") == 0 &&
               e0->gsm == 1 && e0->compact == 1 && e0->utran == 1);
        assert(e1->index == 2 && strcmp(e1->name, "502163") == 0 &&
               e1->gsm == 0 && e1->compact == 0 && e1->utran == 0);
    }
    /* 10001: stored state serialized like TxSMS_SetCBConfiguration. */
    {
        uint8_t cb_payload[64];
        const uint8_t ids[4] = {0x32, 0x00, 0x33, 0x00};
        const uint8_t cb_resp[8] = {1, 2, 4, 0, 0, 0, 0, 0};
        struct sipc4_packet r = {.group = 4, .index = 14, .type = 2,
                                 .payload = cb_resp, .payload_size = 8};
        ril_cb_observe(&r); /* max = 4 */
        size_t n = ril_cb_set_config(1, 2, 2, ids, 4, 1, cb_payload,
                                     sizeof(cb_payload));
        assert(n == 11 && cb_payload[0] == 1 && cb_payload[1] == 2 &&
               cb_payload[2] == 4 && cb_payload[3] == 0x32 && cb_payload[5] == 0x33 &&
               cb_payload[7] == 0xff && cb_payload[10] == 0xff);
        struct { int enabled, selected, max, count; const char *ids; } cfg =
            {1, 0xb0, 4, 2, "32003300"};
        struct ril_command c;
        assert(ril_handler_prepare(10001, &cfg, sizeof(cfg), &c) == 0);
        assert(c.cb_operation == 10001 && c.cb_selection == 0xb0 &&
               c.cb_set_count == 2 && c.cb_id_bytes == 4 && c.cb_ids[0] == 0x32);
        ril_cb_reset();
    }

    /* 14/0a call-control result -> lowercase hex, UNSOL 11003. */
    const uint8_t cc[3] = {0x00, 0x03, 0xab};
    packet.group = 14; packet.index = 10; packet.payload = cc;
    packet.payload_size = sizeof(cc);
    assert(ril_handler_decode_unsolicited(&packet, &response, aligned,
                                          sizeof(aligned), &out_length) == 1);
    assert(response == RECON_RIL_UNSOL_STK_CALL_CONTROL_RESULT &&
           out_length == 6 && strcmp((char *)aligned, "0003ab") == 0);
}

static void test_ril_v12_adaptations(void) {
    struct ril_command cmd;
    _Alignas(8) uint8_t out[512];
    size_t out_len = 0;

    /* 98: RIL_REQUEST_DEVICE_IDENTITY -> 10/3 GET {1} -> 4-string array. */
    assert(ril_handler_prepare(98, NULL, 0, &cmd) == 0);
    assert(cmd.group == 10 && cmd.index == 3 && cmd.type == 2 &&
           cmd.payload_length == 1 && cmd.payload[0] == 1 &&
           cmd.response_kind == RIL_RESPONSE_DEVICE_IDENTITY);
    const uint8_t imei17[] = {
        1, 17, '3','5','1','2','3','4','5','6','7','8','9','0','1','2','3',
        '0','9'
    };
    assert(ril_handler_decode_response(RIL_RESPONSE_DEVICE_IDENTITY, imei17,
                                       sizeof(imei17), out, sizeof(out),
                                       &out_len) == 0);
    char **ids = (char **)out;
    assert(out_len == 4u * sizeof(char *) &&
           strcmp(ids[0], "351234567890123") == 0 &&
           strcmp(ids[1], "09") == 0 &&
           strcmp(ids[2], "") == 0 &&
           strcmp(ids[3], "") == 0);

    /* 2: RIL_REQUEST_ENTER_SIM_PIN rejects NULL PIN with -3 (INVALID_ARGUMENTS). */
    const char *null_pin[1] = {NULL};
    assert(ril_handler_prepare(2, null_pin, sizeof(null_pin), &cmd) == -3);

    /* 103, 110, 138, 141: local success. */
    assert(ril_handler_prepare(103, NULL, 0, &cmd) == 0 && cmd.local_complete && cmd.local_error == 0);
    assert(ril_handler_prepare(110, NULL, 0, &cmd) == 0 && cmd.local_complete && cmd.local_error == 0);
    assert(ril_handler_prepare(138, NULL, 0, &cmd) == 0 && cmd.local_complete && cmd.local_error == 0);
    assert(ril_handler_prepare(141, NULL, 0, &cmd) == 0 && cmd.local_complete && cmd.local_error == 0);

    /* 104: CDMA_GET_SUBSCRIPTION_SOURCE -> 0 (RUIM_SIM). */
    assert(ril_handler_prepare(104, NULL, 0, &cmd) == 0 && cmd.local_complete &&
           cmd.local_response_length == sizeof(int));
    int sub_src = -1;
    memcpy(&sub_src, cmd.local_response, sizeof(sub_src));
    assert(sub_src == 0);

    /* 130: GET_RADIO_CAPABILITY -> valid RIL_RadioCapability. */
    assert(ril_handler_prepare(130, NULL, 0, &cmd) == 0 && cmd.local_complete &&
           cmd.local_response_length == sizeof(RECON_RIL_RadioCapability));
    RECON_RIL_RadioCapability rc;
    memcpy(&rc, cmd.local_response, sizeof(rc));
    assert(rc.version == 1 && rc.phase == 0 && rc.status == 1 &&
           strcmp(rc.logicalModemUuid, "com.samsung.lm0") == 0 &&
           (rc.rat & (1 << RECON_RIL_RADIO_TECH_UMTS)) != 0 &&
           (rc.rat & (1 << RECON_RIL_RADIO_TECH_GSM)) != 0);

    /* Populate operator + registered UMTS data/voice reg -> 108 & 109. */
    const uint8_t op[9] = {0, 2, 0, '5', '0', '2', '1', '9', '#'};
    assert(ril_handler_decode_response(RIL_RESPONSE_OPERATOR, op, sizeof(op),
                                       out, sizeof(out), &out_len) == 0);
    const uint8_t data_umts[11] = {4, 3, 2, 0, 0x34, 0x12, 0x78, 0x56, 0x00, 0x00, 0};
    assert(ril_handler_decode_response(RIL_RESPONSE_DATA_REGISTRATION, data_umts,
                                       sizeof(data_umts), out, sizeof(out),
                                       &out_len) == 0);
    const uint8_t voice_umts[11] = {4, 2, 2, 0, 0x34, 0x12, 0x78, 0x56, 0x00, 0x00, 0};
    assert(ril_handler_decode_response(RIL_RESPONSE_VOICE_REGISTRATION, voice_umts,
                                       sizeof(voice_umts), out, sizeof(out),
                                       &out_len) == 0);
    assert(out_len == 15u * sizeof(char *) &&
           strcmp(((char **)out)[0], "1") == 0 &&
           strcmp(((char **)out)[3], "3") == 0);

    /* 108: VOICE_RADIO_TECH -> 3 (UMTS). */
    assert(ril_handler_prepare(108, NULL, 0, &cmd) == 0 && cmd.local_complete &&
           cmd.local_response_length == sizeof(int));
    int vtech = 0;
    memcpy(&vtech, cmd.local_response, sizeof(vtech));
    assert(vtech == RECON_RIL_RADIO_TECH_UMTS);

    /* 109: GET_CELL_INFO_LIST -> 1 registered WCDMA cell with MCC 502 MNC 19. */
    assert(ril_handler_prepare(109, NULL, 0, &cmd) == 0 && cmd.local_complete &&
           cmd.local_response_length == sizeof(RECON_RIL_CellInfo_v12));
    RECON_RIL_CellInfo_v12 cell;
    memcpy(&cell, cmd.local_response, sizeof(cell));
    assert(cell.cellInfoType == RECON_RIL_CELL_INFO_TYPE_WCDMA &&
           cell.registered == 1 &&
           cell.CellInfo.wcdma.cellIdentityWcdma.mcc == 502 &&
           cell.CellInfo.wcdma.cellIdentityWcdma.mnc == 19 &&
           cell.CellInfo.wcdma.cellIdentityWcdma.lac == 0x1234 &&
           cell.CellInfo.wcdma.cellIdentityWcdma.cid == 0x5678);

    /* 27: SETUP_DATA_CALL accepts v12 radioTechnology+2 values like 18 (GSM+2) and 2 (UNKNOWN+2). */
    const char *pdp_gsm[7] = {"18", "0", "internet", "", "", "0", "IP"};
    assert(ril_handler_prepare(27, pdp_gsm, sizeof(pdp_gsm), &cmd) == 0);
    const char *pdp_unk[7] = {"2", "0", "internet", "", "", "0", "IP"};
    assert(ril_handler_prepare(27, pdp_unk, sizeof(pdp_unk), &cmd) == 0);
}

struct raw_test_capture {
    int count;
    uint8_t channel[4];
    uint8_t payload[4][64];
    size_t len[4];
};

static void on_raw_test_frame(const uint8_t *frame, size_t len, void *ctx) {
    struct raw_test_capture *cap = (struct raw_test_capture *)ctx;
    uint8_t ch = 0;
    const uint8_t *ip = NULL;
    size_t ip_len = 0;
    assert(xmm6260_raw_frame_decode(frame, len, &ch, &ip, &ip_len) == 0);
    assert(cap->count < 4 && ip_len <= sizeof(cap->payload[0]));
    cap->channel[cap->count] = ch;
    memcpy(cap->payload[cap->count], ip, ip_len);
    cap->len[cap->count] = ip_len;
    ++cap->count;
}

static void test_raw_data_and_3g_hspa(void) {
    /* 1. SIPC4 RAW HDLC encode -> chunked deframe -> decode for rmnet0 & rmnet2. */
    uint8_t ipv4[24] = {0x45, 0x00, 0x00, 0x18, 0x12, 0x34, 0, 0, 64, 17, 0, 0,
                        10, 0, 0, 2, 8, 8, 8, 8, 0xde, 0xad, 0xbe, 0xef};
    uint8_t ipv6[40];
    memset(ipv6, 0, sizeof(ipv6));
    ipv6[0] = 0x60;
    ipv6[39] = 0x42;

    uint8_t wire[128];
    int n1 = xmm6260_raw_frame_encode(XMM6260_RMNET_CH_BASE + 0, ipv4, sizeof(ipv4),
                                      wire, sizeof(wire));
    assert(n1 == (int)(8 + sizeof(ipv4)));
    assert(wire[0] == 0x7f && wire[5] == 10 && wire[6] == 0 && wire[n1 - 1] == 0x7e);

    int n2 = xmm6260_raw_frame_encode(XMM6260_RMNET_CH_BASE + 2, ipv6, sizeof(ipv6),
                                      wire + n1, sizeof(wire) - (size_t)n1);
    assert(n2 == (int)(8 + sizeof(ipv6)));

    struct xmm6260_hdlc_parser parser;
    struct raw_test_capture cap;
    memset(&cap, 0, sizeof(cap));
    xmm6260_hdlc_init(&parser, 1);
    /* Feed byte-by-byte / small chunks to exercise state transitions. */
    size_t total = (size_t)(n1 + n2);
    for (size_t off = 0; off < total; off += 5) {
        size_t chunk = (total - off < 5) ? (total - off) : 5;
        xmm6260_hdlc_feed(&parser, wire + off, chunk, on_raw_test_frame, &cap);
    }
    xmm6260_hdlc_destroy(&parser);

    assert(cap.count == 2);
    assert(cap.channel[0] == 10 && cap.len[0] == sizeof(ipv4) &&
           memcmp(cap.payload[0], ipv4, sizeof(ipv4)) == 0);
    assert(cap.channel[1] == 12 && cap.len[1] == sizeof(ipv6) &&
           memcmp(cap.payload[1], ipv6, sizeof(ipv6)) == 0);

    /* 2. 3G HSDPA / HSUPA / HSPA / HSPA+ RAT upgrade via IPC 13/15. */
    const uint8_t umts_reg[11] = {4, 3, 2, 0, 0x34, 0x12, 0x78, 0x56, 0, 0, 0};
    uint8_t out_buf[256];
    size_t out_len = 0;
    const uint8_t expected_rats[5] = {
        RECON_RIL_RADIO_TECH_UMTS,
        RECON_RIL_RADIO_TECH_HSDPA,
        RECON_RIL_RADIO_TECH_HSPAP,
        RECON_RIL_RADIO_TECH_HSUPA,
        RECON_RIL_RADIO_TECH_HSPA,
    };
    for (uint8_t st = 1; st <= 4; ++st) {
        uint8_t hsdpa_payload[1] = {st};
        struct sipc4_packet pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.group = 13;
        pkt.index = 15;
        pkt.type = 3; /* IPC_NOTI */
        pkt.payload = hsdpa_payload;
        pkt.payload_size = 1;
        int unsol = 0;
        size_t unsol_len = 0;
        assert(ril_handler_decode_unsolicited(&pkt, &unsol, out_buf,
                                              sizeof(out_buf), &unsol_len) == 1);
        assert(unsol == RECON_RIL_UNSOL_RESPONSE_VOICE_NETWORK_STATE_CHANGED);
        assert(ril_handler_decode_response(RIL_RESPONSE_DATA_REGISTRATION,
                                           umts_reg, sizeof(umts_reg),
                                           out_buf, sizeof(out_buf),
                                           &out_len) == 0);
        assert(ril_handler_voice_radio_tech() == (int)expected_rats[st]);
    }
    /* Reset HSDPA status back to 0 (UMTS). */
    uint8_t hsdpa_zero[1] = {0};
    struct sipc4_packet pkt0;
    memset(&pkt0, 0, sizeof(pkt0));
    pkt0.group = 13; pkt0.index = 15; pkt0.type = 3;
    pkt0.payload = hsdpa_zero; pkt0.payload_size = 1;
    int unsol0 = 0; size_t unsol0_len = 0;
    assert(ril_handler_decode_unsolicited(&pkt0, &unsol0, out_buf,
                                          sizeof(out_buf), &unsol0_len) == 1);
    assert(ril_handler_voice_radio_tech() == RECON_RIL_RADIO_TECH_UMTS);
}

int main(void) {
    test_ipc_codec();
    test_rfs_codec();
    test_sequence_and_errors();
    test_handlers();
    test_registry_and_abi();
    test_n7000_trace_fixtures();
    test_async_request_engine();
    test_ril_v12_adaptations();
    test_raw_data_and_3g_hspa();
    puts("PASS: codecs, command fixtures, async transactions, cancellation, registry, v12 ABI, RAW TUN framing and 3G HSPA");
    return 0;
}
