#include "ril_handlers.h"
#include "ril_log.h"
#include "ril_nitz.h"
#include "ril_pb.h"
#include "ril_request.h"
#include "legacy_ril_abi.h"
#include "sipc4.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdatomic.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#define IPC_EXEC 1u
#define IPC_GET  2u
#define IPC_SET  3u

static atomic_int g_clir_setting;
/* RxMISC_ResMobileEquipSerialNumber saves the two trailing SVN digits when
 * the modem reports a 17-byte identity, and requestGetIMEISV returns them
 * without another IPC transaction.  Pack both bytes into one atomic value so
 * request preparation cannot observe a torn cache update. */
static atomic_uint g_imeisv;
static pthread_mutex_t g_call_map_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_call_map_initialized;
static int g_call_ids[8];
static atomic_int g_last_call_fail;
/* Context 0xe74: RxSEC_ResPinStatus 0x466d4 stores the 5/01 NOTI lock code
 * 5..8 (network/subset/service-provider/corporate personalization) and
 * requestNPersoUnlock sends it back as the facility. */
static atomic_int g_perso_lock;

void ril_handler_set_last_call_fail(int cause) {
    atomic_store(&g_last_call_fail, cause);
}
static atomic_int g_last_call_extended;
static atomic_int g_last_pdp_fail = 0xffff;

struct data_channel_cache {
    int cid;
    int active;
    char type[8];
    char ifname[16];
    char apn[101];
    char username[32];
    char password[64];
    int auth_type;
    char addresses[128];
    char dnses[128];
    char gateways[128];
};

static pthread_mutex_t g_data_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_data_initialized;
static struct data_channel_cache g_data_channels[3];

static void data_initialize_locked(void) {
    if (g_data_initialized) return;
    for (size_t i = 0; i < 3; ++i) {
        g_data_channels[i].cid = (int)i + 1;
        (void)snprintf(g_data_channels[i].ifname,
                       sizeof(g_data_channels[i].ifname), "rmnet%zu", i);
        memcpy(g_data_channels[i].type, "IP", 3);
    }
    g_data_initialized = 1;
}

static void format_ipv4(char *destination, size_t capacity,
                        const uint8_t address[4]) {
    (void)snprintf(destination, capacity, "%u.%u.%u.%u",
                   address[0], address[1], address[2], address[3]);
}

/* Configure or tear down a rmnetN TUN interface when the modem delivers
 * IPC_GPRS_IP_CONFIGURATION (0d/09) or IPC_GPRS_CALL_STATUS (0d/10).
 * Host unit tests have no rmnetN devices, so ENODEV/EPERM are silent no-ops. */
static void rmnet_configure_ipv4(const char *ifname, const uint8_t ip4[4],
                                 int up) {
    if (!ifname || !ifname[0]) return;
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) return;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) {
        int err = errno;
        if (err != ENODEV && err != EPERM && err != EACCES)
            RLOGW_("rmnet: SIOCGIFFLAGS %s failed: %s", ifname, strerror(err));
        close(sock);
        return;
    }

    if (up && ip4) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        memcpy(&sin.sin_addr, ip4, 4);
        memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
        if (ioctl(sock, SIOCSIFADDR, &ifr) < 0) {
            RLOGW_("rmnet: SIOCSIFADDR %s failed: %s", ifname, strerror(errno));
            close(sock);
            return;
        }

        static const uint8_t host_mask[4] = {255, 255, 255, 255};
        memcpy(&sin.sin_addr, host_mask, 4);
        memcpy(&ifr.ifr_netmask, &sin, sizeof(sin));
        if (ioctl(sock, SIOCSIFNETMASK, &ifr) < 0)
            RLOGW_("rmnet: SIOCSIFNETMASK %s failed: %s", ifname,
                   strerror(errno));

        memset(&ifr, 0, sizeof(ifr));
        (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
        if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0) {
            ifr.ifr_flags |= (short)(IFF_UP | IFF_RUNNING);
            if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0)
                RLOGW_("rmnet: SIOCSIFFLAGS UP %s failed: %s", ifname,
                       strerror(errno));
            else
                RLOGI_("rmnet: %s configured %u.%u.%u.%u/32 UP", ifname,
                       ip4[0], ip4[1], ip4[2], ip4[3]);
        }
    } else {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
        (void)ioctl(sock, SIOCSIFADDR, &ifr);

        memset(&ifr, 0, sizeof(ifr));
        (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
        if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_UP)) {
            ifr.ifr_flags &= (short)~IFF_UP;
            if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0)
                RLOGW_("rmnet: SIOCSIFFLAGS DOWN %s failed: %s", ifname,
                       strerror(errno));
            else
                RLOGI_("rmnet: %s brought DOWN", ifname);
        }
    }
    close(sock);
}

static int pdp_fail_cause_ipc_to_ril(uint8_t cause) {
    /* FailCause_Ipc2Ril, 0x52158. */
    switch (cause) {
    case 4: return 0x1a;
    case 5: return 0x1b;
    case 6: return 0x1c;
    case 7: return 0x1d;
    case 8: return 0x1e;
    case 9: return 0x1f;
    case 10: return 0x20;
    case 11: return 0x21;
    case 12: return 0x22;
    case 13: return 0x23;
    case 21: return 0x6f;
    default: return 0xffff;
    }
}

static int pdp_suggested_retry_time(int ril_cause) {
    /* setSuggestedRetryTime, 0x5230c, returns 10 seconds for six causes only
     * when a three-byte SecNativeFeature carrier selector matches.  This
     * standalone replacement intentionally has no Samsung feature library;
     * the stock non-matching path is therefore the only supportable result. */
    (void)ril_cause;
    return -1;
}

/* Context 0x89e: TP id of the last incoming SMS, 0x100 when none is
 * awaiting a delivery report (RxSMS_NotiDeviceReady, TxSMS_ExecDeliverReport). */
static unsigned g_sms_report_id = 0x100;

void ril_handler_observe_ipc(const struct sipc4_packet *packet) {
    ril_cb_observe(packet);
    ril_pb_observe(packet);
    /* RxSMS_NotiIncomingMsg 0x49524 keeps frame byte 0x0b when the frame is
     * longer than 12 bytes. */
    if (packet && packet->group == 4 && packet->index == 2 &&
        packet->type == 3 && packet->payload && packet->payload_size > 5)
        __atomic_store_n(&g_sms_report_id, packet->payload[4], __ATOMIC_SEQ_CST);
    if (!packet || packet->type != IPC_SET || !packet->payload) return;
    if (packet->group == 5 && packet->index == 1 && packet->payload_size >= 1 &&
        packet->payload[0] >= 5 && packet->payload[0] <= 8)
        atomic_store(&g_perso_lock, packet->payload[0]);
    if (packet->group == 2 && packet->index == 5 &&
        packet->payload_size >= 6) {
        /* RxCall_CallStatus, 0x4c8c8.  Relative to the SIPC payload the two
         * cause bytes are offsets four and five. */
        static const uint16_t primary_by_class[9] = {
            0xffff, 0x22, 0xffff, 0xffff, 0x44, 0x10, 0xffff, 0x10, 0xf0
        };
        static const uint8_t primary_valid[9] = {1, 1, 1, 1, 1, 0, 1, 0, 1};
        static const uint8_t extended_by_cause[49] = {
            0, 1, 3, 6, 8, 16, 17, 18, 19, 21, 22, 26, 27, 28, 29, 30,
            31, 34, 38, 41, 42, 43, 44, 47, 49, 50, 55, 57, 58, 63, 65,
            68, 69, 70, 79, 81, 87, 88, 91, 95, 96, 97, 98, 99, 100, 101,
            102, 111, 127
        };
        uint8_t failure_class = packet->payload[4];
        uint8_t failure_cause = packet->payload[5];
        int primary = 0x10;
        if (failure_class >= 2 && failure_class <= 10 &&
            primary_valid[failure_class - 2]) {
            primary = primary_by_class[failure_class - 2];
        } else {
            switch (failure_cause) {
            case 6: primary = 0x11; break;
            case 7: primary = 0x12; break;
            case 8: primary = 0x13; break;
            case 9: case 16: primary = 0xffff; break;
            case 4: primary = 0xf0; break;
            case 31: primary = 0x44; break;
            case 20: case 17: primary = 0x22; break;
            case 28: primary = 0x3a; break;
            case 27: primary = 0x39; break;
            case 32: primary = 0x45; break;
            case 37: primary = 0x58; break;
            default: break;
            }
        }
        int extended = 0;
        if ((failure_class == 0 || failure_class == 1 || failure_class == 9) &&
            failure_cause <= 48)
            extended = extended_by_cause[failure_cause];
        atomic_store(&g_last_call_fail, primary);
        atomic_store(&g_last_call_extended, extended);
        return;
    }
    if (packet->group != 13) return;
    if (packet->index == 9) { /* RxGPRS_ResIPConfiguration, 0x42fc4 */
        if (packet->payload_size < 2) return;
        unsigned cid = packet->payload[0];
        if (cid < 1 || cid > 3) return;
        const uint8_t *p = packet->payload;
        uint8_t flags = p[1];
        char ifname[16] = {0};
        uint8_t ip4[4] = {0};
        pthread_mutex_lock(&g_data_lock);
        data_initialize_locked();
        struct data_channel_cache *channel = &g_data_channels[cid - 1];
        (void)snprintf(ifname, sizeof(ifname), "%s", channel->ifname);
        channel->addresses[0] = channel->dnses[0] = channel->gateways[0] = '\0';
        int have_v4 = (flags & 0x01u) != 0 && packet->payload_size >= 15;
        int have_v6 = (flags & 0x40u) != 0 && packet->payload_size >= 91;
        if (have_v4) {
            char address[32], dns1[32], dns2[32], gateway[32];
            uint8_t gateway_bytes[4];
            memcpy(ip4, p + 3, sizeof(ip4));
            memcpy(gateway_bytes, p + 3, sizeof(gateway_bytes));
            gateway_bytes[3] = 1;
            format_ipv4(address, sizeof(address), p + 3);
            format_ipv4(dns1, sizeof(dns1), p + 7);
            format_ipv4(dns2, sizeof(dns2), p + 11);
            format_ipv4(gateway, sizeof(gateway), gateway_bytes);
            (void)snprintf(channel->addresses, sizeof(channel->addresses),
                           "%s", address);
            (void)snprintf(channel->dnses, sizeof(channel->dnses),
                           "%s %s", dns1, dns2);
            (void)snprintf(channel->gateways, sizeof(channel->gateways),
                           "%s", gateway);
        }
        if (have_v6) {
            char address[INET6_ADDRSTRLEN], dns1[INET6_ADDRSTRLEN];
            char dns2[INET6_ADDRSTRLEN];
            if (!inet_ntop(AF_INET6, p + 27, address, sizeof(address)) ||
                !inet_ntop(AF_INET6, p + 59, dns1, sizeof(dns1)) ||
                !inet_ntop(AF_INET6, p + 75, dns2, sizeof(dns2))) {
                pthread_mutex_unlock(&g_data_lock);
                return;
            }
            size_t used = strlen(channel->addresses);
            (void)snprintf(channel->addresses + used,
                           sizeof(channel->addresses) - used,
                           "%s%s/64", used ? " " : "", address);
            used = strlen(channel->dnses);
            (void)snprintf(channel->dnses + used,
                           sizeof(channel->dnses) - used,
                           "%s%s %s", used ? " " : "", dns1, dns2);
            used = strlen(channel->gateways);
            (void)snprintf(channel->gateways + used,
                           sizeof(channel->gateways) - used,
                           "%s%s", used ? " " : "", address);
        }
        pthread_mutex_unlock(&g_data_lock);
        if (have_v4)
            rmnet_configure_ipv4(ifname, ip4, 1);
    } else if (packet->index == 16 && packet->payload_size >= 3) {
        /* RxGPRS_ResCallStatus: payload {cid,status,fail-cause}.  Status one
         * is the activation-success branch and is exposed to RIL as active=2. */
        unsigned cid = packet->payload[0];
        if (cid < 1 || cid > 3) return;
        char ifname[16] = {0};
        int active = packet->payload[1] == 1 ? 2 : 0;
        pthread_mutex_lock(&g_data_lock);
        data_initialize_locked();
        g_data_channels[cid - 1].active = active;
        (void)snprintf(ifname, sizeof(ifname), "%s",
                       g_data_channels[cid - 1].ifname);
        pthread_mutex_unlock(&g_data_lock);
        if (!active)
            rmnet_configure_ipv4(ifname, NULL, 0);
        atomic_store(&g_last_pdp_fail,
                     pdp_fail_cause_ipc_to_ril(packet->payload[2]));
    }
}

static void call_map_initialize_locked(void) {
    if (g_call_map_initialized) return;
    for (size_t i = 0; i < 8; ++i) g_call_ids[i] = -1;
    g_call_map_initialized = 1;
}

static void call_map_reset(void) {
    pthread_mutex_lock(&g_call_map_lock);
    call_map_initialize_locked();
    for (size_t i = 0; i < 8; ++i) g_call_ids[i] = -1;
    pthread_mutex_unlock(&g_call_map_lock);
}

static int call_map_add(uint8_t modem_id) {
    int result = -1;
    pthread_mutex_lock(&g_call_map_lock);
    call_map_initialize_locked();
    for (size_t i = 0; i < 8; ++i) {
        if (g_call_ids[i] == modem_id) { result = (int)i + 1; goto done; }
    }
    for (size_t i = 0; i < 8; ++i) {
        if (g_call_ids[i] == -1) {
            g_call_ids[i] = modem_id;
            result = (int)i + 1;
            break;
        }
    }
done:
    pthread_mutex_unlock(&g_call_map_lock);
    return result;
}

static int call_map_get(int ril_index) {
    int result = -1;
    pthread_mutex_lock(&g_call_map_lock);
    call_map_initialize_locked();
    if (ril_index >= 1 && ril_index <= 8)
        result = g_call_ids[ril_index - 1];
    pthread_mutex_unlock(&g_call_map_lock);
    return result;
}

static void copy_legacy_property(char destination[12], const char *name) {
    char value[128];
    memset(value, 0, sizeof(value));
#ifdef __ANDROID__
    int count = __system_property_get(name, value);
    if (count <= 0) memcpy(value, "r", 2);
#else
    const char *host_value = getenv(name);
    if (host_value && host_value[0]) {
        size_t count = strnlen(host_value, sizeof(value) - 1);
        memcpy(value, host_value, count);
    } else {
        memcpy(value, "r", 2);
    }
#endif
    memcpy(destination, value, 12);
}

static int prepare_local_oem_identity(struct ril_command *out,
                                      uint8_t subtype, const char *property) {
    out->local_complete = 1;
    out->response_kind = RIL_RESPONSE_VOID;
    out->local_response[0] = 0x11;
    out->local_response[1] = subtype;
    out->local_response[2] = 0;
    out->local_response[3] = 0x10;
    copy_legacy_property((char *)out->local_response + 4, property);
    out->local_response[15] = 0;
    out->local_response_length = 16;
    return 0;
}

static int no_data(size_t length) { return length == 0; }

static int hex_nibble(unsigned char character) {
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;
    return -1;
}

static int decode_hex_string(const char *text, size_t available,
                             uint8_t *output, size_t output_capacity,
                             size_t *output_length) {
    if (!text || !output || !output_length || available == 0) return -1;
    size_t characters = strnlen(text, available);
    if (characters == available || (characters & 1u) != 0 ||
        characters / 2 > output_capacity) return -1;
    for (size_t i = 0; i < characters / 2; ++i) {
        int high = hex_nibble((unsigned char)text[i * 2]);
        int low = hex_nibble((unsigned char)text[i * 2 + 1]);
        if (high < 0 || low < 0) return -1;
        output[i] = (uint8_t)((high << 4) | low);
    }
    *output_length = characters / 2;
    return 0;
}

static uint8_t sms_submit_message_type(const uint8_t *pdu, size_t length) {
    /* getUserDataHeaderInfo (0x2a4e0) returns 1 only for an 8-bit
     * concatenation UDH whose current segment is not the final segment.
     * All ordinary, final, 16-bit-reference, or malformed TPDUs use 2. */
    if (!pdu || length < 3 || (pdu[0] & 0x40u) == 0) return 2;
    size_t address_octets = ((size_t)pdu[2] + 1u) / 2u;
    size_t udl = 5u + address_octets;
    unsigned validity_format = (pdu[0] >> 3) & 3u;
    if (validity_format != 0) ++udl;
    if (udl + 7u >= length) return 2;
    size_t user_data = udl + 1u;
    uint8_t udhl = pdu[user_data];
    if (user_data + 1u + udhl > length || udhl < 5u) return 2;
    if (pdu[user_data + 1u] != 0 || pdu[user_data + 2u] != 3) return 2;
    uint8_t total = pdu[user_data + 4u];
    uint8_t sequence = pdu[user_data + 5u];
    return total > 1u && sequence != total ? 1u : 2u;
}

static int prepare_send_sms(const void *data, size_t length,
                            struct ril_command *out) {
    if (!data || length < 2u * sizeof(char *)) return -1;
    const char *const *strings = (const char *const *)data;
    const char *smsc = strings[0];
    const char *pdu_text = strings[1];
    if (!pdu_text) return -1;

    uint8_t pdu[256];
    size_t pdu_length;
    if (decode_hex_string(pdu_text, 513, pdu, sizeof(pdu), &pdu_length) < 0)
        return -1;

    out->group = 4; out->index = 1; out->type = IPC_EXEC;
    out->payload[0] = 2;
    out->payload[1] = sms_submit_message_type(pdu, pdu_length);
    /* TxSMS_ExecSendMsg obtains this byte from SecNativeFeature.  None of
     * the four product strings is established by this ELF alone; its exact
     * fallback for an unmatched product is zero. */
    out->payload[2] = 0;

    if (smsc) {
        uint8_t encoded_smsc[255];
        size_t smsc_length;
        if (decode_hex_string(smsc, 513, encoded_smsc,
                              sizeof(encoded_smsc), &smsc_length) < 0 ||
            smsc_length + pdu_length > 255u)
            return -1;
        out->payload[3] = (uint8_t)(smsc_length + pdu_length);
        memcpy(out->payload + 4, encoded_smsc, smsc_length);
        memcpy(out->payload + 4 + smsc_length, pdu, pdu_length);
        out->payload_length = 4u + smsc_length + pdu_length;
    } else {
        /* With no supplied/cached SMSC the blob emits the three-byte
         * {storage=2,index=0} selector before the TPDU. */
        if (pdu_length > 252u) return -1;
        out->payload[3] = (uint8_t)(pdu_length + 3u);
        out->payload[4] = 2;
        out->payload[5] = 0;
        out->payload[6] = 0;
        memcpy(out->payload + 7, pdu, pdu_length);
        out->payload_length = 7u + pdu_length;
    }
    out->timeout_ms = 25000;
    out->follow_timeout_ms = 50000;
    out->response_kind = RIL_RESPONSE_SMS_SEND;
    out->expected_group = 4; out->expected_index = 1;
    out->expected_type = IPC_GET;
    out->follow_group = 4; out->follow_index = 1;
    out->follow_type = IPC_SET;
    return 0;
}

static int pin_string(const char *text, size_t maximum, size_t *length) {
    if (!text || !length) return -1;
    size_t count = strnlen(text, maximum + 1);
    if (count == 0 || count > maximum) return -1;
    *length = count;
    return 0;
}

static int pack_ussd_gsm7(const char *text, size_t characters,
                          uint8_t *output, size_t capacity,
                          size_t *output_length) {
    if (!text || !output || !output_length) return -1;
    size_t bytes = (characters * 7u + 7u) / 8u;
    if (bytes > capacity) return -1;
    memset(output, 0, bytes);
    for (size_t i = 0; i < characters; ++i) {
        unsigned char character = (unsigned char)text[i];
        if (character >= 0x80) return -1;
        /* RilSsUtilPackToGsm7bit mutates these two ASCII characters to their
         * GSM default-alphabet code points before packing. */
        uint8_t septet = character == '@' ? 0 : character == '$' ? 2
                                                               : character;
        size_t bit = i * 7u;
        size_t octet = bit / 8u;
        unsigned shift = (unsigned)(bit & 7u);
        output[octet] |= (uint8_t)(septet << shift);
        if (shift > 1u && octet + 1u < bytes)
            output[octet + 1u] |= (uint8_t)(septet >> (8u - shift));
    }
    /* The stock packer emits a CR septet in the otherwise-empty tail when
     * seven septets end exactly at the start of the last octet. */
    if ((characters & 7u) == 7u && bytes != 0 && (output[bytes - 1] >> 1) == 0)
        output[bytes - 1] |= 0x1a;
    *output_length = bytes;
    return 0;
}

static int prepare_pin_status(struct ril_command *out, uint8_t command,
                              const char *first, const char *second,
                              int puk_order) {
    size_t first_length;
    size_t second_length = 0;
    if (pin_string(first, 8, &first_length) < 0 ||
        (second && pin_string(second, 8, &second_length) < 0)) return -1;
    out->group = 5; out->index = 1; out->type = IPC_SET;
    memset(out->payload, 0, 19);
    out->payload[0] = command;
    if (puk_order) {
        /* The blob reverses RIL's {PUK,new PIN}: new PIN occupies slot 1. */
        out->payload[1] = (uint8_t)second_length;
        out->payload[2] = (uint8_t)first_length;
        memcpy(out->payload + 3, second, second_length);
        memcpy(out->payload + 11, first, first_length);
    } else {
        out->payload[1] = (uint8_t)first_length;
        memcpy(out->payload + 3, first, first_length);
    }
    out->payload_length = 19; out->timeout_ms = 30000;
    out->response_kind = RIL_RESPONSE_VOID;
    out->expected_group = 5; out->expected_index = 1;
    out->expected_type = IPC_GET;
    return 0;
}

static int prepare_change_pin(struct ril_command *out, uint8_t command,
                              const char *old_pin, const char *new_pin) {
    size_t old_length;
    size_t new_length;
    if (pin_string(old_pin, 39, &old_length) < 0 ||
        pin_string(new_pin, 39, &new_length) < 0) return -1;
    out->group = 5; out->index = 3; out->type = IPC_SET;
    memset(out->payload, 0, 81);
    out->payload[0] = command;
    out->payload[1] = (uint8_t)old_length;
    out->payload[2] = (uint8_t)new_length;
    memcpy(out->payload + 3, old_pin, old_length);
    memcpy(out->payload + 42, new_pin, new_length);
    out->payload_length = 81; out->timeout_ms = 30000;
    out->response_kind = RIL_RESPONSE_VOID;
    out->expected_group = 5; out->expected_index = 3;
    out->expected_type = IPC_GET;
    return 0;
}

static int parse_cid(const char *text, uint32_t *cid) {
    if (!text || !cid || text[0] < '1' || text[0] > '3' || text[1] != '\0')
        return -1;
    *cid = (uint32_t)(text[0] - '0');
    return 0;
}

static uint8_t pdp_type_ril_to_ipc(const char *type) {
    /* PdpType_Ril2Ipc, 0x522c4. */
    if (!type || strcmp(type, "IP") == 0) return 2;
    if (strcmp(type, "IPV6") == 0) return 5;
    if (strcmp(type, "IPV4V6") == 0) return 6;
    return 0;
}

static uint8_t auth_type_ril_to_ipc(int auth_type) {
    /* AuthType_Ril2Ipc, 0x52264: values 1..3 use the three-byte table;
     * the GT-N8000 table is the identity mapping and all others are NONE. */
    return auth_type >= 1 && auth_type <= 3 ? (uint8_t)auth_type : 0;
}

static struct ril_command_stage *add_stage(struct ril_command *command,
                                           int send, uint8_t group,
                                           uint8_t index, uint8_t type,
                                           uint8_t expected_group,
                                           uint8_t expected_index,
                                           uint8_t expected_type,
                                           unsigned timeout_ms) {
    if (command->stage_count >= RIL_COMMAND_STAGE_MAX) return NULL;
    struct ril_command_stage *stage =
        &command->stages[command->stage_count++];
    memset(stage, 0, sizeof(*stage));
    stage->send = (uint8_t)(send != 0);
    stage->group = group;
    stage->index = index;
    stage->type = type;
    stage->expected_group = expected_group;
    stage->expected_index = expected_index;
    stage->expected_type = expected_type;
    stage->timeout_ms = timeout_ms;
    return stage;
}

static void build_activate_payload(uint8_t payload[RIL_COMMAND_PAYLOAD_MAX],
                                   unsigned cid, int activate,
                                   const char *username,
                                   const char *password, int auth_type) {
    memset(payload, 0, 104);
    payload[0] = (uint8_t)activate;
    payload[1] = (uint8_t)cid;
    if (!activate) return;
    if (username && username[0]) {
        size_t count = strnlen(username, 32);
        memcpy(payload + 6, username, count < 32 ? count : 31);
        payload[2] |= 0x01;
    }
    if (password && password[0]) {
        size_t count = strnlen(password, 32);
        memcpy(payload + 38, password, count < 32 ? count : 31);
        payload[2] |= 0x02;
    }
    payload[102] = auth_type_ril_to_ipc(auth_type);
    if (payload[102]) payload[2] |= 0x10;
}

static int prepare_setup_data_call(const void *data, size_t length,
                                   struct ril_command *out) {
    if (!data || length < 7u * sizeof(char *)) return -1;
    const char *const *strings = (const char *const *)data;
    if (!strings[0] || !strings[1] || !strings[2] || !strings[5] ||
        !strings[6]) return -1;
    int technology = atoi(strings[0]);
    switch (technology) {
    /* Accept legacy RIL_DATA_TECH_GSM (1) plus RIL v12 radioTechnology + 2
     * values for all 3GPP technologies (UNKNOWN..LTE_CA). */
    case 1: case 2: case 3: case 4: case 5: case 11: case 12: case 13:
    case 16: case 17: case 18: case 19: case 21:
        break;
    default:
        /* Reject non-3GPP (CDMA/EVDO) technologies cleanly. */
        return -2;
    }
    const char *apn = strings[2];
    const char *username = strings[3] ? strings[3] : "";
    const char *password = strings[4] ? strings[4] : "";
    int auth_type = atoi(strings[5]);
    /* XMM6260 SIPC4 firmware (e.g. N7000DXLS8) rejects pdp_type=6 (IPV4V6)
     * with GEN_PHONE_RES 0x0093 (invalid param); fall back IPV4V6 -> IP (2). */
    const char *effective_type =
        (strcmp(strings[6], "IPV4V6") == 0) ? "IP" : strings[6];
    uint8_t pdp_type = pdp_type_ril_to_ipc(effective_type);
    if (!apn || strnlen(apn, 101) > 100 ||
        strnlen(username, 33) > 31 || strnlen(password, 33) > 31 ||
        pdp_type == 0)
        return -1;

    unsigned cid = 0;
    unsigned deactivate_cid = 0;
    pthread_mutex_lock(&g_data_lock);
    data_initialize_locked();
    for (size_t i = 0; i < 3; ++i) {
        if (strcmp(g_data_channels[i].apn, apn) == 0 &&
            strcmp(g_data_channels[i].username, username) == 0 &&
            strcmp(g_data_channels[i].password, password) == 0) {
            cid = (unsigned)i + 1u;
            break;
        }
    }
    if (cid == 0) {
        for (size_t i = 0; i < 3; ++i) {
            if (g_data_channels[i].active == 0) {
                cid = (unsigned)i + 1u;
                break;
            }
        }
    }
    if (cid == 0) {
        cid = 1;
        deactivate_cid = 1;
    }
    struct data_channel_cache *channel = &g_data_channels[cid - 1u];
    (void)snprintf(channel->apn, sizeof(channel->apn), "%s", apn);
    (void)snprintf(channel->username, sizeof(channel->username), "%s", username);
    (void)snprintf(channel->password, sizeof(channel->password), "%s", password);
    (void)snprintf(channel->type, sizeof(channel->type), "%s", effective_type);
    channel->auth_type = auth_type;
    pthread_mutex_unlock(&g_data_lock);

    if (deactivate_cid) {
        struct ril_command_stage *stage = add_stage(
            out, 1, 13, 4, IPC_SET, 13, 4, IPC_GET, 160000);
        if (!stage) return -1;
        build_activate_payload(stage->payload, deactivate_cid, 0, NULL, NULL, 0);
        stage->payload_length = 104;
        if (!add_stage(out, 0, 0, 0, 0, 13, 16, IPC_SET, 160000)) return -1;
    }

    struct ril_command_stage *stage = add_stage(
        out, 1, 13, 17, IPC_SET, 13, 17, IPC_GET, 5000);
    if (!stage) return -1;
    memset(stage->payload, 0, RIL_COMMAND_PAYLOAD_MAX);
    stage->payload[0] = 2;
    stage->payload[1] = 4;
    static const uint16_t ports[4] = {22, 23, 135, 445};
    for (size_t i = 0; i < 4; ++i) {
        stage->payload[2 + i * 2] = (uint8_t)ports[i];
        stage->payload[3 + i * 2] = (uint8_t)(ports[i] >> 8);
    }
    stage->payload[402] = 0;
    stage->payload_length = RIL_COMMAND_PAYLOAD_MAX;

    stage = add_stage(out, 1, 13, 1, IPC_SET, 13, 1, IPC_GET, 160000);
    if (!stage) return -1;
    memset(stage->payload, 0, 127);
    stage->payload[0] = 1;
    stage->payload[1] = (uint8_t)cid;
    stage->payload[2] = pdp_type;
    memcpy(stage->payload + 3, apn, strlen(apn));
    stage->payload_length = 127;

    stage = add_stage(out, 1, 13, 4, IPC_SET, 13, 4, IPC_GET, 160000);
    if (!stage) return -1;
    build_activate_payload(stage->payload, cid, 1, username, password, auth_type);
    stage->payload_length = 104;
    if (!add_stage(out, 0, 0, 0, 0, 13, 16, IPC_SET, 160000)) return -1;

    /* Mirror the first stage in the legacy fields for diagnostics and old
     * command-fixture callers. The request engine uses stages when present. */
    const struct ril_command_stage *first = &out->stages[0];
    out->group = first->group; out->index = first->index; out->type = first->type;
    out->expected_group = first->expected_group;
    out->expected_index = first->expected_index;
    out->expected_type = first->expected_type;
    memcpy(out->payload, first->payload, first->payload_length);
    out->payload_length = first->payload_length;
    out->timeout_ms = first->timeout_ms;
    out->response_kind = RIL_RESPONSE_DATA_CALL_SETUP;
    return 0;
}

static void put_i32(uint8_t *buffer, size_t offset, int32_t value) {
    memcpy(buffer + offset, &value, sizeof(value));
}

static void expect_sent_command(struct ril_command *command) {
    command->expected_group = command->group;
    command->expected_index = command->index;
    command->expected_type = command->type;
}

static uint8_t ril_class_to_ipc(int service_class) {
    /* IpcSsUtilConvertToIpcClass, 0x486de. */
    switch (service_class) {
    case 1: return 17;
    case 2: return 18;
    case 4: return 19;
    case 5: return 25;
    case 8: return 22;
    case 12: return 40;
    case 13: return 16;
    case 16: return 36;
    case 17: return 38;
    case 32: return 37;
    case 48: return 32;
    case 64: return 153;
    case 80: return 34;
    case 128: return 39;
    case 160: return 33;
    default: return 255;
    }
}

static uint8_t ipc_class_to_ril(uint8_t service_class) {
    /* IpcSsUtilConvertToRilClass, 0x48664. */
    switch (service_class) {
    case 16: return 13;
    case 17: return 1;
    case 18: return 2;
    case 19: return 4;
    case 22: return 8;
    case 25: return 5;
    case 32: return 48;
    case 33: return 160;
    case 34: return 80;
    case 36: return 16;
    case 37: case 40: return 32;
    case 38: return 64;
    case 39: return 128;
    case 255: return 255;
    default: return 0;
    }
}

/* ConvertCBFlavorToIpcType 0x48794: memcmp(facility, code, strlen(facility)). */
static uint8_t cb_flavor_to_ipc(const char *facility) {
    static const char *const codes[] = {"AO", "OI", "OX", "AI", "IR", "AB", "AG", "AC"};
    if (!facility) return 0;
    size_t n = strlen(facility);
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i)
        if (memcmp(facility, codes[i], n < 3 ? n : 3) == 0) return (uint8_t)(i + 1);
    return 0;
}

/* ConvertCFToIpcType 0x48780 (table 01..06, else 7). */
static uint8_t cf_reason_to_ipc(int reason) {
    return reason >= 0 && reason < 6 ? (uint8_t)(reason + 1) : 7;
}

/* ConvertToIPCMode 0x48860 (table 04 03 00 01 02, else 0xff). */
static uint8_t cf_mode_to_ipc(int mode) {
    static const uint8_t table[5] = {4, 3, 0, 1, 2};
    return mode >= 0 && mode < 5 ? table[mode] : 0xff;
}

static void copy_password4(uint8_t *dst, const char *password) {
    /* The blob memcpy()s four bytes; stop at the terminator instead. */
    if (password) memcpy(dst, password, strnlen(password, 4));
}

static int prepare_manage_call(struct ril_command *out, uint8_t operation) {
    /* TxSS_SetManageCall (0x4d150) emits a fixed 92-byte frame.  Its 85-byte
     * payload is zero-filled and begins with {operation, call_id}.  These
     * operations do not select a particular call, so call_id remains zero.
     */
    out->group = 12; out->index = 7; out->type = IPC_SET;
    memset(out->payload, 0, 85);
    out->payload[0] = operation;
    out->payload_length = 85; out->timeout_ms = 20000;
    out->response_kind = RIL_RESPONSE_VOID;
    out->expected_group = 12; out->expected_index = 7;
    out->expected_type = IPC_GET;
    return 0;
}

struct recon_ril_dial {
    const char *address;
    int clir;
    const void *uus_info;
};

static int prepare_dial(const void *data, size_t length,
                        struct ril_command *out, int emergency) {
    if (!data || length < sizeof(struct recon_ril_dial)) return -1;
    const struct recon_ril_dial *dial = (const struct recon_ril_dial *)data;
    if (!dial->address) return -1;
    size_t full_length = strnlen(dial->address, 84);
    if (full_length == 84) return -1;
    const char *slash = memchr(dial->address, '/', full_length);
    size_t number_length = slash ? (size_t)(slash - dial->address) : full_length;
    if (number_length == 0 || number_length > 82) return -1;

    memset(out->payload, 0, 92);
    uint16_t call_type = emergency ? 0x0700u : 0x0100u;
    out->payload[0] = (uint8_t)call_type;
    out->payload[1] = (uint8_t)(call_type >> 8);
    /* requestDial: clir 0 ("subscription default") uses the value cached
     * by SET_CLIR (context 0x780). */
    int clir = dial->clir;
    if (!emergency && clir == 0) clir = atomic_load(&g_clir_setting);
    out->payload[2] = emergency ? 0 : (uint8_t)clir;
    out->payload[3] = (uint8_t)number_length;
    out->payload[4] = dial->address[0] == '+' ? 0x11u : 0x21u;
    memcpy(out->payload + 5, dial->address, number_length);
    if (slash && slash + 1 < dial->address + full_length) {
        unsigned extension = 0;
        for (const char *p = slash + 1; p < dial->address + full_length; ++p) {
            if (*p < '0' || *p > '9') return -1;
            extension = extension * 10u + (unsigned)(*p - '0');
        }
        out->payload[91] = (uint8_t)extension;
    }
    out->group = 2; out->index = 1; out->type = IPC_EXEC;
    out->payload_length = 92; out->timeout_ms = 60000;
    out->response_kind = RIL_RESPONSE_VOID;
    out->expected_group = 2; out->expected_index = 1;
    out->expected_type = IPC_GET;
    if (!emergency) {
        out->follow_group = 2; out->follow_index = 5;
        out->follow_type = IPC_SET; out->follow_timeout_ms = 65000;
        out->local_unsolicited = RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED;
        const struct recon_ril_uus {
            int type, dcs, length;
            const char *data;
        } *uus = (const struct recon_ril_uus *)dial->uus_info;
        if (uus) {
            /* TxSS_SetUUSString 0x540a0: 12/0b SET {type + 1, dcs, 0, len<=0x80,
             * data}; 132 payload bytes; result ignored after <= 35 s.
             * libsecril-shim always supplies a zeroed RIL_UUS_Info. */
            struct ril_command_stage *uus_stage =
                add_stage(out, 1, 12, 11, IPC_SET, 12, 11, IPC_GET, 35000);
            struct ril_command_stage *originate =
                add_stage(out, 1, 2, 1, IPC_EXEC, 2, 1, IPC_GET, 60000);
            if (!uus_stage || !originate) return -1;
            uus_stage->ignore_error = 1;
            uus_stage->payload[0] = (uint8_t)(uus->type + 1);
            uus_stage->payload[1] = (uint8_t)uus->dcs;
            size_t uus_length = (size_t)(uus->length < 0 ? 0 : uus->length);
            if (uus_length > 0x80) uus_length = 0x80;
            if (!uus->data) uus_length = 0;
            uus_stage->payload[3] = (uint8_t)uus_length;
            if (uus_length) memcpy(uus_stage->payload + 4, uus->data, uus_length);
            uus_stage->payload_length = 132;
            memcpy(originate->payload, out->payload, 92);
            originate->payload_length = 92;
            /* The 2/05 call-status wait (65 s) is the third stage: follow_*
             * expectations do not apply to staged commands. */
            if (!add_stage(out, 0, 0, 0, 0, 2, 5, IPC_SET, 65000)) return -1;
            out->follow_group = 0; out->follow_index = 0;
            out->follow_type = 0; out->follow_timeout_ms = 0;
            out->group = 12; out->index = 11; out->type = IPC_SET;
            out->expected_group = 12; out->expected_index = 11;
            out->expected_type = IPC_GET;
            memcpy(out->payload, uus_stage->payload, 132);
            out->payload_length = 132;
            out->timeout_ms = 35000;
        }
    }
    return 0;
}

static uint8_t registration_status_ipc_to_ril(uint8_t status) {
    static const uint8_t map[8] = {0, 1, 12, 13, 14, 5, 13, 7};
    return status >= 1 && status <= 8 ? map[status - 1] : 0xff;
}

static uint8_t access_technology_ipc_to_ril(uint8_t technology) {
    if (technology == 1 || technology == 2) return 1;
    if (technology == 3) return 2;
    if (technology == 4) return 3;
    if (technology == 0x19) return 13;
    if (technology == 0x21) return 14;
    return 0;
}

/* FUN_00046640: lowercase hexadecimal, NUL terminated. */
static void hex_encode_lower(char *out, const uint8_t *data, size_t length) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < length; ++i) {
        out[2u * i] = digits[data[i] >> 4];
        out[2u * i + 1u] = digits[data[i] & 0x0f];
    }
    out[2u * length] = '\0';
}

static int put_string_array(void *output, size_t output_capacity,
                            const char *const *values, size_t count,
                            size_t *output_length) {
    if (!output || !values || !output_length ||
        (uintptr_t)output % _Alignof(char *) != 0) return -1;
    size_t used = count * sizeof(char *);
    if (used > output_capacity) return -1;
    char **pointers = (char **)output;
    for (size_t i = 0; i < count; ++i) {
        if (!values[i]) {
            pointers[i] = NULL;
            continue;
        }
        size_t length = strlen(values[i]) + 1u;
        if (used + length > output_capacity) return -1;
        pointers[i] = (char *)output + used;
        memcpy(pointers[i], values[i], length);
        used += length;
    }
    *output_length = count * sizeof(char *);
    return 0;
}

static int put_inline_string(void *output, size_t output_capacity,
                             size_t *used, const char *source,
                             char **destination) {
    if (!source || source[0] == '\0') {
        *destination = NULL;
        return 0;
    }
    size_t length = strlen(source) + 1u;
    if (*used > output_capacity || length > output_capacity - *used) return -1;
    *destination = (char *)output + *used;
    memcpy(*destination, source, length);
    *used += length;
    return 0;
}

static int build_data_call_responses(void *output, size_t output_capacity,
                                     size_t first, size_t count,
                                     size_t *output_length) {
    if (!output || !output_length || first > 2 || count == 0 ||
        first + count > 3 ||
        output_capacity < count * sizeof(struct recon_ril_data_call_response) ||
        (uintptr_t)output % _Alignof(struct recon_ril_data_call_response) != 0)
        return -1;
    struct data_channel_cache channels[3];
    pthread_mutex_lock(&g_data_lock);
    data_initialize_locked();
    memcpy(channels, g_data_channels, sizeof(channels));
    pthread_mutex_unlock(&g_data_lock);

    struct recon_ril_data_call_response *responses =
        (struct recon_ril_data_call_response *)output;
    memset(responses, 0, count * sizeof(*responses));
    size_t used = count * sizeof(*responses);
    for (size_t i = 0; i < count; ++i) {
        const struct data_channel_cache *channel = &channels[first + i];
        responses[i].status = 0;
        responses[i].suggested_retry_time = -1;
        responses[i].cid = channel->cid;
        responses[i].active = channel->active;
        if (put_inline_string(output, output_capacity, &used, channel->ifname,
                              &responses[i].ifname) < 0)
            return -1;
        if (channel->active == 1 || channel->active == 2) {
            const char *gateways = channel->gateways[0] ? channel->gateways
                                                        : channel->addresses;
            if (put_inline_string(output, output_capacity, &used, channel->type,
                                  &responses[i].type) < 0 ||
                put_inline_string(output, output_capacity, &used,
                                  channel->addresses,
                                  &responses[i].addresses) < 0 ||
                put_inline_string(output, output_capacity, &used,
                                  channel->dnses, &responses[i].dnses) < 0 ||
                put_inline_string(output, output_capacity, &used,
                                  gateways,
                                  &responses[i].gateways) < 0)
                return -1;
        }
        responses[i].pcscf = NULL;
        responses[i].mtu = 0;
    }
    *output_length = count * sizeof(*responses);
    return 0;
}

/* Display-group signal & registration cache. */
static pthread_mutex_t g_signal_lock = PTHREAD_MUTEX_INITIALIZER;
static int8_t g_signal_asu;
static int g_have_signal_asu;
static int8_t g_signal_bars;
/* Context byte 0xe60: SIM card type from the 5/7 notification
 * (RxSEC_ResSimCardType, 0x48458).  RxSEC_ResPinStatus copies it into the
 * application type only when it is 1, 2 or 3; otherwise the type stays 0. */
static uint8_t g_sim_card_type;
/* Context byte 0x165: last nonzero/non-0xff registration technology byte. */
static uint8_t g_reg_voice_tech;
/* Cached data RAT and cell identity for v12 voice reg, voice tech, and cell info. */
static int g_data_rat;
static uint8_t g_hsdpa_status;
static int g_cell_valid;
static int g_cell_mcc = INT_MAX;
static int g_cell_mnc = INT_MAX;
static int g_cell_lac = INT_MAX;
static int g_cell_cid = INT_MAX;
static int g_cell_rat;

static uint8_t upgrade_umts_rat_locked(uint8_t tech) {
    if (tech != RECON_RIL_RADIO_TECH_UMTS)
        return tech;
    switch (g_hsdpa_status) {
    case 1: return RECON_RIL_RADIO_TECH_HSDPA;
    case 2: return RECON_RIL_RADIO_TECH_HSPAP;
    case 3: return RECON_RIL_RADIO_TECH_HSUPA;
    case 4: return RECON_RIL_RADIO_TECH_HSPA;
    default: return RECON_RIL_RADIO_TECH_UMTS;
    }
}

int ril_handler_voice_radio_tech(void) {
    pthread_mutex_lock(&g_signal_lock);
    int rat = g_data_rat;
    pthread_mutex_unlock(&g_signal_lock);
    return rat > 0 ? rat : RECON_RIL_RADIO_TECH_UMTS;
}

static int bars_to_asu(int bars) {
    switch (bars) {
    case 0: return 99;
    case 1: return 1;
    case 2: return 4;
    case 3: return 8;
    default: return bars > 0 ? 16 : 99;
    }
}

static int clean_gw_asu_locked(void) {
    if (g_have_signal_asu && g_signal_asu >= 0 && g_signal_asu <= 31)
        return (int)g_signal_asu;
    return bars_to_asu(g_signal_bars);
}

static void fill_signal_strength_v10(RECON_RIL_SignalStrength_v10 *out, int asu) {
    memset(out, 0, sizeof(*out));
    out->GW_SignalStrength.signalStrength = (asu >= 0 && asu <= 31) ? asu : 99;
    out->GW_SignalStrength.bitErrorRate = 99;
    out->CDMA_SignalStrength.dbm = INT_MAX;
    out->CDMA_SignalStrength.ecio = INT_MAX;
    out->EVDO_SignalStrength.dbm = INT_MAX;
    out->EVDO_SignalStrength.ecio = INT_MAX;
    out->EVDO_SignalStrength.signalNoiseRatio = INT_MAX;
    out->LTE_SignalStrength.signalStrength = 99;
    out->LTE_SignalStrength.rsrp = INT_MAX;
    out->LTE_SignalStrength.rsrq = INT_MAX;
    out->LTE_SignalStrength.rssnr = INT_MAX;
    out->LTE_SignalStrength.cqi = INT_MAX;
    out->LTE_SignalStrength.timingAdvance = INT_MAX;
    out->TD_SCDMA_SignalStrength.rscp = INT_MAX;
}

static uint64_t ril_boot_time_ns(void) {
    struct timespec ts;
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0)
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return 0;
}

static void cache_operator_plmn(const char *numeric) {
    if (!numeric) return;
    size_t len = strlen(numeric);
    if (len != 5 && len != 6) return;
    for (size_t i = 0; i < len; ++i)
        if (numeric[i] < '0' || numeric[i] > '9') return;
    int mcc = (numeric[0] - '0') * 100 + (numeric[1] - '0') * 10 + (numeric[2] - '0');
    int mnc = (numeric[3] - '0') * 10 + (numeric[4] - '0');
    if (len == 6) mnc = mnc * 10 + (numeric[5] - '0');
    pthread_mutex_lock(&g_signal_lock);
    g_cell_mcc = mcc;
    g_cell_mnc = mnc;
    pthread_mutex_unlock(&g_signal_lock);
}

/* ConvertToRilSuppSrcCode (0x48874): byte table indexed by code-1
 * for codes 1..0x67; unlisted codes map to 0xff (no notification). */
static int convert_supp_src_code(unsigned code) {
    switch (code) {
    case 0x01: case 0x09: case 0x31: case 0x32: case 0x33: case 0x36:
        return 0;
    case 0x02: return 3;
    case 0x03: return 4;
    case 0x04: return 2;
    case 0x05: return 6;
    case 0x06: return 5;
    case 0x07: return 8;
    case 0x08: return 7;
    case 0x0a: return 1;
    case 0x34: return 1;
    case 0x35: return 9;
    case 0x61: return 2;
    case 0x62: return 3;
    case 0x63: return 4;
    case 0x64: return 5;
    case 0x65: return 7;
    case 0x66: return 8;
    case 0x67: return 6;
    default: return 0xff;
    }
}

/* RxSS_SupSvcNotify (0x534f4), 12/06 NOTI.  payload[0] is the SS code:
 *   2, 4..10           -> MO notification {0, convert(code)}
 *   0x33, 0x35, 0x36,
 *   0x61..0x67         -> MT notification {1, convert(code)}; when
 *                         payload[1] == 0, payload[4] is the number length
 *                         (1..32), payload[5] its TON/NPI, payload[6..] it.
 *   0x32               -> hold/retrieve info: CALL_STATE_CHANGED
 *   1, 3, 0x31, 0x34   -> state/log only
 * The record is sent as UNSOL_SUPP_SVC_NOTIFICATION unless the code maps
 * to 0xff. */
static int decode_supp_svc_notification(const struct sipc4_packet *packet,
                                        int *response, void *output,
                                        size_t output_capacity,
                                        size_t *output_length) {
    if (!packet->payload || packet->payload_size < 1) return 0;
    const uint8_t *p = packet->payload;
    unsigned code = p[0];
    if (code == 0x32) {
        /* Stock only sends this while a call list flag (ctx+0x706) is set;
         * RILJ answers it by re-reading the call list either way. */
        *response = RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED;
        return 1;
    }
    int mt;
    if (code == 2 || (code >= 4 && code <= 10))
        mt = 0;
    else if (code == 0x33 || code == 0x35 || code == 0x36 ||
             (code >= 0x61 && code <= 0x67))
        mt = 1;
    else
        return 0;
    int converted = convert_supp_src_code(code);
    if (converted == 0xff) return 0;
    RECON_RIL_SuppSvcNotification record;
    const size_t number_capacity = 0x21;
    if (!output || output_capacity < sizeof(record) + number_capacity)
        return 0;
    char *number = (char *)output + sizeof(record);
    memset(number, 0, number_capacity);
    memset(&record, 0, sizeof(record));
    record.notificationType = mt;
    record.code = converted;
    record.number = number;
    if (mt && packet->payload_size >= 2 && p[1] == 0 &&
        packet->payload_size >= 6) {
        size_t length = p[4];
        record.type = p[5];
        if (length - 1u < 0x20u && packet->payload_size >= 6u + length)
            memcpy(number, p + 6, length);
    }
    memcpy(output, &record, sizeof(record));
    *response = RECON_RIL_UNSOL_SUPP_SVC_NOTIFICATION;
    *output_length = sizeof(record);
    return 1;
}

int ril_handler_decode_unsolicited(const struct sipc4_packet *packet,
                                   int *response, void *output,
                                   size_t output_capacity,
                                   size_t *output_length) {
    if (!packet || !response || !output_length || packet->type != IPC_SET)
        return 0;
    *output_length = 0;
    if (packet->group == 2 &&
        (packet->index == 2 || packet->index == 5 || packet->index == 9)) {
        *response = packet->index == 5
                        ? RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED
                        : RECON_RIL_UNSOL_CALL_RING;
        return 1;
    }
    if (packet->group == 8 && packet->index == 5) {
        if (packet->payload && packet->payload_size >= 11 &&
            (uint8_t)(packet->payload[10] - 1u) < 0xfeu &&
            (uint8_t)(packet->payload[1] - 1u) < 2u) {
            pthread_mutex_lock(&g_signal_lock);
            g_reg_voice_tech = packet->payload[10];
            pthread_mutex_unlock(&g_signal_lock);
        }
        *response = RECON_RIL_UNSOL_RESPONSE_VOICE_NETWORK_STATE_CHANGED;
        return 1;
    }
    if (packet->group == 10 && packet->index == 5) {
        int length = ril_nitz_decode(packet->payload, packet->payload_size,
                                     (char *)output, output_capacity);
        if (length <= 0) return 0;
        *response = RECON_RIL_UNSOL_NITZ_TIME_RECEIVED;
        *output_length = (size_t)length;
        return 1;
    }
    if (packet->group == 5 && packet->index == 7) {
        if (packet->payload && packet->payload_size >= 1) {
            pthread_mutex_lock(&g_signal_lock);
            g_sim_card_type = packet->payload[0];
            pthread_mutex_unlock(&g_signal_lock);
        }
        return 0; /* cache only; no RIL notification */
    }
    /* ipc_recv_display, 0x3c6c4: 7/1 RxDis_ResIconInformation (0x523c4),
     * 7/6 RxDis_ResRssiInformation (0x5257c), both -> UNSOL_SIGNAL_STRENGTH
     * formatted as RIL_SignalStrength_v10 (56 bytes). */
    if (packet->group == 7 && packet->index == 1) {
        if (!packet->payload || packet->payload_size != 4 || !output ||
            output_capacity < sizeof(RECON_RIL_SignalStrength_v10))
            return 0;
        if (packet->payload[0] == 0) return 0;
        int8_t bars = (int8_t)packet->payload[1];
        pthread_mutex_lock(&g_signal_lock);
        g_signal_bars = bars;
        int asu = clean_gw_asu_locked();
        pthread_mutex_unlock(&g_signal_lock);
        RECON_RIL_SignalStrength_v10 sig;
        fill_signal_strength_v10(&sig, asu);
        memcpy(output, &sig, sizeof(sig));
        *response = RECON_RIL_UNSOL_SIGNAL_STRENGTH;
        *output_length = sizeof(sig);
        return 1;
    }
    if (packet->group == 7 && packet->index == 6) {
        if (!packet->payload || packet->payload_size != 1 || !output ||
            output_capacity < sizeof(RECON_RIL_SignalStrength_v10))
            return 0;
        unsigned dbm = packet->payload[0];
        int8_t asu = dbm >= 0x71 ? 0 : dbm < 0x34 ? 0x1f
                                     : (int8_t)((0x71 - dbm) >> 1);
        pthread_mutex_lock(&g_signal_lock);
        g_signal_asu = asu;
        g_have_signal_asu = 1;
        pthread_mutex_unlock(&g_signal_lock);
        RECON_RIL_SignalStrength_v10 sig;
        fill_signal_strength_v10(&sig, asu);
        memcpy(output, &sig, sizeof(sig));
        *response = RECON_RIL_UNSOL_SIGNAL_STRENGTH;
        *output_length = sizeof(sig);
        return 1;
    }
    if (packet->group == 13 && packet->index == 15) {
        /* IPC_GPRS_HSDPA_STATUS: 0=UMTS, 1=HSDPA, 2=HSPA+, 3=HSUPA, 4=HSPA */
        if (packet->payload && packet->payload_size >= 1) {
            pthread_mutex_lock(&g_signal_lock);
            g_hsdpa_status = packet->payload[0];
            if (g_data_rat == RECON_RIL_RADIO_TECH_UMTS ||
                g_data_rat == RECON_RIL_RADIO_TECH_HSDPA ||
                g_data_rat == RECON_RIL_RADIO_TECH_HSUPA ||
                g_data_rat == RECON_RIL_RADIO_TECH_HSPA ||
                g_data_rat == RECON_RIL_RADIO_TECH_HSPAP) {
                g_data_rat = upgrade_umts_rat_locked(RECON_RIL_RADIO_TECH_UMTS);
                g_cell_rat = g_data_rat;
            }
            pthread_mutex_unlock(&g_signal_lock);
        }
        *response = RECON_RIL_UNSOL_RESPONSE_VOICE_NETWORK_STATE_CHANGED;
        *output_length = 0;
        return 1;
    }
    if (packet->group == 13 && packet->index == 16) {
        *response = RECON_RIL_UNSOL_RESPONSE_DATA_CALL_LIST_CHANGED;
        return build_data_call_responses(output, output_capacity, 0, 3,
                                         output_length) == 0 ? 1 : -1;
    }
    /* ipc_recv_snd -> RxSND_NotiRingbackToneCtrl (0x54768): 9/0a NOTI
     * reports payload[0] as an int through UNSOL_RINGBACK_TONE. */
    if (packet->group == 9 && packet->index == 10) {
        if (!packet->payload || packet->payload_size < 1 || !output ||
            output_capacity < sizeof(int32_t))
            return 0;
        int32_t start = packet->payload[0];
        memcpy(output, &start, sizeof(start));
        *response = RECON_RIL_UNSOL_RINGBACK_TONE;
        *output_length = sizeof(start);
        return 1;
    }
    if (packet->group == 12 && packet->index == 6)
        return decode_supp_svc_notification(packet, response, output,
                                            output_capacity, output_length);
    /* RxSAT_NotiCallControlResult (0x5a5f4): the whole 14/0a payload is
     * hex-encoded ("%02x") and sent as Samsung UNSOL 11003. */
    if (packet->group == 14 && packet->index == 10) {
        if (!packet->payload || !output ||
            output_capacity < packet->payload_size * 2u + 1u)
            return 0;
        static const char digits[] = "0123456789abcdef";
        char *text = (char *)output;
        for (size_t i = 0; i < packet->payload_size; ++i) {
            text[i * 2u] = digits[packet->payload[i] >> 4];
            text[i * 2u + 1u] = digits[packet->payload[i] & 0x0f];
        }
        text[packet->payload_size * 2u] = '\0';
        *response = RECON_RIL_UNSOL_STK_CALL_CONTROL_RESULT;
        *output_length = packet->payload_size * 2u;
        return 1;
    }
    if (packet->group == 4 && packet->index == 2 && packet->payload &&
        packet->payload_size >= 6 && packet->payload[0] == 2) {
        size_t bytes = packet->payload[5];
        if (packet->payload_size < 6u + bytes ||
            output_capacity < bytes * 2u + 1u)
            return -1;
        static const char digits[] = "0123456789ABCDEF";
        char *text = (char *)output;
        for (size_t i = 0; i < bytes; ++i) {
            text[i * 2u] = digits[packet->payload[6u + i] >> 4];
            text[i * 2u + 1u] = digits[packet->payload[6u + i] & 0x0f];
        }
        text[bytes * 2u] = '\0';
        if (packet->payload[1] == 1)
            *response = RECON_RIL_UNSOL_RESPONSE_NEW_SMS;
        else if (packet->payload[1] == 2)
            *response = RECON_RIL_UNSOL_RESPONSE_NEW_SMS_STATUS_REPORT;
        else
            return 0;
        *output_length = bytes * 2u;
        return 1;
    }
    return 0;
}

struct samsung_sms_write_args {
    int status;
    const char *pdu;
    const char *smsc;
    int index;
};

static int prepare_write_sms_to_sim(const void *data, size_t length,
                                    struct ril_command *out) {
    /* The table's copier at 0x230c0 duplicates the blob's 16-byte ARM32
     * extension of RIL_SMS_WriteArgs: status, PDU, SMSC/class2 marker, index.
     * Native pointers make this structure wider in host tests, as intended.
     */
    if (!data || length < sizeof(struct samsung_sms_write_args)) return -1;
    const struct samsung_sms_write_args *args =
        (const struct samsung_sms_write_args *)data;
    if (!args->pdu) return -1;

    uint8_t encoded[255];
    size_t encoded_length = 0;
    if (args->smsc && strcmp(args->smsc, "class2") == 0) {
        if (decode_hex_string(args->pdu, 513, encoded, sizeof(encoded),
                              &encoded_length) < 0)
            return -1;
    } else {
        if (args->smsc) {
            if (decode_hex_string(args->smsc, 513, encoded, sizeof(encoded),
                                  &encoded_length) < 0)
                return -1;
        } else {
            encoded[0] = 0; /* absent SMSC is one zero length octet */
            encoded_length = 1;
        }
        size_t pdu_length;
        if (decode_hex_string(args->pdu, 513, encoded + encoded_length,
                              sizeof(encoded) - encoded_length,
                              &pdu_length) < 0)
            return -1;
        encoded_length += pdu_length;
    }

    uint16_t slot = args->index == 255
                        ? UINT16_MAX : (uint16_t)(args->index - 1);
    out->group = 4; out->index = 4; out->type = IPC_EXEC;
    out->payload[0] = 2; /* SIM storage */
    out->payload[1] = (uint8_t)slot;
    out->payload[2] = (uint8_t)(slot >> 8);
    out->payload[3] = (uint8_t)(args->status + 1);
    out->payload[4] = (uint8_t)encoded_length;
    memcpy(out->payload + 5, encoded, encoded_length);
    out->payload_length = encoded_length + 5;
    out->timeout_ms = 25000; out->follow_timeout_ms = 50000;
    out->response_kind = RIL_RESPONSE_VOID;
    out->expected_group = 4; out->expected_index = 4;
    out->expected_type = IPC_GET;
    out->follow_group = 4; out->follow_index = 4;
    out->follow_type = IPC_SET;
    return 0;
}

int ril_handler_prepare(int request, const void *data, size_t length,
                        struct ril_command *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    out->timeout_ms = 5000;
    out->state_after_success = -1;

    switch (request) {
    case 9: /* requestGetCurrentCalls, 0x257c4; TxCall_GetCallList */
        if (!no_data(length)) return -1;
        out->group = 2; out->index = 6; out->type = IPC_GET;
        out->timeout_ms = 5000; out->response_kind = RIL_RESPONSE_CURRENT_CALLS;
        expect_sent_command(out);
        return 0;
    case 10: /* requestDial, 0x25890 */
        return prepare_dial(data, length, out, 0);
    case 10016: /* requestDialEmergencyCall, 0x25c20 */
        return prepare_dial(data, length, out, 1);
    case 12: { /* requestHangup, normal connection: manage-call op 3 */
        if (!data || length < sizeof(int)) return -1;
        int modem_id = call_map_get(*(const int *)data);
        if (modem_id < 0) return -1;
        if (prepare_manage_call(out, 3) < 0) return -1;
        out->payload[1] = (uint8_t)modem_id;
        out->follow_group = 2; out->follow_index = 5;
        out->follow_type = IPC_SET; out->follow_timeout_ms = 61000;
        out->local_unsolicited = RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED;
        return 0;
    }
    case 13: /* requestHangupWaitingOrBackground, manage-call branch */
    case 14: /* requestHangupForegroundResumeBackground, manage-call branch */
        if (!no_data(length)) return -1;
        if (prepare_manage_call(out, request == 13 ? 1 : 2) < 0) return -1;
        out->follow_group = 2; out->follow_index = 5;
        out->follow_type = IPC_SET; out->follow_timeout_ms = 61000;
        out->local_unsolicited = RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED;
        return 0;
    case 52: { /* requestSeparateConnection, manage-call op 5 */
        if (!data || length < sizeof(int)) return -1;
        int modem_id = call_map_get(*(const int *)data);
        if (modem_id < 0) return -1;
        if (prepare_manage_call(out, 5) < 0) return -1;
        out->payload[1] = (uint8_t)modem_id;
        return 0;
    }
    case 18: { /* requestLastCallFailCause: RIL v12 expects a single int cause
                * (4 bytes); returning 8 bytes matches sizeof(RIL_LastCallFailCauseInfo)
                * on ARM32 and causes libril to dereference the 2nd int as char*. */
        if (!no_data(length)) return -1;
        int cause = atomic_load(&g_last_call_fail);
        memcpy(out->local_response, &cause, sizeof(cause));
        out->local_response_length = sizeof(cause);
        out->response_kind = RIL_RESPONSE_VOID;
        out->local_complete = 1;
        return 0;
    }
    case 20: /* requestRegistrationState; TxNET_GetNetworkRegistration */
    case 21: /* requestGprsRegistrationState */
        if (!no_data(length)) return -1;
        out->group = 8; out->index = 5; out->type = IPC_GET;
        out->payload[0] = 0xff;
        out->payload[1] = request == 20 ? 2 : 3;
        out->payload_length = 2; out->timeout_ms = 35000;
        out->response_kind = request == 20 ? RIL_RESPONSE_VOICE_REGISTRATION
                                           : RIL_RESPONSE_DATA_REGISTRATION;
        expect_sent_command(out);
        return 0;
    case 22: /* requestOperator; TxNET_GetCurrentPLMN */
        if (!no_data(length)) return -1;
        out->group = 8; out->index = 3; out->type = IPC_GET;
        out->timeout_ms = 35000; out->response_kind = RIL_RESPONSE_OPERATOR;
        expect_sent_command(out);
        return 0;
    case 26: /* requestSendSmsExpectMore: send via standard SMS submit path */
        return prepare_send_sms(data, length, out);
    case 37: { /* requestSMSAcknowledge 0x2b308, TxSMS_ExecDeliverReport 0x4a9f4 */
        if (!data || length < 2 * sizeof(int)) return -1;
        const int *values = (const int *)data;
        unsigned id = __atomic_exchange_n(&g_sms_report_id, 0x100u,
                                          __ATOMIC_SEQ_CST);
        out->response_kind = RIL_RESPONSE_VOID;
        if (id > 0xff) { /* nothing to report: immediate success */
            out->local_complete = 1;
            return 0;
        }
        uint16_t status = 0; /* RP-ACK */
        if (values[0] != 1) {
            switch (values[1] & 0xffff) {
            case 0xd3: status = 0x8080; break; /* memory capacity exceeded */
            case 0xd4: status = 0x8081; break; /* SIM SMS storage full */
            case 0xd5: status = 0x8016; break;
            default: status = 0x806f; break;   /* unspecified */
            }
        }
        out->group = 4; out->index = 6; out->type = IPC_EXEC;
        out->payload[0] = 2;
        out->payload[1] = (uint8_t)status;
        out->payload[2] = (uint8_t)(status >> 8);
        out->payload[3] = (uint8_t)id;
        out->payload[4] = 0;
        out->payload_length = 5;
        out->timeout_ms = 50000; out->follow_timeout_ms = 70000;
        out->expected_group = 4; out->expected_index = 6;
        out->expected_type = IPC_GET;
        out->follow_group = 4; out->follow_index = 6;
        out->follow_type = IPC_SET;
        out->failure_as_generic = 1;
        return 0;
    }
    case 43: { /* requestSetFacilityLock 0x28e10 */
        if (!data || length < 3 * sizeof(char *)) return -1;
        const char *const *strings = (const char *const *)data;
        const char *facility = strings[0];
        if (!facility) return -1;
        size_t n = strlen(facility);
        int unlock_string = strings[1] &&
            memcmp(strings[1], "0", strnlen(strings[1], 2)) == 0;
        out->response_kind = RIL_RESPONSE_VOID;
        if (memcmp(facility, "FD", n < 3 ? n : 3) == 0) {
            /* requestSetFDNLock 0x28c40: verify PIN2 (5/1 SET type 9), then
             * 5/2 SET {4, lock}. */
            size_t pin2_length;
            if (pin_string(strings[2], 8, &pin2_length) < 0) return -1;
            struct ril_command_stage *verify =
                add_stage(out, 1, 5, 1, IPC_SET, 5, 1, IPC_GET, 5000);
            struct ril_command_stage *lock =
                add_stage(out, 1, 5, 2, IPC_SET, 5, 2, IPC_GET, 5000);
            if (!verify || !lock) return -1;
            verify->payload[0] = 9;
            verify->payload[1] = (uint8_t)pin2_length;
            memcpy(verify->payload + 3, strings[2], pin2_length);
            verify->payload_length = 19;
            lock->payload[0] = 4;
            lock->payload[1] = unlock_string ? 0 : 1;
            lock->payload_length = 42;
            out->group = 5; out->index = 1; out->type = IPC_SET;
            out->expected_group = 5; out->expected_index = 1;
            out->expected_type = IPC_GET;
            memcpy(out->payload, verify->payload, verify->payload_length);
            out->payload_length = verify->payload_length;
            out->timeout_ms = 5000;
            return 0;
        }
        uint8_t flavor = cb_flavor_to_ipc(facility);
        if (flavor != 0) {
            /* TxSS_SetCallBarring 0x53ec0: 12/3 SET {flavor, mode, class,
             * password[4]}; mode 3 = activate ("1"), 4 = deactivate ("0"). */
            const char *service = length >= 4 * sizeof(char *) ? strings[3] : NULL;
            out->group = 12; out->index = 3; out->type = IPC_SET;
            memset(out->payload, 0, 7);
            out->payload[0] = flavor;
            if (strings[1]) {
                int value = atoi(strings[1]);
                out->payload[1] = value == 0 ? 4 : value == 1 ? 3 : 0;
            }
            out->payload[2] = service ? ril_class_to_ipc(atoi(service)) : 0;
            copy_password4(out->payload + 3, strings[2]);
            out->payload_length = 7;
            out->timeout_ms = 40000;
            out->expected_group = 12; out->expected_index = 3;
            out->expected_type = IPC_GET;
            return 0;
        }
        if (memcmp(facility, "SC", n < 3 ? n : 3) != 0) {
            /* Any other facility completes with success and no IPC. */
            out->local_complete = 1;
            return 0;
        }
        /* TxSEC_SetPhoneLock 0x459b4: 5/2 SET {3, lock, len, PIN[39]}.  The
         * blob also caches an encrypted PIN in a system property when
         * enabling the lock; that side effect is not reproduced. */
        size_t pin_length = strings[2] ? strlen(strings[2]) : 0;
        if (pin_length > 39) return -1;
        out->group = 5; out->index = 2; out->type = IPC_SET;
        memset(out->payload, 0, 42);
        out->payload[0] = 3;
        out->payload[1] = unlock_string ? 0 : 1;
        out->payload[2] = (uint8_t)pin_length;
        if (pin_length) memcpy(out->payload + 3, strings[2], pin_length);
        out->payload_length = 42;
        out->timeout_ms = 5000;
        out->expected_group = 5; out->expected_index = 2;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 33: { /* requestGetCallForwardingStatus 0x2dbac */
        if (!data || length < 6 * sizeof(int)) return -1;
        const int *info = (const int *)data; /* RIL_CallForwardInfo */
        uint8_t reason = cf_reason_to_ipc(info[1]);
        if (reason == 7) return -1;
        out->group = 12; out->index = 5; out->type = IPC_GET;
        out->payload[0] = reason;
        out->payload[1] = ril_class_to_ipc(info[2]);
        out->payload_length = 2;
        out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_CALL_FORWARD;
        expect_sent_command(out);
        return 0;
    }
    case 34: { /* requestSetCallForwardingStatus 0x2dcd4 */
        struct cf_info { int status, reason, service_class, toa;
                         const char *number; int time_seconds; };
        if (!data || length < sizeof(struct cf_info)) return -1;
        const struct cf_info *info = (const struct cf_info *)data;
        uint8_t reason = cf_reason_to_ipc(info->reason);
        unsigned mode = (unsigned)info->status;
        if ((mode > 1 && mode != 3 && mode != 4) || reason == 7) return -1;
        /* TxSS_SetCallForwarding 0x53bc0: 12/5 SET {mode, reason, class,
         * time, len<=0x51, toa, number, NUL}; 88 payload bytes. */
        out->group = 12; out->index = 5; out->type = IPC_SET;
        memset(out->payload, 0, 88);
        out->payload[0] = cf_mode_to_ipc(info->status);
        out->payload[1] = reason;
        out->payload[2] = ril_class_to_ipc(info->service_class);
        out->payload[3] = (uint8_t)info->time_seconds;
        if (info->number) {
            size_t number_length = strlen(info->number) & 0xff;
            if (number_length > 0x51) number_length = 0x51;
            out->payload[4] = (uint8_t)number_length;
            out->payload[5] = info->number[0] == '+' ? 0x91 : 0x81;
            memcpy(out->payload + 6, info->number, number_length);
        }
        out->payload_length = 88;
        out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 12; out->expected_index = 5;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 44: { /* requestChangeBarringPwd 0x2de34; TxSS_ChangeCBPwd 0x53e30 */
        if (!data || length < 3 * sizeof(char *)) return -1;
        const char *const *strings = (const char *const *)data;
        /* 12/4 SET {old[4], new[4], new-again[4]}.  The blob reads a fourth
         * string for the confirmation; libril passes three, so the new
         * password is repeated. */
        out->group = 12; out->index = 4; out->type = IPC_SET;
        memset(out->payload, 0, 12);
        copy_password4(out->payload, strings[1]);
        copy_password4(out->payload + 4, strings[2]);
        copy_password4(out->payload + 8,
                       length >= 4 * sizeof(char *) && strings[3] ? strings[3]
                                                                  : strings[2]);
        out->payload_length = 12;
        out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 12; out->expected_index = 4;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 59: { /* requestOEMHookRaw 0x31a30 -> requestOemSound 0x32500 */
        /* {function, sub-command, u16 BE total length, data}; the length must
         * equal the request length and exceed 3. */
        const uint8_t *raw = (const uint8_t *)data;
        if (!raw || length < 4 ||
            ((size_t)raw[2] << 8 | raw[3]) != length) return -1;
        const uint8_t *arg = length > 4 ? raw + 4 : NULL;
        size_t arg_length = length - 4;
        if (raw[0] != 8) return -2; /* only OEM_FUNC_SOUND is reconstructed */
        out->response_kind = RIL_RESPONSE_VOID;
        out->failure_as_generic = 1;
        out->timeout_ms = 5000;
        switch (raw[1]) {
        case 3:  /* requestOemSetVolumeCtrl: TxSND_SetVolumeCtrl 9/1 SET */
        case 5:  /* requestOemSetAudioPath: TxSND_SetAudioPathCtrl 9/3 SET */
        case 13: /* requestOemSetTwoMicCtrl: TxSND_SetTwoMicCtrl 9/0b SET */
            if (arg_length < 2) return -1;
            out->group = 9;
            out->index = raw[1] == 3 ? 1 : raw[1] == 5 ? 3 : 11;
            out->type = IPC_SET;
            out->payload[0] = arg[0];
            out->payload[1] = arg[1];
            out->payload_length = 2;
            out->expected_group = 9; out->expected_index = out->index;
            out->expected_type = IPC_GET;
            return 0;
        case 10: /* requestOemSetClockCtrl: TxSND_ExecClockCtrl 9/9 EXEC */
            if (arg_length < 1) return -1;
            out->group = 9; out->index = 9; out->type = IPC_EXEC;
            out->payload[0] = arg[0];
            out->payload_length = 1;
            out->expected_group = 9; out->expected_index = 9;
            out->expected_type = IPC_GET;
            return 0;
        case 11: /* requestSetMute: TxSND_SetMICMuteCtrl 9/2 SET */
            if (arg_length < 1) return -1;
            out->group = 9; out->index = 2; out->type = IPC_SET;
            out->payload[0] = arg[0];
            out->payload_length = 1;
            expect_sent_command(out);
            return 0;
        case 12: /* requestGetMute */
            out->group = 9; out->index = 2; out->type = IPC_GET;
            out->response_kind = RIL_RESPONSE_INT_BYTE;
            expect_sent_command(out);
            return 0;
        default: /* video call, loopback, recording, DHA: not reconstructed */
            return -2;
        }
    }
    case 25: /* requestSendSMS, 0x2a810; TxSMS_ExecSendMsg, 0x4a68c */
        return prepare_send_sms(data, length, out);
    case 27: /* requestSetupDataCall -> requestSetupDefaultPDP, 0x337ac */
        return prepare_setup_data_call(data, length, out);
    case 10014: { /* requestGetLockInfo; TxSEC_GetLockInfo, 0x46350 */
        if (!data || length < 2u * sizeof(int)) return -1;
        const int *values = (const int *)data;
        out->group = 5; out->index = 8; out->type = IPC_GET;
        out->payload[0] = (uint8_t)values[0];
        out->payload[1] = (uint8_t)values[1];
        out->payload_length = 2; out->timeout_ms = 30000;
        out->response_kind = RIL_RESPONSE_LOCK_INFO;
        expect_sent_command(out);
        return 0;
    }
    case 1: /* requestGetSIMStatus -> TxSEC_GetPinStatus, 0x45850 */
        if (!no_data(length)) return -1;
        out->group = 5; out->index = 1; out->type = IPC_GET;
        out->response_kind = RIL_RESPONSE_CARD_STATUS_V6;
        expect_sent_command(out);
        return 0;
    case 2: /* requestEnterSimPin, 0x27a7c */
    case 4: { /* requestEnterSimPin2, 0x27df4 */
        if (!data || length < sizeof(char *)) return -3;
        const char *const *strings = (const char *const *)data;
        if (!strings[0]) return -3;
        return prepare_pin_status(out, request == 2 ? 3 : 9,
                                  strings[0], NULL, 0);
    }
    case 3: /* requestEnterSimPuk, 0x27c2c */
    case 5: { /* requestEnterSimPuk2, 0x27f1c */
        if (!data || length < 2 * sizeof(char *)) return -1;
        const char *const *strings = (const char *const *)data;
        return prepare_pin_status(out, request == 3 ? 3 : 9,
                                  strings[0], strings[1], 1);
    }
    case 6: /* requestChangeSimPin, 0x2805c */
    case 7: { /* requestChangeSimPin2, 0x281e8 */
        if (!data || length < 2 * sizeof(char *)) return -1;
        const char *const *strings = (const char *const *)data;
        return prepare_change_pin(out, request == 6 ? 3 : 9,
                                  strings[0], strings[1]);
    }
    case 71: /* requestHandleCallSetUpRequestedFromSim, 0x685d8 */
        if (!data || length < sizeof(int)) return -1;
        out->response_kind = RIL_RESPONSE_VOID;
        out->local_complete = 1;
        return 0;
    case 67: /* requestGetProfile; TxSAT_GetProfileDownload, 0x58b5c */
        if (!no_data(length)) return -1;
        out->group = 14; out->index = 1; out->type = IPC_GET;
        out->timeout_ms = 5000; out->response_kind = RIL_RESPONSE_STK_PROFILE;
        expect_sent_command(out);
        return 0;
    case 68: { /* requestSetProfile; TxSAT_SetProfileDownload, 0x58ca4 */
        if (!data || length == 0) return -1;
        const char *profile = (const char *)data;
        size_t profile_length = strnlen(profile, length);
        if (profile_length == length || profile_length > 20) return -1;
        out->group = 14; out->index = 1; out->type = IPC_SET;
        memset(out->payload, 0, 21);
        out->payload[0] = 1;
        memcpy(out->payload + 1, profile, profile_length);
        out->payload_length = 21; out->timeout_ms = 5000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 14; out->expected_index = 1;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 69: { /* requestExecEnvelopeCommand; TxSAT_ExecEnvelopeCommand */
        if (!data || length == 0) return -1;
        out->group = 14; out->index = 2; out->type = IPC_EXEC;
        memset(out->payload, 0, 257);
        size_t bytes;
        if (decode_hex_string((const char *)data, length, out->payload + 1,
                              255, &bytes) < 0) return -1;
        out->payload[0] = (uint8_t)bytes;
        out->payload_length = 257;
        out->timeout_ms = 5000; out->follow_timeout_ms = 10000;
        out->response_kind = RIL_RESPONSE_STK_ENVELOPE_HEX;
        out->expected_group = 14; out->expected_index = 2;
        out->expected_type = IPC_GET;
        out->follow_group = 14; out->follow_index = 2;
        out->follow_type = IPC_SET;
        return 0;
    }
    case 70: { /* requestSendTerminalResponse; TxSAT_GetProactiveCommand */
        if (!data || length == 0) return -1;
        out->group = 14; out->index = 3; out->type = IPC_GET;
        memset(out->payload, 0, 513);
        size_t bytes;
        if (decode_hex_string((const char *)data, length, out->payload + 1,
                              255, &bytes) < 0 || bytes < 2 ||
            (out->payload[1] & 0x7fu) != 1 || out->payload[2] != 3)
            return -1;
        out->payload[0] = (uint8_t)bytes;
        out->payload_length = 513; out->timeout_ms = 100000;
        out->response_kind = RIL_RESPONSE_VOID;
        expect_sent_command(out);
        return 0;
    }
    case 10013: /* request3GCAPA_Read; TxPB_Get3GPhoneBookCAPAEntriesInfo */
        if (!no_data(length)) return -1;
        out->group = 6; out->index = 5; out->type = IPC_GET;
        out->payload[0] = 1; out->payload_length = 1;
        out->timeout_ms = 100000;
        out->response_kind = RIL_RESPONSE_PHONEBOOK_CAPA;
        expect_sent_command(out);
        return 0;
    case 11: /* requestGetIMSI -> TxMISC_GetMobileEquipIMSI, 0x54ab0 */
        /* The blob never inspects the request data; RIL v6+ frameworks pass
         * an AID string array here. */
        (void)length;
        out->group = 10; out->index = 2; out->type = IPC_GET;
        out->response_kind = RIL_RESPONSE_IMSI;
        expect_sent_command(out);
        return 0;
    case 38: /* requestGetIMEI -> TxMISC_GetMobileEquipSerialNumber(..., 1) */
        if (!no_data(length)) return -1;
        out->group = 10; out->index = 3; out->type = IPC_GET;
        out->payload[0] = 1; out->payload_length = 1;
        out->response_kind = RIL_RESPONSE_IDENTITY;
        expect_sent_command(out);
        return 0;
    case 39: { /* requestGetIMEISV, 0x2e770: return the Rx-cached SVN (NUL-terminated) */
        if (!no_data(length)) return -1;
        unsigned svn = atomic_load(&g_imeisv);
        out->local_complete = 1;
        if (svn == 0) {
            out->local_error = RECON_RIL_E_REQUEST_NOT_SUPPORTED;
        } else {
            out->local_response[0] = (uint8_t)svn;
            out->local_response[1] = (uint8_t)(svn >> 8);
            out->local_response[2] = '\0';
            out->local_response_length = 3;
        }
        out->response_kind = RIL_RESPONSE_VOID;
        return 0;
    }
    case 10021: /* requestGetSerialNumber, 0x2e818 */
        if (!no_data(length)) return -1;
        return prepare_local_oem_identity(out, 0x11, "ril.serialnumber");
    case 10022: /* requestGetManufactureDate, 0x2e900 */
        if (!no_data(length)) return -1;
        return prepare_local_oem_identity(out, 0x12, "ril.manufacturedate");
    case 10023: /* requestGetBarcode, 0x2e9e8 */
        if (!no_data(length)) return -1;
        return prepare_local_oem_identity(out, 0x13, "ril.barcode");
    case 40: /* requestAnswer -> TxCall_ExecAnswer, 0x4cfe0 */
        if (!no_data(length)) return -1;
        out->group = 2; out->index = 4; out->type = IPC_EXEC;
        out->timeout_ms = 5000; out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 2; out->expected_index = 4; out->expected_type = IPC_GET;
        return 0;
    case 17: /* requestUDUB, 0x26210: TxSS_SetManageCall({1,0}) */
        if (!no_data(length)) return -1;
        return prepare_manage_call(out, 1);
    case 15: /* requestSwitchWaitingOrHoldingAndActive, 0x264d4 */
        if (!no_data(length)) return -1;
        return prepare_manage_call(out, 4);
    case 16: /* requestConference, 0x26754 */
        if (!no_data(length)) return -1;
        return prepare_manage_call(out, 6);
    case 72: /* requestExplicitCallTransfer, 0x26870 */
        if (!no_data(length)) return -1;
        return prepare_manage_call(out, 7);
    case 24: { /* requestDTMF, 0x2698c; TxCall_ExecSendBustDTMF, 0x4d040 */
        if (!data || length < 1) return -1;
        out->group = 2; out->index = 7; out->type = IPC_EXEC;
        memset(out->payload, 0, 84);
        out->payload[0] = 1;
        out->payload[1] = 1;
        out->payload[2] = *(const uint8_t *)data;
        out->payload_length = 84;
        out->timeout_ms = 5000; out->follow_timeout_ms = 5000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 2; out->expected_index = 7;
        out->expected_type = IPC_GET;
        out->follow_group = 2; out->follow_index = 7;
        out->follow_type = IPC_SET;
        return 0;
    }
    case 49: /* requestDTMFStart -> TxCall_SetContDTMF(..., 1, tone) */
        if (!data || length < 1) return -1;
        out->group = 2; out->index = 8; out->type = IPC_SET;
        out->payload[0] = 1; out->payload[1] = *(const uint8_t *)data;
        out->payload_length = 2; out->timeout_ms = 5000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 2; out->expected_index = 8;
        out->expected_type = IPC_GET; out->dtmf_operation = 1;
        return 0;
    case 50: /* requestDTMFStop -> TxCall_SetContDTMF(..., 2, 0) */
        if (!no_data(length)) return -1;
        out->group = 2; out->index = 8; out->type = IPC_SET;
        out->payload[0] = 2; out->payload[1] = 0;
        out->payload_length = 2; out->timeout_ms = 5000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 2; out->expected_index = 8;
        out->expected_type = IPC_GET; out->dtmf_operation = 2;
        return 0;
    case 10019: /* requestGetLineId; TxCall_GetLineId, 0x4d2c0 */
        if (!no_data(length)) return -1;
        out->group = 2; out->index = 10; out->type = IPC_GET;
        out->timeout_ms = 5000; out->response_kind = RIL_RESPONSE_INT_BYTE;
        expect_sent_command(out);
        return 0;
    case 10020: /* requestSetLineId; TxCall_SetLineId, 0x4d31c */
        if (!data || length < sizeof(int)) return -1;
        out->group = 2; out->index = 10; out->type = IPC_SET;
        out->payload[0] = (uint8_t)*(const int *)data;
        out->payload_length = 1; out->timeout_ms = 5000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 2; out->expected_index = 10;
        out->expected_type = IPC_GET;
        return 0;
    case 30: /* requestCancelUSSDSession; TxSS_CancelUSSDSession, 0x53da8 */
        if (!no_data(length)) return -1;
        out->group = 12; out->index = 8; out->type = IPC_EXEC;
        memset(out->payload, 0, 185);
        out->payload[0] = 3;
        out->payload_length = 185; out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 12; out->expected_index = 8;
        out->expected_type = IPC_GET;
        return 0;
    case 29: { /* requestSendUSSD, 0x2d694; TxSS_SendUSSDString, 0x53ca4 */
        if (!data || length == 0) return -1;
        const char *text = (const char *)data;
        size_t characters = strnlen(text, length);
        if (characters == length || characters == 0) return -1;
        uint8_t packed[182];
        size_t packed_length;
        if (pack_ussd_gsm7(text, characters, packed, sizeof(packed),
                           &packed_length) < 0)
            return -1;
        out->group = 12; out->index = 8; out->type = IPC_EXEC;
        memset(out->payload, 0, 185);
        out->payload[0] = 1;
        out->payload[1] = 15;
        out->payload[2] = (uint8_t)packed_length;
        memcpy(out->payload + 3, packed, packed_length);
        out->payload_length = 185; out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 12; out->expected_index = 8;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 41: { /* requestDeactivateDefaultPDP, 0x33f4c */
        if (!data || length < sizeof(char *)) return -1;
        const char *const *strings = (const char *const *)data;
        uint32_t cid;
        if (parse_cid(strings[0], &cid) < 0) return -1;
        out->group = 13; out->index = 4; out->type = IPC_SET;
        memset(out->payload, 0, 104);
        out->payload[0] = 0; /* deactivate */
        out->payload[1] = (uint8_t)cid;
        out->payload[2] = (uint8_t)(cid >> 8);
        out->payload[3] = (uint8_t)(cid >> 16);
        out->payload[4] = (uint8_t)(cid >> 24);
        out->payload_length = 104;
        out->timeout_ms = 160000; out->follow_timeout_ms = 160000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 13; out->expected_index = 4;
        out->expected_type = IPC_GET;
        out->follow_group = 13; out->follow_index = 16;
        out->follow_type = IPC_SET;
        return 0;
    }
    case 53: /* requestSetMute -> TxSND_SetMICMuteCtrl, 0x54218 */
        if (!data || length < sizeof(int)) return -1;
        out->group = 9; out->index = 2; out->type = IPC_SET;
        out->payload[0] = (*(const int *)data != 0);
        out->payload_length = 1; out->response_kind = RIL_RESPONSE_VOID;
        expect_sent_command(out);
        return 0;
    case 54: /* requestGetMute -> TxSND_GetMICMuteCtrl, 0x541bc */
        if (!no_data(length)) return -1;
        out->group = 9; out->index = 2; out->type = IPC_GET;
        out->response_kind = RIL_RESPONSE_INT_BYTE;
        expect_sent_command(out);
        return 0;
    case 55: /* requestClipStatus; TxSS_GetCLIPStatus, 0x5394c */
        if (!no_data(length)) return -1;
        out->group = 12; out->index = 2; out->type = IPC_GET;
        out->payload[0] = 1; out->payload_length = 1;
        out->timeout_ms = 35000; out->response_kind = RIL_RESPONSE_CLIP_STATUS;
        expect_sent_command(out);
        return 0;
    case 56: { /* requestLastPDPFailCause, 0x33ec0: cached, no IPC */
        if (!no_data(length)) return -1;
        int cause = atomic_load(&g_last_pdp_fail);
        if (cause == 0x6f || cause == 0x23) cause = 0xffff;
        memcpy(out->local_response, &cause, sizeof(cause));
        out->local_response_length = sizeof(cause);
        out->response_kind = RIL_RESPONSE_VOID;
        out->local_complete = 1;
        return 0;
    }
    case 57: /* requestPDPContextList, 0x341b0 */
        if (!no_data(length)) return -1;
        out->group = 13; out->index = 4; out->type = IPC_GET;
        out->timeout_ms = 5000;
        out->response_kind = RIL_RESPONSE_DATA_CALL_LIST;
        expect_sent_command(out);
        return 0;
    case 31: /* requestClirStatus; TxSS_GetCLIRStatus, 0x539a8 */
        if (!no_data(length)) return -1;
        out->group = 12; out->index = 2; out->type = IPC_GET;
        out->payload[0] = 2; out->payload_length = 1;
        out->timeout_ms = 35000; out->response_kind = RIL_RESPONSE_CLIR_STATUS;
        expect_sent_command(out);
        return 0;
    case 32: /* requestSetClirStatus, 0x2d948: cache only, no IPC */
        if (!data || length < sizeof(int)) return -1;
        atomic_store(&g_clir_setting, *(const int *)data);
        out->response_kind = RIL_RESPONSE_VOID;
        out->local_complete = 1;
        return 0;
    case 35: { /* requestGetCallWaitingStatus, 0x2d974 */
        if (!data || length < sizeof(int)) return -1;
        out->group = 12; out->index = 1; out->type = IPC_GET;
        out->payload[0] = ril_class_to_ipc(*(const int *)data);
        out->payload_length = 1; out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_CALL_WAITING;
        expect_sent_command(out);
        return 0;
    }
    case 36: { /* requestSetCallWaitingStatus, 0x2da6c */
        if (!data || length < 2 * sizeof(int)) return -1;
        const int *values = (const int *)data;
        if (values[0] < 0 || values[0] > 1) return -1;
        out->group = 12; out->index = 1; out->type = IPC_SET;
        out->payload[0] = ril_class_to_ipc(values[1]);
        out->payload[1] = (uint8_t)(values[0] ? 3 : 4);
        out->payload_length = 2; out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 12; out->expected_index = 1;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 100: /* requestGetSmscAddress -> TxSMS_GetSvcCenterAddr, 0x4ac94 */
        if (!no_data(length)) return -1;
        out->group = 4; out->index = 10; out->type = IPC_GET;
        out->response_kind = RIL_RESPONSE_SMSC_HEX;
        expect_sent_command(out);
        return 0;
    case 101: { /* requestSetSmscAddress, 0x2b420; Tx at 0x4ac04 */
        if (!data || length == 0) return -1;
        const char *text = (const char *)data;
        size_t characters = strnlen(text, length);
        if (characters == length || (characters & 1u) != 0 || characters > 24)
            return -1;
        memset(out->payload, 0, 12);
        for (size_t i = 0; i < characters / 2; ++i) {
            int high = hex_nibble((unsigned char)text[i * 2]);
            int low = hex_nibble((unsigned char)text[i * 2 + 1]);
            if (high < 0 || low < 0) return -1;
            out->payload[i] = (uint8_t)((high << 4) | low);
        }
        out->group = 4; out->index = 10; out->type = IPC_SET;
        out->payload_length = 12; out->timeout_ms = 10000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 4; out->expected_index = 10;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 102: { /* requestSetMemoryStatus, 0x2c3b0; Tx at 0x4ae70 */
        if (!data || length < 1) return -1;
        out->group = 4; out->index = 12; out->type = IPC_SET;
        out->payload[0] = *(const uint8_t *)data ? 1 : 2;
        out->payload_length = 1; out->timeout_ms = 43000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 4; out->expected_index = 12;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 10017: /* requestStoredMsgCount; TxSMS_GetStoredMsgCount, 0x4ae10 */
        if (!no_data(length)) return -1;
        out->group = 4; out->index = 9; out->type = IPC_GET;
        out->payload[0] = 2; /* SIM storage selected at requestStoredMsgCount */
        out->payload_length = 1; out->timeout_ms = 30000;
        out->response_kind = RIL_RESPONSE_SMS_STORED_COUNT;
        expect_sent_command(out);
        return 0;
    case 10012: { /* requestReadSmsFromSim; TxSMS_GetReadMsg, 0x4ab94 */
        if (!data || length < sizeof(uint16_t)) return -1;
        uint16_t slot;
        memcpy(&slot, data, sizeof(slot));
        if (slot == 0) return -1;
        --slot; /* framework slots are one-based; Samsung IPC is zero-based */
        out->group = 4; out->index = 3; out->type = IPC_GET;
        out->payload[0] = 2; /* SIM storage */
        out->payload[1] = (uint8_t)slot;
        out->payload[2] = (uint8_t)(slot >> 8);
        out->payload_length = 3; out->timeout_ms = 5000;
        out->response_kind = RIL_RESPONSE_SMS_PDU_HEX;
        expect_sent_command(out);
        return 0;
    }
    case 63: /* requestWriteSmsToSim; TxSMS_ExecSaveMsg, 0x4a8d8 */
        return prepare_write_sms_to_sim(data, length, out);
    case 64: { /* requestDeleteSmsOnSim, 0x2b1d4; Tx at 0x4a984 */
        if (!data || length < sizeof(int)) return -1;
        int slot = *(const int *)data;
        if (slot < 1 || slot > 65536) return -1;
        uint16_t modem_slot = (uint16_t)(slot - 1);
        out->group = 4; out->index = 5; out->type = IPC_EXEC;
        out->payload[0] = 10;
        out->payload[1] = (uint8_t)modem_slot;
        out->payload[2] = (uint8_t)(modem_slot >> 8);
        out->payload_length = 3;
        out->timeout_ms = 5000; out->follow_timeout_ms = 15000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 4; out->expected_index = 5;
        out->expected_type = IPC_GET;
        out->follow_group = 4; out->follow_index = 5; out->follow_type = IPC_SET;
        return 0;
    }
    case 19: /* requestSignalStrength -> TxDis_GetIconInformation(..., 1) */
        if (!no_data(length)) return -1;
        out->group = 7; out->index = 1; out->type = IPC_GET;
        out->payload[0] = 1; out->payload_length = 1;
        out->timeout_ms = 35000; out->response_kind = RIL_RESPONSE_SIGNAL_STRENGTH;
        expect_sent_command(out);
        return 0;
    case 66: /* requestGetBandMode -> TxNET_GetBandSelection */
        if (!no_data(length)) return -1;
        out->group = 8; out->index = 7; out->type = IPC_GET;
        out->timeout_ms = 35000; out->response_kind = RIL_RESPONSE_BAND_MODE;
        expect_sent_command(out);
        return 0;
    case 45: /* requestQueryNetworkSelectionMode, 0x2c8c4 */
        if (!no_data(length)) return -1;
        out->group = 8; out->index = 2; out->type = IPC_GET;
        out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_PLMN_SELECTION_MODE;
        expect_sent_command(out);
        return 0;
    case 46: /* requestNetworkSelectionAutomatic, 0x2c704 */
        if (!no_data(length)) return -1;
        out->group = 8; out->index = 2; out->type = IPC_SET;
        out->payload[0] = 2; /* Samsung automatic-selection mode */
        memset(out->payload + 1, 0, 6);
        out->payload[7] = 0xff;
        out->payload_length = 8; out->timeout_ms = 140000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 8; out->expected_index = 2;
        out->expected_type = IPC_GET;
        return 0;
    case 8: { /* requestNPersoUnlock, 0x28328: TxSEC_SetPhoneLock 0x459b4
               * 5/02 SET {lock code (ctx 0xe74), 0 = unlock, len, key}, 42
               * payload bytes; 30 s.  On success stock also runs
               * backup_nv_data (RFS NV backup), which is not reproduced. */
        if (!data || length < sizeof(char *)) return -1;
        const char *key = ((const char *const *)data)[0];
        if (!key) return -1;
        size_t key_length = strnlen(key, 40);
        if (key_length > 39) return -1;
        memset(out->payload, 0, 42);
        out->payload[0] = (uint8_t)atomic_load(&g_perso_lock);
        out->payload[1] = 0;
        out->payload[2] = (uint8_t)key_length;
        memcpy(out->payload + 3, key, key_length);
        out->group = 5; out->index = 2; out->type = IPC_SET;
        out->payload_length = 42; out->timeout_ms = 30000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 5; out->expected_index = 2;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 10001: { /* requestSetCellBroadcastConfig, 0x2c040: Samsung
                   * {enabled, selectedId, msgIdMaxCount, msgIdCount,
                   * char *msgIDs (hex)}; TxSMS_SetCBConfiguration 4/0e SET,
                   * 5 s; any failure -> GENERIC_FAILURE. */
        struct samsung_cb_config {
            int enabled, selected, max_count, count;
            const char *ids;
        };
        if (!data || length < sizeof(struct samsung_cb_config)) return -1;
        const struct samsung_cb_config *config =
            (const struct samsung_cb_config *)data;
        out->cb_operation = 10001;
        out->cb_enable = (uint8_t)config->enabled;
        out->cb_selection = (uint8_t)config->selected;
        out->cb_set_count = (uint8_t)config->count;
        if (config->ids) {
            /* FUN_0002a344 decodes strlen/2 bytes; the copy into the
             * 200-byte list at 0xac0 is bounded here. */
            size_t text_length = strnlen(config->ids, 2u * sizeof(out->cb_ids) + 2u);
            size_t bytes = text_length / 2u;
            if (bytes > sizeof(out->cb_ids)) bytes = sizeof(out->cb_ids);
            for (size_t i = 0; i < bytes; ++i) {
                int high = hex_nibble((unsigned char)config->ids[2u * i]);
                int low = hex_nibble((unsigned char)config->ids[2u * i + 1u]);
                out->cb_ids[i] = (uint8_t)(((high < 0 ? 0 : high) << 4) |
                                           (low < 0 ? 0 : low));
            }
            out->cb_id_bytes = bytes;
            out->cb_have_ids = 1;
        }
        out->group = 4; out->index = 14; out->type = IPC_SET;
        out->timeout_ms = 5000; out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 4; out->expected_index = 14;
        out->expected_type = IPC_GET;
        out->failure_as_generic = 1;
        return 0;
    }
    case 10002: /* requestGetCellBroadcastConfig, 0x2c1d4: 4/0e GET, 10 s;
                 * RxSMS_ResCBConfiguration 0x4a55c completes it. */
        if (!no_data(length)) return -1;
        out->group = 4; out->index = 14; out->type = IPC_GET;
        out->timeout_ms = 10000; out->response_kind = RIL_RESPONSE_CB_CONFIG;
        out->failure_as_generic = 1;
        expect_sent_command(out);
        return 0;
    case 10005: { /* requestSendEncodedUSSD, 0x2df68; TxSS_SendEncodedUSSDString
                   * 0x53ff8: 12/08 EXEC {1, dcs, len<=182, bytes}, 185 bytes;
                   * 35 s.  Error 0x15 -> FDN_CHECK_FAILURE (14), others ->
                   * GENERIC_FAILURE, after satk_process_SSError. */
        struct samsung_encoded_ussd { const uint8_t *bytes; int length; int dcs; };
        memset(out->payload, 0, 185);
        if (data && length >= sizeof(struct samsung_encoded_ussd)) {
            const struct samsung_encoded_ussd *ussd =
                (const struct samsung_encoded_ussd *)data;
            size_t bytes = (uint8_t)ussd->length;
            if (bytes > 0xb6) bytes = 0xb6;
            if (bytes && !ussd->bytes) return -1;
            out->payload[0] = 1;
            out->payload[1] = (uint8_t)ussd->dcs;
            out->payload[2] = (uint8_t)bytes;
            if (bytes) memcpy(out->payload + 3, ussd->bytes, bytes);
        }
        out->group = 12; out->index = 8; out->type = IPC_EXEC;
        out->payload_length = 185; out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 12; out->expected_index = 8;
        out->expected_type = IPC_GET;
        out->failure_as_generic = 1;
        out->error_0x15 = 14;
        out->ss_error_unsol = 1;
        return 0;
    }
    case 10007: { /* requestGetStorageInfo, 0x687cc: 6/02 SET {storage},
                   * 6/04 GET {storage} (entries info, cached), 6/02 GET
                   * {storage} -> five ints; 100 s per step. */
        if (!data || length < sizeof(int)) return -1;
        pthread_mutex_lock(&g_signal_lock);
        uint8_t sim_type = g_sim_card_type;
        pthread_mutex_unlock(&g_signal_lock);
        uint8_t storage = ril_pb_storage(*(const int *)data, sim_type);
        if (storage == 0x11) return -1;
        struct ril_command_stage *select =
            add_stage(out, 1, 6, 2, IPC_SET, 6, 2, IPC_GET, 100000);
        struct ril_command_stage *info =
            add_stage(out, 1, 6, 4, IPC_GET, 6, 4, IPC_GET, 100000);
        struct ril_command_stage *query =
            add_stage(out, 1, 6, 2, IPC_GET, 6, 2, IPC_GET, 100000);
        if (!select || !info || !query) return -1;
        select->payload[0] = storage; select->payload_length = 1;
        info->payload[0] = storage; info->payload_length = 1;
        query->payload[0] = storage; query->payload_length = 1;
        out->group = 6; out->index = 2; out->type = IPC_SET;
        out->payload[0] = storage; out->payload_length = 1;
        out->expected_group = 6; out->expected_index = 2;
        out->expected_type = IPC_GET;
        out->timeout_ms = 100000;
        out->response_kind = RIL_RESPONSE_PB_STORAGE;
        return 0;
    }
    case 10008: { /* requestGetPBEntry, 0x689a8: 6/01 GET {1, storage,
                   * index, index}; 100 s.  Status 0x15 (empty record) in the
                   * cached range moves to the next index. */
        if (!data || length < 4 * sizeof(int)) return -1;
        const int *words = (const int *)data;
        pthread_mutex_lock(&g_signal_lock);
        uint8_t sim_type = g_sim_card_type;
        pthread_mutex_unlock(&g_signal_lock);
        uint8_t storage = ril_pb_storage(words[1], sim_type);
        if (storage == 0x11) return -1;
        unsigned index = (unsigned)words[3] & 0xffffu;
        out->payload[0] = 1;
        out->payload[1] = storage;
        out->payload[2] = (uint8_t)index; out->payload[3] = (uint8_t)(index >> 8);
        out->payload[4] = (uint8_t)index; out->payload[5] = (uint8_t)(index >> 8);
        out->group = 6; out->index = 1; out->type = IPC_GET;
        out->payload_length = 6; out->timeout_ms = 100000;
        out->response_kind = RIL_RESPONSE_PB_ENTRY;
        out->pb_retry_empty = 1;
        expect_sent_command(out);
        return 0;
    }
    case 10009: { /* requestAccessPBEntry, 0x68af4: 6/02 SET {storage};
                   * for FDN with a PIN2, 5/01 SET {9, len, 0, pin2}; then
                   * TxPB_PhoneBookAccess 6/01 EXEC, its 6/01 reply and the
                   * 6/01 NOTI whose u16 index completes the request. */
        if (!data || length < sizeof(struct ril_pb_access)) return -1;
        const struct ril_pb_access *access = (const struct ril_pb_access *)data;
        pthread_mutex_lock(&g_signal_lock);
        uint8_t sim_type = g_sim_card_type;
        pthread_mutex_unlock(&g_signal_lock);
        uint8_t storage = ril_pb_storage(access->file_id, sim_type);
        if (storage == 0x11) return -1;
        struct ril_command_stage *select =
            add_stage(out, 1, 6, 2, IPC_SET, 6, 2, IPC_GET, 100000);
        if (!select) return -1;
        select->payload[0] = storage; select->payload_length = 1;
        if (storage == 3 && access->pin2) {
            size_t pin2_length = strnlen(access->pin2, 17);
            if (pin2_length > 16) return -1;
            struct ril_command_stage *verify =
                add_stage(out, 1, 5, 1, IPC_SET, 5, 1, IPC_GET, 100000);
            if (!verify) return -1;
            verify->payload[0] = 9;
            verify->payload[1] = (uint8_t)pin2_length;
            memcpy(verify->payload + 3, access->pin2, pin2_length);
            verify->payload_length = 19;
        }
        struct ril_command_stage *write =
            add_stage(out, 1, 6, 1, IPC_EXEC, 6, 1, IPC_GET, 100000);
        struct ril_command_stage *notify =
            add_stage(out, 0, 0, 0, 0, 6, 1, IPC_SET, 100000);
        if (!write || !notify) return -1;
        write->payload_length = ril_pb_build_access(storage, access,
                                                    write->payload,
                                                    sizeof(write->payload));
        if (write->payload_length == 0) return -1;
        out->group = 6; out->index = 2; out->type = IPC_SET;
        out->payload[0] = storage; out->payload_length = 1;
        out->expected_group = 6; out->expected_index = 2;
        out->expected_type = IPC_GET;
        out->timeout_ms = 100000;
        out->response_kind = RIL_RESPONSE_PB_ACCESS;
        out->pb_access_errors = 1;
        return 0;
    }
    case 10010: { /* requestDialVideoCall, 0x25afc; TxCall_ExecOriginate
                   * 0x4cdec with call type 0x0300: 2/01 EXEC {type lo, hi,
                   * clir, len, 0x11 ('+') or 0x21, number..., [91] = atoi of
                   * a "/ext" suffix}, 92 bytes.  No UUS stage, and it waits
                   * only for the 2/01 reply (5 s).  Errors -> GENERIC_FAILURE;
                   * error 0x15 also sets cause 0xf1 and sends
                   * CALL_STATE_CHANGED.  clir 0 uses the SET_CLIR cache. */
        if (!data || length < 2u * sizeof(void *)) return -1;
        const char *address = *(const char *const *)data;
        int clir = *(const int *)((const char *)data + sizeof(char *));
        if (!address) return -1;
        size_t full_length = strnlen(address, 128);
        if (full_length == 128) return -1;
        const char *slash = memchr(address, '/', full_length);
        size_t number_length = slash ? (size_t)(slash - address) : full_length;
        if (number_length > 0x51) number_length = 0x52;
        memset(out->payload, 0, 92);
        out->payload[0] = 0x00;
        out->payload[1] = 0x03;
        out->payload[2] = (uint8_t)(clir ? clir : atomic_load(&g_clir_setting));
        out->payload[3] = (uint8_t)number_length;
        out->payload[4] = address[0] == '+' ? 0x11u : 0x21u;
        memcpy(out->payload + 5, address, number_length);
        if (slash && slash[1] != '\0') out->payload[91] = (uint8_t)atoi(slash + 1);
        out->group = 2; out->index = 1; out->type = IPC_EXEC;
        out->payload_length = 92; out->timeout_ms = 5000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 2; out->expected_index = 1;
        out->expected_type = IPC_GET;
        out->failure_as_generic = 1;
        out->fdn_call_state = 1;
        return 0;
    }
    case 10011: { /* requestCallDeflection, 0x2e014; TxSS_SetManageCall_4DN
                   * 0x4d1dc: 12/07 SET {8, 0, len<=82, number}, 85 bytes;
                   * 35 s; failure -> GENERIC_FAILURE.  The blob's call-state
                   * gates (context 0x704/0x708) are not reproduced, as for
                   * the other manage-call requests. */
        if (!data || length == 0) return -1;
        const char *number = (const char *)data;
        size_t number_length = strnlen(number, length);
        if (number_length == length) return -1;
        if (number_length > 0x52) number_length = 0x52;
        memset(out->payload, 0, 85);
        out->payload[0] = 8;
        out->payload[1] = 0;
        out->payload[2] = (uint8_t)number_length;
        memcpy(out->payload + 3, number, number_length);
        out->group = 12; out->index = 7; out->type = IPC_SET;
        out->payload_length = 85; out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 12; out->expected_index = 7;
        out->expected_type = IPC_GET;
        out->failure_as_generic = 1;
        return 0;
    }
    case 10018: /* requestSimIintEvent, 0x686f0: TxSAT_SimInitiateMessage
                 * 0x58fc0 sends 14/0d EVENT (type 5) with no payload and
                 * completes with success without waiting. */
        out->group = 14; out->index = 13; out->type = 5;
        out->payload_length = 0;
        out->response_kind = RIL_RESPONSE_VOID;
        out->no_wait = 1;
        return 0;
    case 10050: { /* requestSetPreferredNetworkList, 0x2d490;
                   * TxNET_SetPreferredNetworkList 0x502a8: 8/01 SET
                   * {mode, index-1, plmn[6] ('#'-padded), act}, 35 s. */
        struct samsung_preferred_network {
            int index;
            const char *name;
            const char *plmn;
            int gsm, gsm_compact, utran, mode;
        };
        if (!data || length < sizeof(struct samsung_preferred_network)) return -1;
        const struct samsung_preferred_network *network =
            (const struct samsung_preferred_network *)data;
        uint8_t act = (uint8_t)((network->gsm_compact > 0 ? 0x20 : 0) |
                                (network->gsm > 0 ? 1 : 0) |
                                (network->utran > 0 ? 4 : 0));
        int index_ok = network->index >= 0;
        uint8_t mode = 0;
        if (network->plmn && index_ok && network->mode == 1) mode = 1;
        else if (index_ok && network->mode == 3) mode = 3;
        else if (index_ok && network->mode == 2) mode = 2;
        memset(out->payload, 0, 9);
        out->payload[0] = mode;
        if (network->index > 0) out->payload[1] = (uint8_t)(network->index - 1);
        if (network->plmn) {
            size_t plmn_length = strnlen(network->plmn, 8);
            if (plmn_length < 7) memcpy(out->payload + 2, network->plmn, plmn_length);
            if (plmn_length == 5) out->payload[7] = '#';
        }
        out->payload[8] = act;
        out->group = 8; out->index = 1; out->type = IPC_SET;
        out->payload_length = 9; out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 8; out->expected_index = 1;
        out->expected_type = IPC_GET;
        out->failure_as_generic = 1;
        return 0;
    }
    case 10051: /* requestGetPreferredNetworkList, 0x2d5e0: 8/01 GET, 35 s;
                 * RxNET_ResPreferredNetworkList 0x4f81c completes it. */
        if (!no_data(length)) return -1;
        out->group = 8; out->index = 1; out->type = IPC_GET;
        out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_PREFERRED_NETWORK_LIST;
        out->failure_as_generic = 1;
        expect_sent_command(out);
        return 0;
    case 48: /* requestAvailableNetwork, 0x2c634: TxNET_GetPLMNList 8/04 GET,
              * 210 s; RxNET_ResPLMNList completes the request, then the
              * handler sends TxNET_GetAcquisitionOrder 8/0b GET (140 s),
              * whose reply is only cached. */
        if (!no_data(length)) return -1;
        out->group = 8; out->index = 4; out->type = IPC_GET;
        out->timeout_ms = 210000;
        out->response_kind = RIL_RESPONSE_AVAILABLE_NETWORKS;
        out->followup_group = 8; out->followup_index = 11;
        out->followup_timeout_ms = 140000;
        expect_sent_command(out);
        return 0;
    case 47: { /* requestNetworkSelectionManual, 0x2c798 */
        if (!data || length == 0) return -1;
        const char *plmn = (const char *)data;
        size_t characters = strnlen(plmn, length);
        if (characters == length || (characters != 5 && characters != 6))
            return -1;
        for (size_t i = 0; i < characters; ++i)
            if (plmn[i] < '0' || plmn[i] > '9') return -1;

        /* TxNET_SetPLMNSelection builds an eight-byte payload.  Manual mode
         * is 3; a five-digit MCC/MNC is padded with '#'; without the optional
         * device-feature RAT suffix its access-technology byte is 0xff. */
        out->group = 8; out->index = 2; out->type = IPC_SET;
        memset(out->payload, 0, 8);
        out->payload[0] = 3;
        memcpy(out->payload + 1, plmn, characters);
        if (characters == 5) out->payload[6] = '#';
        out->payload[7] = 0xff;
        out->payload_length = 8; out->timeout_ms = 140000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 8; out->expected_index = 2;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 74: /* requestGetPreferredNetworkType, 0x2cc48 */
        if (!no_data(length)) return -1;
        out->group = 8; out->index = 10; out->type = IPC_GET;
        out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_NETWORK_MODE;
        expect_sent_command(out);
        return 0;
    case 81: /* requestGetTTYMode; TxCFG_GetTTYMode, 0x5ae04 */
        if (!no_data(length)) return -1;
        out->group = 15; out->index = 5; out->type = IPC_GET;
        out->timeout_ms = 5000; out->response_kind = RIL_RESPONSE_TTY_MODE;
        expect_sent_command(out);
        return 0;
    case 80: { /* requestSetTTYMode, 0x35354; TxCFG_SetTTYMode, 0x5ae64 */
        if (!data || length < sizeof(int)) return -1;
        int mode = *(const int *)data;
        /* The blob swaps FULL (1) and VCO (3); HCO (2) and OFF (0)
         * pass through.  Other values are truncated by the original byte
         * store, so preserve that behavior here.
         */
        if (mode == 1) mode = 3;
        else if (mode == 3) mode = 1;
        out->group = 15; out->index = 5; out->type = IPC_SET;
        out->payload[0] = (uint8_t)mode; out->payload_length = 1;
        out->timeout_ms = 5000; out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 15; out->expected_index = 5;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 73: { /* requestSetPreferredNetworkType, 0x2cb84 */
        static const uint8_t ril_to_ipc[11] = {
            2, 3, 1, 1, 1, 1, 1, 1, 1, 1, 4
        }; /* ModeSelect_Ril2Ipc table at .rodata 0x95138 */
        if (!data || length < sizeof(int)) return -1;
        int mode = *(const int *)data;
        out->group = 8; out->index = 10; out->type = IPC_SET;
        out->payload[0] = mode >= 1 && mode <= 11 ? ril_to_ipc[mode - 1] : 1;
        out->payload_length = 1; out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 8; out->expected_index = 10;
        out->expected_type = IPC_GET;
        return 0;
    }
    case 65: { /* requestSetBandMode -> Band_Ril2Ipc + TxNET_SetBandSelection */
        static const uint32_t masks[8] = {
            0x20u, 0x10u, 0x20000000u, 0x2u,
            0x4u, 0x8u, 0x10000000u, 0x08000000u
        };
        if (!data || length < sizeof(int)) return -1;
        int mode = *(const int *)data;
        uint32_t mask = mode >= 1 && mode <= 8 ? masks[mode - 1] : 0x40000000u;
        out->group = 8; out->index = 7; out->type = IPC_SET;
        out->payload[0] = 2;
        out->payload[1] = (uint8_t)mask;
        out->payload[2] = (uint8_t)(mask >> 8);
        out->payload[3] = (uint8_t)(mask >> 16);
        out->payload[4] = (uint8_t)(mask >> 24);
        out->payload_length = 5; out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 8; out->expected_index = 7; out->expected_type = IPC_GET;
        return 0;
    }
    case 23: { /* requestRadioPower; LPM transitions at 0x4bd5c/0x4beec */
        if (!data || length < sizeof(int)) return -1;
        int on = *(const int *)data != 0;
        out->group = 1; out->index = 7; out->type = IPC_EXEC;
        out->payload[0] = (uint8_t)(on ? 2 : 1);
        out->payload[1] = (uint8_t)(on ? 2 : 1);
        out->payload_length = 2; out->timeout_ms = 50000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 1; out->expected_index = 7;
        out->expected_type = (uint8_t)(on ? IPC_SET : IPC_GET);
        if (on) {
            out->follow_group = 5; out->follow_index = 1; out->follow_type = IPC_SET;
        }
        /* requestRadioPower 0x24e9c: power-on completion does not touch the
         * radio state; RxPWR_LPMtoNormalCompletedNotify (1/7) moves it to
         * SIM_NOT_READY and RxSEC_ResPinStatus (5/1) onward.  Power-off
         * completion calls setRadioState(OFF). */
        out->state_after_success = on ? -1 : RECON_RIL_RADIO_OFF;
        out->follow_timeout_ms = 50000;
        return 0;
    }
    case 51: /* requestGetMobileEquipVersion, 0x2ead0 */
        if (!no_data(length)) return -1;
        out->group = 10; out->index = 1; out->type = IPC_GET;
        out->payload[0] = 0xff;
        out->payload_length = 1; out->timeout_ms = 40000;
        out->response_kind = RIL_RESPONSE_BASEBAND_VERSION;
        expect_sent_command(out);
        return 0;
    case 61: { /* requestScreenState, 0x2ebe4 */
        if (!data || length < sizeof(int)) return -1;
        int state = *(const int *)data;
        out->local_complete = 1;
        out->response_kind = RIL_RESPONSE_VOID;
        if (state == 1)
            out->local_unsolicited =
                RECON_RIL_UNSOL_RESPONSE_VOICE_NETWORK_STATE_CHANGED;
        return 0;
    }
    case 28: { /* requestSIM_IO, 0x293e4 -> TxSEC_GetRSIMAccess 0x46098 */
        /* RIL_SIM_IO_v6: command, fileid, path, p1, p2, p3, data, pin2, aid. */
        struct sim_io_args {
            int command, fileid;
            const char *path;
            int p1, p2, p3;
            const char *data;
        };
        if (!data || length < sizeof(struct sim_io_args)) return -1;
        const struct sim_io_args *io = (const struct sim_io_args *)data;
        /* 0xd6/0xdc updates of EF_FDN (0x6f3b) go to RequestUpdateFDN, which
         * needs PIN2 handling that is not reconstructed: fail closed. */
        if ((io->command == 0xdc || io->command == 0xd6) && io->fileid == 0x6f3b)
            return -2;
        size_t hex_length = io->data ? strlen(io->data) : 0;
        size_t bytes = hex_length > 0 ? hex_length / 2u : 0;
        if (bytes > RIL_COMMAND_PAYLOAD_MAX - 6u || bytes > 255u) return -1;
        out->group = 5; out->index = 5; out->type = IPC_GET;
        out->payload[0] = (uint8_t)io->command;
        out->payload[1] = (uint8_t)io->fileid;
        out->payload[2] = (uint8_t)((unsigned)io->fileid >> 8);
        out->payload[3] = (uint8_t)io->p1;
        out->payload[4] = (uint8_t)io->p2;
        out->payload[5] = (uint8_t)io->p3;
        for (size_t i = 0; i < bytes; ++i) {
            int high = hex_nibble((unsigned char)io->data[2u * i]);
            int low = hex_nibble((unsigned char)io->data[2u * i + 1u]);
            /* FUN_000457f0 maps non-hex characters to 0. */
            out->payload[6u + i] = (uint8_t)(((high < 0 ? 0 : high) << 4) |
                                             (low < 0 ? 0 : low));
        }
        out->payload_length = 6u + bytes;
        out->timeout_ms = 100000; /* literal at 0x29524 */
        out->response_kind = RIL_RESPONSE_SIM_IO;
        expect_sent_command(out);
        return 0;
    }
    case 42: { /* requestQueryFacilityLock, 0x276b0 -> TxSEC_GetPhoneLock */
        if (!data || length < sizeof(char *)) return -1;
        const char *facility = ((const char *const *)data)[0];
        if (!facility) return -1;
        size_t n = strlen(facility);
        uint8_t flavor = cb_flavor_to_ipc(facility);
        if (flavor != 0) {
            /* TxSS_GetCallBarringStatus 0x53f78: 12/3 GET {flavor, class};
             * strings[2] is the service class (atoi). */
            const char *service = length >= 3 * sizeof(char *)
                ? ((const char *const *)data)[2] : NULL;
            out->group = 12; out->index = 3; out->type = IPC_GET;
            out->payload[0] = flavor;
            out->payload[1] = service ? ril_class_to_ipc(atoi(service)) : 0;
            out->payload_length = 2;
            out->timeout_ms = 40000;
            out->response_kind = RIL_RESPONSE_CALL_BARRING;
            expect_sent_command(out);
            return 0;
        }
        /* memcmp(facility, "SC"/"FD", strlen(facility)) at 0x277a4/0x277b4 */
        uint8_t type = memcmp(facility, "SC", n < 3 ? n : 3) == 0 ? 3
                     : memcmp(facility, "FD", n < 3 ? n : 3) == 0 ? 4 : 0;
        out->group = 5; out->index = 2; out->type = IPC_GET;
        out->payload[0] = type;
        out->payload_length = 1;
        out->timeout_ms = 5000; /* movw r1, #0x1388 at 0x277d2 */
        out->response_kind = RIL_RESPONSE_PHONE_LOCK;
        expect_sent_command(out);
        return 0;
    }
    case 89: /* requestGetGsmBroadcastSmsConfig, 0x2b808 */
        /* Reads a cached config array (context 0xc84/0xc88) that nothing in
         * the reconstructed paths populates; with it empty the blob
         * completes with success and no payload. */
        out->local_complete = 1;
        out->response_kind = RIL_RESPONSE_VOID;
        return 0;
    case 90: { /* requestSetGsmBroadcastSmsConfig, 0x2bc7c */
        /* data is RIL_GSM_BroadcastSmsConfigInfo *[]; entry fields are
         * fromServiceId, toServiceId, fromCodeScheme, toCodeScheme, selected. */
        out->response_kind = RIL_RESPONSE_VOID;
        if (!data) {
            out->local_complete = 1;
            out->local_error = RECON_RIL_E_GENERIC_FAILURE;
            return 0;
        }
        const int *const *entries = (const int *const *)data;
        size_t count = length / sizeof(void *);
        if (count > sizeof(out->cb_entries) / sizeof(out->cb_entries[0]))
            return -1;
        for (size_t i = 0; i < count; ++i) {
            if (!entries[i]) return -1;
            out->cb_entries[i].from = entries[i][0];
            out->cb_entries[i].to = entries[i][1];
            out->cb_entries[i].selected =
                *(const unsigned char *)&entries[i][4];
        }
        out->cb_count = count;
        out->cb_operation = 90;
        /* TxSMS_GetCBConfiguration 0x4b2ec: empty 4/14 GET, then
         * WaitForExpectedCmd(4, 14, RESP, 10000 ms) whose result is ignored;
         * the entries are applied afterwards. */
        out->group = 4; out->index = 14; out->type = IPC_GET;
        out->payload_length = 0; out->timeout_ms = 10000;
        out->expected_group = 4; out->expected_index = 14;
        out->expected_type = IPC_GET;
        out->ignore_modem_error = 1;
        return 0;
    }
    case 91: /* requestGsmSmsBroadcastActivation, 0x2bef4 */
        /* The activation argument is only logged.  Payload is built by
         * ril_cb_build_activation() when the request becomes active. */
        out->cb_operation = 91;
        out->group = 4; out->index = 14; out->type = IPC_SET;
        out->timeout_ms = 5000;
        out->expected_group = 4; out->expected_index = 14;
        out->expected_type = IPC_GET;
        out->response_kind = RIL_RESPONSE_VOID;
        return 0;
    case 98: /* RIL_REQUEST_DEVICE_IDENTITY -> TxMISC_GetMobileEquipSerialNumber(1) */
        if (!no_data(length)) return -1;
        out->group = 10; out->index = 3; out->type = IPC_GET;
        out->payload[0] = 1; out->payload_length = 1;
        out->timeout_ms = 35000;
        out->response_kind = RIL_RESPONSE_DEVICE_IDENTITY;
        expect_sent_command(out);
        return 0;
    case 103: /* RIL_REQUEST_REPORT_STK_SERVICE_IS_RUNNING */
    case 110: /* RIL_REQUEST_SET_UNSOL_CELL_INFO_LIST_RATE */
    case 138: /* RIL_REQUEST_SEND_DEVICE_STATE */
    case 141: /* RIL_REQUEST_SET_UNSOLICITED_RESPONSE_FILTER */
        out->local_complete = 1;
        out->response_kind = RIL_RESPONSE_VOID;
        return 0;
    case 104: { /* RIL_REQUEST_CDMA_GET_SUBSCRIPTION_SOURCE */
        int source = 0; /* CDMA_SUBSCRIPTION_SOURCE_RUIM_SIM */
        memcpy(out->local_response, &source, sizeof(source));
        out->local_response_length = sizeof(source);
        out->local_complete = 1;
        out->response_kind = RIL_RESPONSE_VOID;
        return 0;
    }
    case 108: { /* RIL_REQUEST_VOICE_RADIO_TECH */
        int tech = ril_handler_voice_radio_tech();
        memcpy(out->local_response, &tech, sizeof(tech));
        out->local_response_length = sizeof(tech);
        out->local_complete = 1;
        out->response_kind = RIL_RESPONSE_VOID;
        return 0;
    }
    case 109: { /* RIL_REQUEST_GET_CELL_INFO_LIST */
        pthread_mutex_lock(&g_signal_lock);
        int valid = g_cell_valid;
        int mcc = g_cell_mcc;
        int mnc = g_cell_mnc;
        int lac = g_cell_lac;
        int cid = g_cell_cid;
        int rat = g_cell_rat;
        int asu = clean_gw_asu_locked();
        pthread_mutex_unlock(&g_signal_lock);
        out->local_complete = 1;
        out->response_kind = RIL_RESPONSE_VOID;
        if (!valid) {
            out->local_response_length = 0;
            return 0;
        }
        RECON_RIL_CellInfo_v12 cell;
        memset(&cell, 0, sizeof(cell));
        cell.registered = 1;
        cell.timeStampType = RECON_RIL_TIMESTAMP_TYPE_OEM_RIL;
        cell.timeStamp = ril_boot_time_ns();
        if (rat == RECON_RIL_RADIO_TECH_GPRS ||
            rat == RECON_RIL_RADIO_TECH_EDGE ||
            rat == RECON_RIL_RADIO_TECH_GSM) {
            cell.cellInfoType = RECON_RIL_CELL_INFO_TYPE_GSM;
            cell.CellInfo.gsm.cellIdentityGsm.mcc = mcc;
            cell.CellInfo.gsm.cellIdentityGsm.mnc = mnc;
            cell.CellInfo.gsm.cellIdentityGsm.lac = lac;
            cell.CellInfo.gsm.cellIdentityGsm.cid = cid;
            cell.CellInfo.gsm.cellIdentityGsm.arfcn = INT_MAX;
            cell.CellInfo.gsm.cellIdentityGsm.bsic = 0xff;
            cell.CellInfo.gsm.signalStrengthGsm.signalStrength = asu;
            cell.CellInfo.gsm.signalStrengthGsm.bitErrorRate = 99;
            cell.CellInfo.gsm.signalStrengthGsm.timingAdvance = INT_MAX;
        } else {
            cell.cellInfoType = RECON_RIL_CELL_INFO_TYPE_WCDMA;
            cell.CellInfo.wcdma.cellIdentityWcdma.mcc = mcc;
            cell.CellInfo.wcdma.cellIdentityWcdma.mnc = mnc;
            cell.CellInfo.wcdma.cellIdentityWcdma.lac = lac;
            cell.CellInfo.wcdma.cellIdentityWcdma.cid = cid;
            cell.CellInfo.wcdma.cellIdentityWcdma.psc = INT_MAX;
            cell.CellInfo.wcdma.cellIdentityWcdma.uarfcn = INT_MAX;
            cell.CellInfo.wcdma.signalStrengthWcdma.signalStrength = asu;
            cell.CellInfo.wcdma.signalStrengthWcdma.bitErrorRate = 99;
        }
        memcpy(out->local_response, &cell, sizeof(cell));
        out->local_response_length = sizeof(cell);
        return 0;
    }
    case 129: /* RIL_REQUEST_SHUTDOWN */
        if (ril_request_radio_state() <= RECON_RIL_RADIO_UNAVAILABLE) {
            out->local_complete = 1;
            out->response_kind = RIL_RESPONSE_VOID;
            return 0;
        }
        out->group = 1; out->index = 7; out->type = IPC_EXEC;
        out->payload[0] = 1; out->payload[1] = 1;
        out->payload_length = 2; out->timeout_ms = 50000;
        out->response_kind = RIL_RESPONSE_VOID;
        out->expected_group = 1; out->expected_index = 7;
        out->expected_type = IPC_GET;
        out->state_after_success = RECON_RIL_RADIO_OFF;
        return 0;
    case 130: { /* RIL_REQUEST_GET_RADIO_CAPABILITY */
        RECON_RIL_RadioCapability rc;
        memset(&rc, 0, sizeof(rc));
        rc.version = RECON_RIL_RADIO_CAPABILITY_VERSION;
        rc.session = 0;
        rc.phase = RECON_RIL_RC_PHASE_CONFIGURED;
        rc.rat = (1 << RECON_RIL_RADIO_TECH_GSM) |
                 (1 << RECON_RIL_RADIO_TECH_GPRS) |
                 (1 << RECON_RIL_RADIO_TECH_EDGE) |
                 (1 << RECON_RIL_RADIO_TECH_UMTS) |
                 (1 << RECON_RIL_RADIO_TECH_HSDPA) |
                 (1 << RECON_RIL_RADIO_TECH_HSUPA) |
                 (1 << RECON_RIL_RADIO_TECH_HSPA) |
                 (1 << RECON_RIL_RADIO_TECH_HSPAP);
        memcpy(rc.logicalModemUuid, "com.samsung.lm0", sizeof("com.samsung.lm0"));
        rc.status = RECON_RIL_RC_STATUS_SUCCESS;
        memcpy(out->local_response, &rc, sizeof(rc));
        out->local_response_length = sizeof(rc);
        out->local_complete = 1;
        out->response_kind = RIL_RESPONSE_VOID;
        return 0;
    }
    /* Stock-defined unsupported requests (blob common handler 0x234cc). */
    case 58: case 60: case 62: case 75: case 76: case 77: case 95:
    case 10031: case 10032: case 10033:
        return -2;
    default:
        return -2;
    }
}

int ril_handler_decode_response(enum ril_response_kind kind,
                                const uint8_t *payload, size_t payload_length,
                                void *output, size_t output_capacity,
                                size_t *output_length) {
    if (!output_length || (payload_length && !payload)) return -1;
    *output_length = 0;
    switch (kind) {
    case RIL_RESPONSE_VOID:
        return 0;
    case RIL_RESPONSE_CARD_STATUS_V6: {
        /* RIL v12 RIL_CardStatus_v6 (RIL_CARD_MAX_APPS = 8). */
        if (payload_length < 2 || !output ||
            output_capacity < sizeof(RECON_RIL_CardStatus_v6) ||
            (uintptr_t)output % _Alignof(RECON_RIL_CardStatus_v6) != 0)
            return -1;
        RECON_RIL_CardStatus_v6 *status = (RECON_RIL_CardStatus_v6 *)output;
        memset(status, 0, sizeof(*status));
        status->card_state = 1; /* RIL_CARDSTATE_PRESENT */
        status->universal_pin_state = 3; /* RIL_PINSTATE_DISABLED/UNKNOWN */
        status->gsm_umts_subscription_app_index = 0;
        status->cdma_subscription_app_index = -1;
        status->ims_subscription_app_index = -1;
        status->num_applications = 1;
        pthread_mutex_lock(&g_signal_lock);
        uint8_t sim_type = g_sim_card_type;
        pthread_mutex_unlock(&g_signal_lock);
        if (sim_type >= 1 && sim_type <= 3)
            status->applications[0].app_type = sim_type; /* SIM/USIM/RUIM */
        else
            status->applications[0].app_type = 1; /* default SIM when 5/7 not seen yet */
        int app_state = 0;
        int perso_state = 0;
        int pin1 = 0;
        uint8_t code = payload[0];
        uint8_t qualifier = payload[1];
        switch (code) {
        case 0:
            app_state = 5; pin1 = 2; /* READY, ENABLED_VERIFIED */
            break;
        case 3:
            if (qualifier == 1) { app_state = 2; pin1 = 1; }
            else if (qualifier == 2) { app_state = 3; pin1 = 4; }
            else if (qualifier == 5) { app_state = 1; pin1 = 5; }
            break;
        case 5:
            app_state = 4; perso_state = qualifier == 2 ? 8 : 4;
            break;
        case 6:
            app_state = 4; perso_state = qualifier == 2 ? 9 : 4;
            break;
        case 7:
            app_state = 4; perso_state = qualifier == 2 ? 10 : 5;
            break;
        case 8:
            app_state = 4; perso_state = qualifier == 2 ? 11 : 6;
            break;
        case 0x80:
        case 0x84:
            status->card_state = 0; /* RIL_CARDSTATE_ABSENT */
            status->gsm_umts_subscription_app_index = -1;
            status->num_applications = 0;
            *output_length = sizeof(*status);
            return 0;
        case 0x81:
            break;
        default:
            return -1;
        }
        status->applications[0].app_state = app_state;
        status->applications[0].perso_substate = perso_state;
        status->applications[0].pin1 = pin1;
        *output_length = sizeof(*status);
        return 0;
    }
    case RIL_RESPONSE_INT_BYTE:
        if (payload_length < 1 || !output || output_capacity < sizeof(int)) return -1;
        *(int *)output = payload[0];
        *output_length = sizeof(int);
        return 0;
    case RIL_RESPONSE_IMSI: {
        if (payload_length < 2 || !output || output_capacity < 16) return -1;
        size_t count = payload[0];
        if (count > 15) count = 15;
        if (payload_length < count + 1) return -1;
        memset(output, 0, 16);
        memcpy(output, payload + 1, count);
        *output_length = 16; /* exact original callback length */
        return 0;
    }
    case RIL_RESPONSE_IDENTITY: {
        if (payload_length < 2 || !output) return -1;
        size_t count = payload[1];
        if (payload_length < count + 2) return -1;
        /* RxMISC_ResMobileEquipSerialNumber, 0x56466..0x56486: the 17-byte
         * form is a 15-byte IMEI followed by two SVN digits.  Cache those
         * digits and return NUL-terminated IMEI. */
        if (count == 17) {
            unsigned svn = (unsigned)payload[17] |
                           ((unsigned)payload[18] << 8);
            atomic_store(&g_imeisv, svn);
            count = 15;
        }
        if (output_capacity < count + 1u) return -1;
        memcpy(output, payload + 2, count);
        ((char *)output)[count] = '\0';
        *output_length = count + 1u;
        return 0;
    }
    case RIL_RESPONSE_DEVICE_IDENTITY: {
        if (payload_length < 2 || !output) return -1;
        size_t count = payload[1];
        if (payload_length < count + 2 || count > 32) return -1;
        char imei[33] = {0};
        char imeisv[3] = {0};
        if (count == 17) {
            unsigned svn = (unsigned)payload[17] |
                           ((unsigned)payload[18] << 8);
            atomic_store(&g_imeisv, svn);
            memcpy(imei, payload + 2, 15);
            imei[15] = '\0';
            imeisv[0] = (char)payload[17];
            imeisv[1] = (char)payload[18];
            imeisv[2] = '\0';
        } else {
            memcpy(imei, payload + 2, count);
            imei[count] = '\0';
            unsigned svn = atomic_load(&g_imeisv);
            if (svn != 0) {
                imeisv[0] = (char)(svn & 0xffu);
                imeisv[1] = (char)((svn >> 8) & 0xffu);
                imeisv[2] = '\0';
            }
        }
        const char *values[4] = {imei, imeisv, "", ""};
        return put_string_array(output, output_capacity, values, 4,
                                output_length);
    }
    case RIL_RESPONSE_SMSC_HEX: {
        if (payload_length < 1 || !output) return -1;
        size_t encoded = payload[0];
        if (encoded > 11 || payload_length < encoded + 1) return -1;
        size_t bytes = encoded + 1; /* original includes the length octet */
        if (output_capacity < bytes * 2 + 1) return -1;
        char *text = (char *)output;
        for (size_t i = 0; i < bytes; ++i)
            (void)snprintf(text + i * 2, 3, "%02x", payload[i]);
        *output_length = bytes * 2;
        return 0;
    }
    case RIL_RESPONSE_SMS_PDU_HEX: {
        /* RxSMS_ResReadMsg, 0x49f08..0x49f26, converts the PDU at response
         * offset 12 to uppercase hex.  Relative to the SIPC payload the
         * length byte is offset four and the PDU begins at offset five. */
        if (payload_length < 5 || !output) return -1;
        size_t bytes = payload[4];
        if (payload_length < bytes + 5 || output_capacity < bytes * 2 + 1)
            return -1;
        static const char digits[] = "0123456789ABCDEF";
        char *text = (char *)output;
        for (size_t i = 0; i < bytes; ++i) {
            text[i * 2] = digits[payload[i + 5] >> 4];
            text[i * 2 + 1] = digits[payload[i + 5] & 0x0f];
        }
        text[bytes * 2] = '\0';
        *output_length = bytes * 2;
        return 0;
    }
    case RIL_RESPONSE_SIGNAL_STRENGTH: {
        if (payload_length < 2 || !output ||
            output_capacity < sizeof(RECON_RIL_SignalStrength_v10))
            return -1;
        int8_t bars = (int8_t)payload[1];
        pthread_mutex_lock(&g_signal_lock);
        g_signal_bars = bars;
        int asu = clean_gw_asu_locked();
        pthread_mutex_unlock(&g_signal_lock);
        RECON_RIL_SignalStrength_v10 sig;
        fill_signal_strength_v10(&sig, asu);
        memcpy(output, &sig, sizeof(sig));
        *output_length = sizeof(sig);
        return 0;
    }
    case RIL_RESPONSE_BAND_MODE: {
        if (payload_length < 2 || !output || output_capacity < sizeof(int)) return -1;
        uint32_t mask = payload[1];
        int mode = 0;
        switch (mask) {
        case 0x20: mode = 1; break;
        case 0x10: mode = 2; break;
        case 0x02: mode = 4; break;
        case 0x04: mode = 5; break;
        case 0x08: mode = 6; break;
        default: break;
        }
        *(int *)output = mode;
        *output_length = sizeof(int);
        return 0;
    }
    case RIL_RESPONSE_PLMN_SELECTION_MODE: {
        if (payload_length < 1 || !output || output_capacity < sizeof(int)) return -1;
        int mode;
        switch (payload[0]) { /* PlmnSelectMode_Ipc2Ril, 0x50568 */
        case 2: case 5: mode = 0; break;
        case 3: case 6: mode = 1; break;
        default: mode = -1; break;
        }
        *(int *)output = mode;
        *output_length = sizeof(int);
        return 0;
    }
    case RIL_RESPONSE_NETWORK_MODE: {
        static const int ipc_to_ril[6] = {7, 1, 2, 11, 5, 0};
        if (payload_length < 1 || !output || output_capacity < sizeof(int)) return -1;
        *(int *)output = payload[0] >= 1 && payload[0] <= 6
                             ? ipc_to_ril[payload[0] - 1] : -1;
        *output_length = sizeof(int);
        return 0;
    }
    case RIL_RESPONSE_TTY_MODE: {
        if (payload_length < 1 || !output || output_capacity < sizeof(int)) return -1;
        int mode = payload[0];
        if (mode == 1) mode = 3;
        else if (mode == 3) mode = 1;
        else if (mode != 2) mode = 0;
        *(int *)output = mode;
        *output_length = sizeof(int);
        return 0;
    }
    case RIL_RESPONSE_SMS_STORED_COUNT: {
        /* RxSMS_ResStoredMsgCount reads two LE16 values after the storage
         * selector.  Its callback is { used != total, total } as two ints.
         */
        if (payload_length < 5 || !output || output_capacity < 2 * sizeof(int))
            return -1;
        uint16_t total = (uint16_t)payload[1] | ((uint16_t)payload[2] << 8);
        uint16_t used = (uint16_t)payload[3] | ((uint16_t)payload[4] << 8);
        int *values = (int *)output;
        values[0] = used != total;
        values[1] = total;
        *output_length = 2 * sizeof(int);
        return 0;
    }
    case RIL_RESPONSE_CLIP_STATUS: {
        if (payload_length < 2 || payload[0] != 1 || !output ||
            output_capacity < sizeof(int)) return -1;
        int status = 0;
        if (payload[1] == 2 || payload[1] == 3) status = 1;
        else if (payload[1] == 4) status = 2;
        *(int *)output = status;
        *output_length = sizeof(int);
        return 0;
    }
    case RIL_RESPONSE_CALL_WAITING: {
        if (payload_length < 1 || !output || output_capacity < 2 * sizeof(int))
            return -1;
        size_t count = payload[0];
        if (count > (payload_length - 1) / 2) return -1;
        int enabled = 0;
        uint8_t active_classes = 0;
        uint8_t inactive_classes = 0;
        for (size_t i = 0; i < count; ++i) {
            uint8_t service_class = ipc_class_to_ril(payload[1 + i * 2]);
            uint8_t status = payload[2 + i * 2];
            if (status == 1 && !enabled)
                active_classes = (uint8_t)(active_classes + service_class);
            else {
                enabled = 1;
                inactive_classes = (uint8_t)(inactive_classes + service_class);
            }
        }
        int *values = (int *)output;
        values[0] = enabled;
        values[1] = enabled ? inactive_classes : active_classes;
        *output_length = 2 * sizeof(int);
        return 0;
    }
    case RIL_RESPONSE_CLIR_STATUS: {
        if (payload_length < 2 || payload[0] != 2 || !output ||
            output_capacity < 2 * sizeof(int)) return -1;
        int presentation = 0;
        switch (payload[1]) {
        case 1: case 6: presentation = 4; break;
        case 2: case 3: case 5: presentation = 3; break;
        case 4: presentation = 2; break;
        default: break;
        }
        int cached = atomic_load(&g_clir_setting);
        if (cached != 0) presentation = cached == 1 ? 4 : 3;
        int *values = (int *)output;
        values[0] = cached;
        values[1] = presentation;
        *output_length = 2 * sizeof(int);
        return 0;
    }
    case RIL_RESPONSE_STK_PROFILE:
        if (payload_length < 21 || !output || output_capacity < 20) return -1;
        memcpy(output, payload + 1, 20);
        *output_length = 20;
        return 0;
    case RIL_RESPONSE_STK_ENVELOPE_HEX: {
        /* RxSAT_NotiEnvelopeCommand, 0x5a7a6..0x5a7f6: payload bytes are
         * {command,status,length,data...}; the framework receives lowercase
         * hexadecimal without the terminating NUL in its response length. */
        if (payload_length < 3 || !output) return -1;
        size_t bytes = payload[2];
        if (payload_length < bytes + 3 || output_capacity < bytes * 2 + 1)
            return -1;
        char *text = (char *)output;
        for (size_t i = 0; i < bytes; ++i)
            (void)snprintf(text + i * 2, 3, "%02x", payload[i + 3]);
        text[bytes * 2] = '\0';
        *output_length = bytes * 2;
        return 0;
    }
    case RIL_RESPONSE_PHONEBOOK_CAPA: {
        /* RxPB_Res3GPhonebookCAPA, 0x589f6..0x58a58, always returns a
         * zero-filled 208-byte array (13 entries of four ints).  Each modem
         * entry is seven bytes: a type byte and three little-endian u16s. */
        if (payload_length < 2 || !output || output_capacity < 208) return -1;
        size_t count = payload[1];
        if (count > 13 || payload_length < 2 + count * 7) return -1;
        uint8_t *result = (uint8_t *)output;
        memset(result, 0, 208);
        for (size_t i = 0; i < count; ++i) {
            const uint8_t *entry = payload + 2 + i * 7;
            put_i32(result, i * 16, entry[0]);
            put_i32(result, i * 16 + 4,
                    (int32_t)((uint16_t)entry[1] |
                              ((uint16_t)entry[2] << 8)));
            put_i32(result, i * 16 + 8,
                    (int32_t)((uint16_t)entry[3] |
                              ((uint16_t)entry[4] << 8)));
            put_i32(result, i * 16 + 12,
                    (int32_t)((uint16_t)entry[5] |
                              ((uint16_t)entry[6] << 8)));
        }
        *output_length = 208;
        return 0;
    }
    case RIL_RESPONSE_BASEBAND_VERSION: {
        if (payload_length < 2 || !output || output_capacity < 33) return -1;
        size_t available = payload_length - 1;
        if (available > 32) available = 32;
        const uint8_t *terminator = memchr(payload + 1, 0, available);
        if (!terminator) return -1;
        size_t characters = (size_t)(terminator - (payload + 1));
        memset(output, 0, 33);
        memcpy(output, payload + 1, characters);
        *output_length = characters + 1u;
        return 0;
    }
    case RIL_RESPONSE_SMS_SEND: {
        /* RxSMS_NotiSendMsg, 0x496f4: payload is
         * {network,result_le16,message_ref,ack_len,ack...}. */
        if (payload_length < 5 || !output ||
            output_capacity < sizeof(struct recon_ril_sms_response) + 1u)
            return -1;
        size_t ack_length = payload[4];
        if (ack_length > 0xf4u || payload_length < 5u + ack_length ||
            output_capacity < sizeof(struct recon_ril_sms_response) +
                                  ack_length * 2u + 1u)
            return -1;
        struct recon_ril_sms_response *response =
            (struct recon_ril_sms_response *)output;
        char *ack = (char *)output + sizeof(*response);
        response->message_ref = payload[3];
        response->error_code = 0;
        response->ack_pdu = ack_length ? ack : NULL;
        static const char digits[] = "0123456789ABCDEF";
        for (size_t i = 0; i < ack_length; ++i) {
            ack[i * 2u] = digits[payload[5u + i] >> 4];
            ack[i * 2u + 1u] = digits[payload[5u + i] & 0x0f];
        }
        ack[ack_length * 2u] = '\0';
        *output_length = sizeof(*response);
        return 0;
    }
    case RIL_RESPONSE_CURRENT_CALLS: {
        if (payload_length < 1 || !output) return -1;
        size_t count = payload[0];
        if (count > 8) return -1;
        if (count == 0) {
            call_map_reset();
            return 0;
        }
        uintptr_t base = (uintptr_t)output;
        if ((base % _Alignof(void *)) != 0) return -1;
        size_t pointer_bytes = count * sizeof(struct recon_ril_call *);
        size_t calls_offset = pointer_bytes;
        size_t alignment = _Alignof(struct recon_ril_call);
        calls_offset = (calls_offset + alignment - 1u) & ~(alignment - 1u);
        size_t strings_offset = calls_offset + count * sizeof(struct recon_ril_call);
        if (strings_offset > output_capacity) return -1;
        struct recon_ril_call **list = (struct recon_ril_call **)output;
        struct recon_ril_call *calls =
            (struct recon_ril_call *)((uint8_t *)output + calls_offset);
        memset(calls, 0, count * sizeof(*calls));
        size_t source = 1;
        for (size_t i = 0; i < count; ++i) {
            if (payload_length - source < 8u) return -1;
            const uint8_t *entry = payload + source;
            uint16_t call_type = (uint16_t)entry[0] |
                                 ((uint16_t)entry[1] << 8);
            if (!(call_type == 0x0700u || call_type < 0x0102u)) {
                *output_length = 0;
                return 0;
            }
            size_t number_length = entry[6];
            if (payload_length - source - 8u < number_length) return -1;
            int mapped = call_map_add(entry[2]);
            if (mapped < 0) return -1;
            list[i] = &calls[i];
            calls[i].state = entry[4] ? (int)entry[4] - 1 : 0;
            calls[i].index = mapped;
            calls[i].toa = 0x81;
            calls[i].is_mpty = entry[5] == 1;
            calls[i].is_mt = entry[3] != 1;
            calls[i].is_voice = 1;
            calls[i].is_voice_privacy = call_type == 0x0300u;
            if (number_length) {
                if (strings_offset + number_length + 1u > output_capacity)
                    return -1;
                calls[i].number = (char *)output + strings_offset;
                memcpy(calls[i].number, entry + 8, number_length);
                calls[i].number[number_length] = '\0';
                if (calls[i].number[0] == '+') calls[i].toa = 0x91;
                strings_offset += number_length + 1u;
            }
            source += 8u + number_length;
        }
        *output_length = pointer_bytes;
        return 0;
    }
    case RIL_RESPONSE_VOICE_REGISTRATION:
    case RIL_RESPONSE_DATA_REGISTRATION: {
        /* RxNET_ResNetworkRegistration, 0x4e350.
         * RIL v12 requires 15 strings for voice and 6/11/13 strings for data. */
        if (payload_length < 11 || !output) return -1;
        int expected_domain = kind == RIL_RESPONSE_VOICE_REGISTRATION ? 2 : 3;
        if (payload[1] != expected_domain &&
            !(kind == RIL_RESPONSE_VOICE_REGISTRATION && payload[1] == 1))
            return -1;
        uint8_t status = registration_status_ipc_to_ril(payload[2]);
        uint16_t lac = (uint16_t)payload[4] | ((uint16_t)payload[5] << 8);
        uint32_t cid = (uint32_t)payload[6] |
                       ((uint32_t)payload[7] << 8) |
                       ((uint32_t)payload[8] << 16) |
                       ((uint32_t)payload[9] << 24);
        uint8_t technology = access_technology_ipc_to_ril(payload[0]);
        if (kind == RIL_RESPONSE_VOICE_REGISTRATION && technology == 12)
            technology = 1;
        int registered = (status == 1 || status == 5);
        int cached_data_rat = 0;
        uint8_t voice_denial = 0;
        pthread_mutex_lock(&g_signal_lock);
        if (technology != RECON_RIL_RADIO_TECH_UMTS || !registered) {
            if (kind == RIL_RESPONSE_DATA_REGISTRATION)
                g_hsdpa_status = 0;
        } else {
            technology = upgrade_umts_rat_locked(technology);
        }
        if (kind == RIL_RESPONSE_VOICE_REGISTRATION) {
            if ((uint8_t)(payload[10] - 1u) < 0xfeu)
                g_reg_voice_tech = payload[10];
            voice_denial = g_reg_voice_tech;
            cached_data_rat = g_data_rat;
        } else {
            g_data_rat = registered ? (int)technology : 0;
            cached_data_rat = g_data_rat;
        }
        int effective_rat = technology;
        if (kind == RIL_RESPONSE_VOICE_REGISTRATION && registered) {
            if (cached_data_rat > 0) effective_rat = cached_data_rat;
            else if (effective_rat == 0) effective_rat = RECON_RIL_RADIO_TECH_UMTS;
        }
        if (registered) {
            g_cell_valid = 1;
            g_cell_lac = (int)lac;
            g_cell_cid = (int)cid;
            if (effective_rat > 0) g_cell_rat = effective_rat;
        } else if (kind == RIL_RESPONSE_VOICE_REGISTRATION) {
            g_cell_valid = 0;
        }
        pthread_mutex_unlock(&g_signal_lock);

        char status_text[12], lac_text[12], cid_text[12];
        char rat_text[12], denial_text[12];
        (void)snprintf(status_text, sizeof(status_text), "%u", status);
        (void)snprintf(lac_text, sizeof(lac_text), "%04x", lac);
        (void)snprintf(cid_text, sizeof(cid_text), "%08x", cid);
        (void)snprintf(rat_text, sizeof(rat_text), "%d", effective_rat);
        (void)snprintf(denial_text, sizeof(denial_text), "%u",
                       (unsigned)voice_denial);
        if (kind == RIL_RESPONSE_DATA_REGISTRATION) {
            const char *values[6] = {
                status_text, lac_text, cid_text, rat_text, NULL, "3"
            };
            return put_string_array(output, output_capacity, values, 6,
                                    output_length);
        }
        const char *values[15] = {
            status_text, lac_text, cid_text, rat_text,
            NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
        };
        if (status == 2 || status == 3 || status == 12 || status == 13)
            values[13] = denial_text;
        return put_string_array(output, output_capacity, values, 15,
                                output_length);
    }
    case RIL_RESPONSE_OPERATOR: {
        /* RxNET_ResCurrentPLMN, 0x4e670.  The product-specific operator-name
         * table is external runtime data; its proven fallback is numeric. */
        if (payload_length < 9 || !output) return -1;
        char numeric[7];
        memcpy(numeric, payload + 3, 6);
        numeric[6] = '\0';
        if (numeric[5] == '#') numeric[5] = '\0';
        cache_operator_plmn(numeric);
        if (payload[1] == 2 || payload[1] == 6) {
            const char *values[3] = {numeric, numeric, numeric};
            return put_string_array(output, output_capacity, values, 3,
                                    output_length);
        }
        const char *values[3] = {NULL, NULL, numeric};
        return put_string_array(output, output_capacity, values, 3,
                                output_length);
    }
    case RIL_RESPONSE_AVAILABLE_NETWORKS: {
        /* RxNET_ResPLMNList, 0x4e894.  RIL v12 expects 4 strings per entry:
         * {alphaLong, alphaShort, operatorNumeric, status}. */
        if (!payload || payload_length < 1 || !output || !output_length)
            return -1;
        size_t count = payload[0];
        if (payload_length < 1u + count * 10u) return -1;
        struct plmn_entry {
            uint8_t status; uint8_t raw[6]; char numeric[7];
        };
        struct plmn_entry kept[256];
        size_t kept_count = 0;
        for (size_t i = 0; i < count; ++i) {
            const uint8_t *entry = payload + 1u + i * 10u;
            int duplicate = 0;
            for (size_t j = 0; j < kept_count; ++j)
                if (memcmp(kept[j].raw, entry + 1, 6) == 0) duplicate = 1;
            if (duplicate) continue;
            struct plmn_entry *k = &kept[kept_count++];
            k->status = entry[0];
            memcpy(k->raw, entry + 1, 6);
            memcpy(k->numeric, entry + 1, 6);
            k->numeric[6] = '\0';
            if (k->numeric[5] == '#') k->numeric[5] = '\0';
        }
        if (kept_count > 20) kept_count = 20;
        if (kept_count == 0) { *output_length = 0; return 0; }
        size_t pointers_size = kept_count * 4u * sizeof(char *);
        if ((uintptr_t)output % _Alignof(char *) != 0 ||
            output_capacity < pointers_size + kept_count * 7u)
            return -1;
        char **pointers = (char **)output;
        char *text = (char *)output + pointers_size;
        static const char *const statuses[] = {"unknown", "available",
                                               "current", "forbidden"};
        for (size_t i = 0; i < kept_count; ++i) {
            size_t n = strlen(kept[i].numeric) + 1u;
            memcpy(text, kept[i].numeric, n);
            unsigned st = kept[i].status;
            const char *status = st == 2 ? statuses[1] : st == 3 ? statuses[2]
                                 : st == 4 ? statuses[3] : statuses[0];
            pointers[i * 4u + 0u] = text;
            pointers[i * 4u + 1u] = text;
            pointers[i * 4u + 2u] = text;
            pointers[i * 4u + 3u] = (char *)status;
            text += n;
        }
        *output_length = pointers_size;
        return 0;
    }
    case RIL_RESPONSE_PB_STORAGE:
        return ril_pb_decode_storage(payload, payload_length, output,
                                     output_capacity, output_length);
    case RIL_RESPONSE_PB_ENTRY:
        return ril_pb_decode_entry(payload, payload_length, output,
                                   output_capacity, output_length);
    case RIL_RESPONSE_PB_ACCESS: {
        /* RxPB_NotiPhoneBookAccessEntry 0x5896c: u16 at payload[3]. */
        if (!payload || payload_length < 5 || !output ||
            output_capacity < sizeof(int32_t))
            return -1;
        int32_t index = (int32_t)(payload[3] | (payload[4] << 8));
        memcpy(output, &index, sizeof(index));
        *output_length = sizeof(index);
        return 0;
    }
    case RIL_RESPONSE_CB_CONFIG: {
        /* RxSMS_ResCBConfiguration 0x4a55c: {payload[0..3] as ints, char *}
         * where the string is "%04x" of each of payload[3] little-endian
         * ids starting at payload[4]. */
        if (!payload || payload_length < 1 || !output) return -1;
        struct samsung_cb_reply { int values[4]; char *ids; };
        size_t count = payload_length >= 4 ? payload[3] : 0;
        if (payload_length < 4u + count * 2u) return -1;
        if ((uintptr_t)output % _Alignof(struct samsung_cb_reply) != 0 ||
            output_capacity < sizeof(struct samsung_cb_reply) + count * 4u + 1u)
            return -1;
        struct samsung_cb_reply reply;
        memset(&reply, 0, sizeof(reply));
        for (size_t i = 0; i < 4 && i < payload_length; ++i)
            reply.values[i] = payload[i];
        char *text = (char *)output + sizeof(reply);
        text[0] = '\0';
        for (size_t i = 0; i < count; ++i)
            snprintf(text + i * 4u, 5, "%04x",
                     (unsigned)(payload[4u + 2u * i] |
                                (payload[5u + 2u * i] << 8)));
        reply.ids = text;
        memcpy(output, &reply, sizeof(reply));
        *output_length = sizeof(reply); /* 20 bytes on ARM32, as in the blob */
        return 0;
    }
    case RIL_RESPONSE_PREFERRED_NETWORK_LIST: {
        /* RxNET_ResPreferredNetworkList 0x4f81c: an array of count pointers,
         * each to {index+1, char *name, char *plmn, gsm, gsm_compact, utran,
         * 0}.  Entries are 10 bytes {index, plmn[6], act, 2 unused}; act
         * 0xff clears all three, else gsm = act & 3, compact = act & 0x20,
         * utran = act & 0x04.  Names fall back to the numeric code. */
        if (!payload || payload_length < 1 || !output || !output_length)
            return -1;
        struct samsung_pref_entry {
            int index; char *name; char *plmn;
            int gsm, gsm_compact, utran, mode;
        };
        size_t count = payload[0];
        if (payload_length < 1u + count * 10u) return -1;
        size_t need = count * (sizeof(void *) +
                               sizeof(struct samsung_pref_entry) + 7u);
        if ((uintptr_t)output % _Alignof(struct samsung_pref_entry) != 0 ||
            output_capacity < need)
            return -1;
        void **pointers = (void **)output;
        struct samsung_pref_entry *entries =
            (struct samsung_pref_entry *)(pointers + count);
        char *text = (char *)(entries + count);
        for (size_t i = 0; i < count; ++i) {
            const uint8_t *entry = payload + 1u + i * 10u;
            char *numeric = text + i * 7u;
            memcpy(numeric, entry + 1, 6);
            numeric[6] = '\0';
            if (numeric[5] == '#') numeric[5] = '\0';
            struct samsung_pref_entry *e = &entries[i];
            memset(e, 0, sizeof(*e));
            e->index = entry[0] + 1;
            e->name = numeric;
            e->plmn = numeric;
            uint8_t act = entry[7];
            if (act != 0xff) {
                e->gsm = (act & 3) != 0;
                e->gsm_compact = (act & 0x20) != 0;
                e->utran = (act & 0x04) != 0;
            }
            pointers[i] = e;
        }
        *output_length = count * sizeof(void *);
        return 0;
    }
    case RIL_RESPONSE_DATA_CALL_LIST: {
        /* RxGPRS_ResPDPActDeact, 0x43688: the GET payload is a count followed
         * by two-byte {cid,active} records.  The stock callback always returns
         * three contiguous RIL_Data_Call_Response_v6 structures. */
        if (payload_length < 1 || !output || !output_length) return -1;
        size_t count = payload[0];
        if (count > 3 || payload_length < 1u + count * 2u ||
            output_capacity < 3u * sizeof(struct recon_ril_data_call_response) ||
            (uintptr_t)output % _Alignof(struct recon_ril_data_call_response) != 0)
            return -1;
        pthread_mutex_lock(&g_data_lock);
        data_initialize_locked();
        for (size_t i = 0; i < count; ++i) {
            unsigned cid = payload[1u + i * 2u];
            if (cid >= 1 && cid <= 3)
                g_data_channels[cid - 1].active = payload[2u + i * 2u];
        }
        pthread_mutex_unlock(&g_data_lock);
        return build_data_call_responses(output, output_capacity, 0, 3,
                                         output_length);
    }
    case RIL_RESPONSE_DATA_CALL_SETUP: {
        /* RxGPRS_ResCallStatus, 0x43290. The request path returns exactly one
         * v6 response. A failed activation is still a successful RIL callback
         * whose status/retry fields carry the PDP error. */
        if (!payload || payload_length < 3 || payload[0] < 1 || payload[0] > 3 ||
            !output || output_capacity < sizeof(struct recon_ril_data_call_response))
            return -1;
        unsigned cid = payload[0];
        if (payload[1] == 1)
            return build_data_call_responses(output, output_capacity, cid - 1u,
                                             1, output_length);
        struct recon_ril_data_call_response *response =
            (struct recon_ril_data_call_response *)output;
        memset(response, 0, sizeof(*response));
        response->status = pdp_fail_cause_ipc_to_ril(payload[2]);
        response->suggested_retry_time =
            pdp_suggested_retry_time(response->status);
        *output_length = sizeof(*response);
        return 0;
    }
    case RIL_RESPONSE_PHONE_LOCK: /* RxSEC_ResPhoneLock 0x47040 */
        if (payload_length < 2 || !output || output_capacity < sizeof(int))
            return -1;
        *(int *)output = payload[1];
        *output_length = sizeof(int);
        return 0;
    case RIL_RESPONSE_CALL_BARRING: { /* RxSS_ResCallBarring 0x53778 */
        if (payload_length < 2 || !output || output_capacity < sizeof(int))
            return -1;
        size_t count = payload[1];
        if (payload_length < 2u + count * 2u) return -1;
        int mask = 0;
        for (size_t i = 0; i < count; ++i)
            if (payload[3 + i * 2] == 2)
                mask |= ipc_class_to_ril(payload[2 + i * 2]);
        memcpy(output, &mask, sizeof(mask));
        *output_length = sizeof(mask);
        return 0;
    }
    case RIL_RESPONSE_CALL_FORWARD: { /* RxSS_CFConfiguration 0x52b1c */
        struct cf_info { int status, reason, service_class, toa;
                         char *number; int time_seconds; };
        enum { ENTRY = 0x57 };
        if (payload_length < 2 || !output) return -1;
        size_t count = payload[1];
        if (payload_length < 2u + count * ENTRY) return -1;
        if (count == 0) return 0;
        size_t need = count * (sizeof(void *) + sizeof(struct cf_info) + 0x60u);
        if (output_capacity < need ||
            (uintptr_t)output % _Alignof(struct cf_info) != 0)
            return -1;
        struct cf_info **list = (struct cf_info **)output;
        struct cf_info *records = (struct cf_info *)(list + count);
        char *strings = (char *)(records + count);
        uint8_t consumed[256] = {0};
        int reason = payload[0] >= 1 && payload[0] <= 6 ? payload[0] - 1 : 0xff;
        size_t produced = 0;
        for (size_t i = 0; i < count; ++i) {
            size_t j = i;
            while (j < count && consumed[j]) ++j;
            if (j == count) break;
            const uint8_t *e = payload + 2 + j * ENTRY;
            struct cf_info *record = &records[produced];
            memset(record, 0, sizeof(*record));
            record->status = e[1] != 1;
            record->reason = reason;
            int service = ipc_class_to_ril(e[0]);
            size_t number_length = e[3] < ENTRY - 5 ? e[3] : ENTRY - 5;
            char *number = strings + produced * 0x60u;
            memset(number, 0, 0x60);
            if (e[4] == 0x11) { /* international: prefix '+' */
                number[0] = '+';
                memcpy(number + 1, e + 5, number_length);
            } else {
                memcpy(number, e + 5, number_length);
            }
            record->number = number;
            record->toa = number[0] == '+' ? 0x91 : 0x81;
            record->time_seconds = e[2];
            consumed[j] = 1;
            if (service != 0 && count > 1) {
                /* Entries with the same number, time and status are merged
                 * into one record whose class is the sum. */
                for (size_t m = j + 1; m < count; ++m) {
                    const uint8_t *o = payload + 2 + m * ENTRY;
                    if (!consumed[m] && memcmp(e + 5, o + 5, o[3] < ENTRY - 5 ? o[3] : ENTRY - 5) == 0 &&
                        o[2] == e[2] && o[1] == e[1]) {
                        service += ipc_class_to_ril(o[0]);
                        consumed[m] = 1;
                    }
                }
            }
            record->service_class = service;
            list[produced] = record;
            ++produced;
        }
        *output_length = produced * sizeof(void *);
        return 0;
    }
    case RIL_RESPONSE_SIM_IO: { /* RxSEC_ResRSIMAccess 0x479b8 */
        struct sim_io_response { int sw1, sw2; char *response; };
        if (payload_length < 3 || !output ||
            output_capacity < sizeof(struct sim_io_response) + 2u * 255u + 2u ||
            (uintptr_t)output % _Alignof(struct sim_io_response) != 0)
            return -1;
        struct sim_io_response *io = (struct sim_io_response *)output;
        char *text = (char *)output + sizeof(*io);
        io->sw1 = payload[0];
        io->sw2 = payload[1];
        io->response = NULL;
        size_t count = payload[2];
        if (payload_length < 3u + count) return -1;
        const uint8_t *body = payload + 3;
        if (count != 0 && count >= 2 && body[0] == 0x62 &&
            (size_t)body[1] + 2u == count) {
            /* USIM FCP template -> 15-byte TS 51.011 EF GET RESPONSE. */
            uint8_t ef[15] = {0};
            ef[6] = 4; ef[9] = 0xff; ef[10] = 0xff; ef[11] = 1; ef[12] = 2;
            size_t fcp_length = body[1];
            const uint8_t *tlv = body + 2;
            size_t at = 0;
            for (int guard = 200; guard > 0 && at < fcp_length; --guard) {
                if (at + 1u >= count - 2u) break;
                uint8_t tag = tlv[at];
                uint8_t len = tlv[at + 1u];
                const uint8_t *value = tlv + at + 2u;
                size_t avail = count - 2u - (at + 2u);
                if (tag == 0x80 && avail >= 2) {
                    ef[2] = value[0]; ef[3] = value[1];
                } else if (tag == 0x83 && avail >= 2) {
                    ef[4] = value[0]; ef[5] = value[1];
                } else if (tag == 0x82 && avail >= 1) {
                    uint8_t descriptor = value[0];
                    unsigned structure = descriptor & 7u;
                    uint8_t mapped = descriptor;
                    if (structure == 1) mapped = 0;       /* transparent */
                    else if (structure == 2) mapped = 1;  /* linear fixed */
                    else if (structure == 6) mapped = 3;  /* cyclic */
                    ef[13] = mapped;
                    if (len < 3) ef[14] = 2;
                    else if (mapped != 0 && avail >= 4)
                        ef[14] = value[2] == 0 ? value[3] : 0xff;
                }
                at += (size_t)len + 2u;
            }
            hex_encode_lower(text, ef, sizeof(ef));
            io->response = text;
        } else if (count != 0) {
            hex_encode_lower(text, body, count);
            io->response = text;
        }
        *output_length = sizeof(*io);
        return 0;
    }
    case RIL_RESPONSE_LOCK_INFO: {
        /* RxSEC_ResLockInfo, 0x483c8: four byte fields widened to four ints. */
        if (!payload || payload_length < 4 || !output ||
            output_capacity < 4u * sizeof(int))
            return -1;
        int *values = (int *)output;
        for (size_t i = 0; i < 4; ++i) values[i] = payload[i];
        *output_length = 4u * sizeof(int);
        return 0;
    }
    }
    return -1;
}

int ril_handler_response_error(enum ril_response_kind kind,
                               const uint8_t *payload, size_t payload_length) {
    if (kind != RIL_RESPONSE_SMS_SEND) return RECON_RIL_E_SUCCESS;
    if (!payload || payload_length < 3) return RECON_RIL_E_GENERIC_FAILURE;
    uint16_t status = (uint16_t)payload[1] | ((uint16_t)payload[2] << 8);
    switch (status) {
    case 0:
        return RECON_RIL_E_SUCCESS;
    case 0x801b: case 0x8029: case 0x802a: case 0x802f:
    case 0x8062: case 0x806f:
        return RECON_RIL_E_SMS_SEND_FAIL_RETRY;
    case 0x0012: case 0x8016:
        return RECON_RIL_E_SIM_ABSENT;
    default:
        return RECON_RIL_E_GENERIC_FAILURE;
    }
}
