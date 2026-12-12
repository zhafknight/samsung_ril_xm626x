#include "ril_sat.h"

#include <string.h>

/* SIM Toolkit proactive-command handling reconstructed from
 * RxSAT_ProactiveCommand 0x5a868 and its satk_* helpers. */

/* Terminal-response template at 0x96086: {command details (5, copied from
 * the command)} 82 02 82 81 (device ids ME->UICC) 83 01 <result>. */
static const uint8_t kTerminalTemplate[12] = {0, 0, 0, 0, 0, 0x82, 0x02,
                                              0x82, 0x81, 0x83, 0x01, 0x00};

static void hex_lower(const uint8_t *in, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * n] = 0;
}

static void terminal_response(struct ril_sat_action *action,
                              const uint8_t *details, uint8_t result) {
    uint8_t tr[12];
    memcpy(tr, kTerminalTemplate, sizeof(tr));
    memcpy(tr, details, 5);
    tr[11] = result;
    hex_lower(tr, sizeof(tr), action->terminal_hex);
    action->terminal_response = 1;
}

/* The helpers walk simple TLVs starting after the D0 header and read past
 * the command when lengths are inconsistent; reads here are bounded by the
 * copied 0x100-byte buffer instead. */
static uint8_t at(const uint8_t *d, size_t i) { return i < 0x100 ? d[i] : 0; }

static int first_tlv(const uint8_t *d) { return d[1] == 0x81 ? 3 : 2; }

/* satk_find_invalid_tag 0x5927c: any 0xff tag rejects the command. */
static int invalid_tag(const uint8_t *d, unsigned total) {
    for (unsigned i = (unsigned)first_tlv(d); i < total;) {
        if (at(d, i) == 0xff) return 1;
        if (at(d, i + 1) == 0x81) i += at(d, i + 2) + 3u;
        else i += at(d, i + 1) + 2u;
    }
    return 0;
}

/* satk_find_invalid_text_id 0x592f4: a fixed malformed text-string
 * signature (0x0d 81 a1, total 0xb1, byte 0xb0 == 't'). */
static int invalid_text_id(const uint8_t *d, unsigned total) {
    for (unsigned i = (unsigned)first_tlv(d); i < total;) {
        if ((at(d, i) & 0x7f) == 0x0d)
            return at(d, i + 1) == 0x81 && at(d, i + 2) == 0xa1 &&
                   total == 0xb1 && at(d, 0xb0) == 't';
        i += at(d, i + 1) + 2u;
    }
    return 0;
}

/* satk_find_alpha_id 0x59030: length of the first text string/alpha id. */
static unsigned alpha_length(const uint8_t *d, unsigned total) {
    for (unsigned i = (unsigned)first_tlv(d); i < total;) {
        uint8_t tag = at(d, i) & 0x7f;
        if (tag == 0x0d || tag == 0x05)
            return at(d, i + 1) == 0x81 ? at(d, i + 2) : at(d, i + 1);
        i += at(d, i + 1) + 2u;
    }
    return 0;
}

/* satk_find_display_icons 0x590d4: a non-self-explanatory icon without an
 * alpha identifier is answered with result 0x32 and not forwarded. */
static int display_icons(const uint8_t *d, unsigned total,
                         struct ril_sat_action *action) {
    unsigned hdr = d[1] == 0x81 ? 2 : 1;
    for (unsigned i = hdr + 1; i < total;) {
        if ((at(d, i) & 0x7f) == 0x1e) {
            if ((at(d, i + 2) & 1) && alpha_length(d, total) == 0) {
                terminal_response(action, d + hdr + 1, 0x32);
                return -1;
            }
            return 0;
        }
        i += at(d, i + 1) + 2u;
    }
    return 0;
}

int ril_sat_proactive(const uint8_t *payload, size_t length,
                      struct ril_sat_action *action) {
    if (!payload || !action || length < 2) return -1;
    memset(action, 0, sizeof(*action));
    action->command_type = -1;
    unsigned total = payload[0] | (unsigned)payload[1] << 8;
    if (total > 0x100 || total > length - 2) return -1;
    uint8_t d[0x100] = {0};
    memcpy(d, payload + 2, total);

    /* satk_process_proactive_cmd 0x59bbc */
    if (d[0] != 0xd0) return 0;
    unsigned hdr;
    int unsupported_length = 0;
    if (d[1] & 0x80) {
        if (d[1] == 0x81) hdr = 2;
        else { hdr = 0; unsupported_length = 1; }
    } else {
        hdr = 1;
    }
    const uint8_t *details = d + hdr + 1;
    if (d[hdr] + hdr + 1 != total || invalid_text_id(d, total) ||
        invalid_tag(d, total)) {
        terminal_response(action, details, 0x32);
        return 0;
    }
    if (unsupported_length) return 0;
    if (!(hdr + 9 < total) || (d[hdr + 1] & 0x7f) != 1 || d[hdr + 2] != 3)
        return 0;
    int type = d[hdr + 4];
    action->command_type = type;
    int forward = 1;
    switch (type) {
    case 0x02: /* MORE TIME: satk_process_more_time answers it locally */
        terminal_response(action, details, 0x00);
        forward = 0;
        break;
    case 0x05: /* SET UP EVENT LIST: satk_process_setup_evt_list_cmd keeps
                * it in the RIL and hands the event list to the modem. */
        forward = 0;
        break;
    case 0x01: /* REFRESH: satk_process_refresh_cmd; mode 4 = UICC reset */
        if (d[hdr + 5] == 4) action->refresh_reset = 1;
        break;
    case 0x40: case 0x41: case 0x42: case 0x43: case 0x44:
        /* BIP channel commands with the CSC feature disabled: "command
         * beyond ME capabilities". */
        terminal_response(action, details, 0x30);
        return 0;
    default:
        break;
    }
    if (!forward) return 0;
    if (display_icons(d, total, action) < 0) return 0;
    hex_lower(d, total, action->proactive_hex);
    action->forward = 1;
    return 0;
}
