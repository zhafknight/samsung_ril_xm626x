#pragma once
#include <stddef.h>
#include <stdint.h>

/* Result of RxSAT_ProactiveCommand / satk_process_proactive_cmd (0x5a868,
 * 0x59bbc) for one 14/03 indication payload {u16 length, BER-TLV D0 ...}. */
struct ril_sat_action {
    int forward;              /* send UNSOL_STK_PROACTIVE_COMMAND (1013) */
    char proactive_hex[2 * 0x100 + 1];
    int terminal_response;    /* RequestInternalRequest(... TERMINAL_RESPONSE) */
    char terminal_hex[2 * 12 + 1];
    int refresh_reset;        /* REFRESH mode 4: UNSOL_SIM_REFRESH {2, 0} */
    int command_type;         /* command-details type, -1 when absent */
};

/* Decode a proactive-command payload.  Returns 0 on success (see action),
 * -1 when the payload is malformed. */
int ril_sat_proactive(const uint8_t *payload, size_t length,
                      struct ril_sat_action *action);
