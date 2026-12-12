#pragma once
#include "legacy_ril_abi.h"
#include "ril_transport.h"
#include "sipc4.h"

int ril_request_engine_init(const RIL_Env *env);
void ril_request_submit(int request, const void *data, size_t length, RIL_Token token);
void ril_request_cancel(RIL_Token token);
int ril_request_radio_state(void);
int ril_request_internal_radio_state(void);
void ril_request_set_radio_state(int state);
void ril_request_receive_ipc(const struct sipc4_packet *packet, void *context);
/* Run a 14/03 proactive-command payload through the STK path. */
void ril_request_process_proactive(const uint8_t *payload, size_t length);
void ril_request_receive_transport_event(enum ril_transport_event event, void *context);
