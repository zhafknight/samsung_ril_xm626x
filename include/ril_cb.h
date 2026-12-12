#pragma once
/* GSM cell-broadcast filter state reconstructed from requestSet/Get/Activation
 * GsmBroadcastSms*, addCbChannelFilter, writeSingle/RangeChannel,
 * isDuplicated, removeChannel, is{Cb,Cmas,Etws}CbFilterConfigured and
 * RxSMS_ResCBConfiguration / TxSMS_SetCBConfiguration. */
#include <stddef.h>
#include <stdint.h>
#include "sipc4.h"

struct ril_cb_entry { int from, to; unsigned char selected; };

void ril_cb_reset(void);
/* RxSMS_ResCBConfiguration 0x4a55c: cache max/count/channel list from a
 * 4/14 response. */
void ril_cb_observe(const struct sipc4_packet *packet);
/* requestSetGsmBroadcastSmsConfig loop: 0 on success, 2 (GENERIC_FAILURE)
 * at the first out-of-range entry (entries before it stay applied). */
int ril_cb_apply_config(const struct ril_cb_entry *entries, size_t count);
/* requestGsmSmsBroadcastActivation + TxSMS_SetCBConfiguration: compute the
 * selection state and the 4/14 SET payload; returns payload length. */
size_t ril_cb_build_activation(uint8_t *payload, size_t capacity);
/* requestSetCellBroadcastConfig 0x2c040: store enable (0xabb), selection
 * (0xabc), count (0xabe) and, when given, the raw little-endian id bytes at
 * 0xac0; then TxSMS_SetCBConfiguration serializes the stored state. */
size_t ril_cb_set_config(uint8_t enable, uint8_t selection, uint8_t count,
                         const uint8_t *ids, size_t id_bytes, int have_ids,
                         uint8_t *payload, size_t capacity);
