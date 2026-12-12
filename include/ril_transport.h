#pragma once
#include "sipc4.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum ril_transport_event {
    RIL_TRANSPORT_CONNECTED = 1,
    RIL_TRANSPORT_DISCONNECTED = 2,
    RIL_TRANSPORT_PHONE_OFF = 3,
    RIL_TRANSPORT_PHONE_RESET = 4
};

typedef void (*ril_transport_ipc_cb)(const struct sipc4_packet *packet, void *ctx);
typedef void (*ril_transport_rfs_cb)(const uint8_t *frame, size_t length, void *ctx);
typedef void (*ril_transport_event_cb)(enum ril_transport_event event, void *ctx);

struct ril_transport_callbacks {
    ril_transport_ipc_cb ipc;
    ril_transport_rfs_cb rfs;
    ril_transport_event_cb event;
    void *context;
};

void ril_transport_set_callbacks(const struct ril_transport_callbacks *callbacks);
int ril_transport_boot_modem(void);
int ril_transport_start(void);
void ril_transport_stop(void);
int ril_transport_is_connected(void);
int ril_transport_send(uint8_t group, uint8_t index, uint8_t type,
                       const void *payload, size_t payload_length,
                       uint8_t *sequence_out);
int ril_transport_send_rfs(const void *frame, size_t frame_length);

struct ril_transport_stats {
    unsigned long bytes_ipc;
    unsigned long bytes_rfs;
    unsigned long tx_bytes_ipc;
    unsigned long tx_bytes_rfs;
    unsigned long ipc_frames;
    unsigned long rfs_frames;
    unsigned long ipc_rejected;
    unsigned long rfs_rejected;
    unsigned long reconnects;
};
void ril_transport_get_stats(struct ril_transport_stats *out);

#ifdef __cplusplus
}
#endif
