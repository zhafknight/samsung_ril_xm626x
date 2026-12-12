#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Verified in libsec-ril.so f645922b... at processIPC (0x20aac), the Tx*
 * family, and IPC_send_singleIPC:
 * u16le full_length; u8 mseq; u8 aseq; u8 group; u8 index; u8 type.
 * There is no checksum or end marker in this transport layer.
 */
#define SIPC4_HEADER_SIZE 7u
#define SIPC4_MAX_PACKET 65535u
#define SIPC4_RFS_MAX_PACKET (512u * 1024u)
#define SIPC4_GROUP_GENERIC_RESPONSE 0x80u
#define SIPC4_INDEX_GENERIC_RESPONSE 0x01u
struct sipc4_packet {
    uint16_t length;
    uint8_t mseq, aseq, group, index, type;
    const uint8_t *payload;
    size_t payload_size;
};
/* Return 0 on valid exactly-sized packet, negative on malformed input. */
int sipc4_decode(const uint8_t *buffer, size_t size, struct sipc4_packet *out);
/* Return number of bytes, negative when dst is too small or oversized. */
int sipc4_encode(uint8_t *dst, size_t capacity, const struct sipc4_packet *packet);
typedef void (*sipc4_packet_cb)(const struct sipc4_packet *packet, void *ctx);
struct sipc4_stream {
    uint8_t buffer[SIPC4_MAX_PACKET];
    size_t used;
    size_t expected;
    size_t accepted;
    size_t rejected;
};
void sipc4_stream_reset(struct sipc4_stream *p);
/* Accept arbitrary packet fragmentation / coalescing. On invalid size,
 * return -1 and clear the stream to force explicit caller resynchronization.
 */
int sipc4_stream_feed(struct sipc4_stream *p, const uint8_t *data, size_t len,
                      sipc4_packet_cb callback, void *context);

/* Original get_msg_sequence cycles through 1..254 and then returns 0. */
uint8_t sipc4_sequence_next(uint8_t *state);

struct sipc4_generic_response {
    uint8_t group;
    uint8_t index;
    uint16_t modem_error;
};
int sipc4_decode_generic_response(const struct sipc4_packet *packet,
                                  struct sipc4_generic_response *out);
int sipc4_modem_error_to_ril(uint16_t modem_error);

typedef void (*sipc4_rfs_cb)(const uint8_t *frame, size_t length, void *ctx);
struct sipc4_rfs_stream {
    uint8_t *buffer;
    size_t used;
    size_t expected;
    size_t capacity;
    size_t accepted;
    size_t rejected;
};
void sipc4_rfs_stream_init(struct sipc4_rfs_stream *stream);
void sipc4_rfs_stream_destroy(struct sipc4_rfs_stream *stream);
int sipc4_rfs_stream_feed(struct sipc4_rfs_stream *stream,
                          const uint8_t *data, size_t length,
                          sipc4_rfs_cb callback, void *context);
#ifdef __cplusplus
}
#endif
