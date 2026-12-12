#include "sipc4.h"
#include <stdlib.h>
#include <string.h>

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
int sipc4_decode(const uint8_t *buffer, size_t size, struct sipc4_packet *out) {
    if (!buffer || !out || size < SIPC4_HEADER_SIZE || size > SIPC4_MAX_PACKET)
        return -1;
    uint16_t length = le16(buffer);
    if (length != size || length < SIPC4_HEADER_SIZE) return -2;
    out->length = length;
    out->mseq = buffer[2]; out->aseq = buffer[3];
    out->group = buffer[4]; out->index = buffer[5]; out->type = buffer[6];
    out->payload = buffer + SIPC4_HEADER_SIZE;
    out->payload_size = size - SIPC4_HEADER_SIZE;
    return 0;
}
int sipc4_encode(uint8_t *dst, size_t capacity, const struct sipc4_packet *packet) {
    if (!dst || !packet || (packet->payload_size && !packet->payload) ||
        packet->payload_size > SIPC4_MAX_PACKET - SIPC4_HEADER_SIZE)
        return -1;
    size_t length = packet->payload_size + SIPC4_HEADER_SIZE;
    if (capacity < length) return -2;
    dst[0] = (uint8_t)length; dst[1] = (uint8_t)(length >> 8);
    dst[2] = packet->mseq; dst[3] = packet->aseq;
    dst[4] = packet->group; dst[5] = packet->index; dst[6] = packet->type;
    if (packet->payload_size) memcpy(dst + SIPC4_HEADER_SIZE, packet->payload, packet->payload_size);
    return (int)length;
}
void sipc4_stream_reset(struct sipc4_stream *p) {
    if (!p) return;
    p->used = 0;
    p->expected = 0;
}
int sipc4_stream_feed(struct sipc4_stream *p, const uint8_t *data, size_t len,
                      sipc4_packet_cb callback, void *context) {
    if (!p || (len && !data)) return -1;
    size_t idx = 0;
    while (idx < len) {
        size_t goal = p->expected ? p->expected : 2;
        size_t remaining = goal - p->used;
        size_t chunk = len - idx;
        if (chunk > remaining) chunk = remaining;
        memcpy(p->buffer + p->used, data + idx, chunk);
        idx += chunk;
        p->used += chunk;
        if (!p->expected && p->used == 2) {
            p->expected = le16(p->buffer);
            if (p->expected < SIPC4_HEADER_SIZE || p->expected > SIPC4_MAX_PACKET) {
                p->rejected++;
                sipc4_stream_reset(p);
                return -1;
            }
        }
        if (p->expected && p->used == p->expected) {
            struct sipc4_packet packet;
            if (sipc4_decode(p->buffer, p->expected, &packet) != 0) {
                p->rejected++;
                sipc4_stream_reset(p);
                return -1;
            }
            if (callback) callback(&packet, context);
            p->accepted++;
            sipc4_stream_reset(p);
        }
    }
    return 0;
}

uint8_t sipc4_sequence_next(uint8_t *state) {
    if (!state) return 0;
    if (*state > 0xfdu) *state = 0;
    else ++*state;
    return *state;
}

int sipc4_decode_generic_response(const struct sipc4_packet *packet,
                                  struct sipc4_generic_response *out) {
    if (!packet || !out || packet->group != SIPC4_GROUP_GENERIC_RESPONSE ||
        packet->index != SIPC4_INDEX_GENERIC_RESPONSE || packet->payload_size < 5)
        return -1;
    out->group = packet->payload[0];
    out->index = packet->payload[1];
    out->modem_error = le16(packet->payload + 3);
    return 0;
}

/* Exact switch recovered from convertGenCmdError at 0x22bc4. */
int sipc4_modem_error_to_ril(uint16_t error) {
    switch (error) {
    case 0x8000: return 0;
    case 0x8004: return 8;
    case 0x800d: return 21;
    case 10: return 20;
    case 15: return 24;
    case 13:
    case 14:
    case 0x800e: return 2;
    case 17: return 4;
    case 18: return 5;
    case 12:
    case 16:
    case 0x8125:
    case 0x8126: return 3;
    case 21: return 22;
    case 3: return 1000;
    case 24: return 1003;
    case 26: return 1004;
    case 25: return 1005;
    case 27: return 1006;
    case 111: return 26;
    case 20:
    case 23: return 11;
    default: return 9999;
    }
}

void sipc4_rfs_stream_init(struct sipc4_rfs_stream *stream) {
    if (stream) memset(stream, 0, sizeof(*stream));
}

void sipc4_rfs_stream_destroy(struct sipc4_rfs_stream *stream) {
    if (!stream) return;
    free(stream->buffer);
    memset(stream, 0, sizeof(*stream));
}

static int rfs_reserve(struct sipc4_rfs_stream *stream, size_t capacity) {
    if (capacity <= stream->capacity) return 0;
    uint8_t *next = (uint8_t *)realloc(stream->buffer, capacity);
    if (!next) return -1;
    stream->buffer = next;
    stream->capacity = capacity;
    return 0;
}

int sipc4_rfs_stream_feed(struct sipc4_rfs_stream *stream,
                          const uint8_t *data, size_t length,
                          sipc4_rfs_cb callback, void *context) {
    if (!stream || (length && !data)) return -1;
    size_t offset = 0;
    while (offset < length) {
        size_t goal = stream->expected ? stream->expected : 4u;
        if (rfs_reserve(stream, goal) < 0) return -2;
        size_t take = goal - stream->used;
        if (take > length - offset) take = length - offset;
        memcpy(stream->buffer + stream->used, data + offset, take);
        stream->used += take;
        offset += take;
        if (!stream->expected && stream->used == 4u) {
            stream->expected = le32(stream->buffer);
            if (stream->expected < 4u || stream->expected > SIPC4_RFS_MAX_PACKET) {
                stream->rejected++;
                stream->used = stream->expected = 0;
                return -1;
            }
            if (rfs_reserve(stream, stream->expected) < 0) return -2;
        }
        if (stream->expected && stream->used == stream->expected) {
            if (callback) callback(stream->buffer, stream->expected, context);
            stream->accepted++;
            stream->used = stream->expected = 0;
        }
    }
    return 0;
}
