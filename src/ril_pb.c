#include "ril_pb.h"

#include <pthread.h>
#include <string.h>

static pthread_mutex_t g_pb_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_pb_first;      /* global written through WaitForExpectedCmd */
static int g_pb_min_index;  /* 0xea8 */
static int g_pb_max_index;  /* 0xeac */
static int g_pb_eb0;        /* 0xeb0 */
static int g_pb_eb4;        /* 0xeb4 */

uint8_t ril_pb_storage(int file_id, uint8_t sim_card_type) {
    switch (file_id) {
    case 0x6f3a: return sim_card_type == 2 ? 12 : 10;
    case 0x6f3b: return 3;
    case 0x6f40: return 8;
    case 0x6f49: return 11;
    default: return 0x11;
    }
}

static unsigned u16le(const uint8_t *p) { return (unsigned)(p[0] | (p[1] << 8)); }

void ril_pb_observe(const struct sipc4_packet *packet) {
    if (!packet || packet->group != 6 || packet->index != 4 ||
        packet->type != 2 || !packet->payload || packet->payload_size < 10)
        return;
    const uint8_t *p = packet->payload;
    pthread_mutex_lock(&g_pb_lock);
    g_pb_first = (int)u16le(p + 2);
    g_pb_min_index = (int)u16le(p + 2);
    g_pb_max_index = (int)u16le(p + 4);
    g_pb_eb4 = (int)u16le(p + 6);
    g_pb_eb0 = (int)u16le(p + 8);
    pthread_mutex_unlock(&g_pb_lock);
}

int ril_pb_index_in_range(int index) {
    pthread_mutex_lock(&g_pb_lock);
    int in_range = g_pb_min_index <= index && index <= g_pb_max_index;
    pthread_mutex_unlock(&g_pb_lock);
    return in_range;
}

int ril_pb_decode_storage(const uint8_t *payload, size_t length, void *output,
                          size_t capacity, size_t *output_length) {
    if (!payload || length < 6 || !output || capacity < 5 * sizeof(int32_t))
        return -1;
    int32_t values[5];
    values[0] = (int32_t)u16le(payload + 2);
    values[1] = (int32_t)u16le(payload + 4);
    pthread_mutex_lock(&g_pb_lock);
    values[2] = g_pb_first;
    values[3] = g_pb_eb0;
    values[4] = g_pb_eb4;
    pthread_mutex_unlock(&g_pb_lock);
    memcpy(output, values, sizeof(values));
    *output_length = sizeof(values);
    return 0;
}

/* ---- access (TxPB_PhoneBookAccess) ---- */

static size_t put_anr(uint8_t *at, uint8_t tag, const char *text) {
    size_t n = strlen(text);
    at[0] = tag;
    at[4] = 2;
    if (text[0] == '+') {
        at[1] = (uint8_t)(n + 1u);
        at[2] = (uint8_t)((n + 1u) >> 8);
        at[3] = 0x11;
        memcpy(at + 5, text + 1, n - 1u);
        return n - 1u + 5u;
    }
    at[1] = (uint8_t)(n + 2u);
    at[2] = (uint8_t)(-(int)((n + 2u) >> 8)); /* the blob negates the high byte */
    at[3] = 0x21;
    memcpy(at + 5, text, n);
    return n + 5u;
}

size_t ril_pb_build_access(uint8_t storage, const struct ril_pb_access *access,
                           uint8_t *payload, size_t capacity) {
    if (!access || !payload) return 0;
    const char *number = access->number ? access->number : "";
    size_t anr = access->anr ? strlen(access->anr) + 5u : 0;
    size_t anr_b = access->anr_b ? strlen(access->anr_b) + 5u : 0;
    size_t anr_c = access->anr_c ? strlen(access->anr_c) + 5u : 0;
    size_t alpha_length = access->alpha_length > 0 ? (size_t)access->alpha_length : 0;
    size_t email_length = access->email_length > 0 ? (size_t)access->email_length : 0;
    /* Header length = 0x1c + lengths, independent of what is encoded. */
    size_t frame = 0x1cu + anr + alpha_length + email_length + anr_b + anr_c +
                   strlen(number);
    size_t length = frame - 7u;
    if (length > capacity || length < 5u || frame > 0x310) return 0;
    memset(payload, 0, length);
    payload[0] = 1;
    payload[1] = (uint8_t)access->command;
    payload[2] = storage;
    unsigned index = (unsigned)access->index & 0xffffu;
    if (access->command == 1) index = 0xffff;
    payload[3] = (uint8_t)index;
    payload[4] = (uint8_t)(index >> 8);
    if (access->command == 2) return length;

    char *edit = access->number;
    for (size_t i = 0; edit && edit[i]; ++i) {
        if (edit[i] == ',') edit[i] = 'p';
        else if (edit[i] == ';') edit[i] = 'w';
    }
    uint8_t body[0x310];
    memset(body, 0, sizeof(body));
    size_t at = 0;
    if (storage < 13 && ((1u << storage) & 0x1000u)) {
        if (access->alpha) {
            body[at] = 1;
            body[at + 1] = (uint8_t)(alpha_length + 1u);
            body[at + 2] = (uint8_t)((alpha_length + 1u) >> 8);
            body[at + 3] = (uint8_t)access->alpha_dcs;
            memcpy(body + at + 4, access->alpha, alpha_length);
            at += alpha_length + 4u;
        }
        if (access->number) {
            char *plus = strchr(access->number, '+');
            if (plus) memmove(plus, plus + 1, strlen(plus));
            size_t n = strlen(access->number);
            body[at] = 2;
            body[at + 1] = (uint8_t)(n + 1u);
            body[at + 2] = (uint8_t)((n + 1u) >> 8);
            body[at + 3] = plus ? 0x11 : 1;
            memcpy(body + at + 4, access->number, n);
            at += n + 4u;
        }
        if (access->email && (email_length != 0 || access->command != 1)) {
            body[at] = 4;
            body[at + 1] = (uint8_t)(email_length + 1u);
            body[at + 2] = (uint8_t)((email_length + 1u) >> 8);
            body[at + 3] = 2;
            memcpy(body + at + 4, access->email, email_length);
            at += email_length + 4u;
        }
        if (access->anr) at += put_anr(body + at, 3, access->anr);
        if (access->anr_b) at += put_anr(body + at, 8, access->anr_b);
        if (access->anr_c) at += put_anr(body + at, 9, access->anr_c);
        body[at++] = 0xff;
    } else if (storage < 13 && ((1u << storage) & 0xd1cu)) {
        if (access->number) {
            char *plus = strchr(access->number, '+');
            if (plus) memmove(plus, plus + 1, strlen(plus));
            size_t n = strlen(access->number);
            body[at] = (uint8_t)n;
            body[at + 1] = plus ? 0x11 : 1;
            memcpy(body + at + 2, access->number, n);
            at += n + 2u;
        }
        if (access->alpha) {
            body[at] = (uint8_t)alpha_length;
            body[at + 1] = (uint8_t)access->alpha_dcs;
            memcpy(body + at + 2, access->alpha, alpha_length);
            at += alpha_length + 2u;
        }
    }
    size_t copy = at < length - 5u ? at : length - 5u;
    memcpy(payload + 5, body, copy);
    return length;
}

/* ---- entry (RxPB_ResPhoneBookGetEntry) ---- */

struct arena { char *next; char *end; };

static char *arena_alloc(struct arena *a, size_t n) {
    if ((size_t)(a->end - a->next) < n) return NULL;
    char *p = a->next;
    a->next += n;
    return p;
}

static int is_digit(char c) { return (unsigned char)(c - '0') < 10u; }

/* Moves the leading '+' behind an SS prefix such as "*21*" (and one more
 * field after "*36"), scanning up to `bound` characters as the blob does. */
static void place_plus(char *text, int bound) {
    if (text[1] != '#' && text[1] != '*') return;
    int i = 2;
    while (i < bound && !is_digit(text[i])) ++i;
    if (i < bound) {
        while (i < bound && is_digit(text[i])) ++i;
        while (i < bound && !is_digit(text[i])) ++i;
    }
    if (bound > 2 && strncmp(text + 1, "*36", 3) == 0) {
        while (i < bound && is_digit(text[i])) ++i;
        while (i < bound && !is_digit(text[i])) ++i;
    }
    if (i < 1) return;
    memmove(text, text + 1, (size_t)(i - 1));
    text[i - 1] = '+';
}

/* Number text: TON 1 gets a '+' prefix (a leading '+' in the data is
 * dropped).  Returns the string and its reported length. */
static char *read_number(struct arena *a, const uint8_t *data, int length,
                         int ton, int *reported, int *skipped_plus) {
    *skipped_plus = 0;
    if (length < 0) length = 0;
    if (ton == 1) {
        char *text = arena_alloc(a, (size_t)length + 2u);
        if (!text) return NULL;
        text[0] = '+';
        int n = length;
        if (n > 0 && data[0] == '+') { ++data; --n; *skipped_plus = 1; }
        memcpy(text + 1, data, (size_t)(n > 0 ? n : 0));
        text[n + 1] = '\0';
        *reported = n + 1;
        place_plus(text, length);
        return text;
    }
    char *text = arena_alloc(a, (size_t)length + 1u);
    if (!text) return NULL;
    memcpy(text, data, (size_t)length);
    text[length] = '\0';
    *reported = length;
    return text;
}

static char *read_alpha(struct arena *a, const uint8_t *data, int length,
                        int dcs) {
    if (length < 0) length = 0;
    char *text = arena_alloc(a, (size_t)length * 2u + 1u);
    if (!text) return NULL;
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < length; ++i) {
        /* dcs 3 (UCS-2) is byte-swapped in place first (FUN_00067cd0). */
        int j = (dcs == 3) ? (i ^ 1) : i;
        if (dcs == 3 && j >= length) j = i;
        uint8_t b = data[j];
        text[2 * i] = digits[b >> 4];
        text[2 * i + 1] = digits[b & 15];
    }
    text[2 * length] = '\0';
    return text;
}

int ril_pb_decode_entry(const uint8_t *payload, size_t length, void *output,
                        size_t capacity, size_t *output_length) {
    if (!payload || length < 7 || !output || !output_length ||
        (uintptr_t)output % _Alignof(struct ril_pb_entry) != 0 ||
        capacity < sizeof(struct ril_pb_entry))
        return -1;
    struct ril_pb_entry entry;
    memset(&entry, 0, sizeof(entry));
    entry.index = (int)u16le(payload + 3);
    entry.next_index = (int)u16le(payload + 5);
    struct arena a = {(char *)output + sizeof(entry), (char *)output + capacity};
    const uint8_t *end = payload + length;
    unsigned storage = payload[2];
    unsigned bit = storage <= 12 ? 1u << storage : 0;
    if (bit & 0xd1cu) {
        /* 2G record: {len, TON, number[len], alpha_len, dcs, alpha}. */
        if (length < 9) return -1;
        int n = payload[7];
        int ton = (payload[8] & 0x7f) >> 4;
        const uint8_t *data = payload + 9;
        if (data + n + 2 > end) return -1;
        int skipped = 0;
        entry.number_type[0] = ton;
        entry.number[0] = read_number(&a, data, n, ton, &entry.number_length[0],
                                      &skipped);
        const uint8_t *alpha = data + skipped + n;
        if (alpha + 2 > end) return -1;
        int alpha_length = alpha[0];
        int dcs = alpha[1];
        if (dcs == 3 && (alpha_length & 1)) --alpha_length;
        if (alpha + 2 + alpha_length > end) return -1;
        entry.alpha_length[0] = alpha_length;
        entry.alpha_dcs[0] = dcs;
        entry.alpha[0] = read_alpha(&a, alpha + 2, alpha_length, dcs);
        if (!entry.number[0] || !entry.alpha[0]) return -1;
    } else if (bit & 0x1040u) {
        /* 3G record: TLVs from payload[7] until 0xff. */
        const uint8_t *p = payload + 7;
        while (p < end && *p != 0xff) {
            uint8_t tag = *p;
            if (tag < 0xe && ((1u << tag) & 0x3c40u)) {
                if (p + 3 > end) return -1;
                p += 1u + 2u + u16le(p + 1);
                continue;
            }
            if (tag < 0xe && ((1u << tag) & 0x30cu)) {
                if (p + 5 > end) return -1;
                int slot = tag == 2 ? 0 : tag == 3 ? 1 : tag == 8 ? 2 : 3;
                int extra = tag != 2;
                int n = (int)u16le(p + 1) - (extra ? 2 : 1);
                if (n < 0) n = 0;
                int ton = (p[3] & 0x7f) >> 4;
                const uint8_t *data = p + 4 + extra;
                if (data + n > end) return -1;
                int skipped = 0;
                entry.number_type[slot] = ton;
                entry.number[slot] = read_number(&a, data, n, ton,
                                                 &entry.number_length[slot],
                                                 &skipped);
                if (!entry.number[slot]) return -1;
                p = data + skipped + n;
                continue;
            }
            if (tag < 0xe && ((1u << tag) & 0x32u)) {
                if (p + 4 > end) return -1;
                int slot = tag == 1 ? 0 : tag == 5 ? 1 : 2;
                int n = (int)u16le(p + 1) - 1;
                if (n < 0) n = 0;
                int dcs = p[3];
                if (p + 4 + n > end) return -1;
                entry.alpha_length[slot] = n;
                entry.alpha_dcs[slot] = dcs;
                entry.alpha[slot] = read_alpha(&a, p + 4, n, dcs);
                if (!entry.alpha[slot]) return -1;
                p += 4 + n;
                continue;
            }
            ++p; /* unknown tag byte: consumed alone */
        }
    }
    /* LAB_00068704: pause/wait characters in the first number. */
    if (entry.number_length[0] != 0 && entry.number[0]) {
        for (char *c = entry.number[0]; *c; ++c) {
            if (*c == 'p') *c = ',';
            else if (*c == 'w') *c = ';';
        }
    }
    memcpy(output, &entry, sizeof(entry));
    *output_length = sizeof(entry);
    return 0;
}
