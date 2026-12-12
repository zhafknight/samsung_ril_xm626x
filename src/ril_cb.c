#include "ril_cb.h"

#include <pthread.h>
#include <string.h>

/* Field names follow the blob context offsets. */
static pthread_mutex_t g_cb_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_bitmap[2][125];  /* 0xb88: ids 0..999 / (0x1100..0x112f)-4000 */
static uint8_t g_enable;          /* 0xabb */
static uint8_t g_selection;       /* 0xabc */
static uint8_t g_max;             /* 0xabd: list capacity reported by the CP */
static uint8_t g_count;           /* 0xabe */
static uint8_t g_partial;         /* 0xabf */
static uint16_t g_list[100];      /* 0xac0, 200 bytes */
static uint8_t g_all_flag;        /* 0xc82 */

void ril_cb_reset(void) {
    pthread_mutex_lock(&g_cb_lock);
    memset(g_bitmap, 0, sizeof(g_bitmap));
    g_enable = g_selection = g_max = g_count = g_partial = g_all_flag = 0;
    memset(g_list, 0, sizeof(g_list));
    pthread_mutex_unlock(&g_cb_lock);
}

void ril_cb_observe(const struct sipc4_packet *packet) {
    /* Frame length must exceed 7, i.e. at least one payload byte; the blob
     * then reads payload[0..3] and count u16 ids starting at payload[4]. */
    if (!packet || packet->group != 4 || packet->index != 14 ||
        packet->type != 2 || !packet->payload || packet->payload_size < 4)
        return;
    pthread_mutex_lock(&g_cb_lock);
    g_max = packet->payload[2];
    g_count = packet->payload[3];
    if (g_count > 100) g_count = 100;
    for (size_t i = 0; i < g_count; ++i) {
        size_t at = 4u + 2u * i;
        g_list[i] = at + 1u < packet->payload_size
                        ? (uint16_t)(packet->payload[at] | (packet->payload[at + 1u] << 8))
                        : 0;
    }
    pthread_mutex_unlock(&g_cb_lock);
}

static int is_duplicated(unsigned id, int selected) { /* 0x2b92c */
    for (unsigned i = 0; i < g_count; ++i) {
        if (g_list[i] == id) {
            if (selected == 0) g_list[i] = 0xffff;
            return 1;
        }
    }
    return 0;
}

static void remove_channel(void) { /* 0x2b962 */
    uint16_t compact[100] = {0};
    unsigned removed = 0;
    for (unsigned i = 0; i < g_count; ++i) {
        if (g_list[i] == 0xffff) ++removed;
        else compact[i - removed] = g_list[i];
    }
    memcpy(g_list, compact, sizeof(g_list));
    g_count = (uint8_t)(g_count - removed);
}

static void append_channel(unsigned id) {
    if (g_count < 100) g_list[g_count++] = (uint16_t)id;
}

static void write_single_channel(int selected, unsigned id) { /* 0x2bad4 */
    if (!is_duplicated(id, selected)) append_channel(id);
    else if (selected == 0) remove_channel();
}

static void write_range_channel(int selected, int from, int to) { /* 0x2b9c0 */
    if (selected != 0) {
        int free_slots = (int)g_max - (int)g_count;
        int last = to - from < free_slots ? to : free_slots + from;
        for (int id = from; id <= last; ++id)
            if (!is_duplicated((unsigned)id, selected)) append_channel((unsigned)id);
        return;
    }
    for (int id = from; id <= to; ++id)
        for (unsigned i = 0; i < g_count; ++i)
            if (g_list[i] == (unsigned)id) g_list[i] = 0xffff;
    remove_channel();
}

static void add_filter(int from, int to, int selected) { /* 0x2bb5c */
    for (int id = from; id <= to; ++id) {
        int table, bit;
        if (id < 1000) { table = 0; bit = id; }
        else if ((unsigned)(id - 0x1100) < 0x30u) { table = 1; bit = id - 4000; }
        else continue;
        uint8_t mask = (uint8_t)(1u << (bit & 7));
        if (selected == 0) g_bitmap[table][bit >> 3] &= (uint8_t)~mask;
        else g_bitmap[table][bit >> 3] |= mask;
    }
    if (selected == 1 && g_count == g_max) return; /* list full: log only */
    if (from == to) write_single_channel(selected, (unsigned)from);
    else write_range_channel(selected, from, to);
}

int ril_cb_apply_config(const struct ril_cb_entry *entries, size_t count) {
    int result = 0;
    pthread_mutex_lock(&g_cb_lock);
    for (size_t i = 0; i < count; ++i) {
        int from = entries[i].from, to = entries[i].to;
        int selected = (signed char)entries[i].selected;
        if ((from | to) < 0 || to > 7000 || from > 7000) { result = 2; break; }
        if (from == 0 && to == 999) {
            if (selected == 0) {
                memset(g_bitmap, 0, sizeof(g_bitmap));
                g_all_flag = 2;
                memset(g_list, 0, sizeof(g_list)); /* resetChannel */
            } else {
                memset(g_bitmap, 0xff, sizeof(g_bitmap));
                g_all_flag = 1;
            }
            g_partial = 0;
            continue;
        }
        if (from == to || (to < 999 && from < 999)) g_partial = 1;
        add_filter(from, to, selected);
        if ((unsigned)(to - 0x1130) < 2000u) {
            if (selected != 0) g_all_flag = 1;
            else if (!(to < 0x18ff || from > 0x112f)) g_all_flag = 2;
        }
    }
    pthread_mutex_unlock(&g_cb_lock);
    return result;
}

static size_t serialize_locked(uint8_t *payload, size_t capacity);

static int bitmap_bit(int table, int bit) {
    return (g_bitmap[table][bit >> 3] >> (bit & 7)) & 1;
}

size_t ril_cb_build_activation(uint8_t *payload, size_t capacity) {
    pthread_mutex_lock(&g_cb_lock);
    int cb = 0, cmas = 0, etws = 0;
    for (int i = 0; i < 125; ++i) if (g_bitmap[0][i]) cb = 1;
    for (int bit = 0x172; bit < 400; ++bit) if (bitmap_bit(1, bit)) cmas = 1;
    for (int bit = 0x160; bit < 0x165; ++bit) if (bitmap_bit(1, bit)) etws = 1;
    uint8_t selection;
    if (etws) {
        g_enable = 1; selection = 1;
    } else if (!cb) {
        if (!cmas && g_all_flag != 1) { g_enable = 2; selection = g_partial ? 2 : 1; }
        else { g_enable = 1; selection = 0xa0; }
    } else {
        if (!cmas && g_all_flag != 1) { g_enable = 1; selection = g_partial ? 2 : 1; }
        else { g_enable = 1; selection = 0xb0; }
    }
    g_selection = selection;
    size_t length = serialize_locked(payload, capacity);
    pthread_mutex_unlock(&g_cb_lock);
    return length;
}

size_t ril_cb_set_config(uint8_t enable, uint8_t selection, uint8_t count,
                         const uint8_t *ids, size_t id_bytes, int have_ids,
                         uint8_t *payload, size_t capacity) {
    pthread_mutex_lock(&g_cb_lock);
    g_enable = enable;
    g_selection = selection;
    g_count = count > 100 ? 100 : count;
    if (have_ids) {
        memset(g_list, 0, (size_t)g_count * 2u);
        if (id_bytes > sizeof(g_list)) id_bytes = sizeof(g_list);
        for (size_t i = 0; i < id_bytes; ++i) {
            uint16_t *slot = &g_list[i / 2u];
            if (i % 2u == 0) *slot = (uint16_t)((*slot & 0xff00u) | ids[i]);
            else *slot = (uint16_t)((*slot & 0x00ffu) | (ids[i] << 8));
        }
    }
    size_t length = serialize_locked(payload, capacity);
    pthread_mutex_unlock(&g_cb_lock);
    return length;
}

/* TxSMS_SetCBConfiguration 0x4b1a8: {enable, selection, max, max u16 ids};
 * selection 0xb0 or 1 sends every slot as 0xffff, otherwise the first
 * count ids followed by 0xffff padding. */
static size_t serialize_locked(uint8_t *payload, size_t capacity) {
    uint8_t selection = g_selection;
    size_t length = 3u + 2u * g_max;
    if (length > capacity) length = capacity & ~(size_t)1;
    memset(payload, 0, length);
    payload[0] = g_enable;
    payload[1] = g_selection;
    payload[2] = g_max;
    for (unsigned i = 0; 3u + 2u * i + 1u < length && i < g_max; ++i) {
        uint16_t id = 0xffff;
        if (selection != 0xb0 && selection != 1 && i < g_count) id = g_list[i];
        payload[3u + 2u * i] = (uint8_t)id;
        payload[3u + 2u * i + 1u] = (uint8_t)(id >> 8);
    }
    return length;
}
