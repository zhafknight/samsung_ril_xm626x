#include "ril_rfs.h"

#include <pthread.h>
#include <string.h>

static pthread_mutex_t g_rfs_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ril_rfs_dispatch_stats g_rfs_stats;

static uint32_t get_u32le(const uint8_t *bytes) {
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

int ril_rfs_dispatch(const uint8_t *frame, size_t length,
                     struct ril_rfs_request *request) {
    if (!frame || length < 6 || get_u32le(frame) != length) {
        pthread_mutex_lock(&g_rfs_lock);
        ++g_rfs_stats.malformed;
        pthread_mutex_unlock(&g_rfs_lock);
        return -1;
    }
    uint8_t command = frame[4];
    if (command < RIL_RFS_NV_READ || command > RIL_RFS_NV_WRITE_ALL) {
        pthread_mutex_lock(&g_rfs_lock);
        ++g_rfs_stats.unknown;
        pthread_mutex_unlock(&g_rfs_lock);
        return 0;
    }
    if (request) {
        request->command = (enum ril_rfs_command)command;
        request->sequence = frame[5];
        request->payload = frame + 6;
        request->payload_length = length - 6;
    }
    pthread_mutex_lock(&g_rfs_lock);
    ++g_rfs_stats.commands[command];
    pthread_mutex_unlock(&g_rfs_lock);
    return 1;
}

void ril_rfs_get_dispatch_stats(struct ril_rfs_dispatch_stats *out) {
    if (!out) return;
    pthread_mutex_lock(&g_rfs_lock);
    *out = g_rfs_stats;
    pthread_mutex_unlock(&g_rfs_lock);
}
