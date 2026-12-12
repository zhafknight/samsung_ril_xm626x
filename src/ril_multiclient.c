#include "ril_multiclient.h"

#include "ril_log.h"
#include "ril_request.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* MulticlientLoop (thread at 0x1d4ec): up to 20 clients, each read through a
 * record stream (4-byte big-endian length, max 8 KiB) holding a Parcel
 * {int32 request (must be 59), int32 token, int32 length, bytes}. */
#define MC_MAX_CLIENTS 20
#define MC_MAX_RECORD 0x2000
#define MC_MAGIC 0x4d434c54u

struct mc_client {
    int fd;
    unsigned generation;
    uint8_t buffer[4 + MC_MAX_RECORD];
    size_t used;
};

struct mc_token {
    uint32_t magic;
    int slot;
    unsigned generation;
    int fd;
    int32_t token;
};

static pthread_mutex_t g_mc_lock = PTHREAD_MUTEX_INITIALIZER;
static struct mc_client g_clients[MC_MAX_CLIENTS];
static int g_server = -1;
static int g_started;
/* Live tokens: framework tokens are opaque, so ownership is decided by
 * pointer identity, never by dereferencing an unknown token. */
#define MC_MAX_PENDING 64
static struct mc_token *g_pending[MC_MAX_PENDING];

static int register_token(struct mc_token *t) {
    for (int i = 0; i < MC_MAX_PENDING; ++i)
        if (!g_pending[i]) { g_pending[i] = t; return 0; }
    return -1;
}

static int take_token(RIL_Token token) {
    for (int i = 0; i < MC_MAX_PENDING; ++i)
        if (g_pending[i] && (RIL_Token)g_pending[i] == token) {
            g_pending[i] = NULL;
            return 1;
        }
    return 0;
}

static int write_all(int fd, const void *data, size_t length) {
    const uint8_t *p = (const uint8_t *)data;
    while (length) {
        ssize_t n = write(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        length -= (size_t)n;
    }
    return 0;
}

static void put_i32(uint8_t *p, int32_t v) { memcpy(p, &v, 4); }
static int32_t get_i32(const uint8_t *p) { int32_t v; memcpy(&v, p, 4); return v; }

int ril_multiclient_handle_record(int fd, const unsigned char *record,
                                  size_t length) {
    if (length < 8) return -1;
    int32_t request = get_i32(record);
    int32_t token = get_i32(record + 4);
    if (request != 59) {
        RLOGW_("multiclient: unsupported request %d", request);
        return -1;
    }
    int32_t data_length = length >= 12 ? get_i32(record + 8) : 0;
    if (data_length == -1) data_length = 0;
    if (data_length < 0 || (size_t)data_length > length - 12u) return -1;
    struct mc_token *t = (struct mc_token *)calloc(1, sizeof(*t));
    if (!t) return -1;
    t->magic = MC_MAGIC;
    t->fd = fd;
    t->token = token;
    t->slot = -1;
    pthread_mutex_lock(&g_mc_lock);
    for (int i = 0; i < MC_MAX_CLIENTS; ++i)
        if (g_clients[i].fd == fd && fd >= 0) {
            t->slot = i;
            t->generation = g_clients[i].generation;
        }
    int registered = register_token(t);
    pthread_mutex_unlock(&g_mc_lock);
    if (registered < 0) {
        free(t);
        RLOGW_("multiclient: too many pending requests");
        return -1;
    }
    RLOGD_("multiclient: request 59 token=%d len=%d", token, data_length);
    ril_request_submit(59, data_length ? record + 12 : NULL,
                       (size_t)data_length, (RIL_Token)t);
    return 0;
}

int ril_multiclient_complete(RIL_Token token, int error, const void *data,
                             size_t length) {
    pthread_mutex_lock(&g_mc_lock);
    int owned = token && take_token(token);
    pthread_mutex_unlock(&g_mc_lock);
    if (!owned) return 0;
    struct mc_token *t = (struct mc_token *)token;
    /* Parcel {RESPONSE_SOLICITED 0, token, error[, length, bytes]}. */
    size_t padded = (length + 3u) & ~3u;
    size_t size = 12u + (data && length ? 4u + padded : 0u);
    uint8_t *out = (uint8_t *)calloc(1, 4u + size);
    if (out) {
        out[0] = (uint8_t)(size >> 24); out[1] = (uint8_t)(size >> 16);
        out[2] = (uint8_t)(size >> 8); out[3] = (uint8_t)size;
        put_i32(out + 4, 0);
        put_i32(out + 8, t->token);
        put_i32(out + 12, error);
        if (data && length) {
            put_i32(out + 16, (int32_t)length);
            memcpy(out + 20, data, length);
        }
        pthread_mutex_lock(&g_mc_lock);
        int alive = t->slot < 0 ||
            (g_clients[t->slot].fd == t->fd &&
             g_clients[t->slot].generation == t->generation);
        if (alive && t->fd >= 0 && write_all(t->fd, out, 4u + size) < 0)
            RLOGW_("multiclient: reply to fd %d failed (%d)", t->fd, errno);
        pthread_mutex_unlock(&g_mc_lock);
        free(out);
    }
    RLOGD_("multiclient: complete token=%d error=%d len=%zu", t->token, error, length);
    t->magic = 0;
    free(t);
    return 1;
}

static void close_client(int i) {
    pthread_mutex_lock(&g_mc_lock);
    if (g_clients[i].fd >= 0) close(g_clients[i].fd);
    g_clients[i].fd = -1;
    g_clients[i].used = 0;
    ++g_clients[i].generation;
    pthread_mutex_unlock(&g_mc_lock);
}

static void read_client(int i) {
    struct mc_client *c = &g_clients[i];
    ssize_t n = read(c->fd, c->buffer + c->used, sizeof(c->buffer) - c->used);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (n <= 0) {
        RLOGI_("multiclient: client fd %d closed", c->fd);
        close_client(i);
        return;
    }
    c->used += (size_t)n;
    for (;;) {
        if (c->used < 4) return;
        uint32_t record = (uint32_t)c->buffer[0] << 24 | (uint32_t)c->buffer[1] << 16 |
                          (uint32_t)c->buffer[2] << 8 | c->buffer[3];
        if (record > MC_MAX_RECORD) {
            RLOGW_("multiclient: oversized record %u", record);
            close_client(i);
            return;
        }
        if (c->used < 4u + record) return;
        ril_multiclient_handle_record(c->fd, c->buffer + 4, record);
        memmove(c->buffer, c->buffer + 4 + record, c->used - 4 - record);
        c->used -= 4u + record;
    }
}

static void *multiclient_loop(void *unused) {
    (void)unused;
    for (;;) {
        fd_set reads;
        FD_ZERO(&reads);
        FD_SET(g_server, &reads);
        int maxfd = g_server;
        for (int i = 0; i < MC_MAX_CLIENTS; ++i)
            if (g_clients[i].fd >= 0) {
                FD_SET(g_clients[i].fd, &reads);
                if (g_clients[i].fd > maxfd) maxfd = g_clients[i].fd;
            }
        int rc = select(maxfd + 1, &reads, NULL, NULL, NULL);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) continue;
        if (FD_ISSET(g_server, &reads)) {
            int fd = accept(g_server, NULL, NULL);
            if (fd >= 0) {
                fcntl(fd, F_SETFL, O_NONBLOCK);
                int placed = 0;
                pthread_mutex_lock(&g_mc_lock);
                for (int i = 0; i < MC_MAX_CLIENTS && !placed; ++i)
                    if (g_clients[i].fd < 0) {
                        g_clients[i].fd = fd;
                        g_clients[i].used = 0;
                        placed = 1;
                    }
                pthread_mutex_unlock(&g_mc_lock);
                if (!placed) close(fd);
                RLOGI_("multiclient: accepted fd %d%s", fd, placed ? "" : " (full)");
            }
        }
        for (int i = 0; i < MC_MAX_CLIENTS; ++i)
            if (g_clients[i].fd >= 0 && FD_ISSET(g_clients[i].fd, &reads))
                read_client(i);
    }
    return NULL;
}

int ril_multiclient_start(const char *name) {
    if (g_started) return 0;
    for (int i = 0; i < MC_MAX_CLIENTS; ++i) g_clients[i].fd = -1;
    /* socket_local_server(name, ANDROID_SOCKET_NAMESPACE_ABSTRACT, SOCK_STREAM) */
    int fd = socket(AF_LOCAL, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_LOCAL;
    size_t n = strlen(name);
    if (n + 1 > sizeof(addr.sun_path)) { close(fd); return -1; }
    memcpy(addr.sun_path + 1, name, n);
    socklen_t addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(fd, (struct sockaddr *)&addr, addr_len) < 0 || listen(fd, 4) < 0) {
        RLOGE_("multiclient: bind/listen %s failed (%d)", name, errno);
        close(fd);
        return -1;
    }
    g_server = fd;
    pthread_t thread;
    if (pthread_create(&thread, NULL, multiclient_loop, NULL) != 0) {
        close(fd);
        g_server = -1;
        return -1;
    }
    pthread_detach(thread);
    g_started = 1;
    RLOGI_("multiclient: listening on @%s", name);
    return 0;
}
