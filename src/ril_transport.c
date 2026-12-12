#include "ril_log.h"
#include "ril_transport.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

/* StartRXReader (0x222fc) checks this before each IPC read. Return values 1 and
 * 2 enter the phone-off and reset paths; the kernel symbolic name is unknown.
 */
#define UMTS_IPC_STATE_IOCTL 0x6f27
#define BOOT_ATTEMPTS 5
#define BOOT_STATE_POLLS 20
#define BOOT_POLL_USEC 500000
#define REOPEN_INTERVAL_SEC 2
#define RX_SIZE 4096

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_tx_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_thread;
static int g_running;
static int g_stop;
static int g_control[2] = {-1, -1};
static int g_ipc_fd = -1;
static int g_rfs_fd = -1;
static uint8_t g_sequence;
static struct ril_transport_callbacks g_callbacks;
static struct ril_transport_stats g_stats;

static void notify_event(enum ril_transport_event event) {
    struct ril_transport_callbacks cb;
    pthread_mutex_lock(&g_lock);
    cb = g_callbacks;
    pthread_mutex_unlock(&g_lock);
    if (cb.event) cb.event(event, cb.context);
}

static void hexdump(char *out, size_t cap, const uint8_t *data, size_t length) {
    size_t used = 0;
    out[0] = 0;
    for (size_t i = 0; i < length && used + 3 < cap; ++i)
        used += (size_t)snprintf(out + used, cap - used, "%02x", data[i]);
}

static void receive_ipc(const struct sipc4_packet *packet, void *unused) {
    (void)unused;
    char hex[97];
    hexdump(hex, sizeof(hex), packet->payload, packet->payload_size);
    RLOGD_("RX ipc %02x/%02x t%u mseq=%u aseq=%u len=%zu %s", packet->group,
           packet->index, packet->type, packet->mseq, packet->aseq,
           packet->payload_size, hex);
    struct ril_transport_callbacks cb;
    pthread_mutex_lock(&g_lock);
    ++g_stats.ipc_frames;
    cb = g_callbacks;
    pthread_mutex_unlock(&g_lock);
    if (cb.ipc) cb.ipc(packet, cb.context);
}

static void receive_rfs(const uint8_t *frame, size_t length, void *unused) {
    (void)unused;
    struct ril_transport_callbacks cb;
    pthread_mutex_lock(&g_lock);
    ++g_stats.rfs_frames;
    cb = g_callbacks;
    pthread_mutex_unlock(&g_lock);
    if (cb.rfs) cb.rfs(frame, length, cb.context);
}

static int open_device(const char *environment_name, const char *fallback) {
    const char *path = getenv(environment_name);
    if (!path || !*path) path = fallback;
    return open(path, O_RDWR | O_CLOEXEC);
}

int ril_transport_boot_modem(void) {
    /* Modem_Boot/start_cp_boot (0x22678/0x6bf88): open the boot node, wait
     * three seconds, then poll ioctl 0x6f27 for state 4.  The stock blob
     * exits the process after five failures; a vendor library must not take
     * down its caller, so this reconstruction reports failure instead. */
    const char *path = getenv("RIL_RECON_BOOT_DEVICE");
    if (!path || !*path) path = "/dev/umts_boot0";
    for (unsigned attempt = 0; attempt < BOOT_ATTEMPTS; ++attempt) {
        int fd = open(path, O_RDWR | O_CLOEXEC);
        if (fd < 0) continue;
        sleep(3);
        for (unsigned poll = 0; poll < BOOT_STATE_POLLS; ++poll) {
            int state = ioctl(fd, UMTS_IPC_STATE_IOCTL);
            if (state == 4) {
                RLOGI_("modem online (boot attempt %u)", attempt);
                close(fd);
                return 0;
            }
            usleep(BOOT_POLL_USEC);
        }
        close(fd);
    }
    return -1;
}

static int open_uevent(void) {
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (fd < 0) return -1;
    int size = 65536;
#ifdef SO_RCVBUFFORCE
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size));
#else
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
#endif
    struct sockaddr_nl address;
    memset(&address, 0, sizeof(address));
    address.nl_family = AF_NETLINK;
    address.nl_pid = (uint32_t)getpid();
    address.nl_groups = UINT32_MAX;
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void install_fds(int ipc, int rfs) {
    int connected;
    int now_connected;
    pthread_mutex_lock(&g_lock);
    connected = g_ipc_fd >= 0 && g_rfs_fd >= 0;
    if (g_ipc_fd < 0) g_ipc_fd = ipc;
    else if (ipc >= 0) close(ipc);
    if (g_rfs_fd < 0) g_rfs_fd = rfs;
    else if (rfs >= 0) close(rfs);
    now_connected = g_ipc_fd >= 0 && g_rfs_fd >= 0;
    if (!connected && now_connected) ++g_stats.reconnects;
    pthread_mutex_unlock(&g_lock);
    if (!connected && now_connected) notify_event(RIL_TRANSPORT_CONNECTED);
}

static void close_modem_fds(void) {
    int was_connected;
    pthread_mutex_lock(&g_lock);
    was_connected = g_ipc_fd >= 0 || g_rfs_fd >= 0;
    if (g_ipc_fd >= 0) close(g_ipc_fd);
    if (g_rfs_fd >= 0) close(g_rfs_fd);
    g_ipc_fd = g_rfs_fd = -1;
    pthread_mutex_unlock(&g_lock);
    if (was_connected) notify_event(RIL_TRANSPORT_DISCONNECTED);
}

static int should_stop(void) {
    pthread_mutex_lock(&g_lock);
    int stop = g_stop;
    pthread_mutex_unlock(&g_lock);
    return stop;
}

static void *reader_main(void *unused) {
    (void)unused;
    struct sipc4_stream ipc_stream;
    struct sipc4_rfs_stream rfs_stream;
    memset(&ipc_stream, 0, sizeof(ipc_stream));
    sipc4_rfs_stream_init(&rfs_stream);
    int uevent = open_uevent();

    while (!should_stop()) {
        pthread_mutex_lock(&g_lock);
        int ipc = g_ipc_fd;
        int rfs = g_rfs_fd;
        int control = g_control[0];
        pthread_mutex_unlock(&g_lock);

        if (ipc < 0 || rfs < 0) {
            int new_ipc = ipc < 0 ? open_device("RIL_RECON_IPC_DEVICE", "/dev/umts_ipc0") : -1;
            int new_rfs = rfs < 0 ? open_device("RIL_RECON_RFS_DEVICE", "/dev/umts_rfs0") : -1;
            if (ipc < 0 || rfs < 0)
                RLOGI_("open ipc=%d rfs=%d (errno %d)", new_ipc, new_rfs, errno);
            install_fds(new_ipc, new_rfs);
            pthread_mutex_lock(&g_lock);
            ipc = g_ipc_fd;
            rfs = g_rfs_fd;
            pthread_mutex_unlock(&g_lock);
        }

        fd_set reads;
        FD_ZERO(&reads);
        int maximum = -1;
#define ADD_FD(fd_) do { if ((fd_) >= 0) { FD_SET((fd_), &reads); if ((fd_) > maximum) maximum = (fd_); } } while (0)
        ADD_FD(control);
        ADD_FD(ipc);
        ADD_FD(rfs);
        ADD_FD(uevent);
#undef ADD_FD
        struct timeval timeout = {REOPEN_INTERVAL_SEC, 0};
        int ready = select(maximum + 1, &reads, NULL, NULL, &timeout);
        if (ready < 0) {
            if (errno != EINTR) close_modem_fds();
            continue;
        }
        if (control >= 0 && FD_ISSET(control, &reads)) break;

        uint8_t buffer[RX_SIZE];
        if (ipc >= 0 && FD_ISSET(ipc, &reads)) {
            int state = ioctl(ipc, UMTS_IPC_STATE_IOCTL);
            if (state == 1 || state == 2) RLOGW_("modem ipc state %d", state);
            if (state == 1) notify_event(RIL_TRANSPORT_PHONE_OFF);
            else if (state == 2) notify_event(RIL_TRANSPORT_PHONE_RESET);
            else {
                ssize_t count = read(ipc, buffer, sizeof(buffer));
                if (count > 0) {
                    pthread_mutex_lock(&g_lock);
                    g_stats.bytes_ipc += (unsigned long)count;
                    pthread_mutex_unlock(&g_lock);
                    if (sipc4_stream_feed(&ipc_stream, buffer, (size_t)count,
                                          receive_ipc, NULL) < 0) {
                        pthread_mutex_lock(&g_lock);
                        ++g_stats.ipc_rejected;
                        pthread_mutex_unlock(&g_lock);
                    }
                } else if (count == 0 || (errno != EINTR && errno != EAGAIN)) {
                    close_modem_fds();
                }
            }
        }
        if (rfs >= 0 && FD_ISSET(rfs, &reads)) {
            ssize_t count = read(rfs, buffer, sizeof(buffer));
            if (count > 0) {
                pthread_mutex_lock(&g_lock);
                g_stats.bytes_rfs += (unsigned long)count;
                pthread_mutex_unlock(&g_lock);
                if (sipc4_rfs_stream_feed(&rfs_stream, buffer, (size_t)count,
                                           receive_rfs, NULL) < 0) {
                    pthread_mutex_lock(&g_lock);
                    ++g_stats.rfs_rejected;
                    pthread_mutex_unlock(&g_lock);
                }
            } else if (count == 0 || (errno != EINTR && errno != EAGAIN)) {
                close_modem_fds();
            }
        }
        if (uevent >= 0 && FD_ISSET(uevent, &reads)) {
            uint8_t discard[65536];
            (void)recv(uevent, discard, sizeof(discard), 0);
        }
    }

    if (uevent >= 0) close(uevent);
    close_modem_fds();
    sipc4_rfs_stream_destroy(&rfs_stream);
    pthread_mutex_lock(&g_lock);
    g_running = 0;
    pthread_mutex_unlock(&g_lock);
    return NULL;
}

static int write_all(int fd, const uint8_t *data, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t count = write(fd, data + offset, length - offset);
        if (count > 0) {
            offset += (size_t)count;
            continue;
        }
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) {
            usleep(100000); /* exact retry delay at original 0x20710 */
            continue;
        }
        return -1;
    }
    return 0;
}

void ril_transport_set_callbacks(const struct ril_transport_callbacks *callbacks) {
    pthread_mutex_lock(&g_lock);
    if (callbacks) g_callbacks = *callbacks;
    else memset(&g_callbacks, 0, sizeof(g_callbacks));
    pthread_mutex_unlock(&g_lock);
}

int ril_transport_start(void) {
    pthread_mutex_lock(&g_lock);
    if (g_running) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    if (pipe(g_control) < 0) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    (void)fcntl(g_control[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(g_control[1], F_SETFD, FD_CLOEXEC);
    g_stop = 0;
    g_running = 1;
    int rc = pthread_create(&g_thread, NULL, reader_main, NULL);
    if (rc != 0) {
        g_running = 0;
        close(g_control[0]);
        close(g_control[1]);
        g_control[0] = g_control[1] = -1;
    }
    pthread_mutex_unlock(&g_lock);
    return rc == 0 ? 0 : -1;
}

void ril_transport_stop(void) {
    pthread_mutex_lock(&g_lock);
    int active = g_running;
    g_stop = 1;
    int wake = g_control[1];
    pthread_mutex_unlock(&g_lock);
    if (wake >= 0) {
        ssize_t wake_result = write(wake, "x", 1);
        (void)wake_result;
    }
    if (active && !pthread_equal(pthread_self(), g_thread)) pthread_join(g_thread, NULL);
    pthread_mutex_lock(&g_lock);
    if (g_control[0] >= 0) close(g_control[0]);
    if (g_control[1] >= 0) close(g_control[1]);
    g_control[0] = g_control[1] = -1;
    pthread_mutex_unlock(&g_lock);
}

int ril_transport_is_connected(void) {
    pthread_mutex_lock(&g_lock);
    int connected = g_ipc_fd >= 0 && g_rfs_fd >= 0;
    pthread_mutex_unlock(&g_lock);
    return connected;
}

int ril_transport_send(uint8_t group, uint8_t index, uint8_t type,
                       const void *payload, size_t payload_length,
                       uint8_t *sequence_out) {
    if (payload_length > SIPC4_MAX_PACKET - SIPC4_HEADER_SIZE ||
        (payload_length && !payload)) return -1;
    size_t length = payload_length + SIPC4_HEADER_SIZE;
    uint8_t *frame = (uint8_t *)malloc(length);
    if (!frame) return -1;
    pthread_mutex_lock(&g_tx_lock);
    uint8_t sequence = sipc4_sequence_next(&g_sequence);
    struct sipc4_packet packet = {
        .mseq = sequence, .aseq = 0, .group = group, .index = index, .type = type,
        .payload = (const uint8_t *)payload, .payload_size = payload_length
    };
    int encoded = sipc4_encode(frame, length, &packet);
    pthread_mutex_lock(&g_lock);
    int fd = g_ipc_fd;
    int result = encoded < 0 || fd < 0 ? -1 : write_all(fd, frame, length);
    if (result == 0) g_stats.tx_bytes_ipc += (unsigned long)length;
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_tx_lock);
    free(frame);
    {
        char hex[97];
        hexdump(hex, sizeof(hex), (const uint8_t *)payload, payload_length);
        RLOGD_("TX ipc %02x/%02x t%u mseq=%u len=%zu rc=%d %s", group, index,
               type, sequence, payload_length, result, hex);
    }
    if (result == 0 && sequence_out) *sequence_out = sequence;
    return result;
}

int ril_transport_send_rfs(const void *frame, size_t frame_length) {
    if (!frame || frame_length < 4 || frame_length > SIPC4_RFS_MAX_PACKET) return -1;
    const uint8_t *bytes = (const uint8_t *)frame;
    size_t declared = (size_t)bytes[0] | ((size_t)bytes[1] << 8) |
                      ((size_t)bytes[2] << 16) | ((size_t)bytes[3] << 24);
    if (declared != frame_length) return -1;
    pthread_mutex_lock(&g_tx_lock);
    pthread_mutex_lock(&g_lock);
    int result = g_rfs_fd < 0 ? -1 : write_all(g_rfs_fd, bytes, frame_length);
    if (result == 0) g_stats.tx_bytes_rfs += (unsigned long)frame_length;
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_tx_lock);
    return result;
}

void ril_transport_get_stats(struct ril_transport_stats *out) {
    if (!out) return;
    pthread_mutex_lock(&g_lock);
    *out = g_stats;
    pthread_mutex_unlock(&g_lock);
}
