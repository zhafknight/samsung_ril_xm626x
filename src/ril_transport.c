#include "ril_log.h"
#include "ril_transport.h"
#include "xmm6260_hsic.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <poll.h>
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
static int g_hsic_mode;
static int g_hsic_connected;
static int g_hsic_rfs_stop;
static int g_rmnet_fds[XMM6260_RMNET_COUNT] = {-1, -1, -1};
static struct xmm6260_hsic g_hsic = { .fd = -1 };
static uint8_t g_sequence;
static struct ril_transport_callbacks g_callbacks;
static struct ril_transport_stats g_stats;

static int use_hsic_usbdevfs(void) {
    const char *env_ipc = getenv("RIL_RECON_IPC_DEVICE");
    const char *env_rfs = getenv("RIL_RECON_RFS_DEVICE");
    const char *env_boot = getenv("RIL_RECON_BOOT_DEVICE");
    if ((env_ipc && *env_ipc) || (env_rfs && *env_rfs) || (env_boot && *env_boot))
        return 0;
    if (access("/dev/umts_ipc0", F_OK) == 0 || access("/dev/umts_boot0", F_OK) == 0)
        return 0;
    if (xmm6260_hsic_device_present(XMM6260_MAIN_VID, XMM6260_MAIN_PID) ||
        xmm6260_hsic_device_present(XMM6260_BOOT_VID, XMM6260_BOOT_PID) ||
        access("/sys/devices/platform/modem", F_OK) == 0)
        return 1;
    return 0;
}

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
    if (use_hsic_usbdevfs()) {
        const char *modem = getenv("RIL_RECON_MODEM_IMAGE");
        const char *nv = getenv("RIL_RECON_NV_DATA");
        for (unsigned attempt = 0; attempt < BOOT_ATTEMPTS; ++attempt) {
            RLOGI_("xmm6260 hsic boot attempt %u/%u", attempt + 1, BOOT_ATTEMPTS);
            if (xmm6260_hsic_boot(modem, nv) == 0) {
                RLOGI_("modem online via userspace HSIC (attempt %u)", attempt + 1);
                return 0;
            }
            sleep(2);
        }
        return -1;
    }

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

static void on_hsic_fmt_frame(const uint8_t *payload, size_t len, void *ctx) {
    struct sipc4_stream *ipc_stream = (struct sipc4_stream *)ctx;
    pthread_mutex_lock(&g_lock);
    g_stats.bytes_ipc += (unsigned long)len;
    pthread_mutex_unlock(&g_lock);
    if (sipc4_stream_feed(ipc_stream, payload, len, receive_ipc, NULL) < 0) {
        pthread_mutex_lock(&g_lock);
        ++g_stats.ipc_rejected;
        pthread_mutex_unlock(&g_lock);
    }
}

static void on_hsic_rfs_frame(const uint8_t *payload, size_t len, void *ctx) {
    struct sipc4_rfs_stream *rfs_stream = (struct sipc4_rfs_stream *)ctx;
    pthread_mutex_lock(&g_lock);
    g_stats.bytes_rfs += (unsigned long)len;
    pthread_mutex_unlock(&g_lock);
    if (sipc4_rfs_stream_feed(rfs_stream, payload, len, receive_rfs, NULL) < 0) {
        pthread_mutex_lock(&g_lock);
        ++g_stats.rfs_rejected;
        pthread_mutex_unlock(&g_lock);
    }
}

static int hsic_should_stop_rfs(void) {
    pthread_mutex_lock(&g_lock);
    int stop = g_stop || g_hsic_rfs_stop;
    pthread_mutex_unlock(&g_lock);
    return stop;
}

static int open_rmnet_tun(unsigned idx) {
    int fd = open("/dev/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        RLOGW_("xmm6260 data: open /dev/tun failed for rmnet%u: %s",
               idx, strerror(errno));
        return -1;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (short)(IFF_TUN | IFF_NO_PI);
    (void)snprintf(ifr.ifr_name, IFNAMSIZ, "rmnet%u", idx);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        RLOGW_("xmm6260 data: TUNSETIFF %s failed: %s",
               ifr.ifr_name, strerror(errno));
        close(fd);
        return -1;
    }

    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock >= 0) {
        struct ifreq mifr;
        memset(&mifr, 0, sizeof(mifr));
        memcpy(mifr.ifr_name, ifr.ifr_name, IFNAMSIZ);
        mifr.ifr_mtu = 1500;
        (void)ioctl(sock, SIOCSIFMTU, &mifr);
        close(sock);
    }

    RLOGI_("xmm6260 data: created TUN interface %s (fd=%d, ch=%u)",
           ifr.ifr_name, fd, XMM6260_RMNET_CH_BASE + idx);
    return fd;
}

static void open_rmnet_interfaces(void) {
    for (unsigned i = 0; i < XMM6260_RMNET_COUNT; ++i) {
        if (g_rmnet_fds[i] < 0)
            g_rmnet_fds[i] = open_rmnet_tun(i);
    }
}

static void close_rmnet_interfaces(void) {
    for (unsigned i = 0; i < XMM6260_RMNET_COUNT; ++i) {
        if (g_rmnet_fds[i] >= 0) {
            close(g_rmnet_fds[i]);
            g_rmnet_fds[i] = -1;
        }
    }
}

static void on_hsic_raw_frame(const uint8_t *payload, size_t len, void *ctx) {
    (void)ctx;
    uint8_t ch = 0;
    const uint8_t *ip = NULL;
    size_t ip_len = 0;
    if (xmm6260_raw_frame_decode(payload, len, &ch, &ip, &ip_len) != 0)
        return;
    if (ch < XMM6260_RMNET_CH_BASE ||
        ch >= XMM6260_RMNET_CH_BASE + XMM6260_RMNET_COUNT)
        return;
    int fd = g_rmnet_fds[ch - XMM6260_RMNET_CH_BASE];
    if (fd < 0 || ip_len == 0)
        return;
    ssize_t w = write(fd, ip, ip_len);
    if (w < 0 && errno != EAGAIN && errno != EINTR)
        RLOGW_("xmm6260 data: rmnet%u TUN write failed (%zu bytes): %s",
               (unsigned)(ch - XMM6260_RMNET_CH_BASE), ip_len, strerror(errno));
}

static void *hsic_raw_rx_main(void *unused) {
    (void)unused;
    struct xmm6260_hdlc_parser raw_hdlc;
    xmm6260_hdlc_init(&raw_hdlc, 1); /* 4-byte LE32 len matches struct raw_hdr */

    uint8_t buffer[16384];
    while (!hsic_should_stop_rfs()) {
        int n = xmm6260_hsic_read_raw(&g_hsic, XMM6260_PIPE_RAW,
                                      buffer, sizeof(buffer), 500);
        if (n > 0) {
            xmm6260_hdlc_feed(&raw_hdlc, buffer, (size_t)n,
                              on_hsic_raw_frame, NULL);
        } else if (n == -ETIMEDOUT || n == -EAGAIN || n == -EINTR) {
            continue;
        } else {
            RLOGW_("xmm6260 hsic RAW RX ended: %d", n);
            break;
        }
    }
    xmm6260_hdlc_destroy(&raw_hdlc);
    return NULL;
}

static void *hsic_raw_tx_main(void *unused) {
    (void)unused;
    uint8_t pkt[4096];
    while (!hsic_should_stop_rfs()) {
        struct pollfd pfds[XMM6260_RMNET_COUNT];
        unsigned map[XMM6260_RMNET_COUNT];
        nfds_t nfds = 0;
        for (unsigned i = 0; i < XMM6260_RMNET_COUNT; ++i) {
            if (g_rmnet_fds[i] >= 0) {
                pfds[nfds].fd = g_rmnet_fds[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                map[nfds] = i;
                ++nfds;
            }
        }
        if (nfds == 0) {
            usleep(200000);
            continue;
        }
        int prc = poll(pfds, nfds, 200);
        if (prc <= 0) continue;

        for (nfds_t j = 0; j < nfds; ++j) {
            if (!(pfds[j].revents & POLLIN)) continue;
            ssize_t n = read(pfds[j].fd, pkt, sizeof(pkt));
            if (n < 20) continue;
            uint8_t ver = (uint8_t)(pkt[0] >> 4);
            if (ver != 4 && ver != 6) continue;

            uint8_t ch = (uint8_t)(XMM6260_RMNET_CH_BASE + map[j]);
            pthread_mutex_lock(&g_tx_lock);
            int connected = g_hsic_connected;
            int rc = connected
                         ? xmm6260_hsic_send_raw_packet(&g_hsic, ch, pkt,
                                                        (size_t)n)
                         : -ENODEV;
            pthread_mutex_unlock(&g_tx_lock);
            if (rc < 0 && rc != -ENODEV)
                RLOGW_("xmm6260 data: rmnet%u TX failed (%zd bytes): %d",
                       map[j], n, rc);
        }
    }
    return NULL;
}

static void *hsic_rfs_reader_main(void *unused) {
    (void)unused;
    struct xmm6260_hdlc_parser hdlc;
    struct sipc4_rfs_stream rfs_stream;
    xmm6260_hdlc_init(&hdlc, 1);
    sipc4_rfs_stream_init(&rfs_stream);

    uint8_t buffer[RX_SIZE];
    while (!hsic_should_stop_rfs()) {
        int n = xmm6260_hsic_read_raw(&g_hsic, XMM6260_PIPE_RFS,
                                      buffer, sizeof(buffer), 500);
        if (n > 0) {
            xmm6260_hdlc_feed(&hdlc, buffer, (size_t)n,
                              on_hsic_rfs_frame, &rfs_stream);
        } else if (n == -ETIMEDOUT || n == -EAGAIN || n == -EINTR) {
            continue;
        } else {
            RLOGW_("xmm6260 hsic RFS read ended: %d", n);
            break;
        }
    }
    xmm6260_hdlc_destroy(&hdlc);
    sipc4_rfs_stream_destroy(&rfs_stream);
    return NULL;
}

static void *hsic_reader_main(void *unused) {
    (void)unused;
    struct xmm6260_hdlc_parser fmt_hdlc;
    struct sipc4_stream ipc_stream;
    xmm6260_hdlc_init(&fmt_hdlc, 0);
    memset(&ipc_stream, 0, sizeof(ipc_stream));

    uint8_t buffer[RX_SIZE];
    while (!should_stop()) {
        if (!xmm6260_hsic_device_present(XMM6260_MAIN_VID, XMM6260_MAIN_PID)) {
            const char *modem = getenv("RIL_RECON_MODEM_IMAGE");
            const char *nv = getenv("RIL_RECON_NV_DATA");
            RLOGI_("xmm6260 hsic: 1519:0020 absent; attempting modem boot");
            if (xmm6260_hsic_boot(modem, nv) != 0) {
                sleep(REOPEN_INTERVAL_SEC);
                continue;
            }
        }

        struct xmm6260_hsic dev;
        int rc = xmm6260_hsic_open_main(&dev);
        if (rc < 0) {
            RLOGW_("xmm6260 hsic: open_main failed (%d), retrying", rc);
            sleep(REOPEN_INTERVAL_SEC);
            continue;
        }

        pthread_mutex_lock(&g_tx_lock);
        pthread_mutex_lock(&g_lock);
        g_hsic = dev;
        g_hsic_connected = 1;
        g_hsic_rfs_stop = 0;
        ++g_stats.reconnects;
        pthread_mutex_unlock(&g_lock);
        pthread_mutex_unlock(&g_tx_lock);

        xmm6260_hdlc_destroy(&fmt_hdlc);
        xmm6260_hdlc_init(&fmt_hdlc, 0);
        sipc4_stream_reset(&ipc_stream);

        pthread_t rfs_tid;
        int rfs_started = (pthread_create(&rfs_tid, NULL, hsic_rfs_reader_main, NULL) == 0);

        pthread_t raw_rx_tid, raw_tx_tid;
        int raw_rx_started = 0;
        int raw_tx_started = 0;
        if (g_hsic.pipes[XMM6260_PIPE_RAW].claimed) {
            open_rmnet_interfaces();
            raw_rx_started = (pthread_create(&raw_rx_tid, NULL, hsic_raw_rx_main, NULL) == 0);
            raw_tx_started = (pthread_create(&raw_tx_tid, NULL, hsic_raw_tx_main, NULL) == 0);
        }
        notify_event(RIL_TRANSPORT_CONNECTED);

        while (!should_stop()) {
            int n = xmm6260_hsic_read_raw(&g_hsic, XMM6260_PIPE_FMT,
                                          buffer, sizeof(buffer), 500);
            if (n > 0) {
                xmm6260_hdlc_feed(&fmt_hdlc, buffer, (size_t)n,
                                  on_hsic_fmt_frame, &ipc_stream);
            } else if (n == -ETIMEDOUT || n == -EAGAIN || n == -EINTR) {
                continue;
            } else {
                RLOGW_("xmm6260 hsic FMT read ended: %d", n);
                break;
            }
        }

        pthread_mutex_lock(&g_lock);
        g_hsic_rfs_stop = 1;
        pthread_mutex_unlock(&g_lock);
        if (rfs_started) pthread_join(rfs_tid, NULL);
        if (raw_rx_started) pthread_join(raw_rx_tid, NULL);
        if (raw_tx_started) pthread_join(raw_tx_tid, NULL);
        close_rmnet_interfaces();

        pthread_mutex_lock(&g_tx_lock);
        pthread_mutex_lock(&g_lock);
        g_hsic_connected = 0;
        pthread_mutex_unlock(&g_lock);
        xmm6260_hsic_close(&g_hsic);
        pthread_mutex_unlock(&g_tx_lock);

        notify_event(RIL_TRANSPORT_DISCONNECTED);
        if (!should_stop()) sleep(REOPEN_INTERVAL_SEC);
    }

    xmm6260_hdlc_destroy(&fmt_hdlc);
    pthread_mutex_lock(&g_lock);
    g_running = 0;
    pthread_mutex_unlock(&g_lock);
    return NULL;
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
    g_hsic_mode = use_hsic_usbdevfs();
    void *(*entry)(void *) = g_hsic_mode ? hsic_reader_main : reader_main;
    int rc = pthread_create(&g_thread, NULL, entry, NULL);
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
    int connected = g_hsic_mode ? g_hsic_connected : (g_ipc_fd >= 0 && g_rfs_fd >= 0);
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
    int result = -1;
    if (encoded >= 0) {
        pthread_mutex_lock(&g_lock);
        int hsic = g_hsic_mode;
        int hsic_ok = g_hsic_connected;
        int fd = g_ipc_fd;
        pthread_mutex_unlock(&g_lock);
        if (hsic) {
            result = hsic_ok ? xmm6260_hsic_send_fmt(&g_hsic, frame, length) : -1;
            if (result == 0) {
                pthread_mutex_lock(&g_lock);
                g_stats.tx_bytes_ipc += (unsigned long)length;
                pthread_mutex_unlock(&g_lock);
            }
        } else {
            pthread_mutex_lock(&g_lock);
            result = fd < 0 ? -1 : write_all(fd, frame, length);
            if (result == 0) g_stats.tx_bytes_ipc += (unsigned long)length;
            pthread_mutex_unlock(&g_lock);
        }
    }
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
    int hsic = g_hsic_mode;
    int hsic_ok = g_hsic_connected;
    int fd = g_rfs_fd;
    pthread_mutex_unlock(&g_lock);
    int result;
    if (hsic) {
        result = hsic_ok ? xmm6260_hsic_send_rfs(&g_hsic, bytes, frame_length) : -1;
        if (result == 0) {
            pthread_mutex_lock(&g_lock);
            g_stats.tx_bytes_rfs += (unsigned long)frame_length;
            pthread_mutex_unlock(&g_lock);
        }
    } else {
        pthread_mutex_lock(&g_lock);
        result = fd < 0 ? -1 : write_all(fd, bytes, frame_length);
        if (result == 0) g_stats.tx_bytes_rfs += (unsigned long)frame_length;
        pthread_mutex_unlock(&g_lock);
    }
    pthread_mutex_unlock(&g_tx_lock);
    return result;
}

void ril_transport_get_stats(struct ril_transport_stats *out) {
    if (!out) return;
    pthread_mutex_lock(&g_lock);
    *out = g_stats;
    pthread_mutex_unlock(&g_lock);
}
