#include "xmm6260_hsic.h"
#include "ril_log.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/usbdevice_fs.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define USBFS_MAX_CHUNK 16384u
#define BOOT_TIMEOUT_MS 5000u

#define XMM_SYSFS_ACTIVE_STATE "/sys/devices/platform/modem/active_state"
#define XMM_SYSFS_AP_WAKE      "/sys/devices/platform/modem/ap_wake"
#define XMM_SYSFS_CP_WAKE      "/sys/devices/platform/modem/cp_wake"
#define XMM_SYSFS_RESET        "/sys/devices/platform/modem/reset"
#define XMM_SYSFS_EHCI_POWER   "/sys/devices/platform/soc/12580000.usb/ehci_power"

static int write_sysfs_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, val, strlen(val));
    int e = (n < 0) ? -errno : 0;
    close(fd);
    return e;
}

static int read_sysfs_int(const char *path, int *out) {
    char buf[32];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -EIO;
    buf[n] = '\0';
    *out = atoi(buf);
    return 0;
}

#define XMM_CMD_SET_PORT_CONF        0x0086u
#define XMM_CMD_REQ_SEC_START        0x0204u
#define XMM_CMD_REQ_SEC_END          0x0205u
#define XMM_CMD_REQ_FORCE_HW_RESET   0x0208u
#define XMM_CMD_REQ_FLASH_SET_ADDR   0x0802u
#define XMM_CMD_REQ_FLASH_WRITE_BLK  0x0804u

#define HDLC_START 0x7Fu
#define HDLC_END   0x7Eu

struct xmm_img_entry {
    char name[12];
    uint32_t file_off;
    uint32_t mem_addr;
    uint32_t size;
    uint32_t crc;
    uint32_t entry_id;
};

/* Default GT-N7000 / Galaxy S2 XMM6260 image map (matches cbd default table). */
static const struct xmm_img_entry k_default_map[5] = {
    { "PSIRAM",  0x00000000u, 0x00000000u, 0x0000E000u, 0u, 0u },
    { "EBL",     0x0000F000u, 0x60000000u, 0x00019000u, 0u, 0u },
    { "MAIN",    0x00028000u, 0x60300000u, 0x009D7800u, 0u, 0u },
    { "SECPACK", 0x009FF800u, 0x00000000u, 0x00000800u, 0u, 0u },
    { "NV",      0x00A00000u, 0x60E80000u, 0x00200000u, 0u, 0u },
};

static int read_sysfs_hex(const char *path, unsigned *out) {
    char buf[32];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    char *end = NULL;
    unsigned long v = strtoul(buf, &end, 16);
    if (end == buf) return -1;
    *out = (unsigned)v;
    return 0;
}

static int read_sysfs_dec(const char *path, unsigned *out) {
    char buf[32];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    char *end = NULL;
    unsigned long v = strtoul(buf, &end, 10);
    if (end == buf) return -1;
    *out = (unsigned)v;
    return 0;
}

static int find_usb_sysfs(uint16_t vid, uint16_t pid, char *sysfs_out,
                          size_t sysfs_cap, char *devpath_out,
                          size_t devpath_cap) {
    DIR *dir = opendir("/sys/bus/usb/devices");
    if (!dir) return -1;
    struct dirent *ent;
    int found = 0;
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.' || strchr(ent->d_name, ':') != NULL)
            continue;
        char path[512];
        unsigned v = 0, p = 0;
        snprintf(path, sizeof(path), "/sys/bus/usb/devices/%s/idVendor", ent->d_name);
        if (read_sysfs_hex(path, &v) != 0 || v != vid) continue;
        snprintf(path, sizeof(path), "/sys/bus/usb/devices/%s/idProduct", ent->d_name);
        if (read_sysfs_hex(path, &p) != 0 || p != pid) continue;

        unsigned busnum = 0, devnum = 0;
        snprintf(path, sizeof(path), "/sys/bus/usb/devices/%s/busnum", ent->d_name);
        if (read_sysfs_dec(path, &busnum) != 0) continue;
        snprintf(path, sizeof(path), "/sys/bus/usb/devices/%s/devnum", ent->d_name);
        if (read_sysfs_dec(path, &devnum) != 0) continue;

        if (sysfs_out && sysfs_cap)
            snprintf(sysfs_out, sysfs_cap, "/sys/bus/usb/devices/%s", ent->d_name);
        if (devpath_out && devpath_cap)
            snprintf(devpath_out, devpath_cap, "/dev/bus/usb/%03u/%03u", busnum, devnum);
        found = 1;
        break;
    }
    closedir(dir);
    return found ? 0 : -1;
}

int xmm6260_hsic_device_present(uint16_t vid, uint16_t pid) {
    return find_usb_sysfs(vid, pid, NULL, 0, NULL, 0) == 0 ? 1 : 0;
}

static int compare_pipes_by_intf(const void *a, const void *b) {
    const struct xmm6260_pipe *pa = (const struct xmm6260_pipe *)a;
    const struct xmm6260_pipe *pb = (const struct xmm6260_pipe *)b;
    return pa->intf_num - pb->intf_num;
}

static int discover_cdc_data_pipes(const char *sysfs_dev,
                                   struct xmm6260_pipe *pipes, int max_pipes,
                                   int *all_intfs, int max_intfs,
                                   int *num_all_intfs) {
    DIR *dir = opendir(sysfs_dev);
    if (!dir) return -1;
    const char *base = strrchr(sysfs_dev, '/');
    base = base ? base + 1 : sysfs_dev;
    size_t base_len = strlen(base);

    int npipes = 0;
    int nall = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strncmp(ent->d_name, base, base_len) != 0 || ent->d_name[base_len] != ':')
            continue;
        char ipath[512];
        if (snprintf(ipath, sizeof(ipath), "%s/%s", sysfs_dev, ent->d_name) >= (int)sizeof(ipath))
            continue;

        char fpath[1024];
        unsigned intf_num = 0, intf_cls = 0;
        snprintf(fpath, sizeof(fpath), "%s/bInterfaceNumber", ipath);
        if (read_sysfs_hex(fpath, &intf_num) != 0) continue;
        snprintf(fpath, sizeof(fpath), "%s/bInterfaceClass", ipath);
        if (read_sysfs_hex(fpath, &intf_cls) != 0) continue;

        if (all_intfs && nall < max_intfs)
            all_intfs[nall++] = (int)intf_num;

        /* Look for bulk IN + bulk OUT endpoints on CDC Data (0x0a) or vendor (0xff) */
        if (intf_cls != 0x0au && intf_cls != 0xffu) continue;

        uint8_t ep_in = 0, ep_out = 0;
        DIR *idir = opendir(ipath);
        if (!idir) continue;
        struct dirent *epent;
        while ((epent = readdir(idir)) != NULL) {
            if (strncmp(epent->d_name, "ep_", 3) != 0) continue;
            unsigned addr = 0, attr = 0;
            snprintf(fpath, sizeof(fpath), "%s/%s/bEndpointAddress", ipath, epent->d_name);
            if (read_sysfs_hex(fpath, &addr) != 0) continue;
            snprintf(fpath, sizeof(fpath), "%s/%s/bmAttributes", ipath, epent->d_name);
            if (read_sysfs_hex(fpath, &attr) != 0) continue;
            if ((attr & 0x03u) != 0x02u) continue; /* bulk only */
            if (addr & 0x80u) ep_in = (uint8_t)addr;
            else ep_out = (uint8_t)addr;
        }
        closedir(idir);

        if (ep_in && ep_out && npipes < max_pipes) {
            pipes[npipes].claimed = 0;
            pipes[npipes].intf_num = (int)intf_num;
            pipes[npipes].ep_in = ep_in;
            pipes[npipes].ep_out = ep_out;
            ++npipes;
        }
    }
    closedir(dir);

    if (npipes > 1)
        qsort(pipes, (size_t)npipes, sizeof(pipes[0]), compare_pipes_by_intf);
    if (num_all_intfs) *num_all_intfs = nall;
    return npipes;
}

static void detach_kernel_driver(int fd, int intf) {
    struct usbdevfs_ioctl cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.ifno = intf;
    cmd.ioctl_code = USBDEVFS_DISCONNECT;
    cmd.data = NULL;
    (void)ioctl(fd, USBDEVFS_IOCTL, &cmd);
}

static int claim_interface(int fd, int intf) {
    detach_kernel_driver(fd, intf);
    unsigned u = (unsigned)intf;
    if (ioctl(fd, USBDEVFS_CLAIMINTERFACE, &u) < 0)
        return -errno;
    return 0;
}

static int usb_bulk_transfer(int fd, uint8_t ep, void *data, size_t len,
                             unsigned timeout_ms) {
    struct usbdevfs_bulktransfer bulk;
    memset(&bulk, 0, sizeof(bulk));
    bulk.ep = ep;
    bulk.len = (unsigned)len;
    bulk.timeout = timeout_ms;
    bulk.data = data;
    int rc;
    do {
        rc = ioctl(fd, USBDEVFS_BULK, &bulk);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) return -errno;
    return rc;
}

static int usb_bulk_write_urb(int fd, uint8_t ep_out, const uint8_t *data,
                              size_t len, unsigned timeout_ms, int zlp) {
    struct usbdevfs_urb urb;
    memset(&urb, 0, sizeof(urb));
    urb.type = USBDEVFS_URB_TYPE_BULK;
    urb.endpoint = ep_out;
    urb.flags = zlp ? USBDEVFS_URB_ZERO_PACKET : 0;
    urb.buffer = (void *)data;
    urb.buffer_length = (int)len;

    if (ioctl(fd, USBDEVFS_SUBMITURB, &urb) < 0)
        return -errno;

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;

    int prc;
    do {
        prc = poll(&pfd, 1, (int)timeout_ms);
    } while (prc < 0 && errno == EINTR);

    if (prc <= 0) {
        (void)ioctl(fd, USBDEVFS_DISCARDURB, &urb);
        struct usbdevfs_urb *reaped = NULL;
        (void)ioctl(fd, USBDEVFS_REAPURB, &reaped);
        return (prc == 0) ? -ETIMEDOUT : -errno;
    }

    struct usbdevfs_urb *reaped = NULL;
    int rrc;
    do {
        rrc = ioctl(fd, USBDEVFS_REAPURB, &reaped);
    } while (rrc < 0 && errno == EINTR);
    if (rrc < 0) return -errno;
    if (urb.status != 0) return urb.status < 0 ? urb.status : -EIO;
    return urb.actual_length;
}

static int usb_bulk_write_all(int fd, uint8_t ep_out, const uint8_t *data,
                              size_t len, unsigned timeout_ms) {
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        /* USBDEVFS_SUBMITURB allows up to 64 KiB; match 3.4 URB_ZERO_PACKET */
        if (chunk > 0x4008u) chunk = 0x4008u;
        int is_last = (off + chunk == len);
        int rc = usb_bulk_write_urb(fd, ep_out, data + off, chunk, timeout_ms, is_last);
        if (rc < 0) return rc;
        if (rc == 0) return -EIO;
        off += (size_t)rc;
    }
    return 0;
}

/* Buffered bulk reader for boot protocol (handles multi-item USB packets). */
struct boot_usb {
    int fd;
    uint8_t ep_in;
    uint8_t ep_out;
    int intf_num;
    uint8_t rx_buf[16384];
    size_t rx_pos;
    size_t rx_len;
};

static int boot_read_exact(struct boot_usb *u, uint8_t *dst, size_t len,
                           unsigned timeout_ms) {
    size_t got = 0;
    while (got < len) {
        if (u->rx_pos < u->rx_len) {
            size_t avail = u->rx_len - u->rx_pos;
            size_t take = len - got;
            if (take > avail) take = avail;
            memcpy(dst + got, u->rx_buf + u->rx_pos, take);
            u->rx_pos += take;
            got += take;
            continue;
        }
        size_t req = sizeof(u->rx_buf);
        if (len - got <= 512u) req = 512u;
        int rc = usb_bulk_transfer(u->fd, u->ep_in, u->rx_buf, req, timeout_ms);
        if (rc < 0) return rc;
        if (rc == 0) continue;
        u->rx_pos = 0;
        u->rx_len = (size_t)rc;
    }
    return 0;
}

static int boot_check_ack(struct boot_usb *u, uint32_t expected, size_t nbytes) {
    for (int attempt = 0; attempt < 40; ++attempt) {
        uint8_t raw[4] = {0, 0, 0, 0};
        int rc = boot_read_exact(u, raw, nbytes, BOOT_TIMEOUT_MS);
        if (rc < 0) {
            RLOGE_("xmm6260 boot: ack read failed (expect 0x%x, len %zu): %d",
                   expected, nbytes, rc);
            return rc;
        }
        uint32_t got = (uint32_t)raw[0] | ((uint32_t)raw[1] << 8) |
                       ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 24);
        if (got == expected) {
            RLOGI_("xmm6260 boot: ack ok 0x%x", got);
            return 0;
        }
        RLOGW_("xmm6260 boot: ack mismatch got=0x%x expect=0x%x (try %d)",
               got, expected, attempt + 1);
    }
    return -EPROTO;
}

static uint8_t xor_checksum(const uint8_t *data, size_t len) {
    uint8_t crc = 0;
    for (size_t i = 0; i < len; ++i) crc ^= data[i];
    return crc;
}

static int load_slice(int fd, uint32_t offset, uint32_t size, uint8_t **out_buf) {
    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf) return -ENOMEM;
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        int e = -errno;
        free(buf);
        return e;
    }
    size_t got = 0;
    while (got < size) {
        ssize_t n = read(fd, buf + got, size - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            free(buf);
            return e;
        }
        if (n == 0) {
            free(buf);
            return -EIO;
        }
        got += (size_t)n;
    }
    *out_buf = buf;
    return 0;
}

static int load_img_map(int modem_fd, struct xmm_img_entry out_map[5]) {
    uint8_t hdr[512];
    memcpy(out_map, k_default_map, sizeof(k_default_map));
    if (lseek(modem_fd, 0, SEEK_SET) < 0) return -errno;
    ssize_t n = read(modem_fd, hdr, sizeof(hdr));
    if (n < (ssize_t)sizeof(hdr)) return -EIO;
    if (memcmp(hdr, "PSIRAM", 6) == 0) {
        RLOGI_("xmm6260 boot: using TOC image map from modem binary");
        for (int i = 0; i < 5; ++i) {
            const uint8_t *e = hdr + (size_t)i * 32u;
            memcpy(out_map[i].name, e, 12);
            out_map[i].file_off = (uint32_t)e[12] | ((uint32_t)e[13] << 8) |
                                  ((uint32_t)e[14] << 16) | ((uint32_t)e[15] << 24);
            out_map[i].mem_addr = (uint32_t)e[16] | ((uint32_t)e[17] << 8) |
                                  ((uint32_t)e[18] << 16) | ((uint32_t)e[19] << 24);
            out_map[i].size     = (uint32_t)e[20] | ((uint32_t)e[21] << 8) |
                                  ((uint32_t)e[22] << 16) | ((uint32_t)e[23] << 24);
        }
    } else {
        RLOGI_("xmm6260 boot: using default GT-N7000 XMM6260 image map");
    }
    return 0;
}

static int boot_execute_cmd(struct boot_usb *u, uint16_t cmd_id,
                            const uint8_t *payload, uint32_t payload_len) {
    size_t pkt_size = (cmd_id == XMM_CMD_SET_PORT_CONF) ? 0x0808u : 0x4008u;
    size_t resp_body_len = (cmd_id == XMM_CMD_SET_PORT_CONF) ? 0x0800u : 0x4000u;

    if (payload_len + 8u > pkt_size) return -EINVAL;
    uint8_t *pkt = (uint8_t *)calloc(1, pkt_size);
    if (!pkt) return -ENOMEM;

    uint16_t csum = (uint16_t)(cmd_id + (uint16_t)payload_len);
    for (uint32_t i = 0; i < payload_len; ++i)
        csum = (uint16_t)(csum + payload[i]);

    pkt[0] = (uint8_t)(csum & 0xFFu);
    pkt[1] = (uint8_t)((csum >> 8) & 0xFFu);
    pkt[2] = (uint8_t)(cmd_id & 0xFFu);
    pkt[3] = (uint8_t)((cmd_id >> 8) & 0xFFu);
    pkt[4] = (uint8_t)(payload_len & 0xFFu);
    pkt[5] = (uint8_t)((payload_len >> 8) & 0xFFu);
    pkt[6] = (uint8_t)((payload_len >> 16) & 0xFFu);
    pkt[7] = (uint8_t)((payload_len >> 24) & 0xFFu);
    if (payload_len && payload)
        memcpy(pkt + 8, payload, payload_len);

    int rc = usb_bulk_write_all(u->fd, u->ep_out, pkt, pkt_size, BOOT_TIMEOUT_MS);
    free(pkt);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: cmd 0x%04x write failed: %d", cmd_id, rc);
        return rc;
    }

    if (cmd_id == XMM_CMD_REQ_FORCE_HW_RESET || cmd_id == XMM_CMD_REQ_FLASH_WRITE_BLK)
        return 0;

    uint8_t rhdr[8];
    rc = boot_read_exact(u, rhdr, sizeof(rhdr), BOOT_TIMEOUT_MS);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: cmd 0x%04x resp hdr read failed: %d", cmd_id, rc);
        return rc;
    }
    uint16_t rcmd = (uint16_t)rhdr[2] | ((uint16_t)rhdr[3] << 8);
    if (rcmd != cmd_id) {
        RLOGE_("xmm6260 boot: cmd 0x%04x resp cmd mismatch: got 0x%04x", cmd_id, rcmd);
        return -EPROTO;
    }

    uint8_t *rbody = (uint8_t *)malloc(resp_body_len);
    if (!rbody) return -ENOMEM;
    rc = boot_read_exact(u, rbody, resp_body_len, BOOT_TIMEOUT_MS);
    free(rbody);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: cmd 0x%04x resp body read failed: %d", cmd_id, rc);
        return rc;
    }
    return 0;
}

static int boot_send_flash_blocks(struct boot_usb *u, const uint8_t *data,
                                  uint32_t total_len) {
    uint32_t off = 0;
    while (off < total_len) {
        uint32_t chunk = total_len - off;
        if (chunk > 0x4000u) chunk = 0x4000u;
        int rc = boot_execute_cmd(u, XMM_CMD_REQ_FLASH_WRITE_BLK, data + off, chunk);
        if (rc < 0) return rc;
        off += chunk;
    }
    return 0;
}

static int open_boot_usb(struct boot_usb *u) {
    char sysfs[512], devpath[64];
    memset(u, 0, sizeof(*u));
    u->fd = -1;

    if (find_usb_sysfs(XMM6260_BOOT_VID, XMM6260_BOOT_PID,
                       sysfs, sizeof(sysfs), devpath, sizeof(devpath)) != 0)
        return -ENODEV;

    struct xmm6260_pipe pipes[XMM6260_MAX_PIPES];
    int all_intfs[16];
    int nall = 0;
    int npipes = discover_cdc_data_pipes(sysfs, pipes, XMM6260_MAX_PIPES,
                                         all_intfs, 16, &nall);
    if (npipes < 1) {
        RLOGE_("xmm6260 boot: no bulk data interface on %s", sysfs);
        return -ENODEV;
    }

    int fd = open(devpath, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        RLOGE_("xmm6260 boot: open(%s) failed: errno=%d", devpath, errno);
        return -errno;
    }

    for (int i = 0; i < nall; ++i) detach_kernel_driver(fd, all_intfs[i]);
    int rc = claim_interface(fd, pipes[0].intf_num);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: claim intf %d failed: %d", pipes[0].intf_num, rc);
        close(fd);
        return rc;
    }

    u->fd = fd;
    u->intf_num = pipes[0].intf_num;
    u->ep_in = pipes[0].ep_in;
    u->ep_out = pipes[0].ep_out;
    RLOGI_("xmm6260 boot: opened %s intf=%d ep_in=0x%02x ep_out=0x%02x",
           devpath, u->intf_num, u->ep_in, u->ep_out);
    return 0;
}

static void close_boot_usb(struct boot_usb *u) {
    if (u->fd >= 0) {
        unsigned intf = (unsigned)u->intf_num;
        (void)ioctl(u->fd, USBDEVFS_RELEASEINTERFACE, &intf);
        close(u->fd);
        u->fd = -1;
    }
}

static void reset_modem_for_boot(void) {
    RLOGI_("xmm6260 boot: resetting modem + EHCI for fresh boot handshake");
    (void)write_sysfs_str(XMM_SYSFS_EHCI_POWER, "0");
    usleep(100000);
    (void)write_sysfs_str(XMM_SYSFS_EHCI_POWER, "1");
    usleep(100000);
    (void)write_sysfs_str(XMM_SYSFS_RESET, "1");
}

int xmm6260_hsic_boot(const char *modem_path, const char *nv_path) {
    if (xmm6260_hsic_device_present(XMM6260_MAIN_VID, XMM6260_MAIN_PID)) {
        RLOGI_("xmm6260 boot: main modem 1519:0020 already enumerated");
        return 0;
    }

    if (!modem_path || !*modem_path) modem_path = "/dev/block/by-name/MODEM";
    if (!nv_path || !*nv_path) {
        if (access("/mnt/vendor/efs/nv_data.bin", R_OK) == 0)
            nv_path = "/mnt/vendor/efs/nv_data.bin";
        else
            nv_path = "/efs/nv_data.bin";
    }

    int modem_fd = open(modem_path, O_RDONLY | O_CLOEXEC);
    if (modem_fd < 0) {
        RLOGE_("xmm6260 boot: open(%s) failed: errno=%d", modem_path, errno);
        return -errno;
    }

    struct xmm_img_entry map[5];
    int rc = load_img_map(modem_fd, map);
    if (rc < 0) {
        close(modem_fd);
        return rc;
    }

    /* Always perform a clean modem+EHCI reset if 058b:0041 is absent or stale,
     * so the boot ROM AT window is fresh. */
    reset_modem_for_boot();

    /* Wait up to 6s for 058b:0041 boot device to enumerate */
    struct boot_usb u;
    rc = -ENODEV;
    for (int i = 0; i < 60; ++i) {
        rc = open_boot_usb(&u);
        if (rc == 0) break;
        if (xmm6260_hsic_device_present(XMM6260_MAIN_VID, XMM6260_MAIN_PID)) {
            close(modem_fd);
            return 0;
        }
        usleep(100000);
    }
    if (rc < 0) {
        RLOGE_("xmm6260 boot: boot device 058b:0041 not available: %d", rc);
        close(modem_fd);
        return rc;
    }

    uint8_t *psi = NULL, *ebl = NULL, *secpack = NULL, *main_img = NULL, *nv_buf = NULL;
    int nv_fd = -1;

    /* 1. PSI handshake: send "AT" twice (matching cbd), read 0xF0/0xF1 + chip_id */
    static const uint8_t k_at[2] = { 'A', 'T' };
    rc = usb_bulk_write_all(u.fd, u.ep_out, k_at, 2, BOOT_TIMEOUT_MS);
    if (rc == 0) rc = usb_bulk_write_all(u.fd, u.ep_out, k_at, 2, BOOT_TIMEOUT_MS);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: send AT failed: %d", rc);
        goto fail;
    }

    uint8_t ack0 = 0, chip_id = 0;
    rc = boot_read_exact(&u, &ack0, 1, BOOT_TIMEOUT_MS);
    if (rc < 0 || (ack0 != 0xF0u && ack0 != 0xF1u)) {
        RLOGE_("xmm6260 boot: AT ack failed rc=%d val=0x%02x", rc, ack0);
        rc = rc < 0 ? rc : -EPROTO;
        goto fail;
    }
    rc = boot_read_exact(&u, &chip_id, 1, BOOT_TIMEOUT_MS);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: chip_id read failed: %d", rc);
        goto fail;
    }
    RLOGI_("xmm6260 boot: AT ack=0x%02x chip_id=0x%02x (rx_pos=%zu rx_len=%zu)",
           ack0, chip_id, u.rx_pos, u.rx_len);

    /* Drain any bootinfo bytes (up to 22 bytes) sent by boot ROM after chip_id */
    uint8_t bootinfo[0x16];
    size_t bootinfo_got = 0;
    while (bootinfo_got < sizeof(bootinfo)) {
        int r = boot_read_exact(&u, bootinfo + bootinfo_got, 1, 150);
        if (r < 0) break;
        ++bootinfo_got;
    }
    RLOGI_("xmm6260 boot: pre-PSI bootinfo=%zu bytes (first=%02x %02x %02x %02x)",
           bootinfo_got,
           bootinfo_got > 0 ? bootinfo[0] : 0,
           bootinfo_got > 1 ? bootinfo[1] : 0,
           bootinfo_got > 2 ? bootinfo[2] : 0,
           bootinfo_got > 3 ? bootinfo[3] : 0);

    /* 2. Load and send PSI */
    rc = load_slice(modem_fd, map[0].file_off, map[0].size, &psi);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: load PSI failed: %d", rc);
        goto fail;
    }
    uint8_t psi_hdr[4];
    psi_hdr[0] = 0x30u;
    if (chip_id == 0x1Cu) {
        psi_hdr[1] = (uint8_t)(map[0].size & 0xFFu);
        psi_hdr[2] = (uint8_t)((map[0].size >> 8) & 0xFFu);
        psi_hdr[3] = (uint8_t)((map[0].size >> 16) & 0xFFu);
    } else {
        psi_hdr[1] = (uint8_t)(map[0].size & 0xFFu);
        psi_hdr[2] = (uint8_t)((map[0].size >> 8) & 0xFFu);
        psi_hdr[3] = 0xFFu;
    }
    rc = usb_bulk_write_all(u.fd, u.ep_out, psi_hdr, 4, BOOT_TIMEOUT_MS);
    RLOGI_("xmm6260 boot: psi_hdr (%02x %02x %02x %02x) rc=%d",
           psi_hdr[0], psi_hdr[1], psi_hdr[2], psi_hdr[3], rc);
    if (rc == 0) {
        for (uint32_t off = 0; off < map[0].size; ) {
            uint32_t chunk = map[0].size - off;
            if (chunk > 0x3FF8u) chunk = 0x3FF8u;
            rc = usb_bulk_write_all(u.fd, u.ep_out, psi + off, chunk, BOOT_TIMEOUT_MS);
            if (rc < 0) {
                uint8_t dbg[64];
                int rn = usb_bulk_transfer(u.fd, u.ep_in, dbg, sizeof(dbg), 500);
                RLOGI_("xmm6260 boot: psi chunk off=0x%x len=%u rc=%d (ep_in rn=%d first=%02x %02x)",
                       off, chunk, rc, rn, rn > 0 ? dbg[0] : 0, rn > 1 ? dbg[1] : 0);
                break;
            }
            off += chunk;
        }
        if (rc == 0) RLOGI_("xmm6260 boot: psi body all %u bytes sent!", map[0].size);
    }
    uint8_t psi_crc = xor_checksum(psi, map[0].size);
    if (rc == 0) {
        rc = usb_bulk_write_all(u.fd, u.ep_out, &psi_crc, 1, BOOT_TIMEOUT_MS);
        RLOGI_("xmm6260 boot: psi_crc (0x%02x) rc=%d", psi_crc, rc);
    }
    if (rc < 0) {
        RLOGE_("xmm6260 boot: PSI xmit failed: %d", rc);
        goto fail;
    }
    RLOGI_("xmm6260 boot: sent PSI (%u bytes, crc=0x%02x)", map[0].size, psi_crc);

    if (bootinfo_got < sizeof(bootinfo)) {
        rc = boot_read_exact(&u, bootinfo + bootinfo_got,
                             sizeof(bootinfo) - bootinfo_got, BOOT_TIMEOUT_MS);
        if (rc < 0) {
            RLOGE_("xmm6260 boot: read PSI bootinfo failed: %d", rc);
            goto fail;
        }
    }
    rc = boot_check_ack(&u, 0x01u, 1);
    if (rc == 0) rc = boot_check_ack(&u, 0x01u, 1);
    if (rc == 0) rc = boot_check_ack(&u, 0xAA00u, 2);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: PSI ack sequence failed: %d", rc);
        goto fail;
    }
    free(psi);
    psi = NULL;
    RLOGI_("xmm6260 boot: PSI running");

    /* 3. Load and send EBL */
    rc = load_slice(modem_fd, map[1].file_off, map[1].size, &ebl);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: load EBL failed: %d", rc);
        goto fail;
    }
    uint8_t ebl_len_le[4] = {
        (uint8_t)(map[1].size & 0xFFu),
        (uint8_t)((map[1].size >> 8) & 0xFFu),
        (uint8_t)((map[1].size >> 16) & 0xFFu),
        (uint8_t)((map[1].size >> 24) & 0xFFu),
    };
    rc = usb_bulk_write_all(u.fd, u.ep_out, ebl_len_le, 4, BOOT_TIMEOUT_MS);
    if (rc == -ENODEV || rc == -ESHUTDOWN || rc == -EPIPE) {
        /* If PSI caused HSIC re-enumeration, reopen 058b:0041 */
        RLOGI_("xmm6260 boot: re-opening 058b:0041 after PSI");
        close_boot_usb(&u);
        for (int i = 0; i < 25; ++i) {
            usleep(200000);
            if (open_boot_usb(&u) == 0) break;
        }
        if (u.fd < 0) {
            rc = -ENODEV;
            goto fail;
        }
        rc = usb_bulk_write_all(u.fd, u.ep_out, ebl_len_le, 4, BOOT_TIMEOUT_MS);
    }
    if (rc < 0) {
        RLOGE_("xmm6260 boot: send EBL len failed: %d", rc);
        goto fail;
    }
    rc = boot_check_ack(&u, 0xCCCCu, 2);
    if (rc < 0) goto fail;

    /* Send EBL body in 8 KiB chunks (matching cbd) */
    for (uint32_t off = 0; off < map[1].size; off += 0x2000u) {
        uint32_t chunk = map[1].size - off;
        if (chunk > 0x2000u) chunk = 0x2000u;
        rc = usb_bulk_write_all(u.fd, u.ep_out, ebl + off, chunk, BOOT_TIMEOUT_MS);
        if (rc < 0) {
            RLOGE_("xmm6260 boot: EBL body write failed at 0x%x: %d", off, rc);
            goto fail;
        }
    }
    uint8_t ebl_crc = xor_checksum(ebl, map[1].size);
    rc = usb_bulk_write_all(u.fd, u.ep_out, &ebl_crc, 1, BOOT_TIMEOUT_MS);
    if (rc < 0) goto fail;
    RLOGI_("xmm6260 boot: sent EBL (%u bytes, crc=0x%02x)", map[1].size, ebl_crc);

    uint32_t ebl_ack = (chip_id == 0x1Cu) ? 0xA552u : 0xA551u;
    rc = boot_check_ack(&u, ebl_ack, 2);
    if (rc < 0) goto fail;
    free(ebl);
    ebl = NULL;

    /* 4. Read 0x4C-byte EBL bootloader info and execute SetPortConf (0x0086) */
    uint8_t ebl_info[0x4C];
    rc = boot_read_exact(&u, ebl_info, sizeof(ebl_info), BOOT_TIMEOUT_MS);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: read EBL info failed: %d", rc);
        goto fail;
    }
    RLOGI_("xmm6260 boot: EBL info name=%.32s", (const char *)(ebl_info + 12));
    rc = boot_execute_cmd(&u, XMM_CMD_SET_PORT_CONF, ebl_info, sizeof(ebl_info));
    if (rc < 0) goto fail;

    /* 5. ReqSecStart (0x0204) with 0x800-byte SECPACK */
    rc = load_slice(modem_fd, map[3].file_off, map[3].size, &secpack);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: load SECPACK failed: %d", rc);
        goto fail;
    }
    RLOGI_("xmm6260 boot: sending ReqSecStart (%u bytes)", map[3].size);
    rc = boot_execute_cmd(&u, XMM_CMD_REQ_SEC_START, secpack, map[3].size);
    free(secpack);
    secpack = NULL;
    if (rc < 0) goto fail;

    /* 6. ReqFlashSetAddress + ReqFlashWriteBlock for MAIN firmware */
    rc = load_slice(modem_fd, map[2].file_off, map[2].size, &main_img);
    if (rc < 0) {
        RLOGE_("xmm6260 boot: load MAIN failed: %d", rc);
        goto fail;
    }
    uint8_t addr_le[4] = {
        (uint8_t)(map[2].mem_addr & 0xFFu),
        (uint8_t)((map[2].mem_addr >> 8) & 0xFFu),
        (uint8_t)((map[2].mem_addr >> 16) & 0xFFu),
        (uint8_t)((map[2].mem_addr >> 24) & 0xFFu),
    };
    RLOGI_("xmm6260 boot: sending MAIN (%u bytes -> 0x%08x)", map[2].size, map[2].mem_addr);
    rc = boot_execute_cmd(&u, XMM_CMD_REQ_FLASH_SET_ADDR, addr_le, 4);
    if (rc == 0) rc = boot_send_flash_blocks(&u, main_img, map[2].size);
    free(main_img);
    main_img = NULL;
    if (rc < 0) goto fail;

    /* 7. ReqFlashSetAddress + ReqFlashWriteBlock for NV data */
    nv_fd = open(nv_path, O_RDONLY | O_CLOEXEC);
    if (nv_fd >= 0) {
        rc = load_slice(nv_fd, 0, map[4].size, &nv_buf);
        close(nv_fd);
        nv_fd = -1;
        if (rc < 0) {
            RLOGW_("xmm6260 boot: failed reading %s (%d), falling back to default NV", nv_path, rc);
        }
    } else {
        RLOGW_("xmm6260 boot: cannot open %s (errno=%d), falling back to default NV", nv_path, errno);
    }
    if (!nv_buf) {
        rc = load_slice(modem_fd, map[4].file_off, map[4].size, &nv_buf);
        if (rc < 0) {
            RLOGE_("xmm6260 boot: load fallback NV failed: %d", rc);
            goto fail;
        }
    }
    addr_le[0] = (uint8_t)(map[4].mem_addr & 0xFFu);
    addr_le[1] = (uint8_t)((map[4].mem_addr >> 8) & 0xFFu);
    addr_le[2] = (uint8_t)((map[4].mem_addr >> 16) & 0xFFu);
    addr_le[3] = (uint8_t)((map[4].mem_addr >> 24) & 0xFFu);
    RLOGI_("xmm6260 boot: sending NV (%u bytes -> 0x%08x)", map[4].size, map[4].mem_addr);
    rc = boot_execute_cmd(&u, XMM_CMD_REQ_FLASH_SET_ADDR, addr_le, 4);
    if (rc == 0) rc = boot_send_flash_blocks(&u, nv_buf, map[4].size);
    free(nv_buf);
    nv_buf = NULL;
    if (rc < 0) goto fail;

    /* 8. ReqSecEnd (0x0205) + ReqForceHwReset (0x0208) */
    uint8_t sec_end[2] = { 0x00u, 0x00u };
    RLOGI_("xmm6260 boot: sending ReqSecEnd");
    rc = boot_execute_cmd(&u, XMM_CMD_REQ_SEC_END, sec_end, sizeof(sec_end));
    if (rc < 0) goto fail;

    uint8_t hw_reset[4] = { 0x01u, 0x10u, 0x11u, 0x00u }; /* 0x00111001 LE */
    RLOGI_("xmm6260 boot: sending ReqForceHwReset (0x00111001)");
    rc = boot_execute_cmd(&u, XMM_CMD_REQ_FORCE_HW_RESET, hw_reset, sizeof(hw_reset));
    if (rc < 0) goto fail;

    close_boot_usb(&u);
    close(modem_fd);

    /* 9. Exact cbd HSIC main-mode re-enumeration handshake:
     *    - Wait 300ms after ReqForceHwReset
     *    - Wait for ap_wake (HOSTWAKE) == 1 (CP requests HSIC off)
     *    - ehci_power=0, active_state=0
     *    - Wait for ap_wake (HOSTWAKE) == 0 (CP main FW ready for HSIC)
     *    - ehci_power=1, active_state=1
     */
    usleep(300000);
    int apw = -1;
    for (int i = 0; i < 8; ++i) {
        if (read_sysfs_int(XMM_SYSFS_AP_WAKE, &apw) == 0 && apw == 1) {
            RLOGI_("xmm6260 boot: ap_wake=1 (CP ready for HSIC off)");
            break;
        }
        usleep(500000);
    }

    RLOGI_("xmm6260 boot: toggling EHCI off + active_state=0");
    (void)write_sysfs_str(XMM_SYSFS_EHCI_POWER, "0");
    usleep(50000);
    (void)write_sysfs_str(XMM_SYSFS_ACTIVE_STATE, "0");

    for (int i = 0; i < 12; ++i) {
        if (read_sysfs_int(XMM_SYSFS_AP_WAKE, &apw) == 0 && apw == 0) {
            RLOGI_("xmm6260 boot: ap_wake=0 (CP requests HSIC main enum!)");
            break;
        }
        usleep(500000);
    }

    RLOGI_("xmm6260 boot: toggling EHCI on + active_state=1");
    (void)write_sysfs_str(XMM_SYSFS_EHCI_POWER, "1");
    (void)write_sysfs_str(XMM_SYSFS_ACTIVE_STATE, "1");

    /* 10. Wait up to 10s for 1519:0020 to enumerate */
    RLOGI_("xmm6260 boot: waiting for main modem 1519:0020 enumeration...");
    for (int i = 0; i < 50; ++i) {
        if (xmm6260_hsic_device_present(XMM6260_MAIN_VID, XMM6260_MAIN_PID)) {
            RLOGI_("xmm6260 boot: main modem 1519:0020 enumerated!");
            return 0;
        }
        usleep(200000);
    }
    RLOGE_("xmm6260 boot: timed out waiting for 1519:0020 (ap_wake=%d)", apw);
    return -ETIMEDOUT;

fail:
    free(psi);
    free(ebl);
    free(secpack);
    free(main_img);
    free(nv_buf);
    if (nv_fd >= 0) close(nv_fd);
    close_boot_usb(&u);
    close(modem_fd);
    return rc;
}

int xmm6260_hsic_open_main(struct xmm6260_hsic *dev) {
    if (!dev) return -EINVAL;
    memset(dev, 0, sizeof(*dev));
    dev->fd = -1;

    char sysfs[512];
    if (find_usb_sysfs(XMM6260_MAIN_VID, XMM6260_MAIN_PID,
                       sysfs, sizeof(sysfs), dev->dev_path, sizeof(dev->dev_path)) != 0)
        return -ENODEV;

    int all_intfs[16];
    int nall = 0;
    int npipes = discover_cdc_data_pipes(sysfs, dev->pipes, XMM6260_MAX_PIPES,
                                         all_intfs, 16, &nall);
    if (npipes < 3) {
        RLOGE_("xmm6260 hsic: expected >=3 data pipes on %s, got %d", sysfs, npipes);
        return -ENODEV;
    }

    int fd = open(dev->dev_path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        RLOGE_("xmm6260 hsic: open(%s) failed: errno=%d", dev->dev_path, errno);
        return -errno;
    }
    dev->fd = fd;
    dev->num_pipes = npipes;

    for (int i = 0; i < nall; ++i) detach_kernel_driver(fd, all_intfs[i]);

    /* Claim FMT (0) and RFS (2) pipes (also RAW (1) if available) */
    for (int i = 0; i < npipes; ++i) {
        int rc = claim_interface(fd, dev->pipes[i].intf_num);
        if (rc < 0) {
            RLOGW_("xmm6260 hsic: claim pipe %d (intf %d) failed: %d",
                   i, dev->pipes[i].intf_num, rc);
            if (i == XMM6260_PIPE_FMT || i == XMM6260_PIPE_RFS) {
                xmm6260_hsic_close(dev);
                return rc;
            }
        } else {
            dev->pipes[i].claimed = 1;
            RLOGI_("xmm6260 hsic: pipe %d intf=%d in=0x%02x out=0x%02x",
                   i, dev->pipes[i].intf_num, dev->pipes[i].ep_in, dev->pipes[i].ep_out);
        }
    }

    /* Send SIPC4 HSIC start handshake byte 'a' on FMT pipe (matching 3.4 start_ipc) */
    const uint8_t start_byte = 'a';
    int rc = xmm6260_hsic_write_raw(dev, XMM6260_PIPE_FMT, &start_byte, 1, 2000);
    if (rc < 0) {
        RLOGE_("xmm6260 hsic: failed sending start 'a' byte: %d", rc);
        xmm6260_hsic_close(dev);
        return rc;
    }
    RLOGI_("xmm6260 hsic: main device %s opened & 'a' handshake sent", dev->dev_path);
    return 0;
}

void xmm6260_hsic_close(struct xmm6260_hsic *dev) {
    if (!dev || dev->fd < 0) return;
    for (int i = 0; i < dev->num_pipes; ++i) {
        if (dev->pipes[i].claimed) {
            unsigned intf = (unsigned)dev->pipes[i].intf_num;
            (void)ioctl(dev->fd, USBDEVFS_RELEASEINTERFACE, &intf);
            dev->pipes[i].claimed = 0;
        }
    }
    close(dev->fd);
    dev->fd = -1;
}

int xmm6260_hsic_write_raw(struct xmm6260_hsic *dev, enum xmm6260_pipe_id pipe,
                           const uint8_t *data, size_t len, unsigned timeout_ms) {
    if (!dev || dev->fd < 0 || (int)pipe >= dev->num_pipes || !dev->pipes[pipe].claimed)
        return -ENODEV;
    return usb_bulk_write_all(dev->fd, dev->pipes[pipe].ep_out, data, len, timeout_ms);
}

int xmm6260_hsic_read_raw(struct xmm6260_hsic *dev, enum xmm6260_pipe_id pipe,
                          uint8_t *buf, size_t cap, unsigned timeout_ms) {
    if (!dev || dev->fd < 0 || (int)pipe >= dev->num_pipes || !dev->pipes[pipe].claimed)
        return -ENODEV;
    if (cap > USBFS_MAX_CHUNK) cap = USBFS_MAX_CHUNK;
    return usb_bulk_transfer(dev->fd, dev->pipes[pipe].ep_in, buf, cap, timeout_ms);
}

int xmm6260_hsic_send_fmt(struct xmm6260_hsic *dev,
                          const uint8_t *sipc_frame, size_t len) {
    if (!sipc_frame || len == 0 || len > 0x3FFCu) return -EINVAL;
    size_t total = 1u + 3u + len + 1u;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return -ENOMEM;
    uint16_t fmt_len = (uint16_t)(len + 3u);
    buf[0] = HDLC_START;
    buf[1] = (uint8_t)(fmt_len & 0xFFu);
    buf[2] = (uint8_t)((fmt_len >> 8) & 0xFFu);
    buf[3] = 0x00u; /* control = 0 */
    memcpy(buf + 4, sipc_frame, len);
    buf[4 + len] = HDLC_END;
    int rc = xmm6260_hsic_write_raw(dev, XMM6260_PIPE_FMT, buf, total, 2000);
    free(buf);
    return rc;
}

int xmm6260_hsic_send_rfs(struct xmm6260_hsic *dev,
                          const uint8_t *rfs_frame, size_t len) {
    if (!rfs_frame || len < 4u) return -EINVAL;
    size_t total = 1u + len + 1u;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return -ENOMEM;
    buf[0] = HDLC_START;
    memcpy(buf + 1, rfs_frame, len);
    buf[1 + len] = HDLC_END;
    int rc = xmm6260_hsic_write_raw(dev, XMM6260_PIPE_RFS, buf, total, 2000);
    free(buf);
    return rc;
}

int xmm6260_raw_frame_encode(uint8_t channel, const uint8_t *ip_pkt,
                             size_t ip_len, uint8_t *out, size_t out_cap) {
    if (!ip_pkt || ip_len == 0 || ip_len > 65535u || !out)
        return -EINVAL;
    size_t total = 1u + 6u + ip_len + 1u;
    if (out_cap < total)
        return -ENOSPC;
    uint32_t raw_len = (uint32_t)(ip_len + 6u);
    out[0] = HDLC_START;
    out[1] = (uint8_t)(raw_len & 0xFFu);
    out[2] = (uint8_t)((raw_len >> 8) & 0xFFu);
    out[3] = (uint8_t)((raw_len >> 16) & 0xFFu);
    out[4] = (uint8_t)((raw_len >> 24) & 0xFFu);
    out[5] = (uint8_t)(channel & 0x1Fu);
    out[6] = 0x00u; /* control = 0 */
    memcpy(out + 7, ip_pkt, ip_len);
    out[7 + ip_len] = HDLC_END;
    return (int)total;
}

int xmm6260_raw_frame_decode(const uint8_t *frame, size_t frame_len,
                             uint8_t *channel_out, const uint8_t **ip_out,
                             size_t *ip_len_out) {
    if (!frame || frame_len <= 6u)
        return -1;
    uint32_t raw_len = (uint32_t)frame[0] | ((uint32_t)frame[1] << 8) |
                       ((uint32_t)frame[2] << 16) | ((uint32_t)frame[3] << 24);
    if (raw_len != frame_len)
        return -1;
    if (channel_out) *channel_out = (uint8_t)(frame[4] & 0x1Fu);
    if (ip_out) *ip_out = frame + 6;
    if (ip_len_out) *ip_len_out = frame_len - 6u;
    return 0;
}

int xmm6260_hsic_send_raw_packet(struct xmm6260_hsic *dev, uint8_t channel,
                                 const uint8_t *ip_pkt, size_t ip_len) {
    if (!ip_pkt || ip_len == 0 || ip_len > 65535u)
        return -EINVAL;
    uint8_t stack_buf[2056];
    size_t need = 8u + ip_len;
    uint8_t *buf = stack_buf;
    if (need > sizeof(stack_buf)) {
        buf = (uint8_t *)malloc(need);
        if (!buf) return -ENOMEM;
    }
    int total = xmm6260_raw_frame_encode(channel, ip_pkt, ip_len, buf, need);
    int rc = (total > 0)
                 ? xmm6260_hsic_write_raw(dev, XMM6260_PIPE_RAW, buf,
                                          (size_t)total, 2000)
                 : total;
    if (buf != stack_buf)
        free(buf);
    return rc;
}

void xmm6260_hdlc_init(struct xmm6260_hdlc_parser *p, int is_rfs) {
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->is_rfs = is_rfs;
}

void xmm6260_hdlc_destroy(struct xmm6260_hdlc_parser *p) {
    if (!p) return;
    free(p->body);
    free(p->frag);
    memset(p, 0, sizeof(*p));
}

static int ensure_buf(uint8_t **ptr, size_t *cap, size_t need) {
    if (need <= *cap) return 0;
    size_t next_cap = (*cap == 0) ? 4096u : *cap;
    while (next_cap < need) next_cap *= 2u;
    uint8_t *nb = (uint8_t *)realloc(*ptr, next_cap);
    if (!nb) return -1;
    *ptr = nb;
    *cap = next_cap;
    return 0;
}

static void hdlc_reset_frame(struct xmm6260_hdlc_parser *p) {
    p->state = 0;
    p->hdr_used = 0;
    p->body_expected = 0;
    p->body_used = 0;
}

void xmm6260_hdlc_feed(struct xmm6260_hdlc_parser *p, const uint8_t *data,
                       size_t len, xmm6260_frame_cb cb, void *ctx) {
    if (!p || !data || !len) return;
    const size_t hdr_len = p->is_rfs ? 4u : 3u;

    size_t idx = 0;
    while (idx < len) {
        if (p->state == 0) {
            if (data[idx++] == HDLC_START) {
                p->state = 1;
                p->hdr_used = 0;
            }
            continue;
        }
        if (p->state == 1) {
            size_t need = hdr_len - p->hdr_used;
            size_t take = len - idx;
            if (take > need) take = need;
            memcpy(p->hdr + p->hdr_used, data + idx, take);
            p->hdr_used += take;
            idx += take;
            if (p->hdr_used < hdr_len) continue;

            if (p->is_rfs) {
                uint32_t total = (uint32_t)p->hdr[0] | ((uint32_t)p->hdr[1] << 8) |
                                 ((uint32_t)p->hdr[2] << 16) | ((uint32_t)p->hdr[3] << 24);
                if (total < 4u || total > 0x200000u) {
                    hdlc_reset_frame(p);
                    continue;
                }
                if (ensure_buf(&p->body, &p->body_cap, total) < 0) {
                    hdlc_reset_frame(p);
                    continue;
                }
                memcpy(p->body, p->hdr, 4);
                p->body_used = 4;
                p->body_expected = total;
            } else {
                uint16_t flen = (uint16_t)p->hdr[0] | ((uint16_t)p->hdr[1] << 8);
                flen &= 0x3FFFu;
                if (flen < 3u) {
                    hdlc_reset_frame(p);
                    continue;
                }
                size_t pay = (size_t)flen - 3u;
                if (ensure_buf(&p->body, &p->body_cap, pay) < 0) {
                    hdlc_reset_frame(p);
                    continue;
                }
                p->body_used = 0;
                p->body_expected = pay;
            }
            p->state = (p->body_used == p->body_expected) ? 3 : 2;
            continue;
        }
        if (p->state == 2) {
            size_t need = p->body_expected - p->body_used;
            size_t take = len - idx;
            if (take > need) take = need;
            memcpy(p->body + p->body_used, data + idx, take);
            p->body_used += take;
            idx += take;
            if (p->body_used == p->body_expected)
                p->state = 3;
            continue;
        }
        if (p->state == 3) {
            uint8_t tail = data[idx++];
            if (tail == HDLC_END) {
                if (p->is_rfs) {
                    if (cb) cb(p->body, p->body_used, ctx);
                } else {
                    uint8_t ctrl = p->hdr[2];
                    int more = (ctrl & 0x80u) != 0;
                    if (more || p->frag_active) {
                        if (ensure_buf(&p->frag, &p->frag_cap, p->frag_used + p->body_used) == 0) {
                            memcpy(p->frag + p->frag_used, p->body, p->body_used);
                            p->frag_used += p->body_used;
                            p->frag_active = more;
                            if (!more) {
                                if (cb) cb(p->frag, p->frag_used, ctx);
                                p->frag_used = 0;
                            }
                        } else {
                            p->frag_active = 0;
                            p->frag_used = 0;
                        }
                    } else {
                        if (cb) cb(p->body, p->body_used, ctx);
                    }
                }
            }
            hdlc_reset_frame(p);
        }
    }
}
