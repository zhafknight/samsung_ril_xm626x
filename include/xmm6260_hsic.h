#ifndef XMM6260_HSIC_H
#define XMM6260_HSIC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XMM6260_BOOT_VID 0x058bu
#define XMM6260_BOOT_PID 0x0041u
#define XMM6260_MAIN_VID 0x1519u
#define XMM6260_MAIN_PID 0x0020u

#define XMM6260_MAX_PIPES 4
#define XMM6260_RMNET_COUNT 3
#define XMM6260_RMNET_CH_BASE 10u /* 0x2A..0x2C & 0x1F = 10..12 (rmnet0..2) */

enum xmm6260_pipe_id {
    XMM6260_PIPE_FMT = 0,
    XMM6260_PIPE_RAW = 1,
    XMM6260_PIPE_RFS = 2,
    XMM6260_PIPE_CMD = 3,
};

struct xmm6260_pipe {
    int claimed;
    int intf_num;
    uint8_t ep_in;
    uint8_t ep_out;
};

struct xmm6260_hsic {
    int fd;
    char dev_path[64];
    int num_pipes;
    struct xmm6260_pipe pipes[XMM6260_MAX_PIPES];
};

/* Check if a USB device with vid:pid is currently enumerated in sysfs.
 * Returns 1 if found, 0 if not found. */
int xmm6260_hsic_device_present(uint16_t vid, uint16_t pid);

/* Boot the XMM6260 modem from HSIC bootloader (058b:0041) to main firmware
 * (1519:0020) using modem_path (default "/dev/block/by-name/MODEM") and
 * nv_path (default "/efs/nv_data.bin").
 * Returns 0 on success (1519:0020 is enumerated), negative on error. */
int xmm6260_hsic_boot(const char *modem_path, const char *nv_path);

/* Open the booted XMM6260 main HSIC device (1519:0020), claim its CDC Data
 * interfaces, and send the SIPC4 start handshake byte ('a') on FMT OUT.
 * Returns 0 on success, negative on error. */
int xmm6260_hsic_open_main(struct xmm6260_hsic *dev);

/* Release claimed interfaces and close the USB device fd. */
void xmm6260_hsic_close(struct xmm6260_hsic *dev);

/* Send raw bytes on a pipe's BULK OUT endpoint (splits into <=16KiB transfers). */
int xmm6260_hsic_write_raw(struct xmm6260_hsic *dev, enum xmm6260_pipe_id pipe,
                           const uint8_t *data, size_t len, unsigned timeout_ms);

/* Read up to cap bytes from a pipe's BULK IN endpoint.
 * Returns bytes read (>=0), -ETIMEDOUT on timeout, or negative errno. */
int xmm6260_hsic_read_raw(struct xmm6260_hsic *dev, enum xmm6260_pipe_id pipe,
                          uint8_t *buf, size_t cap, unsigned timeout_ms);

/* Send a SIPC4 IPC packet wrapped in HDLC (0x7F + fmt_hdr(3B) + payload + 0x7E)
 * over the FMT pipe. */
int xmm6260_hsic_send_fmt(struct xmm6260_hsic *dev,
                          const uint8_t *sipc_frame, size_t len);

/* Send an RFS frame wrapped in HDLC (0x7F + rfs_frame + 0x7E) over the RFS pipe. */
int xmm6260_hsic_send_rfs(struct xmm6260_hsic *dev,
                          const uint8_t *rfs_frame, size_t len);

/* Encode a raw IP packet into a SIPC4 RAW HDLC frame:
 * 0x7F + struct raw_hdr { le32 len; u8 channel; u8 ctrl=0; } + ip_pkt + 0x7E.
 * Returns total encoded frame bytes (>0), or negative errno on error. */
int xmm6260_raw_frame_encode(uint8_t channel, const uint8_t *ip_pkt,
                             size_t ip_len, uint8_t *out, size_t out_cap);

/* Decode a SIPC4 RAW frame emitted by xmm6260_hdlc_feed(&p, ..., is_rfs=1).
 * Returns 0 on success, -1 on malformed frame. */
int xmm6260_raw_frame_decode(const uint8_t *frame, size_t frame_len,
                             uint8_t *channel_out, const uint8_t **ip_out,
                             size_t *ip_len_out);

/* Send an IP packet wrapped in SIPC4 RAW HDLC over the HSIC RAW pipe (pipe 1). */
int xmm6260_hsic_send_raw_packet(struct xmm6260_hsic *dev, uint8_t channel,
                                 const uint8_t *ip_pkt, size_t ip_len);

/* HDLC deframer for FMT (has 3-byte fmt_hdr: u16 len + u8 ctrl) and
 * RFS (no extra header, payload starts directly with u32 len). */
typedef void (*xmm6260_frame_cb)(const uint8_t *payload, size_t len, void *ctx);

struct xmm6260_hdlc_parser {
    int is_rfs;
    int state; /* 0=wait_start, 1=hdr, 2=body, 3=wait_end */
    uint8_t hdr[4];
    size_t hdr_used;
    size_t body_expected;
    uint8_t *body;
    size_t body_used;
    size_t body_cap;
    /* Reassembly buffer for multi-fragment FMT frames (ctrl & 0x80) */
    uint8_t *frag;
    size_t frag_used;
    size_t frag_cap;
    int frag_active;
};

void xmm6260_hdlc_init(struct xmm6260_hdlc_parser *p, int is_rfs);
void xmm6260_hdlc_destroy(struct xmm6260_hdlc_parser *p);
void xmm6260_hdlc_feed(struct xmm6260_hdlc_parser *p, const uint8_t *data,
                       size_t len, xmm6260_frame_cb cb, void *ctx);

#ifdef __cplusplus
}
#endif

#endif
