#include "xmm6260_hsic.h"
#include "sipc4.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void on_fmt_frame(const uint8_t *payload, size_t len, void *ctx) {
    (void)ctx;
    struct sipc4_packet pkt;
    if (sipc4_decode(payload, len, &pkt) == 0) {
        printf("SIPC4 RX: group=0x%02x index=0x%02x type=%u mseq=%u aseq=%u payload_len=%zu ",
               pkt.group, pkt.index, pkt.type, pkt.mseq, pkt.aseq, pkt.payload_size);
        for (size_t i = 0; i < pkt.payload_size && i < 24; ++i)
            printf("%02x", pkt.payload[i]);
        printf("\n");
    } else {
        printf("FMT RAW (%zu bytes): ", len);
        for (size_t i = 0; i < len && i < 24; ++i) printf("%02x", payload[i]);
        printf("\n");
    }
    fflush(stdout);
}

int main(int argc, char **argv) {
    const char *modem = (argc > 1) ? argv[1] : "/dev/block/by-name/MODEM";
    const char *nv = (argc > 2) ? argv[2] : "/efs/nv_data.bin";

    printf("Booting XMM6260 modem=%s nv=%s\n", modem, nv);
    fflush(stdout);
    int rc = xmm6260_hsic_boot(modem, nv);
    printf("xmm6260_hsic_boot rc=%d\n", rc);
    if (rc != 0) return 1;

    struct xmm6260_hsic dev;
    rc = xmm6260_hsic_open_main(&dev);
    printf("xmm6260_hsic_open_main rc=%d\n", rc);
    if (rc != 0) return 2;

    struct xmm6260_hdlc_parser parser;
    xmm6260_hdlc_init(&parser, 0);

    /* Read FMT messages for up to 5 seconds */
    uint8_t buf[4096];
    for (int i = 0; i < 10; ++i) {
        int n = xmm6260_hsic_read_raw(&dev, XMM6260_PIPE_FMT, buf, sizeof(buf), 500);
        if (n > 0) {
            printf("BULK IN FMT: %d bytes\n", n);
            xmm6260_hdlc_feed(&parser, buf, (size_t)n, on_fmt_frame, NULL);
        } else if (n != -ETIMEDOUT) {
            printf("BULK IN FMT err=%d\n", n);
            break;
        }
    }

    /* Send MISC_ME_VERSION (group=0x0a, index=0x01, type=GET=0x02, payload={0xff}) */
    uint8_t ver_payload[1] = { 0xff };
    struct sipc4_packet req = {
        .mseq = 1, .aseq = 0, .group = 0x0a, .index = 0x01, .type = 0x02,
        .payload = ver_payload, .payload_size = 1
    };
    uint8_t frame[32];
    int flen = sipc4_encode(frame, sizeof(frame), &req);
    if (flen > 0) {
        rc = xmm6260_hsic_send_fmt(&dev, frame, (size_t)flen);
        printf("Sent MISC_ME_VERSION rc=%d\n", rc);
        for (int i = 0; i < 6; ++i) {
            int n = xmm6260_hsic_read_raw(&dev, XMM6260_PIPE_FMT, buf, sizeof(buf), 500);
            if (n > 0) {
                printf("BULK IN FMT: %d bytes\n", n);
                xmm6260_hdlc_feed(&parser, buf, (size_t)n, on_fmt_frame, NULL);
            }
        }
    }

    xmm6260_hdlc_destroy(&parser);
    xmm6260_hsic_close(&dev);
    return 0;
}
