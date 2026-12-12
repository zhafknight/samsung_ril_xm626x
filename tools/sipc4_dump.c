#include "sipc4.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
static void emit(const struct sipc4_packet *pkt, void *ctx) {
    (void)ctx;
    printf("size=%u mseq=0x%02x aseq=0x%02x group=0x%02x index=0x%02x type=0x%02x payload=%zu\n",
           (unsigned)pkt->length, pkt->mseq, pkt->aseq, pkt->group, pkt->index,
           pkt->type, pkt->payload_size);
}
int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr,"usage: %s captured_sipc4_stream.bin\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 1; }
    struct sipc4_stream *stream = calloc(1, sizeof(*stream));
    if (!stream) { fclose(f); return 1; }
    uint8_t buf[1024];
    size_t n;
    int ret = 0;
    while ((n = fread(buf, 1, sizeof(buf), f)) != 0) {
        if (sipc4_stream_feed(stream, buf, n, emit, NULL) < 0) { ret = 1; break; }
    }
    if (ferror(f)) { perror("read"); ret = 1; }
    if (stream->used) { fprintf(stderr,"incomplete frame: %zu bytes\n",stream->used); ret = 1; }
    fprintf(stderr,"decoded=%zu malformed=%zu\n",stream->accepted,stream->rejected);
    free(stream);
    fclose(f);
    return ret;
}
