#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <libavcodec/avcodec.h>
#include <libavutil/imgutils.h>
#include <libavutil/log.h>

extern int avcodec_set_decode_opt(AVCodecContext *, int);
extern int avcodec_set_lossy_quality(AVCodecContext *, int);

typedef struct { int used; AVCodecContext *c; AVFrame *f; uint32_t id; } Dec;
static Dec decs[16];

static void visible_plane_dims(int fmt, int plane, int width, int height,
                               int *plane_width, int *plane_height) {
    *plane_width = width;
    *plane_height = height;
    if (plane == 0) return;
    switch (fmt) {
    case AV_PIX_FMT_YUV420P:
    case AV_PIX_FMT_YUVJ420P:
        *plane_width = (width + 1) / 2;
        *plane_height = (height + 1) / 2;
        break;
    case AV_PIX_FMT_YUV422P:
    case AV_PIX_FMT_YUVJ422P:
        *plane_width = (width + 1) / 2;
        break;
    case AV_PIX_FMT_YUV444P:
    case AV_PIX_FMT_YUVJ444P:
        break;
    default:
        break;
    }
}

static Dec *getdec(uint32_t id) {
    for (int i = 0; i < 16; i++) if (decs[i].used && decs[i].id == id) return &decs[i];
    for (int i = 0; i < 16; i++) {
        if (decs[i].used) continue;
        Dec *d = &decs[i];
        d->used = 1; d->id = id;
        d->c = avcodec_alloc_context3(avcodec_find_decoder_by_name("h264"));
        if (!d->c) return NULL;
        d->c->width = 320; d->c->height = 1024; d->c->pix_fmt = AV_PIX_FMT_YUV444P;
        d->c->thread_count = 4; d->c->thread_type = 2; d->c->flags = 0;
        int r = avcodec_open2(d->c, NULL, NULL);
        if (r < 0) { fprintf(stderr, "open %u err %d\n", id, r); exit(3); }
        avcodec_set_decode_opt(d->c, 12);
        avcodec_set_lossy_quality(d->c, 25);
        d->f = av_frame_alloc();
        return d;
    }
    fprintf(stderr, "too many streams\n"); exit(3);
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s records.bin outprefix\n", argv[0]); return 2; }
    avcodec_register_all(); av_log_set_level(AV_LOG_QUIET);
    FILE *f = fopen(argv[1], "rb"); if (!f) { perror("in"); return 2; }
    int frames = 0;
    for (;;) {
        uint32_t id, len;
        if (fread(&id, 4, 1, f) != 1) break;
        if (fread(&len, 4, 1, f) != 1) break;
        unsigned char *buf = malloc(len); if (!buf) return 3;
        if (fread(buf, 1, len, f) != len) { fprintf(stderr, "short\n"); return 3; }
        Dec *d = getdec(id); if (!d) return 3;
        AVPacket pkt; av_init_packet(&pkt); pkt.data = buf; pkt.size = len;
        int got = 0, r = 0;
        for (int k = 0; k < 4; k++) {
            r = avcodec_decode_video2(d->c, d->f, &got, &pkt);
            if (got) {
                frames++;
                if (d->f->width > 0 && d->f->height > 0 && d->f->data[0]) {
                    char path[1024]; snprintf(path, sizeof(path), "%s_%u.yuv", argv[2], id);
                    FILE *o = fopen(path, "wb"); if (!o) { perror(path); return 3; }
                    for (int p = 0; p < 3; p++) {
                        int pw, ph;
                        visible_plane_dims(d->f->format, p, d->f->width,
                                           d->f->height, &pw, &ph);
                        for (int y = 0; y < ph; y++)
                            fwrite(d->f->data[p] + y * d->f->linesize[p], 1, pw, o);
                    }
                    fclose(o);
                    snprintf(path, sizeof(path), "%s_%u.fmt", argv[2], id);
                    FILE *m = fopen(path, "w");
                    if (m) {
                        fprintf(m, "%d %d %d %d %d %d\n", d->f->format,
                                d->f->width, d->f->height, d->f->linesize[0],
                                d->f->linesize[1], d->f->linesize[2]);
                        fclose(m);
                    }
                } else {
                    fprintf(stderr, "empty frame id=%u fmt=%d w=%d h=%d data=%p\n", id, d->f->format, d->f->width, d->f->height, (void*)d->f->data[0]);
                }
            }
            if (!got || r <= 0) break;
        }
        free(buf);
    }
    fclose(f);
    fprintf(stderr, "frames=%d\n", frames);
    return frames > 0 ? 0 : 1;
}
