/*
 * Minimal C ABI around spice-common's QUIC wire decoder.
 *
 * This file deliberately contains no transport, UI, or client code.  The
 * Python caller supplies one complete compressed image and receives raw
 * pixels.  Keeping the helper stateless also makes malformed input fail
 * without leaving a global decoder window behind.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "quic.h"

typedef struct {
    QuicUsrContext usr;
    const uint32_t *in;
    int words;
    int used;
} QuicBridge;

static void q_error(QuicUsrContext *u, const char *f, ...) { (void)u; (void)f; }
static void q_warn(QuicUsrContext *u, const char *f, ...) { (void)u; (void)f; }
static void q_info(QuicUsrContext *u, const char *f, ...) { (void)u; (void)f; }
static void *q_malloc(QuicUsrContext *u, int n) { (void)u; return malloc((size_t)n); }
static void q_free(QuicUsrContext *u, void *p) { (void)u; free(p); }

static int q_more_space(QuicUsrContext *u, uint32_t **p, int rows)
{
    QuicBridge *b = (QuicBridge *)u;
    (void)rows;
    *p = (uint32_t *)b->in + (b->in ? b->words : 0);
    if (b->used || b->words <= 0 || !b->in) {
        return 0;
    }
    b->used = 1;
    *p = (uint32_t *)b->in;
    return b->words;
}

static int q_more_lines(QuicUsrContext *u, uint8_t **p)
{
    (void)u;
    *p = NULL;
    return 0;
}

int codec_quic_decode(const uint32_t *in, int words, uint8_t *out, int outcap,
                      int *out_type, int *out_w, int *out_h, int *out_stride,
                      int *out_len)
{
    QuicBridge b;
    QuicImageType type;
    int width = 0;
    int height = 0;
    int bpp;
    int need;

    if (!in || !out || !out_type || !out_w || !out_h || !out_stride ||
        !out_len || words <= 0) {
        return -1;
    }
    memset(&b, 0, sizeof(b));
    b.in = in;
    b.words = words;
    b.usr.error = q_error;
    b.usr.warn = q_warn;
    b.usr.info = q_info;
    b.usr.malloc = q_malloc;
    b.usr.free = q_free;
    b.usr.more_space = q_more_space;
    b.usr.more_lines = q_more_lines;

    QuicContext *ctx = quic_create(&b.usr);
    if (!ctx) {
        return -2;
    }
    if (quic_decode_begin(ctx, (uint32_t *)in, (unsigned)words, &type,
                          &width, &height) != QUIC_OK) {
        quic_destroy(ctx);
        return -3;
    }
    if (width <= 0 || height <= 0 || width > 32768 || height > 32768) {
        quic_destroy(ctx);
        return -4;
    }
    switch (type) {
    case QUIC_IMAGE_TYPE_GRAY:
        bpp = 1;
        break;
    case QUIC_IMAGE_TYPE_RGB16:
        bpp = 2;
        break;
    case QUIC_IMAGE_TYPE_RGB24:
        bpp = 3;
        break;
    case QUIC_IMAGE_TYPE_RGB32:
    case QUIC_IMAGE_TYPE_RGBA:
        bpp = 4;
        break;
    default:
        quic_destroy(ctx);
        return -5;
    }
    need = width * height * bpp;
    if (need <= 0 || outcap < need) {
        *out_w = width;
        *out_h = height;
        *out_stride = width * bpp;
        *out_len = need;
        quic_destroy(ctx);
        return -6;
    }
    if (quic_decode(ctx, type, out, width * bpp) != QUIC_OK) {
        quic_destroy(ctx);
        return -7;
    }
    *out_type = (int)type;
    *out_w = width;
    *out_h = height;
    *out_stride = width * bpp;
    *out_len = need;
    quic_destroy(ctx);
    return 0;
}
