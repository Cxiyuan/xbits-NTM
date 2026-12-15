#ifndef XBITS_SHA256_H
#define XBITS_SHA256_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct xbits_sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
};

static const uint32_t xbits_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static uint32_t xbits_sha256_rotr(uint32_t value, uint32_t bits) {
    return (value >> bits) | (value << (32u - bits));
}

static void xbits_sha256_transform(struct xbits_sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (size_t i = 16; i < 64; i++) {
        uint32_t s0 = xbits_sha256_rotr(w[i - 15], 7) ^
                      xbits_sha256_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = xbits_sha256_rotr(w[i - 2], 17) ^
                      xbits_sha256_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];
    for (size_t i = 0; i < 64; i++) {
        uint32_t s1 = xbits_sha256_rotr(e, 6) ^ xbits_sha256_rotr(e, 11) ^ xbits_sha256_rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + xbits_sha256_k[i] + w[i];
        uint32_t s0 = xbits_sha256_rotr(a, 2) ^ xbits_sha256_rotr(a, 13) ^ xbits_sha256_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void xbits_sha256_init(struct xbits_sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void xbits_sha256_update(struct xbits_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            xbits_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void xbits_sha256_final(struct xbits_sha256_ctx *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    uint64_t bitlen = ctx->bitlen + ((uint64_t)ctx->datalen * 8u);
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) {
            ctx->data[i++] = 0;
        }
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) {
            ctx->data[i++] = 0;
        }
        xbits_sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    for (size_t byte = 0; byte < 8; byte++) {
        ctx->data[63 - byte] = (uint8_t)(bitlen >> (byte * 8));
    }
    xbits_sha256_transform(ctx, ctx->data);
    for (size_t word = 0; word < 8; word++) {
        hash[word * 4] = (uint8_t)(ctx->state[word] >> 24);
        hash[word * 4 + 1] = (uint8_t)(ctx->state[word] >> 16);
        hash[word * 4 + 2] = (uint8_t)(ctx->state[word] >> 8);
        hash[word * 4 + 3] = (uint8_t)ctx->state[word];
    }
}

static int xbits_hex_value(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

static void xbits_sha256_hex(const void *data, size_t len, char out[65]) {
    static const char hex[] = "0123456789abcdef";
    struct xbits_sha256_ctx ctx;
    uint8_t digest[32];
    xbits_sha256_init(&ctx);
    xbits_sha256_update(&ctx, (const uint8_t *)data, len);
    xbits_sha256_final(&ctx, digest);
    for (size_t i = 0; i < sizeof(digest); i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out[64] = '\0';
}

// Normalize a configured SHA-256 value to 64 lowercase hex characters. The
// optional sha256: prefix and surrounding whitespace are accepted.
static bool xbits_sha256_normalize(const char *raw, char out[65]) {
    if (out != NULL) {
        out[0] = '\0';
    }
    if (raw == NULL || out == NULL) {
        return false;
    }
    const char *start = raw;
    while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') {
        start++;
    }
    const char *end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) {
        end--;
    }
    if ((size_t)(end - start) >= 7) {
        static const char prefix[] = "sha256:";
        bool matches = true;
        for (size_t i = 0; i < 7; i++) {
            unsigned char c = (unsigned char)start[i];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
            if (c != (unsigned char)prefix[i]) {
                matches = false;
                break;
            }
        }
        if (matches) {
            start += 7;
        }
    }
    if ((size_t)(end - start) != 64) {
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 64; i++) {
        int value = xbits_hex_value((unsigned char)start[i]);
        if (value < 0) {
            return false;
        }
        out[i] = hex[value];
    }
    out[64] = '\0';
    return true;
}

#endif
