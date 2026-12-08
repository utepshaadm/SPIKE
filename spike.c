#include <stdint.h>
/* S.P.I.K.E. Substitution Permutation Iterative Key Encryption */
/* KryptoMagick (Karl Zander utep.shaadm@gmail.com) */

struct spike_ctx {
    uint8_t S[256];
    uint8_t ACC;
    uint8_t TMP;
    uint8_t C;
    uint8_t O;
};

void spike_ksa(struct spike_ctx *ctx, uint8_t *key, int key_len, uint8_t *nonce, int nonce_len) {
    int i;
    for (i = 0; i < 256; i++) {
        ctx->S[i] = i;
    }
    ctx->ACC = 0;
    ctx->C = 0;
    uint8_t k;
    for (i = 0; i < 256; i++) {
        k = key[i % key_len];
        ctx->ACC = (ctx->ACC + ctx->S[ctx->S[k]] + ctx->S[ctx->ACC]) & 0xFF;
        ctx->TMP = ctx->S[ctx->ACC];
        ctx->S[ctx->ACC] = ctx->S[ctx->C];
        ctx->S[ctx->C] = ctx->TMP;
        ctx->C = (ctx->C + 1) & 0xFF;
    }

    for (i = 0; i < 256; i++) {
        k = nonce[i % nonce_len];
        ctx->ACC = (ctx->ACC + ctx->S[ctx->S[k]] + ctx->S[ctx->ACC]) & 0xFF;
        ctx->TMP = ctx->S[ctx->ACC];
        ctx->S[ctx->ACC] = ctx->S[ctx->C];
        ctx->S[ctx->C] = ctx->TMP;
        ctx->C = (ctx->C + 1) & 0xFF;
    }
}

void spike_update(struct spike_ctx *ctx) {
    ctx->ACC = (ctx->ACC + ctx->S[ctx->S[ctx->C]]) & 0xFF;
    ctx->O = ctx->S[ctx->S[ctx->S[ctx->ACC]]];
    ctx->TMP = ctx->S[ctx->C];
    ctx->S[ctx->C] = ctx->S[ctx->ACC];
    ctx->S[ctx->ACC] = ctx->TMP;
    ctx->C = (ctx->C + 1) & 0xFF;
}

uint8_t spike_crypt(struct spike_ctx *ctx, uint8_t in) {
    spike_update(ctx);
    return in ^ ctx->O;
}
