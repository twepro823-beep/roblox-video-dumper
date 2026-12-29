#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Scan `buf[0..len)` at `step`-byte alignment for a 32-byte ChaCha20-Poly1305 key
 * that decrypts `ct[0..64)` with `nonce[0..12)` and `tag[0..16)`.
 * Returns 1 and writes 32 bytes to `out_key` on match, 0 if not found, -1 on error.
 */
int scan_pre_auth_key(
    const uint8_t *buf,
    size_t len,
    const uint8_t *ct,
    const uint8_t *nonce,
    const uint8_t *tag,
    size_t step,
    uint8_t *out_key
) {
    if (!buf || !ct || !nonce || !tag || !out_key || step == 0 || len < 32) {
        return 0;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return -1;
    }

    const EVP_CIPHER *cipher = EVP_chacha20_poly1305();
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, nonce) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    uint8_t out[64];
    int outlen = 0;
    int finlen = 0;
    size_t limit = len - 32;

    for (size_t off = 0; off <= limit; off += step) {
        const uint8_t *cand = buf + off;
        uint64_t w0, w1, w2, w3;
        memcpy(&w0, cand, 8);
        memcpy(&w1, cand + 8, 8);
        memcpy(&w2, cand + 16, 8);
        memcpy(&w3, cand + 24, 8);
        if ((w0 | w1 | w2 | w3) == 0) {
            continue;
        }

        if (EVP_DecryptInit_ex(ctx, NULL, NULL, cand, nonce) != 1) {
            continue;
        }
        if (EVP_DecryptUpdate(ctx, out, &outlen, ct, 64) != 1) {
            continue;
        }
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) != 1) {
            continue;
        }
        if (EVP_DecryptFinal_ex(ctx, out + outlen, &finlen) == 1) {
            memcpy(out_key, cand, 32);
            EVP_CIPHER_CTX_free(ctx);
            return 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    return 0;
}
