/*
 * Fleet crypto core — HKDF-SHA256 key derivation, HMAC-SHA256 envelopes,
 * clock-free sliding-window replay filter (HOOXPU-FLEET-PLAN.md §2.2).
 *
 * OpenSSL 3.5 (vendored x86-64, statically linked) or the pinned 1.1.1w
 * ARM64 archives — no other dependencies. The HKDF output is identical
 * on both paths (RFC 5869, SHA-256).
 */

#include "fleet_crypto.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#endif

#include <string.h>

/* HKDF-SHA256(secret, salt="hooxpu-fleet-v1", info) -> 32 bytes. */
static int hkdf_sha256(const uint8_t *secret, size_t secret_len,
                        const char *info, uint8_t out[FLEET_KEY_LEN])
{
    static const char salt[] = "hooxpu-fleet-v1";

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return FLEET_ERR_CRYPTO;
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx) return FLEET_ERR_CRYPTO;

    OSSL_PARAM params[5];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                                  (void *)secret, secret_len);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                                  (void *)salt, sizeof salt - 1);
    params[2] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                                 (char *)"SHA256", 0);
    params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                                  (void *)info, strlen(info));
    params[4] = OSSL_PARAM_construct_end();

    int ok = EVP_KDF_derive(ctx, out, FLEET_KEY_LEN, params) == 1
                 ? FLEET_OK
                 : FLEET_ERR_CRYPTO;
    EVP_KDF_CTX_free(ctx);
    return ok;
#else
    /* OpenSSL 1.1.1: HKDF is an EVP_PKEY_CTX operation. */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!ctx) return FLEET_ERR_CRYPTO;
    int ok = FLEET_ERR_CRYPTO;
    if (EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, (const unsigned char *)salt,
                                    (int)sizeof salt - 1) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx, (const unsigned char *)info,
                                    (int)strlen(info)) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx, secret, (int)secret_len) > 0) {
        size_t len = FLEET_KEY_LEN;
        if (EVP_PKEY_derive(ctx, out, &len) == 1 && len == FLEET_KEY_LEN)
            ok = FLEET_OK;
    }
    EVP_PKEY_CTX_free(ctx);
    return ok;
#endif
}

int fleet_derive_keys(const uint8_t *secret, size_t secret_len,
                      fleet_keys_t *out)
{
    if (!secret || !out || secret_len == 0) return FLEET_ERR_CRYPTO;

    int rc = hkdf_sha256(secret, secret_len, "HXFL/beacon", out->beacon);
    if (rc != FLEET_OK) return rc;
    rc = hkdf_sha256(secret, secret_len, "HXFL/worker", out->worker);
    if (rc != FLEET_OK) return rc;
    return hkdf_sha256(secret, secret_len, "HXFL/web", out->web);
}

void fleet_hmac_sha256(const uint8_t *key, size_t key_len,
                       const void *msg, size_t msg_len,
                       uint8_t out[FLEET_HMAC_LEN])
{
    unsigned int out_len = FLEET_HMAC_LEN;
    if (!HMAC(EVP_sha256(), key, (int)key_len, msg, msg_len, out, &out_len))
        memset(out, 0, FLEET_HMAC_LEN); /* never happens for valid input */
}

void fleet_sign_envelope(const uint8_t key[FLEET_KEY_LEN],
                         const void *body, size_t body_len,
                         uint8_t sig[FLEET_HMAC_LEN])
{
    fleet_hmac_sha256(key, FLEET_KEY_LEN, body, body_len, sig);
}

bool fleet_verify_envelope(const uint8_t key[FLEET_KEY_LEN],
                           const void *body, size_t body_len,
                           const uint8_t sig[FLEET_HMAC_LEN])
{
    uint8_t calc[FLEET_HMAC_LEN];
    fleet_hmac_sha256(key, FLEET_KEY_LEN, body, body_len, calc);
    return CRYPTO_memcmp(calc, sig, FLEET_HMAC_LEN) == 0;
}

void fleet_replay_reset(fleet_replay_t *r)
{
    memset(r, 0, sizeof *r);
}

bool fleet_replay_check(fleet_replay_t *r,
                        const uint8_t node_id[FLEET_NODE_ID_LEN],
                        uint64_t seq)
{
    fleet_replay_slot_t *s = NULL;

    for (uint32_t i = 0; i < r->count; ++i) {
        if (memcmp(r->slots[i].node_id, node_id, FLEET_NODE_ID_LEN) == 0) {
            s = &r->slots[i];
            break;
        }
    }

    if (!s) {
        if (r->count < FLEET_REPLAY_MAX_NODES) {
            s = &r->slots[r->count++];
        } else {
            /* Table full (>256 concurrent nodes): evict the least-progressed
             * slot. Costs that node a fresh window — never a crash. */
            uint32_t victim = 0;
            for (uint32_t i = 1; i < r->count; ++i)
                if (r->slots[i].highest_seq < r->slots[victim].highest_seq)
                    victim = i;
            s = &r->slots[victim];
        }
        memcpy(s->node_id, node_id, FLEET_NODE_ID_LEN);
        s->highest_seq = seq;
        s->window = 1u; /* bit 0: the highest seq itself is now seen */
        return true;
    }

    if (seq > s->highest_seq) {
        uint64_t advance = seq - s->highest_seq;
        s->window = (advance >= FLEET_REPLAY_WINDOW)
                        ? 1u
                        : ((s->window << advance) | 1u);
        s->highest_seq = seq;
        return true;
    }

    if (seq == s->highest_seq) return false; /* exact duplicate */

    uint64_t back = s->highest_seq - seq; /* 1.. */
    if (back >= FLEET_REPLAY_WINDOW) return false; /* older than window */

    uint64_t bit = 1u << back;
    if (s->window & bit) return false; /* duplicate inside window */
    s->window |= bit;
    return true;
}

/* ---- default web token derivation (plan §2.2) --------------------------- */

static const char fleet_b64url_tbl[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void fleet_derive_web_token(const uint8_t k_web[FLEET_KEY_LEN],
                            char out[FLEET_WEB_TOKEN_CHARS + 1])
{
    uint8_t mac[FLEET_HMAC_LEN];

    fleet_hmac_sha256(k_web, FLEET_KEY_LEN, "web-token", 9, mac);

    /* 18 bytes -> 24 base64url chars (no padding), 3-byte groups */
    for (int i = 0; i < 6; ++i) {
        uint32_t v = ((uint32_t)mac[3 * i] << 16) |
                     ((uint32_t)mac[3 * i + 1] << 8) |
                     (uint32_t)mac[3 * i + 2];
        out[4 * i]     = fleet_b64url_tbl[(v >> 18) & 0x3fu];
        out[4 * i + 1] = fleet_b64url_tbl[(v >> 12) & 0x3fu];
        out[4 * i + 2] = fleet_b64url_tbl[(v >> 6) & 0x3fu];
        out[4 * i + 3] = fleet_b64url_tbl[v & 0x3fu];
    }
    out[FLEET_WEB_TOKEN_CHARS] = '\0';
}
