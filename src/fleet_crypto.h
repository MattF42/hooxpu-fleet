#ifndef HOO_FLEET_CRYPTO_H
#define HOO_FLEET_CRYPTO_H
/*
 * Fleet crypto core (plan §2.2): HKDF-SHA256 key separation, HMAC-SHA256
 * envelope signing with constant-time verification, and a per-node sliding
 * window replay filter that never consults wall-clock time (dead-CMOS-battery
 * rigs with 45 minutes of clock skew are first-class citizens).
 *
 * Not thread-safe by design: the hub is single-threaded (epoll) and the
 * worker signs on its own agent thread. Wrap externally if that changes.
 */

#include "fleet.h"

#define FLEET_KEY_LEN           32u
#define FLEET_HMAC_LEN          32u
#define FLEET_REPLAY_MAX_NODES  256u
#define FLEET_REPLAY_WINDOW     64u

typedef struct {
    uint8_t beacon[FLEET_KEY_LEN]; /* K_beacon: UDP discovery/election     */
    uint8_t worker[FLEET_KEY_LEN]; /* K_worker: heartbeats + cmd envelopes */
    uint8_t web[FLEET_KEY_LEN];    /* K_web: web token derivation base     */
} fleet_keys_t;

typedef struct {
    uint8_t  node_id[FLEET_NODE_ID_LEN];
    uint64_t highest_seq; /* highest seq accepted for this node            */
    uint64_t window;      /* bit b set => seq (highest - b) already seen;
                              bit 0 == the highest seq itself             */
} fleet_replay_slot_t;

typedef struct {
    fleet_replay_slot_t slots[FLEET_REPLAY_MAX_NODES];
    uint32_t count; /* 0..FLEET_REPLAY_MAX_NODES                           */
} fleet_replay_t;

/*
 * Derives the three isolated keys from the fleet secret via HKDF-SHA256
 * (OpenSSL 3.5 EVP_KDF; salt "hooxpu-fleet-v1"; info "HXFL/beacon",
 * "HXFL/worker", "HXFL/web"). Reproducible across processes/machines.
 * Returns FLEET_OK or FLEET_ERR_CRYPTO.
 */
int fleet_derive_keys(const uint8_t *secret, size_t secret_len,
                      fleet_keys_t *out);

/* Raw HMAC-SHA256. */
void fleet_hmac_sha256(const uint8_t *key, size_t key_len,
                       const void *msg, size_t msg_len,
                       uint8_t out[FLEET_HMAC_LEN]);

/* Envelope sign/verify: HMAC-SHA256(key, body), constant-time compare. */
void fleet_sign_envelope(const uint8_t key[FLEET_KEY_LEN],
                         const void *body, size_t body_len,
                         uint8_t sig[FLEET_HMAC_LEN]);
bool fleet_verify_envelope(const uint8_t key[FLEET_KEY_LEN],
                            const void *body, size_t body_len,
                            const uint8_t sig[FLEET_HMAC_LEN]);

void fleet_replay_reset(fleet_replay_t *r);

/*
 * Returns true (and records seq) if this (node_id, seq) pair is fresh;
 * false for duplicates, in-window replays, or anything older than
 * FLEET_REPLAY_WINDOW packets behind the highest seen for that node.
 * New node_ids claim a slot; a full table evicts the least-progressed slot,
 * which merely costs that one node a fresh window (never a correctness
 * hazard beyond the documented 64-packet memory).
 */
bool fleet_replay_check(fleet_replay_t *r,
                        const uint8_t node_id[FLEET_NODE_ID_LEN],
                        uint64_t seq);

#define FLEET_WEB_TOKEN_CHARS 24

/*
 * Derives the default Web UI login token (plan §2.2):
 * base64url(HMAC-SHA256(K_web, "web-token")[0..17]) -> 24 chars, no padding.
 * The hub prints it at startup; --web-token overrides it.
 */
void fleet_derive_web_token(const uint8_t k_web[FLEET_KEY_LEN],
                            char out[FLEET_WEB_TOKEN_CHARS + 1]);

#endif /* HOO_FLEET_CRYPTO_H */
