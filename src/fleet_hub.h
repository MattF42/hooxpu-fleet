#ifndef HOO_FLEET_HUB_H
#define HOO_FLEET_HUB_H
/*
 * Fleet hub — embedded HTTP/1.1 + epoll server (HOOXPU-FLEET-PLAN.md §3,
 * Sprint 1: plain-HTTP core; TLS 1.3, login/sessions, and SSE land in
 * Sprint 2; mDNS and LAN election in Sprints 4-5).
 *
 * Single-threaded by design: fleet_hub_run() is a blocking epoll loop in
 * the calling thread (the standalone binary calls it from main(); the
 * miner spawns one pthread for it in Sprint 3). No locks anywhere.
 *
 * Stale/offline thresholds (plan §1.6 / §5 decision #4) default to
 * 20 s / 60 s and can be scaled for tests via the environment variables
 * FLEET_STALE_MS and FLEET_OFFLINE_MS (test hook only, never documented
 * for production use).
 */

#include "fleet.h"
#include "fleet_crypto.h"

#define FLEET_HUB_MAX_NODES      256u
#define FLEET_HUB_CMDQ_PER_NODE  32u
#define FLEET_HUB_FLIGHTS_MAX    32u /* flight-sheet store slots (§2.4)   */
#define FLEET_HIST_SAMPLES       450u /* 15 min at one sample per 2 s */
#define FLEET_HIST_INTERVAL_MS   2000u
#define FLEET_HUB_DEFAULT_STALE_MS   20000u
#define FLEET_HUB_DEFAULT_OFFLINE_MS 60000u
#define FLEET_DEFAULT_UPDATE_URL "https://hooxpu-api.foztor.net/fleet/content-manifest.json"

/* ---- Yield / Gross-Profit benchmark registry (MS1) ---------------------- */
/* Private-by-default per-rig/per-device benchmark results. Persisted in the
 * hub state file under "benchmarks" + "bench_prefs". Nothing here is ever
 * uploaded off-hub unless bench_prefs.share_public is explicitly enabled. */
#define FLEET_HUB_BENCH_MAX            512u
#define FLEET_BENCH_NODE_HEX_LEN       33u  /* 32 hex chars + NUL            */
#define FLEET_BENCH_DEVICE_KEY_MAX     64u  /* "gpu:0" .. "gpu:31" or "cpu"  */
#define FLEET_BENCH_DEVICE_MODEL_MAX   64u
#define FLEET_BENCH_ALGO_MAX           32u
#define FLEET_BENCH_SOURCE_MAX         16u  /* "local" | "manual" | "public" */
#define FLEET_BENCH_REPORT_BATCH_MAX   64u
#define FLEET_BENCH_DURATION_MAX_S     3600u
#define FLEET_DEFAULT_PUBLIC_BENCH_URL \
    "https://hooxpu-api.foztor.net/fleet/benchmarks.json"

/* ---- Live market / nethash feed + spec-mining overrides (MS3) ----------- */
#define FLEET_DEFAULT_MARKET_URL \
    "https://hooxpu-api.foztor.net/fleet/market.json"
#define FLEET_MARKET_MAX_COINS 64u
#define FLEET_MARKET_COIN_ID_LEN 64u
#define FLEET_MARKET_FIRST_MS  2000u    /* first auto fetch after startup    */
#define FLEET_MARKET_INTERVAL_MS 300000u /* refresh every 5 minutes          */
#define FLEET_MARKET_MAX_BYTES (256u * 1024u)

/* One coin's market snapshot (+ effective spec overrides are reported by the
 * API). Values are either live from market.json or retained last-known-good
 * with stale=true. */
typedef struct {
    char     coin_id[FLEET_MARKET_COIN_ID_LEN];
    double   nethash_hs;
    double   difficulty;
    double   block_time_s;
    double   block_reward;
    double   emission_24h;
    double   price_usd;
    bool     listed;
    uint64_t fetched_at; /* epoch seconds of the successful fetch */
    bool     stale;
} coin_market_t;

/* User spec-mining overrides (persisted in state_file under
 * "spec_overrides"). Zero/0.0 means "no override". */
typedef struct {
    char   coin_id[FLEET_MARKET_COIN_ID_LEN];
    bool   spec_enabled;
    double spec_price_usd;
    double nethash_override_hs;
} fleet_spec_override_t;

/* One benchmark result, keyed by (node_id_hex, device_key, algo). */
typedef struct {
    char     node_id_hex[FLEET_BENCH_NODE_HEX_LEN];
    char     device_key[FLEET_BENCH_DEVICE_KEY_MAX]; /* "gpu:<n>" | "cpu" */
    char     device_model[FLEET_BENCH_DEVICE_MODEL_MAX];
    char     algo[FLEET_BENCH_ALGO_MAX];
    double   rate_hs;
    double   power_w;
    uint32_t duration_s;
    uint64_t updated_at; /* hub wall clock, epoch ms */
    char     source[FLEET_BENCH_SOURCE_MAX]; /* "local" | "manual" | "public" */
} fleet_bench_entry_t;

/* User-controlled benchmark sharing preferences. Both opt-ins default false. */
typedef struct {
    bool share_public;
    bool use_public_fallback;
    char public_db_url[256];
    double power_usd_kwh; /* electricity price for NP/day net profit */
} fleet_bench_prefs_t;

typedef struct {
    char     bind_host[64]; /* default "127.0.0.1" */
    uint16_t port;          /* default 8440 */
    char     web_base[64];  /* "" (root) or "/hooxpu" — leading slash, no
                               trailing slash; hub strips it itself (§6) */
    bool     no_auth;       /* zero-auth trusted-LAN mode (§2.2) */
    char     web_token[64]; /* resolved: --web-token or derived default */
    bool     have_secret;
    fleet_keys_t keys;      /* valid iff have_secret */
    bool     have_worker_secret;
    char     worker_secret[64];
    char     public_url[160]; /* optional --public-url for Add rented Rig */
    fleet_keys_t worker_keys; /* optional ingest-only worker key (--worker-secret) */

    /* --- Sprint 2 --- */
    bool     tls;           /* TLS 1.3 listener (cert/key or self-signed) */
    bool     tls_selfsigned; /* ephemeral in-RAM P-256 cert */
    char     tls_cert[256];
    char     tls_key[256];
    bool     trust_proxy;   /* honor X-Forwarded-For / X-Real-IP (§2.2) */
    bool     read_only_proxy; /* X-Forwarded-For requests are read-only demo */

    /* --allow-ip extension (§2.2): extra accepted sources in no-auth mode */
    fleet_ip_range_t allow_ips[FLEET_ALLOW_IPS_MAX];
    uint32_t         allow_ip_count;

    /* Optional hub state persistence: versioned JSON object holding
     * flight sheets, rig pins and remembered (offline) rigs. Empty = RAM
     * only. Loaded at fleet_hub_start(); saved atomically (tmp+rename) on
     * change. */
    char     state_file[256];
    /* Content-update override directory (Phase 2): stores
     * fleet_ui_override.html.gz + fleet_coins_override.json + content_meta.json.
     * Empty = overrides disabled (compiled-in UI/coins only). */
    char     content_dir[256];
    char     update_url[512];    /* content-manifest.json URL (Phase 3) */
    char     update_pubkey[256]; /* optional Ed25519 public key PEM */
    char     update_ca_file[256];/* optional extra CA bundle (private CAs) */
    bool     builtin_ui;         /* --builtin-ui: ignore saved override */
    bool     no_update_check;    /* --no-update-check: no outbound fetch */
    /* MS3 native market/nethash feed */
    char     market_url[512];    /* market.json URL (default above) */
    bool     no_market_check;    /* --no-market-check: no market fetch */
    bool standalone; /* process capability, never inferred from LAN priority */
    uint8_t local_id[FLEET_NODE_ID_LEN]; /* embedded worker */
} fleet_hub_cfg_t;

/* Binds + listens. Returns 0 on success, -1 on socket/bind failure,
 * -2 on TLS setup failure. */
bool fleet_hub_singleton(void);
int fleet_hub_start(const fleet_hub_cfg_t *cfg);
int fleet_hub_reset_admin_password(const char *state_file);

/*
 * Parses "host:port", ":port", "port", or "host" (default port 8440) into
 * host + port. Shared by hooxpu-hub's --bind and hooXpu's --fleet-hub.
 * Returns 0 on success, -1 on malformed input.
 */
int fleet_hub_parse_bind(const char *spec, char *host, size_t host_cap,
                         uint16_t *port);

/* Blocking epoll loop; returns after fleet_hub_stop() is requested. */
void fleet_hub_run(void);

/* Requests a clean stop (safe to call from a signal handler). */
void fleet_hub_stop(void);

/* Closes the listener and every connection; frees heap buffers. */
void fleet_hub_shutdown(void);

#endif /* HOO_FLEET_HUB_H */
