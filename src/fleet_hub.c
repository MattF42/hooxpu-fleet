/*
 * Fleet hub core — single-threaded epoll HTTP/1.1 + TLS 1.3 server with the
 * in-memory fleet registry, HMAC-authenticated heartbeat ingestion,
 * command-queue piggyback, login/session/rate-limit, SSE telemetry stream,
 * and the fleet snapshot API (HOOXPU-FLEET-PLAN.md Sprints 1-2).
 *
 * TLS integration model: non-blocking OpenSSL 3.5 with memory BIOs driven
 * by the epoll loop — no threads, no blocking. When TLS is active, every
 * accepted connection is first-byte MSG_PEEK'd: byte 0x16 starts a
 * TLS handshake, anything that parses as plain HTTP gets a 301 to the
 * https:// equivalent (plan §1.2), anything else is dropped.
 *
 * Hardening:
 *   - headers capped at 8 KB (431), bodies at 64 KB (413)
 *   - every route enforces the zero-auth private-source filter (§2.2),
 *     honoring X-Forwarded-For when --trust-proxy is set
 *   - heartbeats: HMAC(K_worker) verify BEFORE JSON parse (§1.7), then the
 *     mono_seq replay window; responses piggyback pending signed commands
 *   - login: 5 failures/min per source IP -> 429; session cookies are
 *     HttpOnly + SameSite=Strict, 24 h expiry, 64-slot table
 *   - idle connections (30 s) reaped; fd table bounded (MAX_FDS)
 *   - no per-request logging, no allocation outside request scope
 */

#define _POSIX_C_SOURCE 200809L

#include "fleet_hub.h"
#include "fleet_proto.h"
#include "fleet_coins.h" /* generated coin table (Sprint 3.5 §2.4) */
#include "fleet_yield.h" /* MS4 gross yield calculator */

/* Software version reported in /api/v1/fleet: the standalone hub build id
 * (HUB_BUILD_ID) or, when fleet_hub.c is linked into hooXpu, its build id. */
#ifdef HUB_BUILD_ID
#define FL_HUB_VERSION HUB_BUILD_ID
#elif defined(FATBIN_BUILD_ID)
#define FL_HUB_VERSION FATBIN_BUILD_ID
#else
#define FL_HUB_VERSION "dev"
#endif

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_CONNS   256
#define MAX_FDS     1024
#define IN_CAP      16384u /* per-conn inline buffer: headers + small body */
#define HDR_MAX     8192u  /* header block cap */
#define BODY_MAX    65536u /* matches fleet_proto FLEET_MAX_JSON */
#define PATH_MAX_  256
#define AUTH_MAX    192
#define HOST_MAX    128
#define COOKIE_MAX  512
#define XFF_MAX      64
#define IDLE_MS     30000u
#define TICK_MS     250
#define CMDQ_CAP    FLEET_HUB_CMDQ_PER_NODE

#define SESSION_CAP     64
#define SESSION_TTL_MS  (24ull * 3600ull * 1000ull)
#define ADMIN_IDLE_TTL_MS (30ull * 60ull * 1000ull)
#define RL_CAP          128
#define RL_WINDOW_MS    60000u
#define RL_MAX_FAILS    5u

#define CT_JSON "application/json; charset=utf-8"
#define CT_HTML "text/html; charset=utf-8"
#define CT_ICON "image/x-icon"
#define CT_PNG  "image/png"

#define ERR400 "{\"error\":\"bad_request\"}"
#define ERR401 "{\"error\":\"unauthorized\"}"
#define ERR403 "{\"error\":\"forbidden\"}"
#define ERR404 "{\"error\":\"not_found\"}"
#define ERR405 "{\"error\":\"method_not_allowed\"}"
#define ERR413 "{\"error\":\"payload_too_large\"}"
#define ERR429 "{\"error\":\"rate_limited\"}"
#define ERR431 "{\"error\":\"headers_too_large\"}"
#define ERR501 "{\"error\":\"not_implemented\"}"
#define ERR500 "{\"error\":\"internal\"}"
#define ERR_BAD_TOKEN "{\"error\":\"bad_token\"}"
#define ERR_ADMIN_LOCKED "{\"error\":\"admin_locked\"}"

#define NOT_FOUND ((size_t)-1)

#include "fleet_web_ui.h"

static const char REDIRECT_BODY[] =
    "<!doctype html><html><head><meta charset=\"utf-8\">"
    "<title>301 Moved</title></head>"
    "<body><p>This endpoint speaks TLS. Redirecting to HTTPS...</p></body>"
    "</html>";

typedef enum { M_GET, M_POST, M_DELETE, M_HEAD, M_OTHER } method_t;
typedef enum { C_READ, C_WRITE, C_SSE } cstate_t;

/* Flight sheet (Sprint 3.5, plan §2.4): a named mining preset. Stored
 * hub-side; applying one resolves it into a closed-schema set_flight
 * command carrying the FULL fields so the rig never depends on hub
 * availability at switch time beyond queue delivery. */
typedef struct {
    char name[FLEET_NAME_MAX];
    char algo[FLEET_NAME_MAX]; /* canonical coin tag (fleet_coins.h)   */
    char url[FLEET_STR_MAX];
    char user[FLEET_STR_MAX];
    char pass[FLEET_STR_MAX];
    /* Extended layout: optional second GPU coin (core primary first),
     * optional independent CPU coin, or a CPU-only primary. Absent
     * optional roles are zero-length strings; cpu_only defaults false. */
    bool cpu_only;
    bool cpu_explicit; /* "cpu" key present (object or explicit off/null) */
    char dual_algo[FLEET_NAME_MAX];
    char dual_url[FLEET_STR_MAX];
    char dual_user[FLEET_STR_MAX];
    char dual_pass[FLEET_STR_MAX];
    char cpu_algo[FLEET_NAME_MAX];
    char cpu_url[FLEET_STR_MAX];
    char cpu_user[FLEET_STR_MAX];
    char cpu_pass[FLEET_STR_MAX];
} flight_sheet_t;


static bool jreq_str(yyjson_val *o, const char *k, char *dst, size_t cap);

/* Parses one role object {algo,url,user,pass?} into the given arrays. */
static bool flight_role_fields_json(yyjson_val *o,
                                    char *algo, size_t algo_cap,
                                    char *url, size_t url_cap,
                                    char *user, size_t user_cap,
                                    char *pass, size_t pass_cap)
{
    if (!yyjson_is_obj(o)) return false;
    if (!jreq_str(o, "algo", algo, algo_cap) ||
        !jreq_str(o, "url", url, url_cap) ||
        !jreq_str(o, "user", user, user_cap))
        return false;
    if (!algo[0] || !url[0] || !user[0]) return false;
    yyjson_val *pv = yyjson_obj_get(o, "pass");
    if (pv) {
        if (!yyjson_is_str(pv)) return false;
        size_t l = yyjson_get_len(pv);
        if (l >= pass_cap) return false;
        memcpy(pass, yyjson_get_str(pv), l);
        pass[l] = '\0';
    }
    return true;
}

/* Parses an optional nested role object. Absent/null => *present = false. */
static bool flight_role_from_json(yyjson_val *root, const char *key,
                                  char *algo, size_t algo_cap,
                                  char *url, size_t url_cap,
                                  char *user, size_t user_cap,
                                  char *pass, size_t pass_cap,
                                  bool *present)
{
    *present = true;
    yyjson_val *o = yyjson_obj_get(root, key);
    if (!o || yyjson_is_null(o)) {
        *present = false;
        return true;
    }
    return flight_role_fields_json(o, algo, algo_cap, url, url_cap, user,
                                   user_cap, pass, pass_cap);
}

/* The CPU key is tri-state: absent = keep the rig's previous CPU setup
 * (legacy sheets); null/false = explicitly CPU off; object = CPU coin. */
static bool flight_cpu_from_json(yyjson_val *root, flight_sheet_t *s)
{
    yyjson_val *o = yyjson_obj_get(root, "cpu");
    if (!o) {
        s->cpu_explicit = false;
        return true;
    }
    s->cpu_explicit = true;
    if (yyjson_is_null(o) || yyjson_is_false(o)) return true;
    return flight_role_fields_json(o, s->cpu_algo, sizeof s->cpu_algo,
                                   s->cpu_url, sizeof s->cpu_url,
                                   s->cpu_user, sizeof s->cpu_user,
                                   s->cpu_pass, sizeof s->cpu_pass);
}

/* Active coin table lookups: compiled-in fleet_coins.h unless a verified
 * content override loaded a dynamic coins.json (Phase 2). Implemented after
 * hub_t/H so both sources are visible. */
static int hexval(char c);
static bool active_coin_fields(const char *id, bool *gpu, bool *cpu,
                               bool *forces_cpu_off);
static bool active_pair_order(const char *a, const char *b, bool *swapped);

/* Validates a sheet against the active coin/pair tables, normalizing a
 * reversed dual pair so the core coin is always primary and the memory
 * coin is the dual secondary. Returns NULL when valid, else a short error
 * tag for the API/load log. */
static const char *flight_check_sheet(flight_sheet_t *s)
{
    bool pgpu = false, pcpu = false, pfco = false;
    if (!active_coin_fields(s->algo, &pgpu, &pcpu, &pfco))
        return "unknown_algo";
    bool has_dual = s->dual_algo[0] != '\0';
    bool has_cpu = s->cpu_algo[0] != '\0';
    if (s->cpu_only) {
        if (has_dual || has_cpu || s->cpu_explicit) return "invalid_combo";
        if (!pcpu) return "invalid_cpu";
        return NULL;
    }
    if (!pgpu) return "invalid_combo";
    if (has_dual) {
        bool dgpu = false, dcpu = false, dfco = false;
        if (!active_coin_fields(s->dual_algo, &dgpu, &dcpu, &dfco))
            return "unknown_algo";
        if (!dgpu) return "invalid_dual";
        bool swap = false;
        if (!active_pair_order(s->algo, s->dual_algo, &swap))
            return "invalid_dual";
        if (swap) {
            char ta[FLEET_NAME_MAX], tu[FLEET_STR_MAX];
            char tw[FLEET_STR_MAX], tp[FLEET_STR_MAX];
            memcpy(ta, s->algo, sizeof ta);
            memcpy(tu, s->url, sizeof tu);
            memcpy(tw, s->user, sizeof tw);
            memcpy(tp, s->pass, sizeof tp);
            memcpy(s->algo, s->dual_algo, sizeof ta);
            memcpy(s->url, s->dual_url, sizeof tu);
            memcpy(s->user, s->dual_user, sizeof tw);
            memcpy(s->pass, s->dual_pass, sizeof tp);
            memcpy(s->dual_algo, ta, sizeof ta);
            memcpy(s->dual_url, tu, sizeof tu);
            memcpy(s->dual_user, tw, sizeof tw);
            memcpy(s->dual_pass, tp, sizeof tp);
            if (!active_coin_fields(s->algo, &pgpu, &pcpu, &pfco) ||
                !active_coin_fields(s->dual_algo, &dgpu, &dcpu, &dfco))
                return "invalid_dual";
        }
        if (pfco || dfco) {
            if (has_cpu) return "invalid_cpu";
        }
    } else if (pfco && has_cpu) {
        return "invalid_cpu";
    }
    if (has_cpu) {
        bool cgpu = false, ccpu = false, cfco = false;
        if (!active_coin_fields(s->cpu_algo, &cgpu, &ccpu, &cfco))
            return "unknown_algo";
        if (!ccpu) return "invalid_cpu";
    }
    return NULL;
}

/*
 * Compact per-node queue slot. Deliberately NOT fleet_cmd_t: the wire
 * struct grew flight strings in Sprint 3.5 (+288 B each) and the queue
 * is 256 nodes x 32 slots — embedding them inflated resident hub_t by
 * ~2.4 MB and breached the 15 MB RSS gate. set_flight instead stores
 * an index into H.resolved[], a snapshot of the sheet taken at ORDER
 * time (plan §2.4 "full resolved fields", immune to later upserts),
 * materialized back into a fleet_cmd_t at delivery.
 */
/* Benchmark command payload snapshot (MS2): qcmd_t stores only an index
 * into this ring (like H.resolved[] for set_flight) so the per-node queue
 * stays compact. */
typedef struct {
    char     algos[FLEET_BENCH_MAX_ALGOS][FLEET_BENCH_ALGO_LEN];
    uint8_t  algo_count;
    uint16_t duration_s;
    bool     include_gpu;
    bool     include_cpu;
} bench_plan_t;

typedef struct {
    uint8_t  type;        /* fleet_cmd_type_t */
    uint8_t  flight_slot; /* valid iff type == FLEET_CMD_SET_FLIGHT    */
    uint8_t  bench_slot;  /* valid iff type == FLEET_CMD_BENCHMARK     */
    int      gpu_id;
    int      core_lock;
    int      mem_lock;
    int      core_off;
    int      mem_off;
    int      fan_pct;
    int      power_limit_w;
    uint8_t  enable;
    uint64_t cmd_id;
    char     url[FLEET_STR_MAX];  /* set_pool (set_flight resolves)    */
    char     user[FLEET_STR_MAX];
} qcmd_t;


typedef struct {
    int      fd;
    bool     in_use;
    bool     keep_alive;
    bool     conn_close;
    bool     te_rejected; /* Transfer-Encoding seen -> 501 */
    cstate_t state;
    uint32_t peer;        /* IPv4, host byte order */
    uint64_t last_ms;

    /* request accumulation */
    char     in[IN_CAP];
    size_t   in_len;
    size_t   hdr_end;
    bool     headers_done;
    char    *body_ext;     /* malloc'd only when body doesn't fit inline */
    size_t   body_ext_len;

    /* parsed request */
    method_t method;
    char     path[PATH_MAX_];
    size_t   cl;
    bool     have_cl;
    char     sig[65];     /* X-Fleet-Sig, 64 hex chars */
    bool     have_sig;
    char     auth[AUTH_MAX]; /* Authorization: Bearer <token> */
    bool     have_auth;
    char     host[HOST_MAX];
    bool     have_host;
    char     cookie[COOKIE_MAX];
    bool     have_cookie;
    char     xff[XFF_MAX];   /* X-Forwarded-For */
    bool     have_xff;
    bool     have_xfp_https; /* X-Forwarded-Proto: https */

    /* TLS (Sprint 2) */
    bool     is_tls;
    bool     peeked;      /* first-byte MSG_PEEK decision made */
    bool     hs_done;
    bool     redirect_only; /* plain HTTP on the TLS port -> 301 + close */
    bool     is_sse;
    SSL     *ssl;
    BIO     *rbio;
    BIO     *wbio;
    char    *cout;        /* pending ciphertext (or raw bytes) to the socket */
    size_t   cout_len;
    size_t   cout_sent;

    /* response / pending stream bytes */
    char    *out;
    size_t   out_len;
    size_t   out_sent;
} conn_t;

typedef struct {
    bool     used;
    bool     remembered; /* loaded from state file: offline until next beat */
    bool     pin_override; /* temporary one-shot set_flight override */
    uint64_t last_ms;
    uint64_t beats;
    uint8_t  prev_status; /* 0 unknown, 1 online, 2 stale, 3 offline */
    char     active_sheet[FLEET_NAME_MAX]; /* active flight sheet on this rig */
    fleet_telemetry_t tele;
    qcmd_t q[CMDQ_CAP];
    uint32_t qh; /* ring head (next to deliver) */
    uint32_t qc; /* ring count */
} node_slot_t;

typedef struct {
    bool     used;
    uint8_t  node_id[FLEET_NODE_ID_LEN];
    char     key_hex[2 * FLEET_NODE_ID_LEN + 1];
    char     name[FLEET_NAME_MAX];
} pin_slot_t;

#define FLEET_HUB_RIG_OC_MAX 512u
/* Per-rig, per-active-flight-sheet GPU OC overrides. One flight sheet can
 * be applied to multiple rigs, so the OC values are keyed by (rig, sheet,
 * gpu), never stored globally on the sheet. */
typedef struct {
    bool     used;
    uint8_t  node_id[FLEET_NODE_ID_LEN];
    char     sheet[FLEET_NAME_MAX];
    fleet_oc_entry_t oc;
} rig_oc_slot_t;

typedef struct {
    bool     used;
    uint8_t  id[32];
    uint64_t expires_ms;
    uint64_t last_active_ms;
    bool     idle_timeout;
} session_t;

typedef struct {
    bool     used;
    uint32_t ip;
    uint64_t window_ms;
    unsigned fails;
} rl_slot_t;

/* Content-update runtime state (Phase 1-3). */
#define CONTENT_MAX_BYTES       (256u * 1024u)
#define CONTENT_META_MAX_BYTES  (64u * 1024u)
#define CONTENT_COINS_MAX_BYTES (128u * 1024u)
#define CONTENT_MAX_COINS       64u
#define CONTENT_MAX_PAIRS       128u
/* MS5 public community benchmark fallback cache (RAM only, opt-in). */
#define FLEET_HUB_PUBLIC_BENCH_MAX       1024u
#define FLEET_HUB_PUBLIC_BENCH_MAX_BYTES (512u * 1024u)
#define FLEET_PUBLIC_BENCH_FIRST_MS      2000u
#define FLEET_PUBLIC_BENCH_INTERVAL_MS   300000u

#define CONTENT_OVERRIDE_UI     "fleet_ui_override.html.gz"
#define CONTENT_OVERRIDE_COINS  "fleet_coins_override.json"
#define CONTENT_OVERRIDE_META   "content_meta.json"

typedef struct {
    char id[FLEET_NAME_MAX];
    char display[128];
    char algo[FLEET_NAME_MAX];
    char pass[64];
    bool gpu;
    bool cpu;
    bool forces_cpu_off;
} hub_coin_t;

typedef struct {
    bool active;
    uint32_t coin_count;
    hub_coin_t coins[CONTENT_MAX_COINS];
    uint32_t pair_count;
    char pairs[CONTENT_MAX_PAIRS][2][FLEET_NAME_MAX];
} hub_coin_table_t;

typedef struct {
    bool present;
    char content_version[64];
    char min_hub_version[64];
    bool requires_backend;
    char backend_reason[192];
    char ui_url[512];
    char ui_sha256[65];
    char coins_url[512];
    char coins_sha256[65];
    char changelog[512];
    char sig[129];
    bool signature_verified;
} content_manifest_t;

typedef struct {
    fleet_hub_cfg_t cfg;
    int      lfd;
    int      epfd;
    SSL_CTX *ssl_ctx; /* NULL when TLS off */
    volatile sig_atomic_t stop;
    uint64_t stale_ms;
    uint64_t offline_ms;
    uint64_t admin_idle_ms;
    uint64_t now_ms;
    uint64_t last_hist_ms;
    uint64_t last_sweep_ms;

    node_slot_t nodes[FLEET_HUB_MAX_NODES];
    pin_slot_t pins[FLEET_HUB_MAX_NODES];
    rig_oc_slot_t rig_oc[FLEET_HUB_RIG_OC_MAX];

    fleet_replay_t replay;
    uint64_t cmd_next; /* monotonic command id, starts at 1 */

    /* set_flight order-time snapshots (ring, qcmd_t.flight_slot) */
    flight_sheet_t resolved[32];
    uint32_t resolved_wr;

    /* MS2 benchmark command payload snapshots (ring, qcmd_t.bench_slot) */
    bench_plan_t bench_plans[32];
    uint32_t bench_plan_wr;

    /* Persistent hub state (--state-file): flight sheets, pins and
     * remembered rigs. RAM always; state_dirty marks unsaved changes. */
    flight_sheet_t flights[FLEET_HUB_FLIGHTS_MAX];
    uint32_t flight_count;
    bool state_dirty;

    /* Private benchmark registry + sharing prefs (MS1, state_file). */
    fleet_bench_entry_t bench[FLEET_HUB_BENCH_MAX];
    uint32_t bench_count;
    fleet_bench_prefs_t bench_prefs;

    /* MS5 public benchmark fallback cache (RAM only; never persisted). */
    fleet_yield_public_bench_t public_bench[FLEET_HUB_PUBLIC_BENCH_MAX];
    uint32_t public_bench_count;
    uint64_t public_last_ok_ms;
    uint64_t public_last_attempt_ms;
    uint64_t public_next_check_ms;
    uint64_t public_last_upload_ms;
    bool public_ever_ok;
    bool public_attempt_ok;
    bool public_attempted;
    char public_error[192];
    char public_last_upload_error[192];
    uint32_t public_last_uploaded;

    /* MS3 market/nethash cache + spec overrides (state_file) */
    coin_market_t market[FLEET_MARKET_MAX_COINS];
    uint32_t market_count;
    fleet_spec_override_t spec_overrides[FLEET_MARKET_MAX_COINS];
    uint32_t spec_count;
    uint64_t market_last_fetched;   /* epoch seconds, last success */
    uint64_t market_updated_at;     /* feed updated_at epoch seconds */
    uint64_t market_last_ok_ms;     /* monotonic, last success */
    uint64_t market_last_attempt_ms;/* monotonic, last attempt */
    uint64_t next_market_check_ms;  /* monotonic, 0 = disabled */
    bool market_ever_ok;
    bool market_attempt_ok;
    bool market_attempted;
    char market_error[192];

    /* SSE tick aggregates (rebuilt every 2 s) */
    uint64_t agg_hs;
    double   agg_w;
    unsigned agg_online, agg_stale, agg_offline;

    session_t sessions[SESSION_CAP];
    session_t admin_sessions[SESSION_CAP];
    uint8_t   admin_salt[16];
    uint8_t   admin_hash[32];
    char      admin_salt_hex[33];
    char      admin_hash_hex[65];
    char      admin_pw[128];
    bool      admin_is_default;
    bool      admin_ready;
    rl_slot_t  rl[RL_CAP];

    uint64_t hist_hs[FLEET_HIST_SAMPLES];
    double   hist_w[FLEET_HIST_SAMPLES];
    struct { char algo[FLEET_NAME_MAX]; uint64_t hs[FLEET_HIST_SAMPLES]; } algo_hist[64];
    uint32_t algo_hist_n;
    uint32_t hist_len;
    uint32_t hist_pos; /* next write position */

    /* Content updates: active override + last phone-home result. */
    unsigned char *override_ui;
    size_t         override_ui_len;
    bool           override_active;
    const char    *override_source; /* pending manifest source? unused */
    content_manifest_t override_meta;
    hub_coin_table_t coins_override;
    char           builtin_ui_sha[65];
    content_manifest_t pending;
    bool           pending_valid;
    bool           update_checked;
    uint64_t       last_update_check_ms;
    char           last_update_error[192];
    uint64_t       next_update_check_ms;

    conn_t   conns[MAX_CONNS];
    conn_t  *by_fd[MAX_FDS];
} hub_t;

static hub_t H;
/* Read by the worker without touching the epoll thread's registry. A
 * previously joined peer stays known even if its heartbeat goes stale. */
static atomic_bool local_seen, peer_seen;
static _Atomic uint64_t singleton_after;

/* forward declarations */
static void handle_request(conn_t *c);
static void finish_response(conn_t *c);
static void flush_out(conn_t *c);
static void close_conn(conn_t *c);
static void sse_send(conn_t *c, const char *frame, size_t len);
static void sse_broadcast(const char *frame, size_t len);
static void sse_alert(const char *type, const char *id_hex,
                      const char *host);
static bool state_save(void);

/* ------------------------------------------------------- content updates */

static bool active_coin_fields(const char *id, bool *gpu, bool *cpu,
                               bool *forces_cpu_off)
{
    if (!id || !*id) return false;
    if (H.coins_override.active) {
        for (uint32_t i = 0; i < H.coins_override.coin_count; ++i) {
            const hub_coin_t *c = &H.coins_override.coins[i];
            if (strcmp(c->id, id) == 0) {
                if (gpu) *gpu = c->gpu;
                if (cpu) *cpu = c->cpu;
                if (forces_cpu_off) *forces_cpu_off = c->forces_cpu_off;
                return true;
            }
        }
        return false;
    }
    const fleet_coin_t *c = fleet_coin_find(id);
    if (!c) return false;
    if (gpu) *gpu = c->gpu;
    if (cpu) *cpu = c->cpu;
    if (forces_cpu_off) *forces_cpu_off = c->forces_cpu_off;
    return true;
}

static bool active_pair_order(const char *a, const char *b, bool *swapped)
{
    if (!a || !b) return false;
    if (!H.coins_override.active)
        return fleet_coin_pair_order(a, b, swapped);
    for (uint32_t i = 0; i < H.coins_override.pair_count; ++i) {
        const char *p0 = H.coins_override.pairs[i][0];
        const char *p1 = H.coins_override.pairs[i][1];
        if (strcmp(p0, a) == 0 && strcmp(p1, b) == 0) {
            if (swapped) *swapped = false;
            return true;
        }
        if (strcmp(p0, b) == 0 && strcmp(p1, a) == 0) {
            if (swapped) *swapped = true;
            return true;
        }
    }
    return false;
}

static bool sha256_buf_hex(const unsigned char *data, size_t len,
                           char out[65])
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    if (!EVP_Digest(data, len, md, &mdlen, EVP_sha256(), NULL) ||
        mdlen != 32)
        return false;
    static const char tbl[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i) {
        out[2 * i] = tbl[md[i] >> 4];
        out[2 * i + 1] = tbl[md[i] & 0x0f];
    }
    out[64] = '\0';
    return true;
}

static bool hex64_valid(const char *s)
{
    if (!s || strlen(s) != 64) return false;
    for (size_t i = 0; i < 64; ++i) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

static bool hex64_equal(const char *a, const char *b)
{
    if (!hex64_valid(a) || !hex64_valid(b)) return false;
    for (size_t i = 0; i < 64; ++i)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i]))
            return false;
    return true;
}

static void next_ver_part(const char **p, unsigned long *v, bool *present)
{
    while (**p && !isdigit((unsigned char)**p)) (*p)++;
    if (!**p) { *v = 0; *present = false; return; }
    unsigned long n = 0;
    while (isdigit((unsigned char)**p)) {
        if (n < 100000000ul) n = n * 10ul + (unsigned long)(**p - '0');
        (*p)++;
    }
    *v = n;
    *present = true;
}

/* Numeric dotted-version comparison; suffixes/prefixes are skipped. */
static int version_cmp(const char *a, const char *b)
{
    const char *pa = a ? a : "", *pb = b ? b : "";
    for (int i = 0; i < 32; ++i) {
        unsigned long va = 0, vb = 0;
        bool ha = false, hb = false;
        next_ver_part(&pa, &va, &ha);
        next_ver_part(&pb, &vb, &hb);
        if (!ha && !hb) return 0;
        if (va != vb) return va < vb ? -1 : 1;
        if (!ha && hb) return vb ? -1 : 0;
        if (ha && !hb) return va ? 1 : 0;
    }
    return 0;
}

static bool version_at_least(const char *current, const char *required)
{
    if (!required || !*required) return true;
    /* Development host builds report "dev"; never block them on version. */
    if (!current || !*current || strcmp(current, "dev") == 0) return true;
    return version_cmp(current, required) >= 0;
}

static int content_read_file(const char *path, unsigned char **out,
                             size_t *out_len, size_t max,
                             char *err, size_t errcap)
{
    *out = NULL;
    *out_len = 0;
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (err && errcap)
            snprintf(err, errcap, "cannot read %s: %s", path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        if (err && errcap) snprintf(err, errcap, "seek failed: %s", path);
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0) {
        if (err && errcap) snprintf(err, errcap, "tell failed: %s", path);
        fclose(f);
        return -1;
    }
    if ((unsigned long)sz > max) {
        if (err && errcap)
            snprintf(err, errcap, "%s too large (%ld > %zu)", path, sz, max);
        fclose(f);
        return -1;
    }
    rewind(f);
    unsigned char *buf = malloc((size_t)sz + 1);
    if (!buf) {
        if (err && errcap) snprintf(err, errcap, "out of memory");
        fclose(f);
        return -1;
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    if (ferror(f) || n != (size_t)sz) {
        if (err && errcap) snprintf(err, errcap, "read error: %s", path);
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    buf[n] = '\0';
    *out = buf;
    *out_len = n;
    return 0;
}

static bool __attribute__((unused)) content_write_atomic(const char *path, const unsigned char *data,
                                 size_t len, char *err, size_t errcap)
{
    char tmp[512];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp) {
        if (err && errcap) snprintf(err, errcap, "path too long");
        return false;
    }
    FILE *f = fopen(tmp, "wb");
    if (!f) {
        if (err && errcap)
            snprintf(err, errcap, "cannot write %.80s: %.60s", tmp, strerror(errno));
        return false;
    }
    (void)fchmod(fileno(f), 0644);
    size_t off = 0;
    while (off < len) {
        size_t w = fwrite(data + off, 1, len - off, f);
        if (w == 0) break;
        off += w;
    }
    bool ok = off == len && fflush(f) == 0;
    if (fclose(f) != 0) ok = false;
    if (!ok || rename(tmp, path) != 0) {
        if (err && errcap)
            snprintf(err, errcap, "write/rename failed: %s", path);
        unlink(tmp);
        return false;
    }
    return true;
}

static bool content_copy_str(yyjson_val *o, const char *key, char *dst,
                             size_t cap, bool required, bool *present,
                             char *err, size_t errcap)
{
    if (present) *present = false;
    yyjson_val *v = yyjson_obj_get(o, key);
    if (!v || yyjson_is_null(v)) {
        if (required) {
            if (err && errcap) snprintf(err, errcap, "missing %s", key);
            return false;
        }
        dst[0] = '\0';
        return true;
    }
    if (!yyjson_is_str(v)) {
        if (err && errcap) snprintf(err, errcap, "field %s must be string", key);
        return false;
    }
    size_t l = yyjson_get_len(v);
    if (l >= cap) {
        if (err && errcap) snprintf(err, errcap, "field %s too long", key);
        return false;
    }
    memcpy(dst, yyjson_get_str(v), l);
    dst[l] = '\0';
    if (present) *present = true;
    return true;
}

static bool content_parse_manifest(const char *json, size_t len,
                                   content_manifest_t *out,
                                   char *err, size_t errcap)
{
    memset(out, 0, sizeof *out);
    yyjson_doc *doc = yyjson_read(json, len, 0);
    if (!doc) {
        if (err && errcap) snprintf(err, errcap, "invalid JSON");
        return false;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        if (err && errcap) snprintf(err, errcap, "manifest root must be object");
        return false;
    }
    bool ok = false;
    do {
        if (!content_copy_str(root, "content_version", out->content_version,
                              sizeof out->content_version, true, NULL,
                              err, errcap) ||
            !content_copy_str(root, "min_hub_version", out->min_hub_version,
                              sizeof out->min_hub_version, false, NULL,
                              err, errcap) ||
            !content_copy_str(root, "backend_reason", out->backend_reason,
                              sizeof out->backend_reason, false, NULL,
                              err, errcap) ||
            !content_copy_str(root, "ui_url", out->ui_url,
                              sizeof out->ui_url, true, NULL, err, errcap) ||
            !content_copy_str(root, "ui_sha256", out->ui_sha256,
                              sizeof out->ui_sha256, true, NULL,
                              err, errcap) ||
            !content_copy_str(root, "coins_url", out->coins_url,
                              sizeof out->coins_url, false, NULL,
                              err, errcap) ||
            !content_copy_str(root, "coins_sha256", out->coins_sha256,
                              sizeof out->coins_sha256, false, NULL,
                              err, errcap) ||
            !content_copy_str(root, "changelog", out->changelog,
                              sizeof out->changelog, false, NULL,
                              err, errcap) ||
            !content_copy_str(root, "sig", out->sig, sizeof out->sig,
                              false, NULL, err, errcap))
            break;
        if (!out->content_version[0]) {
            if (err && errcap) snprintf(err, errcap, "empty content_version");
            break;
        }
        if (!hex64_valid(out->ui_sha256)) {
            if (err && errcap) snprintf(err, errcap, "invalid ui_sha256");
            break;
        }
        if (out->coins_url[0] && !hex64_valid(out->coins_sha256)) {
            if (err && errcap) snprintf(err, errcap, "invalid coins_sha256");
            break;
        }
        if (out->coins_sha256[0] && !out->coins_url[0]) {
            if (err && errcap) snprintf(err, errcap, "coins_sha256 without coins_url");
            break;
        }
        yyjson_val *rb = yyjson_obj_get(root, "requires_backend");
        if (rb && !yyjson_is_bool(rb)) {
            if (err && errcap) snprintf(err, errcap, "requires_backend must be bool");
            break;
        }
        out->requires_backend = rb && yyjson_get_bool(rb);
        out->present = true;
        ok = true;
    } while (0);
    yyjson_doc_free(doc);
    return ok;
}

static bool content_parse_coins(const unsigned char *buf, size_t len,
                                hub_coin_table_t *tbl,
                                char *err, size_t errcap)
{
    memset(tbl, 0, sizeof *tbl);
    yyjson_doc *doc = yyjson_read((const char *)buf, len, 0);
    if (!doc) {
        if (err && errcap) snprintf(err, errcap, "coins.json invalid JSON");
        return false;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    bool ok = false;
    do {
        if (!root || !yyjson_is_obj(root)) {
            if (err && errcap) snprintf(err, errcap, "coins.json root must be object");
            break;
        }
        yyjson_val *ca = yyjson_obj_get(root, "coins");
        if (!ca || !yyjson_is_arr(ca)) {
            if (err && errcap) snprintf(err, errcap, "coins.json missing coins[]");
            break;
        }
        size_t n = yyjson_arr_size(ca);
        if (n == 0 || n > CONTENT_MAX_COINS) {
            if (err && errcap) snprintf(err, errcap, "coins.json coin count out of range");
            break;
        }
        bool dup = false;
        for (size_t i = 0; i < n && !dup; ++i) {
            yyjson_val *co = yyjson_arr_get(ca, i);
            if (!co || !yyjson_is_obj(co)) {
                if (err && errcap) snprintf(err, errcap, "coins.json coin must be object");
                dup = true; break;
            }
            hub_coin_t *hc = &tbl->coins[tbl->coin_count];
            memset(hc, 0, sizeof *hc);
            if (!content_copy_str(co, "id", hc->id, sizeof hc->id, true, NULL,
                                  err, errcap) ||
                !content_copy_str(co, "display", hc->display, sizeof hc->display,
                                  false, NULL, err, errcap) ||
                !content_copy_str(co, "algo", hc->algo, sizeof hc->algo,
                                  false, NULL, err, errcap) ||
                !content_copy_str(co, "pass", hc->pass, sizeof hc->pass,
                                  false, NULL, err, errcap)) {
                dup = true; break;
            }
            if (!hc->id[0] || !hc->algo[0] || !hc->pass[0]) {
                if (!hc->pass[0]) snprintf(hc->pass, sizeof hc->pass, "x");
                if (!hc->id[0]) {
                    if (err && errcap) snprintf(err, errcap, "coins.json empty coin id");
                    dup = true; break;
                }
            }
            if (!hc->algo[0])
                snprintf(hc->algo, sizeof hc->algo, "%s", hc->id);
            yyjson_val *gv = yyjson_obj_get(co, "gpu");
            yyjson_val *cv = yyjson_obj_get(co, "cpu");
            if ((gv && !yyjson_is_bool(gv)) || (cv && !yyjson_is_bool(cv))) {
                if (err && errcap) snprintf(err, errcap, "coins.json gpu/cpu must be bool");
                dup = true; break;
            }
            hc->gpu = gv && yyjson_get_bool(gv);
            hc->cpu = cv && yyjson_get_bool(cv);
            yyjson_val *fv = yyjson_obj_get(co, "forces_cpu_off");
            if (!fv) fv = yyjson_obj_get(co, "forcesCpuOff");
            if (fv && !yyjson_is_bool(fv)) {
                if (err && errcap) snprintf(err, errcap, "coins.json forces_cpu_off must be bool");
                dup = true; break;
            }
            hc->forces_cpu_off = fv && yyjson_get_bool(fv);
            for (uint32_t k = 0; k < tbl->coin_count; ++k) {
                if (strcmp(tbl->coins[k].id, hc->id) == 0) {
                    if (err && errcap) snprintf(err, errcap, "coins.json duplicate id %s", hc->id);
                    dup = true; break;
                }
            }
            if (!dup) tbl->coin_count++;
        }
        if (dup) break;
        yyjson_val *pa = yyjson_obj_get(root, "compatiblePairs");
        if (!pa) pa = yyjson_obj_get(root, "compatible_pairs");
        if (pa && !yyjson_is_arr(pa)) {
            if (err && errcap) snprintf(err, errcap, "coins.json compatiblePairs must be array");
            break;
        }
        if (pa) {
            size_t pn = yyjson_arr_size(pa);
            if (pn > CONTENT_MAX_PAIRS) {
                if (err && errcap) snprintf(err, errcap, "coins.json too many pairs");
                break;
            }
            bool bad = false;
            for (size_t i = 0; i < pn && !bad; ++i) {
                yyjson_val *pv = yyjson_arr_get(pa, i);
                if (!pv || !yyjson_is_arr(pv) || yyjson_arr_size(pv) != 2) {
                    if (err && errcap) snprintf(err, errcap, "coins.json pair must be [a,b]");
                    bad = true; break;
                }
                const char *a = NULL, *b = NULL;
                size_t al = 0, bl = 0;
                yyjson_val *av = yyjson_arr_get(pv, 0);
                yyjson_val *bv = yyjson_arr_get(pv, 1);
                if (av && yyjson_is_str(av) && bv && yyjson_is_str(bv)) {
                    a = yyjson_get_str(av); al = yyjson_get_len(av);
                    b = yyjson_get_str(bv); bl = yyjson_get_len(bv);
                }
                if (!a || !b || al == 0 || bl == 0 ||
                    al >= FLEET_NAME_MAX || bl >= FLEET_NAME_MAX) {
                    if (err && errcap) snprintf(err, errcap, "coins.json malformed pair");
                    bad = true; break;
                }
                bool fa = false, fb = false;
                for (uint32_t k = 0; k < tbl->coin_count; ++k) {
                    if (strlen(tbl->coins[k].id) == al &&
                        memcmp(tbl->coins[k].id, a, al) == 0) fa = true;
                    if (strlen(tbl->coins[k].id) == bl &&
                        memcmp(tbl->coins[k].id, b, bl) == 0) fb = true;
                }
                if (!fa || !fb) {
                    if (err && errcap) snprintf(err, errcap, "coins.json pair references unknown coin");
                    bad = true; break;
                }
                memcpy(tbl->pairs[tbl->pair_count][0], a, al);
                tbl->pairs[tbl->pair_count][0][al] = '\0';
                memcpy(tbl->pairs[tbl->pair_count][1], b, bl);
                tbl->pairs[tbl->pair_count][1][bl] = '\0';
                tbl->pair_count++;
            }
            if (bad) break;
        }
        tbl->active = true;
        ok = true;
    } while (0);
    yyjson_doc_free(doc);
    return ok;
}

static void content_clear_override(void)
{
    free(H.override_ui);
    H.override_ui = NULL;
    H.override_ui_len = 0;
    H.override_active = false;
    memset(&H.override_meta, 0, sizeof H.override_meta);
    memset(&H.coins_override, 0, sizeof H.coins_override);
}

static const unsigned char *active_ui_data(size_t *len)
{
    if (H.override_active && H.override_ui) {
        *len = H.override_ui_len;
        return H.override_ui;
    }
    *len = sizeof fleet_web_ui;
    return fleet_web_ui;
}

static const char *active_content_version(void)
{
    if (H.override_active && H.override_meta.content_version[0])
        return H.override_meta.content_version;
    return fleet_builtin_content_version;
}

static const char *active_content_sha(void)
{
    if (H.override_active && H.override_meta.ui_sha256[0])
        return H.override_meta.ui_sha256;
    return H.builtin_ui_sha;
}

static void content_load_override(void)
{
    if (!H.cfg.content_dir[0] || H.cfg.builtin_ui) return;
    char meta_path[512], ui_path[512], coins_path[512], err[192];
    snprintf(meta_path, sizeof meta_path, "%s/%s", H.cfg.content_dir,
             CONTENT_OVERRIDE_META);
    unsigned char *meta_buf = NULL;
    size_t meta_len = 0;
    if (content_read_file(meta_path, &meta_buf, &meta_len,
                          CONTENT_META_MAX_BYTES, err, sizeof err) != 0) {
        if (errno != ENOENT)
            fprintf(stderr, "[FLEET] content override ignored: %s\n", err);
        return;
    }
    content_manifest_t meta;
    if (!content_parse_manifest((const char *)meta_buf, meta_len, &meta,
                                err, sizeof err)) {
        fprintf(stderr, "[FLEET] content override meta invalid: %s\n", err);
        free(meta_buf);
        return;
    }
    free(meta_buf);
    if (meta.requires_backend) {
        fprintf(stderr, "[FLEET] content override ignored: metadata requires "
                "new backend%s%s\n", meta.backend_reason[0] ? ": " : "",
                meta.backend_reason);
        return;
    }
    if (!version_at_least(FL_HUB_VERSION, meta.min_hub_version)) {
        fprintf(stderr, "[FLEET] content override ignored: requires hub %s "
                "(running %s)\n", meta.min_hub_version, FL_HUB_VERSION);
        return;
    }
    snprintf(ui_path, sizeof ui_path, "%s/%s", H.cfg.content_dir,
             CONTENT_OVERRIDE_UI);
    unsigned char *ui_buf = NULL;
    size_t ui_len = 0;
    if (content_read_file(ui_path, &ui_buf, &ui_len, CONTENT_MAX_BYTES,
                          err, sizeof err) != 0) {
        fprintf(stderr, "[FLEET] content override UI unreadable: %s\n", err);
        return;
    }
    if (ui_len < 2 || ui_buf[0] != 0x1f || ui_buf[1] != 0x8b) {
        fprintf(stderr, "[FLEET] content override UI is not gzip data\n");
        free(ui_buf);
        return;
    }
    char sha[65];
    if (!sha256_buf_hex(ui_buf, ui_len, sha) ||
        !hex64_equal(sha, meta.ui_sha256)) {
        fprintf(stderr, "[FLEET] content override UI checksum mismatch\n");
        free(ui_buf);
        return;
    }
    hub_coin_table_t coins;
    memset(&coins, 0, sizeof coins);
    bool have_coins = meta.coins_sha256[0] != '\0';
    if (have_coins) {
        if (!meta.coins_url[0]) {
            fprintf(stderr, "[FLEET] content override meta missing coins_url\n");
            free(ui_buf);
            return;
        }
        snprintf(coins_path, sizeof coins_path, "%s/%s", H.cfg.content_dir,
                 CONTENT_OVERRIDE_COINS);
        unsigned char *cbuf = NULL;
        size_t clen = 0;
        if (content_read_file(coins_path, &cbuf, &clen,
                              CONTENT_COINS_MAX_BYTES, err, sizeof err) != 0) {
            fprintf(stderr, "[FLEET] content override coins unreadable: %s\n", err);
            free(ui_buf);
            return;
        }
        if (!sha256_buf_hex(cbuf, clen, sha) ||
            !hex64_equal(sha, meta.coins_sha256)) {
            fprintf(stderr, "[FLEET] content override coins checksum mismatch\n");
            free(cbuf);
            free(ui_buf);
            return;
        }
        if (!content_parse_coins(cbuf, clen, &coins, err, sizeof err)) {
            fprintf(stderr, "[FLEET] content override coins invalid: %s\n", err);
            free(cbuf);
            free(ui_buf);
            return;
        }
        free(cbuf);
    }
    content_clear_override();
    H.override_ui = ui_buf;
    H.override_ui_len = ui_len;
    H.override_meta = meta;
    H.override_meta.present = true;
    if (have_coins) H.coins_override = coins;
    H.override_active = true;
    printf("[FLEET] content override loaded: v%s (ui %zu bytes%s)\n",
           H.override_meta.content_version, H.override_ui_len,
           have_coins ? ", dynamic coin table" : "");
    fflush(stdout);
}

/* ----------------------------------------------- content HTTPS client */

typedef struct {
    unsigned char *p;
    size_t len;
    size_t cap;
} cbuf_t;

static bool cbuf_append(cbuf_t *b, const void *data, size_t len)
{
    if (len == 0) return true;
    if (b->len + len + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 4096;
        while (nc < b->len + len + 1) {
            if (nc > (1u << 22)) return false;
            nc *= 2;
        }
        unsigned char *np = realloc(b->p, nc);
        if (!np) return false;
        b->p = np;
        b->cap = nc;
    }
    memcpy(b->p + b->len, data, len);
    b->len += len;
    b->p[b->len] = '\0';
    return true;
}

static bool url_parse(const char *url, bool *use_tls, char *host,
                      size_t host_cap, char *port, size_t port_cap,
                      char *path, size_t path_cap)
{
    if (!url) return false;
    const char *p;
    if (strncmp(url, "https://", 8) == 0) {
        *use_tls = true;
        p = url + 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        *use_tls = false;
        p = url + 7;
    } else {
        return false;
    }
    const char *slash = strchr(p, '/');
    const char *q = strchr(p, '?');
    const char *auth_end = p + strlen(p);
    if (slash && slash < auth_end) auth_end = slash;
    if (q && q < auth_end) auth_end = q;
    if (auth_end == p) return false;

    const char *hp = p;
    size_t hlen = (size_t)(auth_end - p);
    if (*p == '[') {
        const char *rb = memchr(p, ']', hlen);
        if (!rb) return false;
        hp = p + 1;
        hlen = (size_t)(rb - hp);
        if (rb + 1 < auth_end) {
            if (rb[1] != ':') return false;
            size_t pl = (size_t)(auth_end - (rb + 2));
            if (pl == 0 || pl >= port_cap) return false;
            memcpy(port, rb + 2, pl);
            port[pl] = '\0';
        } else {
            snprintf(port, port_cap, "%u", *use_tls ? 443u : 80u);
        }
    } else {
        const char *colon = memchr(p, ':', hlen);
        if (colon) {
            size_t pl = (size_t)(auth_end - (colon + 1));
            if (pl == 0 || pl >= port_cap) return false;
            memcpy(port, colon + 1, pl);
            port[pl] = '\0';
            hlen = (size_t)(colon - p);
        } else {
            snprintf(port, port_cap, "%u", *use_tls ? 443u : 80u);
        }
    }
    if (hlen == 0 || hlen >= host_cap) return false;
    memcpy(host, hp, hlen);
    host[hlen] = '\0';

    if (slash) {
        if (strlen(slash) >= path_cap) return false;
        snprintf(path, path_cap, "%s", slash);
    } else if (q) {
        if (strlen(q) + 1 >= path_cap) return false;
        snprintf(path, path_cap, "/%s", q);
    } else {
        if (path_cap < 2) return false;
        snprintf(path, path_cap, "/");
    }
    return true;
}

static int sock_connect_timeout(const char *host, const char *port,
                                int timeout_ms, char *err, size_t errcap)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int gr = getaddrinfo(host, port, &hints, &res);
    if (gr != 0) {
        if (err && errcap)
            snprintf(err, errcap, "resolve %.80s: %.60s", host, gai_strerror(gr));
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            int pr = poll(&pfd, 1, timeout_ms);
            if (pr > 0) {
                int soerr = 0;
                socklen_t sl = sizeof soerr;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 &&
                    soerr == 0)
                    rc = 0;
                else
                    errno = soerr ? soerr : ECONNREFUSED;
            } else {
                errno = pr == 0 ? ETIMEDOUT : errno;
            }
        }
        if (rc == 0) {
            if (fl >= 0) fcntl(fd, F_SETFL, fl);
            struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0 && err && errcap)
        snprintf(err, errcap, "connect %.80s:%.16s failed: %.60s", host, port,
                 strerror(errno));
    return fd;
}

static int tls_verify_pubkey_file(const char *path, EVP_PKEY **out,
                                  char *err, size_t errcap)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        if (err && errcap)
            snprintf(err, errcap, "cannot read update pubkey: %s", strerror(errno));
        return -1;
    }
    EVP_PKEY *pk = PEM_read_PUBKEY(f, NULL, NULL, NULL);
    fclose(f);
    if (!pk) {
        if (err && errcap) snprintf(err, errcap, "invalid PEM public key");
        return -1;
    }
    if (EVP_PKEY_base_id(pk) != EVP_PKEY_ED25519) {
        EVP_PKEY_free(pk);
        if (err && errcap) snprintf(err, errcap, "update pubkey is not Ed25519");
        return -1;
    }
    *out = pk;
    return 0;
}

static void content_canonical_manifest(const content_manifest_t *m,
                                       char *buf, size_t cap, size_t *out_len)
{
    size_t off = 0;
    #define CAP_APPEND(s) do { \
        const char *_s = (s); size_t _l = strlen(_s); \
        if (off + _l >= cap) { off = 0; return; } \
        memcpy(buf + off, _s, _l); off += _l; buf[off] = '\0'; \
    } while (0)
    CAP_APPEND("hooxpu-content-v1\n");
    CAP_APPEND(m->content_version); CAP_APPEND("\n");
    CAP_APPEND(m->min_hub_version); CAP_APPEND("\n");
    CAP_APPEND(m->requires_backend ? "1" : "0"); CAP_APPEND("\n");
    CAP_APPEND(m->backend_reason); CAP_APPEND("\n");
    CAP_APPEND(m->ui_url); CAP_APPEND("\n");
    CAP_APPEND(m->ui_sha256); CAP_APPEND("\n");
    CAP_APPEND(m->coins_url); CAP_APPEND("\n");
    CAP_APPEND(m->coins_sha256); CAP_APPEND("\n");
    CAP_APPEND(m->changelog);
    #undef CAP_APPEND
    *out_len = off;
}

static bool content_verify_manifest_sig(content_manifest_t *m,
                                        char *err, size_t errcap)
{
    m->signature_verified = false;
    if (!H.cfg.update_pubkey[0]) return true;
    if (!m->sig[0] || strlen(m->sig) != 128) {
        if (err && errcap) snprintf(err, errcap, "manifest missing Ed25519 signature");
        return false;
    }
    EVP_PKEY *pk = NULL;
    if (tls_verify_pubkey_file(H.cfg.update_pubkey, &pk, err, errcap) != 0)
        return false;
    unsigned char sig[64];
    for (size_t i = 0; i < 64; ++i) {
        int hi = hexval(m->sig[2 * i]);
        int lo = hexval(m->sig[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            EVP_PKEY_free(pk);
            if (err && errcap) snprintf(err, errcap, "manifest signature is not hex");
            return false;
        }
        sig[i] = (unsigned char)((hi << 4) | lo);
    }
    char canon[4096];
    size_t clen = 0;
    content_canonical_manifest(m, canon, sizeof canon, &clen);
    if (clen == 0) {
        EVP_PKEY_free(pk);
        if (err && errcap) snprintf(err, errcap, "manifest canonicalization overflow");
        return false;
    }
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    bool ok = md &&
              EVP_DigestVerifyInit(md, NULL, NULL, NULL, pk) == 1 &&
              EVP_DigestVerify(md, sig, sizeof sig,
                               (const unsigned char *)canon, clen) == 1;
    if (md) EVP_MD_CTX_free(md);
    EVP_PKEY_free(pk);
    if (!ok) {
        if (err && errcap) snprintf(err, errcap, "manifest signature verification failed");
        return false;
    }
    m->signature_verified = true;
    return true;
}

static bool content_resolve_url(const char *base, const char *rel,
                                char *out, size_t cap)
{
    if (strncmp(rel, "http://", 7) == 0 || strncmp(rel, "https://", 8) == 0) {
        if (strlen(rel) >= cap) return false;
        snprintf(out, cap, "%s", rel);
        return true;
    }
    const char *scheme = strstr(base, "://");
    if (!scheme) return false;
    const char *auth = scheme + 3;
    const char *auth_end = strchr(auth, '/');
    if (!auth_end) auth_end = auth + strlen(auth);
    if (rel[0] == '/') {
        size_t pre = (size_t)(auth_end - base);
        if (pre + strlen(rel) >= cap) return false;
        memcpy(out, base, pre);
        strcpy(out + pre, rel);
        return true;
    }
    const char *last_slash = NULL;
    for (const char *p = auth_end; *p; ++p)
        if (*p == '/') last_slash = p;
    if (!last_slash) last_slash = auth_end - 1;
    size_t pre = (size_t)(last_slash - base + 1);
    if (pre + strlen(rel) >= cap) return false;
    memcpy(out, base, pre);
    strcpy(out + pre, rel);
    return true;
}

static int content_http_request(const char *method, const char *url,
                                const char *ca_file, const char *req_body,
                                size_t req_body_len, unsigned char **out,
                                size_t *out_len, size_t max_body,
                                int *http_status, char *err, size_t errcap)
{
    *out = NULL;
    *out_len = 0;
    if (http_status) *http_status = 0;
    bool use_tls = false;
    char host[256], port[16], path[1024];
    if (!url_parse(url, &use_tls, host, sizeof host, port, sizeof port,
                   path, sizeof path)) {
        if (err && errcap) snprintf(err, errcap, "invalid URL");
        return -1;
    }
    int fd = sock_connect_timeout(host, port, 5000, err, errcap);
    if (fd < 0) return -1;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    if (use_tls) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) {
            if (err && errcap) snprintf(err, errcap, "TLS client init failed");
            close(fd);
            return -1;
        }
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            if (err && errcap) snprintf(err, errcap, "TLS CA paths unavailable");
            SSL_CTX_free(ctx); close(fd); return -1;
        }
        if (ca_file && ca_file[0] &&
            SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
            if (err && errcap) snprintf(err, errcap, "cannot load update CA file");
            SSL_CTX_free(ctx); close(fd); return -1;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        ssl = SSL_new(ctx);
        if (!ssl) {
            if (err && errcap) snprintf(err, errcap, "TLS session init failed");
            SSL_CTX_free(ctx); close(fd); return -1;
        }
        SSL_set_fd(ssl, fd);
        struct in_addr in4;
        struct in6_addr in6;
        bool is_ip = inet_pton(AF_INET, host, &in4) == 1 ||
                     inet_pton(AF_INET6, host, &in6) == 1;
        if (!is_ip) {
            SSL_set_tlsext_host_name(ssl, host);
            SSL_set1_host(ssl, host);
        } else {
            X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host);
        }
        if (SSL_connect(ssl) != 1) {
            unsigned long e = ERR_get_error();
            char ebuf[120] = "handshake failed";
            if (e) ERR_error_string_n(e, ebuf, sizeof ebuf);
            if (err && errcap) snprintf(err, errcap, "TLS %s", ebuf);
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            return -1;
        }
    }
    char req[2048];
    bool is_post = method && strcmp(method, "POST") == 0;
    int rlen;
    if (is_post) {
        rlen = snprintf(req, sizeof req,
            "POST %s HTTP/1.1\r\nHost: %s%s%s\r\n"
            "User-Agent: hooxpu-hub/%s\r\n"
            "Accept: application/json\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: %zu\r\n"
            "Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
            path, host,
            (use_tls && strcmp(port, "443") != 0) ||
                (!use_tls && strcmp(port, "80") != 0) ? ":" : "",
            (use_tls && strcmp(port, "443") != 0) ||
                (!use_tls && strcmp(port, "80") != 0) ? port : "",
            FL_HUB_VERSION, req_body_len);
    } else {
        rlen = snprintf(req, sizeof req,
            "GET %s HTTP/1.1\r\nHost: %s%s%s\r\n"
            "User-Agent: hooxpu-hub/%s\r\n"
            "Accept: application/json, application/octet-stream\r\n"
            "Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
            path, host,
            (use_tls && strcmp(port, "443") != 0) ||
                (!use_tls && strcmp(port, "80") != 0) ? ":" : "",
            (use_tls && strcmp(port, "443") != 0) ||
                (!use_tls && strcmp(port, "80") != 0) ? port : "",
            FL_HUB_VERSION);
    }
    if (rlen < 0 || (size_t)rlen >= sizeof req) {
        if (err && errcap) snprintf(err, errcap, "HTTP request too long");
        if (ssl) { SSL_free(ssl); SSL_CTX_free(ctx); }
        close(fd);
        return -1;
    }
    size_t hdr_sent = 0;
    const unsigned char *send_p = (const unsigned char *)req;
    size_t send_left = (size_t)rlen;
    bool sending_body = false;
    while (send_left > 0) {
        ssize_t w = ssl ? SSL_write(ssl, send_p, (int)send_left)
                        : send(fd, send_p, send_left, MSG_NOSIGNAL);
        if (w <= 0) {
            if (err && errcap) snprintf(err, errcap, "HTTP send failed");
            if (ssl) { SSL_free(ssl); SSL_CTX_free(ctx); }
            close(fd);
            return -1;
        }
        hdr_sent += (size_t)w;
        send_p += w;
        send_left -= (size_t)w;
        if (send_left == 0 && is_post && !sending_body && req_body_len > 0) {
            sending_body = true;
            send_p = (const unsigned char *)req_body;
            send_left = req_body_len;
        }
    }
    (void)hdr_sent;
    cbuf_t raw = {0};
    size_t total_cap = max_body + 65536u + 4096u;
    for (;;) {
        unsigned char tmp[4096];
        ssize_t r = ssl ? SSL_read(ssl, tmp, sizeof tmp)
                        : recv(fd, tmp, sizeof tmp, 0);
        if (r > 0) {
            if (raw.len + (size_t)r > total_cap) {
                if (err && errcap) snprintf(err, errcap, "HTTP response too large");
                free(raw.p);
                if (ssl) { SSL_free(ssl); SSL_CTX_free(ctx); }
                close(fd);
                return -1;
            }
            if (!cbuf_append(&raw, tmp, (size_t)r)) {
                if (err && errcap) snprintf(err, errcap, "out of memory");
                free(raw.p);
                if (ssl) { SSL_free(ssl); SSL_CTX_free(ctx); }
                close(fd);
                return -1;
            }
        } else if (r == 0) {
            break;
        } else {
            int se = ssl ? SSL_get_error(ssl, (int)r) : 0;
            if (ssl && (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE))
                continue;
            if (!ssl && errno == EINTR) continue;
            if (err && errcap) snprintf(err, errcap, "HTTP recv failed");
            free(raw.p);
            if (ssl) { SSL_free(ssl); SSL_CTX_free(ctx); }
            close(fd);
            return -1;
        }
    }
    if (ssl) { SSL_free(ssl); SSL_CTX_free(ctx); }
    close(fd);

    size_t hdr_end = NOT_FOUND;
    for (size_t i = 0; i + 4 <= raw.len; ++i) {
        if (raw.p[i] == '\r' && raw.p[i + 1] == '\n' &&
            raw.p[i + 2] == '\r' && raw.p[i + 3] == '\n') {
            hdr_end = i;
            break;
        }
    }
    if (hdr_end == NOT_FOUND) {
        if (err && errcap) snprintf(err, errcap, "HTTP response has no headers");
        free(raw.p);
        return -1;
    }
    int status = 0;
    if (sscanf((const char *)raw.p, "HTTP/%*d.%*d %d", &status) != 1) {
        if (err && errcap) snprintf(err, errcap, "HTTP status line invalid");
        free(raw.p);
        return -1;
    }
    if (http_status) *http_status = status;
    bool chunked = false;
    long content_length = -1;
    size_t pos = 0;
    while (pos < hdr_end) {
        size_t nl = pos;
        while (nl + 1 < hdr_end && !(raw.p[nl] == '\r' && raw.p[nl + 1] == '\n'))
            nl++;
        size_t ll = nl - pos;
        if (ll >= 18 &&
            strncasecmp((const char *)raw.p + pos,
                        "transfer-encoding:", 18) == 0) {
            const char *hv = (const char *)raw.p + pos + 18;
            size_t hvl = ll - 18;
            for (size_t k = 0; k + 7 <= hvl; ++k) {
                if (strncasecmp(hv + k, "chunked", 7) == 0) {
                    chunked = true;
                    break;
                }
            }
        } else if (ll >= 15 &&
                   strncasecmp((const char *)raw.p + pos,
                               "content-length:", 15) == 0) {
            const char *v = (const char *)raw.p + pos + 15;
            while (*v == ' ' || *v == '\t') v++;
            content_length = strtol(v, NULL, 10);
        }
        pos = nl + 2;
    }
    const unsigned char *body = raw.p + hdr_end + 4;
    size_t body_len = raw.len - (hdr_end + 4);
    unsigned char *decoded = NULL;
    if (chunked) {
        cbuf_t outb = {0};
        size_t p = 0;
        bool ok = false;
        while (p < body_len) {
            size_t eol = p;
            while (eol + 1 < body_len &&
                   !(body[eol] == '\r' && body[eol + 1] == '\n'))
                eol++;
            if (eol + 1 >= body_len) break;
            char hexbuf[32];
            size_t hl = eol - p;
            if (hl == 0 || hl >= sizeof hexbuf) break;
            memcpy(hexbuf, body + p, hl);
            hexbuf[hl] = '\0';
            char *semi = strchr(hexbuf, ';');
            if (semi) *semi = '\0';
            char *endp = NULL;
            unsigned long csz = strtoul(hexbuf, &endp, 16);
            if (!endp || *endp != '\0') break;
            p = eol + 2;
            if (csz == 0) { ok = true; break; }
            if (p + csz + 2 > body_len) break;
            if (outb.len + csz > max_body) break;
            if (!cbuf_append(&outb, body + p, csz)) break;
            p += csz;
            if (body[p] != '\r' || body[p + 1] != '\n') break;
            p += 2;
        }
        if (!ok) {
            if (err && errcap) snprintf(err, errcap, "HTTP chunked decode failed");
            free(outb.p);
            free(raw.p);
            return -1;
        }
        decoded = outb.p;
        body_len = outb.len;
        raw.p = NULL; /* outb owns */
    } else {
        if (content_length >= 0 && (size_t)content_length < body_len)
            body_len = (size_t)content_length;
        if (body_len > max_body) {
            if (err && errcap) snprintf(err, errcap, "HTTP body too large");
            free(raw.p);
            return -1;
        }
        decoded = malloc(body_len + 1);
        if (!decoded) {
            if (err && errcap) snprintf(err, errcap, "out of memory");
            free(raw.p);
            return -1;
        }
        if (body_len) memcpy(decoded, body, body_len);
        decoded[body_len] = '\0';
    }
    free(raw.p);
    *out = decoded;
    *out_len = body_len;
    return 0;
}

static int content_http_get(const char *url, const char *ca_file,
                            unsigned char **out, size_t *out_len,
                            size_t max_body, int *http_status,
                            char *err, size_t errcap)
{
    return content_http_request("GET", url, ca_file, NULL, 0, out, out_len,
                                max_body, http_status, err, errcap);
}

static int content_http_post_json(const char *url, const char *ca_file,
                                  const char *body, size_t body_len,
                                  unsigned char **out, size_t *out_len,
                                  size_t max_body, int *http_status,
                                  char *err, size_t errcap)
{
    return content_http_request("POST", url, ca_file, body, body_len,
                                out, out_len, max_body, http_status,
                                err, errcap);
}

static bool content_fetch_manifest(content_manifest_t *out,
                                   char *err, size_t errcap)
{
    if (H.cfg.no_update_check) {
        if (err && errcap) snprintf(err, errcap, "update_check_disabled");
        return false;
    }
    const char *url = H.cfg.update_url[0] ? H.cfg.update_url
                                          : FLEET_DEFAULT_UPDATE_URL;
    unsigned char *buf = NULL;
    size_t len = 0;
    int status = 0;
    if (content_http_get(url, H.cfg.update_ca_file, &buf, &len,
                         CONTENT_META_MAX_BYTES, &status, err, errcap) != 0)
        return false;
    if (status != 200) {
        if (err && errcap) snprintf(err, errcap, "manifest HTTP %d", status);
        free(buf);
        return false;
    }
    content_manifest_t m;
    if (!content_parse_manifest((const char *)buf, len, &m, err, errcap)) {
        free(buf);
        return false;
    }
    free(buf);
    if (!content_verify_manifest_sig(&m, err, errcap)) return false;
    char resolved[512];
    if (!content_resolve_url(url, m.ui_url, resolved, sizeof resolved)) {
        if (err && errcap) snprintf(err, errcap, "cannot resolve ui_url");
        return false;
    }
    snprintf(m.ui_url, sizeof m.ui_url, "%s", resolved);
    if (m.coins_url[0]) {
        if (!content_resolve_url(url, m.coins_url, resolved, sizeof resolved)) {
            if (err && errcap) snprintf(err, errcap, "cannot resolve coins_url");
            return false;
        }
        snprintf(m.coins_url, sizeof m.coins_url, "%s", resolved);
    }
    m.present = true;
    *out = m;
    return true;
}

static bool content_download_verified(const char *url, const char *ca_file,
                                      const char *expected_sha, size_t max,
                                      unsigned char **out, size_t *out_len,
                                      char *err, size_t errcap)
{
    int status = 0;
    if (content_http_get(url, ca_file, out, out_len, max, &status,
                         err, errcap) != 0)
        return false;
    if (status != 200) {
        if (err && errcap) snprintf(err, errcap, "download HTTP %d", status);
        free(*out);
        *out = NULL; *out_len = 0;
        return false;
    }
    char sha[65];
    if (!sha256_buf_hex(*out, *out_len, sha) ||
        !hex64_equal(sha, expected_sha)) {
        if (err && errcap) snprintf(err, errcap, "checksum_mismatch");
        free(*out);
        *out = NULL; *out_len = 0;
        return false;
    }
    return true;
}

static char *content_meta_json(const content_manifest_t *m, size_t *out_len)
{
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) return NULL;
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_uint(doc, root, "manifest_version", 1) &&
        yyjson_mut_obj_add_strn(doc, root, "content_version",
                                m->content_version, strlen(m->content_version)) &&
        yyjson_mut_obj_add_strn(doc, root, "min_hub_version",
                                m->min_hub_version, strlen(m->min_hub_version)) &&
        yyjson_mut_obj_add_bool(doc, root, "requires_backend",
                                m->requires_backend) &&
        yyjson_mut_obj_add_strn(doc, root, "backend_reason",
                                m->backend_reason, strlen(m->backend_reason)) &&
        yyjson_mut_obj_add_strn(doc, root, "ui_url", m->ui_url,
                                strlen(m->ui_url)) &&
        yyjson_mut_obj_add_strn(doc, root, "ui_sha256", m->ui_sha256,
                                strlen(m->ui_sha256)) &&
        yyjson_mut_obj_add_strn(doc, root, "coins_url", m->coins_url,
                                strlen(m->coins_url)) &&
        yyjson_mut_obj_add_strn(doc, root, "coins_sha256", m->coins_sha256,
                                strlen(m->coins_sha256)) &&
        yyjson_mut_obj_add_strn(doc, root, "changelog", m->changelog,
                                strlen(m->changelog));
    if (ok && m->sig[0])
        ok = yyjson_mut_obj_add_strn(doc, root, "sig", m->sig, strlen(m->sig));
    char *res = NULL;
    if (ok) {
        size_t len = 0;
        res = yyjson_mut_write(doc, 0, &len);
        if (res && out_len) *out_len = len;
    }
    yyjson_mut_doc_free(doc);
    return res;
}

/* ------------------------------------------------------------- utilities */

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t wall_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static size_t find_crlf2(const char *buf, size_t len)
{
    if (len < 4) return NOT_FOUND;
    for (size_t i = 0; i + 4 <= len; ++i)
        if (buf[i] == '\r' && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n')
            return i;
    return NOT_FOUND;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex32_decode(const char hex[65], uint8_t out[FLEET_HMAC_LEN])
{
    for (size_t i = 0; i < FLEET_HMAC_LEN; ++i) {
        int hi = hexval(hex[2 * i]);
        int lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void hex32_encode(const uint8_t in[FLEET_HMAC_LEN], char out[65])
{
    static const char tbl[] = "0123456789abcdef";
    for (size_t i = 0; i < FLEET_HMAC_LEN; ++i) {
        out[2 * i]     = tbl[in[i] >> 4];
        out[2 * i + 1] = tbl[in[i] & 0x0fu];
    }
    out[2 * FLEET_HMAC_LEN] = '\0';
}

static const char *http_reason(int code)
{
    switch (code) {
    case 200: return "OK";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 409: return "Conflict";
    case 405: return "Method Not Allowed";
    case 413: return "Payload Too Large";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    default:  return "OK";
    }
}

static void ep_mod(int fd, uint32_t events)
{
    struct epoll_event ev;
    memset(&ev, 0, sizeof ev);
    ev.events = events;
    ev.data.fd = fd;
    epoll_ctl(H.epfd, EPOLL_CTL_MOD, fd, &ev);
}

/* Effective client IP: X-Forwarded-For first hop when --trust-proxy. */
static uint32_t client_ip(const conn_t *c)
{
    if (H.cfg.trust_proxy && c->have_xff) {
        char ip[XFF_MAX];
        size_t n = 0;
        while (n < sizeof ip - 1 && c->xff[n] && c->xff[n] != ',') n++;
        memcpy(ip, c->xff, n);
        ip[n] = '\0';
        for (char *p = ip; *p; ++p) { /* trim trailing spaces */
            if (*p == ' ') *p = '\0';
        }
        struct in_addr ia;
        if (inet_pton(AF_INET, ip, &ia) == 1) return ntohl(ia.s_addr);
    }
    return c->peer;
}

/* ---------------------------------------------------------- SSE broadcast */

static void sse_broadcast(const char *frame, size_t len)
{
    for (int i = 0; i < MAX_CONNS; ++i) {
        conn_t *c = &H.conns[i];
        if (c->in_use && c->state == C_SSE)
            sse_send(c, frame, len);
    }
}

static void sse_alert(const char *type, const char *id_hex, const char *host)
{
    char frame[384];
    int l = snprintf(frame, sizeof frame,
                     "event: alert\ndata: "
                     "{\"type\":\"%s\",\"id\":\"%s\",\"host\":\"%s\"}\n\n",
                     type, id_hex, host);
    if (l > 0) sse_broadcast(frame, (size_t)l);
}

/* -------------------------------------------------------------- registry */

static node_slot_t *node_find(const uint8_t id[FLEET_NODE_ID_LEN])
{
    for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i)
        if (H.nodes[i].used &&
            memcmp(H.nodes[i].tele.node_id, id, FLEET_NODE_ID_LEN) == 0)
            return &H.nodes[i];
    return NULL;
}

static node_slot_t *node_claim(void)
{
    node_slot_t *victim = NULL;
    for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i) {
        if (!H.nodes[i].used) return &H.nodes[i];
        if (!victim || H.nodes[i].last_ms < victim->last_ms)
            victim = &H.nodes[i];
    }
    /* table full: evict the least recently seen (offline-est) node */
    return victim;
}

static unsigned gpu_enabled_count(const fleet_telemetry_t *t)
{
    unsigned n = 0;
    for (uint32_t i = 0; i < t->gpu_count; ++i)
        if (t->gpus[i].enabled) n++;
    return n;
}

/* Persist-relevant telemetry: identity, configuration and layout, not
 * the rapidly changing rates/temps/counters. Avoids rewriting the state
 * file on every heartbeat while still capturing coin/version/GPU changes. */
static bool telemetry_stable_equal(const fleet_telemetry_t *a,
                                   const fleet_telemetry_t *b)
{
    if (memcmp(a->node_id, b->node_id, FLEET_NODE_ID_LEN) != 0 ||
        strcmp(a->hostname, b->hostname) != 0 ||
        strcmp(a->os, b->os) != 0 ||
        strcmp(a->version, b->version) != 0 ||
        strcmp(a->algo, b->algo) != 0 ||
        strcmp(a->pool_url, b->pool_url) != 0 ||
        strcmp(a->cpu_algo, b->cpu_algo) != 0 ||
        a->gpu_count != b->gpu_count)
        return false;
    for (uint32_t i = 0; i < a->gpu_count; ++i) {
        const fleet_gpu_t *ga = &a->gpus[i];
        const fleet_gpu_t *gb = &b->gpus[i];
        if (ga->id != gb->id ||
            strcmp(ga->name, gb->name) != 0 ||
            strcmp(ga->bus_id, gb->bus_id) != 0 ||
            ga->enabled != gb->enabled ||
            ga->core_lock != gb->core_lock ||
            ga->mem_lock != gb->mem_lock ||
            ga->core_off != gb->core_off ||
            ga->mem_off != gb->mem_off)
            return false;
    }
    return true;
}

static node_slot_t *node_upsert(const fleet_telemetry_t *t)
{
    node_slot_t *s = node_find(t->node_id);
    bool persist = false;
    if (!s) {
        s = node_claim();
        memset(s, 0, sizeof *s);
        s->used = true;
        persist = true;
    } else if (!telemetry_stable_equal(&s->tele, t)) {
        persist = true;
    }
    s->remembered = false;
    if (s->beats > 0) { /* GPU-drop instant alert (§3 Sprint 2) */
        unsigned prev_on = gpu_enabled_count(&s->tele);
        unsigned now_on = gpu_enabled_count(t);
        if (now_on < prev_on) {
            char hex[2 * FLEET_NODE_ID_LEN + 1];
            fleet_id_to_hex(t->node_id, hex);
            sse_alert("GPU_DROPPED", hex, t->hostname);
        }
    }
    s->tele = *t;
    s->last_ms = H.now_ms;
    s->beats++;
    if (persist) {
        H.state_dirty = true;
        state_save();
    }
    return s;
}

static const char *node_status(const node_slot_t *s)
{
    if (s->remembered) return "offline";
    uint64_t ago = H.now_ms - s->last_ms;
    if (ago <= H.stale_ms) return "online";
    if (ago <= H.offline_ms) return "stale";
    return "offline";
}

static void cmd_enqueue(node_slot_t *n, const qcmd_t *cmd,
                        unsigned *dropped)
{
    if (n->qc == CMDQ_CAP) { /* full: drop the oldest, log via dropped */
        n->qh = (n->qh + 1) % CMDQ_CAP;
        n->qc--;
        (*dropped)++;
    }
    n->q[(n->qh + n->qc) % CMDQ_CAP] = *cmd;
    n->qc++;
}

/* ------------------------------------------------------- sessions + rl */

static bool session_valid_hex(const char hex[65])
{
    uint8_t id[32];
    if (hex32_decode(hex, id) != 0) return false;
    for (int i = 0; i < SESSION_CAP; ++i) {
        const session_t *s = &H.sessions[i];
        if (!s->used) continue;
        if (H.now_ms < s->expires_ms &&
            CRYPTO_memcmp(s->id, id, sizeof s->id) == 0)
            return true;
    }
    return false;
}

static void session_add(const uint8_t sid[32], uint64_t expires_ms)
{
    session_t *free_slot = NULL;
    session_t *expired = NULL;
    session_t *oldest = &H.sessions[0];
    for (int i = 0; i < SESSION_CAP; ++i) {
        session_t *s = &H.sessions[i];
        if (!s->used) { free_slot = s; break; }
        if (H.now_ms >= s->expires_ms && !expired) expired = s;
        if (s->expires_ms < oldest->expires_ms) oldest = s;
    }
    session_t *s = free_slot ? free_slot : (expired ? expired : oldest);
    s->used = true;
    memcpy(s->id, sid, sizeof s->id);
    s->expires_ms = expires_ms;
}

static bool admin_session_valid_hex(const char hex[65], bool touch)
{
    uint8_t id[32];
    if (hex32_decode(hex, id) != 0) return false;
    for (int i = 0; i < SESSION_CAP; ++i) {
        session_t *s = &H.admin_sessions[i];
        if (!s->used) continue;
        if (H.now_ms < s->expires_ms &&
            (!s->idle_timeout || (H.now_ms - s->last_active_ms) < H.admin_idle_ms) &&
            CRYPTO_memcmp(s->id, id, sizeof s->id) == 0) {
            if (touch) s->last_active_ms = H.now_ms;
            return true;
        }
    }
    return false;
}

static void admin_session_add(const uint8_t sid[32], uint64_t expires_ms,
                              bool idle_timeout)
{
    session_t *free_slot = NULL;
    session_t *expired = NULL;
    session_t *oldest = &H.admin_sessions[0];
    for (int i = 0; i < SESSION_CAP; ++i) {
        session_t *s = &H.admin_sessions[i];
        if (!s->used) { free_slot = s; break; }
        if ((H.now_ms >= s->expires_ms ||
             (s->idle_timeout && (H.now_ms - s->last_active_ms) >= H.admin_idle_ms)) &&
            !expired)
            expired = s;
        if (s->expires_ms < oldest->expires_ms) oldest = s;
    }
    session_t *s = free_slot ? free_slot : (expired ? expired : oldest);
    s->used = true;
    memcpy(s->id, sid, sizeof s->id);
    s->expires_ms = expires_ms;
    s->last_active_ms = H.now_ms;
    s->idle_timeout = idle_timeout;
}

static void admin_session_revoke_hex(const char hex[65])
{
    uint8_t id[32];
    if (hex32_decode(hex, id) != 0) return;
    for (int i = 0; i < SESSION_CAP; ++i) {
        session_t *s = &H.admin_sessions[i];
        if (s->used && CRYPTO_memcmp(s->id, id, sizeof s->id) == 0)
            memset(s, 0, sizeof *s);
    }
}

static bool admin_pbkdf2(const char *pw, size_t len, const uint8_t salt[16],
                         uint8_t out[32])
{
    return PKCS5_PBKDF2_HMAC(pw, (int)len, salt, 16, 10000, EVP_sha256(),
                             32, out) == 1;
}

static bool admin_set_password(const char *pw, size_t len)
{
    uint8_t salt[16], hash[32];
    if (RAND_bytes(salt, sizeof salt) != 1) return false;
    if (!admin_pbkdf2(pw, len, salt, hash)) return false;
    memcpy(H.admin_salt, salt, sizeof salt);
    memcpy(H.admin_hash, hash, sizeof hash);
    fleet_id_to_hex(H.admin_salt, H.admin_salt_hex);
    hex32_encode(H.admin_hash, H.admin_hash_hex);
    H.admin_ready = true;
    OPENSSL_cleanse(salt, sizeof salt);
    OPENSSL_cleanse(hash, sizeof hash);
    return true;
}

static bool admin_verify_password(const char *pw, size_t len)
{
    if (!H.admin_ready || len == 0) return false;
    uint8_t hash[32];
    if (!admin_pbkdf2(pw, len, H.admin_salt, hash)) return false;
    bool ok = CRYPTO_memcmp(hash, H.admin_hash, sizeof hash) == 0;
    OPENSSL_cleanse(hash, sizeof hash);
    return ok;
}

static bool admin_gen_initial_password(char out[17])
{
    static const char alpha[] =
        "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const size_t n = sizeof alpha - 1; /* 57 */
    uint8_t b;
    for (int i = 0; i < 16; ++i) {
        do {
            if (RAND_bytes(&b, 1) != 1) return false;
        } while (b >= 256 - (256 % n));
        out[i] = alpha[b % n];
    }
    out[16] = '\0';
    return true;
}

static rl_slot_t *rl_slot(uint32_t ip)
{
    rl_slot_t *free_slot = NULL;
    rl_slot_t *oldest = &H.rl[0];
    for (int i = 0; i < RL_CAP; ++i) {
        rl_slot_t *s = &H.rl[i];
        if (!s->used) { free_slot = s; break; }
        if (s->ip == ip) return s;
        if (s->window_ms < oldest->window_ms) oldest = s;
    }
    if (free_slot) {
        free_slot->used = true;
        free_slot->ip = ip;
        free_slot->window_ms = H.now_ms;
        free_slot->fails = 0;
        return free_slot;
    }
    oldest->ip = ip;
    oldest->window_ms = H.now_ms;
    oldest->fails = 0;
    return oldest;
}

static bool rl_blocked(uint32_t ip)
{
    rl_slot_t *s = rl_slot(ip);
    if (H.now_ms - s->window_ms >= RL_WINDOW_MS) {
        s->window_ms = H.now_ms;
        s->fails = 0;
        return false;
    }
    return s->fails >= RL_MAX_FAILS;
}

static void rl_fail(uint32_t ip)
{
    rl_slot_t *s = rl_slot(ip);
    if (H.now_ms - s->window_ms >= RL_WINDOW_MS) {
        s->window_ms = H.now_ms;
        s->fails = 0;
    }
    s->fails++;
}

static void rl_reset(uint32_t ip)
{
    rl_slot_t *s = rl_slot(ip);
    s->fails = 0;
    s->window_ms = H.now_ms;
}

/* ------------------------------------------------------------ connections */

static void close_conn(conn_t *c)
{
    if (c->fd >= 0) {
        epoll_ctl(H.epfd, EPOLL_CTL_DEL, c->fd, NULL);
        if (c->fd < MAX_FDS) H.by_fd[c->fd] = NULL;
        close(c->fd);
        c->fd = -1;
    }
    if (c->ssl) {
        SSL_free(c->ssl); /* also frees the paired memory BIOs */
        c->ssl = NULL;
        c->rbio = NULL;
        c->wbio = NULL;
    }
    free(c->body_ext);
    c->body_ext = NULL;
    free(c->cout);
    c->cout = NULL;
    c->cout_len = c->cout_sent = 0;
    free(c->out);
    c->out = NULL;
    c->out_len = c->out_sent = 0;
    c->in_use = false;
}

static void reset_for_next_request(conn_t *c)
{
    /* keep pipelined leftovers if any (inline mode only) */
    if (c->headers_done && !c->body_ext &&
        c->in_len > c->hdr_end + c->cl) {
        size_t left = c->in_len - (c->hdr_end + c->cl);
        memmove(c->in, c->in + c->hdr_end + c->cl, left);
        c->in_len = left;
    } else {
        c->in_len = 0;
    }
    free(c->body_ext);
    c->body_ext = NULL;
    c->body_ext_len = 0;
    c->headers_done = false;
    c->have_cl = false;
    c->cl = 0;
    c->have_sig = false;
    c->sig[0] = '\0';
    c->have_auth = false;
    c->auth[0] = '\0';
    c->have_host = false;
    c->host[0] = '\0';
    c->have_cookie = false;
    c->cookie[0] = '\0';
    c->have_xff = false;
    c->have_xfp_https = false;
    c->xff[0] = '\0';
    c->conn_close = false;
    c->te_rejected = false;
    c->method = M_OTHER;
    c->is_sse = false;
    c->state = C_READ;
}

static void finish_response(conn_t *c)
{
    bool do_close = !c->is_sse && (c->conn_close || !c->keep_alive);
    free(c->out);
    c->out = NULL;
    c->out_len = 0;
    c->out_sent = 0;
    if (do_close) {
        close_conn(c);
        return;
    }
    if (c->is_sse) { /* stream stays open; tick() pushes events */
        c->state = C_SSE;
        ep_mod(c->fd, EPOLLIN);
        return;
    }
    reset_for_next_request(c);
    ep_mod(c->fd, EPOLLIN);
}

/* Appends plaintext bytes to the pending write buffer (grow-only). */
static void out_append(conn_t *c, const char *data, size_t len)
{
    char *grown = realloc(c->out, c->out_len + len);
    if (!grown) { c->conn_close = true; return; } /* best-effort OOM path */
    c->out = grown;
    memcpy(c->out + c->out_len, data, len);
    c->out_len += len;
}

/* Appends ciphertext / raw bytes pending on the socket. */
static void cout_append(conn_t *c, const char *data, size_t len)
{
    char *grown = realloc(c->cout, c->cout_len + len);
    if (!grown) { c->conn_close = true; return; } /* best-effort OOM path */
    c->cout = grown;
    memcpy(c->cout + c->cout_len, data, len);
    c->cout_len += len;
}

/* Drains all pending ciphertext from the SSL write BIO into cout. */
static void drain_wbio_append(conn_t *c)
{
    for (;;) {
        size_t pend = (size_t)BIO_ctrl_pending(c->wbio);
        if (pend == 0) break;
        char tmp[16384];
        if (pend > sizeof tmp) pend = sizeof tmp;
        int n = BIO_read(c->wbio, tmp, (int)pend);
        if (n <= 0) break;
        cout_append(c, tmp, (size_t)n);
    }
}

/*
 * Unified socket writer: flushes pending cout bytes first, then feeds the
 * plaintext response buffer through write() or SSL_write(). Safe for every
 * conn state (C_READ pushes handshake bytes, C_WRITE sends responses,
 * C_SSE sends stream frames).
 */
static void flush_out(conn_t *c)
{
    for (;;) {
        /* a) pending ciphertext / raw bytes first */
        if (c->cout_sent < c->cout_len) {
            ssize_t w = write(c->fd, c->cout + c->cout_sent,
                              c->cout_len - c->cout_sent);
            if (w > 0) {
                c->cout_sent += (size_t)w;
                c->last_ms = H.now_ms;
                if (c->cout_sent == c->cout_len) {
                    free(c->cout);
                    c->cout = NULL;
                    c->cout_len = c->cout_sent = 0;
                }
                continue;
            }
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                ep_mod(c->fd, EPOLLIN | EPOLLOUT);
                return;
            }
            close_conn(c);
            return;
        }

        /* b) nothing pending? */
        if (c->out_sent >= c->out_len) break;

        /* c) produce more socket bytes */
        if (!c->is_tls) {
            ssize_t w = write(c->fd, c->out + c->out_sent,
                              c->out_len - c->out_sent);
            if (w > 0) {
                c->out_sent += (size_t)w;
                c->last_ms = H.now_ms;
                continue;
            }
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                ep_mod(c->fd, EPOLLIN | EPOLLOUT);
                return;
            }
            close_conn(c);
            return;
        }

        int n = SSL_write(c->ssl, c->out + c->out_sent,
                          (int)(c->out_len - c->out_sent));
        if (n > 0) {
            c->out_sent += (size_t)n;
            drain_wbio_append(c);
            continue;
        }
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_WRITE) {
            drain_wbio_append(c);
            continue; /* cout flushed on the next loop pass */
        }
        if (err == SSL_ERROR_WANT_READ) {
            ep_mod(c->fd, EPOLLIN);
            return;
        }
        close_conn(c);
        return;
    }

    /* d) everything handed to the socket */
    if (c->state == C_SSE) {
        free(c->out);
        c->out = NULL;
        c->out_len = c->out_sent = 0;
        return;
    }
    if (c->state == C_READ) { /* cout-only push (e.g. handshake bytes) */
        ep_mod(c->fd, EPOLLIN);
        return;
    }
    finish_response(c);
}

/* SSE stream frame send (small frames; buffers via out if socket blocks). */
static void sse_send(conn_t *c, const char *frame, size_t len)
{
    out_append(c, frame, len);
    flush_out(c);
}

/*
 * Builds the full response into c->out and switches the conn to C_WRITE.
 * extra_hdrs (optional) must already end with CRLF.
 */
static void respond(conn_t *c, int code, const char *ctype,
                    const char *body, size_t blen, const char *extra_hdrs)
{
    bool keep = c->keep_alive && !c->conn_close;
    char date[40] = "Thu, 01 Jan 1970 00:00:00 GMT";
    time_t now = time(NULL);
    struct tm g;
    if (gmtime_r(&now, &g)) {
        char tmp[40];
        if (strftime(tmp, sizeof tmp, "%a, %d %b %Y %H:%M:%S GMT", &g))
            snprintf(date, sizeof date, "%s", tmp);
    }
    char hdr[640];
    int hl = snprintf(hdr, sizeof hdr,
                      "HTTP/1.1 %d %s\r\n"
                      "Date: %s\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: %s\r\n"
                      "%s"
                      "\r\n",
                      code, http_reason(code), date, ctype, blen,
                      keep ? "keep-alive" : "close",
                      extra_hdrs ? extra_hdrs : "");
    if (hl < 0 || (size_t)hl >= sizeof hdr) {
        close_conn(c);
        return;
    }
    free(c->out);
    c->out = malloc((size_t)hl + blen);
    if (!c->out) { /* OOM: nothing to send, close cleanly */
        c->out_len = 0;
        c->out_sent = 0;
        c->conn_close = true;
        close_conn(c);
        return;
    }
    memcpy(c->out, hdr, (size_t)hl);
    if (blen) memcpy(c->out + (size_t)hl, body, blen);
    c->out_len = (size_t)hl + blen;
    c->out_sent = 0;
    c->state = C_WRITE;
    if (!keep) c->conn_close = true;
    flush_out(c);
}

static void respond_redirect(conn_t *c, const char *location)
{
    char extra[512];
    snprintf(extra, sizeof extra, "Location: %s\r\n", location);
    respond(c, 302, CT_HTML, "", 0, extra);
}

/* Plain HTTP hit the TLS port -> 301 to the https:// equivalent (§1.2).
 * GET/HEAD (browsers) AND POST (workers pointing at http:// by mistake)
 * get the redirect; unparseable garbage is dropped silently. */
static void respond_https_redirect(conn_t *c)
{
    if (c->method != M_GET && c->method != M_HEAD && c->method != M_POST) {
        close_conn(c);
        return;
    }
    const char *host = c->have_host ? c->host : H.cfg.bind_host;
    const char *path = c->path[0] ? c->path : "/";
    char loc[512];
    if (strchr(host, ':'))
        snprintf(loc, sizeof loc, "https://%s%s", host, path);
    else
        snprintf(loc, sizeof loc, "https://%s:%u%s", host, H.cfg.port, path);
    char extra[576];
    snprintf(extra, sizeof extra, "Location: %s\r\n", loc);
    c->conn_close = true;
    respond(c, 301, CT_HTML, REDIRECT_BODY, sizeof REDIRECT_BODY - 1, extra);
}

/* SSE handshake response (headers only; events follow from tick()). */
static void respond_sse(conn_t *c)
{
    static const char hdr[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-cache\r\n"
        "X-Accel-Buffering: no\r\n"
        "Connection: keep-alive\r\n"
        "\r\n"
        ": ok\n\n";
    free(c->out);
    c->out = malloc(sizeof hdr - 1);
    if (!c->out) {
        c->conn_close = true;
        close_conn(c);
        return;
    }
    memcpy(c->out, hdr, sizeof hdr - 1);
    c->out_len = sizeof hdr - 1;
    c->out_sent = 0;
    c->is_sse = true;
    c->state = C_WRITE;
    flush_out(c);
}

/* --------------------------------------------------------- request parsing */

static int parse_headers(conn_t *c, size_t hdr_end)
{
    const char *p = c->in;
    const char *end = p + hdr_end;

    /* request line: METHOD SP PATH SP VERSION */
    const char *sp1 = memchr(p, ' ', (size_t)(end - p));
    if (!sp1) return -1;
    size_t mlen = (size_t)(sp1 - p);
    if (mlen == 3 && memcmp(p, "GET", 3) == 0) c->method = M_GET;
    else if (mlen == 4 && memcmp(p, "POST", 4) == 0) c->method = M_POST;
    else if (mlen == 6 && memcmp(p, "DELETE", 6) == 0) c->method = M_DELETE;
    else if (mlen == 4 && memcmp(p, "HEAD", 4) == 0) c->method = M_HEAD;
    else c->method = M_OTHER;

    const char *pp = sp1 + 1;
    const char *sp2 = memchr(pp, ' ', (size_t)(end - pp));
    if (!sp2) return -1;
    size_t plen = (size_t)(sp2 - pp);
    if (plen == 0 || plen >= sizeof c->path) return -1;
    memcpy(c->path, pp, plen);
    c->path[plen] = '\0';
    char *q = strchr(c->path, '?');
    if (q) *q = '\0';

    c->keep_alive = (memcmp(sp2 + 1, "HTTP/1.1", 8) == 0);

    /* header lines */
    const char *lp = memchr(p, '\n', (size_t)(end - p));
    if (!lp) return -1;
    lp += 1;
    while (lp < end) {
        const char *nle = memchr(lp, '\n', (size_t)(end - lp));
        if (!nle) break;
        size_t llen = (size_t)(nle - lp);
        if (llen && lp[llen - 1] == '\r') llen--;
        const char *colon = memchr(lp, ':', llen);
        if (colon && colon > lp) {
            size_t nlen = (size_t)(colon - lp);
            const char *val = colon + 1;
            size_t vlen = llen - nlen - 1;
            while (vlen && (*val == ' ' || *val == '\t')) { val++; vlen--; }
            while (vlen && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t'))
                vlen--;

            if (nlen == 14 && strncasecmp(lp, "Content-Length", 14) == 0) {
                if (!vlen) return -1;
                char tmp[24];
                if (vlen >= sizeof tmp) return -1;
                memcpy(tmp, val, vlen);
                tmp[vlen] = '\0';
                char *e = NULL;
                unsigned long long clv = strtoull(tmp, &e, 10);
                if (!e || *e != '\0') return -1;
                c->cl = (size_t)clv;
                c->have_cl = true;
            } else if (nlen == 11 &&
                       strncasecmp(lp, "X-Fleet-Sig", 11) == 0) {
                c->have_sig = false;
                if (vlen == 64) {
                    memcpy(c->sig, val, 64);
                    c->sig[64] = '\0';
                    for (size_t i = 0; i < 64; ++i)
                        if (hexval(c->sig[i]) < 0) { c->sig[0] = '\0'; break; }
                    if (c->sig[0]) c->have_sig = true;
                }
            } else if (nlen == 13 &&
                       strncasecmp(lp, "Authorization", 13) == 0) {
                if (vlen < sizeof c->auth) {
                    memcpy(c->auth, val, vlen);
                    c->auth[vlen] = '\0';
                    c->have_auth = true;
                } else {
                    c->have_auth = false;
                }
            } else if (nlen == 4 && strncasecmp(lp, "Host", 4) == 0) {
                if (vlen < sizeof c->host) {
                    memcpy(c->host, val, vlen);
                    c->host[vlen] = '\0';
                    c->have_host = true;
                } else {
                    c->have_host = false;
                }
            } else if (nlen == 6 && strncasecmp(lp, "Cookie", 6) == 0) {
                if (vlen < sizeof c->cookie) {
                    memcpy(c->cookie, val, vlen);
                    c->cookie[vlen] = '\0';
                    c->have_cookie = true;
                } else {
                    c->have_cookie = false;
                }
            } else if (nlen == 15 &&
                       strncasecmp(lp, "X-Forwarded-For", 15) == 0) {
                if (vlen < sizeof c->xff) {
                    memcpy(c->xff, val, vlen);
                    c->xff[vlen] = '\0';
                    c->have_xff = true;
                } else {
                    c->have_xff = false;
                }
            } else if (nlen == 17 &&
                       strncasecmp(lp, "X-Forwarded-Proto", 17) == 0) {
                c->have_xfp_https = (vlen == 5 && strncasecmp(val, "https", 5) == 0);
            } else if (nlen == 10 &&
                       strncasecmp(lp, "Connection", 10) == 0) {
                if (vlen >= 5 && strncasecmp(val, "close", 5) == 0)
                    c->conn_close = true;
                else if (vlen >= 10 &&
                         strncasecmp(val, "keep-alive", 10) == 0)
                    c->keep_alive = true;
            } else if (nlen == 17 &&
                       strncasecmp(lp, "Transfer-Encoding", 17) == 0) {
                c->te_rejected = true;
            }
        }
        lp = nle + 1;
    }
    if (!c->have_cl) c->cl = 0;
    return 0;
}

/*
 * Shared post-read hook: header discovery + validation + body routing.
 * Returns 1 = full request accumulated (dispatch), 0 = keep reading,
 * -1 = error response already sent (caller returns).
 */
static int after_read_bytes(conn_t *c)
{
    if (!c->headers_done) {
        size_t pos = find_crlf2(c->in, c->in_len);
        if (pos == NOT_FOUND) return 0;
        if (pos > HDR_MAX) {
            c->conn_close = true;
            respond(c, 431, CT_JSON, ERR431, strlen(ERR431), NULL);
            return -1;
        }
        if (parse_headers(c, pos + 4) != 0) {
            c->conn_close = true;
            respond(c, 400, CT_JSON, ERR400, strlen(ERR400), NULL);
            return -1;
        }
        c->hdr_end = pos + 4;
        c->headers_done = true;
        if (c->cl > BODY_MAX) {
            c->conn_close = true;
            respond(c, 413, CT_JSON, ERR413, strlen(ERR413), NULL);
            return -1;
        }
        if (c->cl > IN_CAP - c->hdr_end) {
            c->body_ext = malloc(c->cl ? c->cl : 1);
            if (!c->body_ext) {
                respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
                return -1;
            }
            size_t have = c->in_len - c->hdr_end;
            memcpy(c->body_ext, c->in + c->hdr_end, have);
            c->body_ext_len = have;
        }
    }
    if (c->headers_done) {
        size_t have = c->body_ext ? c->body_ext_len : c->in_len - c->hdr_end;
        if (have >= c->cl) return 1;
    }
    return 0;
}

/* Computes the next read destination for the request state machine.
 * Returns false when the request is already complete (cap==0 semantics). */
static bool next_read_target(conn_t *c, char **dst, size_t *cap)
{
    if (!c->headers_done) {
        if (c->in_len >= IN_CAP) return false;
        *dst = c->in + c->in_len;
        *cap = IN_CAP - c->in_len;
        return true;
    }
    if (c->body_ext) {
        if (c->body_ext_len >= c->cl) return false;
        *dst = c->body_ext + c->body_ext_len;
        *cap = c->cl - c->body_ext_len;
        return true;
    }
    if (c->in_len >= IN_CAP) return false;
    *dst = c->in + c->in_len;
    *cap = IN_CAP - c->in_len;
    return true;
}

static void on_readable(conn_t *c);

static void plain_read(conn_t *c)
{
    for (;;) {
        if (c->state != C_READ) return;

        char *dst = NULL;
        size_t cap = 0;
        if (!next_read_target(c, &dst, &cap)) {
            /* headers never complete, or body complete (ext mode) */
            if (c->headers_done &&
                (c->body_ext ? c->body_ext_len : c->in_len - c->hdr_end)
                    >= c->cl) {
                handle_request(c);
                return;
            }
            c->conn_close = true;
            respond(c, 431, CT_JSON, ERR431, strlen(ERR431), NULL);
            return;
        }

        ssize_t r = read(c->fd, dst, cap);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            close_conn(c);
            return;
        }
        if (r == 0) { /* EOF */
            close_conn(c);
            return;
        }
        if (c->body_ext) c->body_ext_len += (size_t)r;
        else c->in_len += (size_t)r;
        c->last_ms = H.now_ms;

        int rc = after_read_bytes(c);
        if (rc < 0) return;
        if (rc == 1) {
            handle_request(c);
            return;
        }
    }
}

static void tls_read(conn_t *c)
{
    char cipher[16384];

    /* 1. socket ciphertext -> read BIO */
    for (;;) {
        ssize_t r = read(c->fd, cipher, sizeof cipher);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close_conn(c);
            return;
        }
        if (r == 0) { /* EOF */
            close_conn(c);
            return;
        }
        if (BIO_write(c->rbio, cipher, (int)r) != (int)r) {
            close_conn(c);
            return;
        }
        c->last_ms = H.now_ms;
    }

    /* 2. drive the handshake */
    if (!c->hs_done) {
        int hr = SSL_accept(c->ssl);
        if (hr != 1) {
            int err = SSL_get_error(c->ssl, hr);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                close_conn(c);
                return;
            }
            drain_wbio_append(c);
            flush_out(c); /* push handshake bytes; state == C_READ path */
            return;
        }
        c->hs_done = true;
    }

    /* 3. plaintext -> request buffers */
    for (;;) {
        if (c->state != C_READ) return;

        char *dst = NULL;
        size_t cap = 0;
        if (!next_read_target(c, &dst, &cap)) {
            if (c->headers_done &&
                (c->body_ext ? c->body_ext_len : c->in_len - c->hdr_end)
                    >= c->cl) {
                handle_request(c);
                return;
            }
            c->conn_close = true;
            respond(c, 431, CT_JSON, ERR431, strlen(ERR431), NULL);
            return;
        }

        int n = SSL_read(c->ssl, dst, (int)cap);
        if (n > 0) {
            if (c->body_ext) c->body_ext_len += (size_t)n;
            else c->in_len += (size_t)n;
            c->last_ms = H.now_ms;

            int rc = after_read_bytes(c);
            if (rc < 0) return;
            if (rc == 1) {
                handle_request(c);
                return;
            }
            continue;
        }
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_READ) break;
        if (err == SSL_ERROR_WANT_WRITE) break; /* drained below */
        close_conn(c);
        return;
    }

    drain_wbio_append(c);
    flush_out(c);
}

/* SSE conns: drain the client side purely to detect EOF / close_notify. */
static void sse_drain(conn_t *c)
{
    char scratch[4096];
    if (!c->is_tls) {
        ssize_t r = read(c->fd, scratch, sizeof scratch);
        if (r == 0) {
            close_conn(c);
            return;
        }
        if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
            errno != EINTR)
            close_conn(c);
        return;
    }
    int n = SSL_read(c->ssl, scratch, (int)sizeof scratch);
    if (n <= 0) {
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_READ) return;
        close_conn(c);
    }
}

static bool tls_setup(conn_t *c)
{
    c->ssl = SSL_new(H.ssl_ctx);
    if (!c->ssl) return false;
    c->rbio = BIO_new(BIO_s_mem());
    c->wbio = BIO_new(BIO_s_mem());
    if (!c->rbio || !c->wbio) {
        BIO_free(c->rbio);
        BIO_free(c->wbio);
        c->rbio = c->wbio = NULL;
        SSL_free(c->ssl);
        c->ssl = NULL;
        return false;
    }
    SSL_set_bio(c->ssl, c->rbio, c->wbio); /* SSL owns both BIOs now */
    SSL_set_accept_state(c->ssl);
    c->is_tls = true;
    return true;
}

static void on_readable(conn_t *c)
{
    /* SSE connections only ever expect EOF from the client */
    if (c->state == C_SSE) {
        sse_drain(c);
        return;
    }
    if (c->state != C_READ) return;

    /* First-byte peek (plan §1.2): TLS ClientHello starts with 0x16;
     * anything else on the TLS port is plain HTTP -> parse & 301, or drop. */
    if (H.ssl_ctx && !c->peeked) {
        char b;
        ssize_t pr = recv(c->fd, &b, 1, MSG_PEEK);
        if (pr < 0) {
            if (errno == EINTR) return;
            close_conn(c);
            return;
        }
        if (pr == 0) {
            close_conn(c);
            return;
        }
        c->peeked = true;
        if ((unsigned char)b != 0x16u) {
            c->redirect_only = true;
        } else if (!tls_setup(c)) {
            close_conn(c);
            return;
        }
    }

    if (c->redirect_only || !H.ssl_ctx) {
        plain_read(c);
        return;
    }
    tls_read(c);
}

/* ------------------------------------------------------------- auth layer */

static bool auth_web(const conn_t *c)
{
    if (H.cfg.no_auth) return true; /* peer already IP-filtered */

    /* Bearer token */
    if (c->have_auth && strncmp(c->auth, "Bearer ", 7) == 0) {
        const char *tok = c->auth + 7;
        size_t tl = strlen(tok);
        size_t wl = strlen(H.cfg.web_token);
        if (tl != 0 && tl == wl &&
            CRYPTO_memcmp(tok, H.cfg.web_token, tl) == 0)
            return true;
    }

    /* Session cookie (Sprint 2 login) */
    if (c->have_cookie) {
        const char *p = c->cookie;
        while ((p = strstr(p, "hooxpu_session=")) != NULL) {
            p += strlen("hooxpu_session=");
            if (strlen(p) >= 64) {
                char hex[65];
                memcpy(hex, p, 64);
                hex[64] = '\0';
                if (session_valid_hex(hex)) return true;
            }
            p = strchr(p, ';');
            if (!p) break;
            p++;
        }
    }
    return false;
}

static bool conn_is_https(const conn_t *c)
{
    return H.cfg.tls || (H.cfg.trust_proxy && c->have_xfp_https);
}

static bool auth_admin_ex(const conn_t *c, bool touch)
{
    if (H.cfg.read_only_proxy && c->have_xff) return false;
    if (!H.admin_ready || !auth_web(c)) return false;
    if (c->have_cookie) {
        const char *p = c->cookie;
        while ((p = strstr(p, "hooxpu_admin=")) != NULL) {
            p += strlen("hooxpu_admin=");
            if (strlen(p) >= 64) {
                char hex[65];
                memcpy(hex, p, 64);
                hex[64] = '\0';
                if (admin_session_valid_hex(hex, touch)) return true;
            }
            p = strchr(p, ';');
            if (!p) break;
            p++;
        }
    }
    return false;
}

static bool auth_admin(const conn_t *c)
{
    return auth_admin_ex(c, false);
}

static bool auth_admin_touch(const conn_t *c)
{
    return auth_admin_ex(c, true);
}

/* ------------------------------------------- flight sheets (Sprint 3.5 §2.4) */

/* defined with the /api/v1/cmd parsing helpers below */
static bool jreq_str(yyjson_val *o, const char *k, char *dst, size_t cap);

/* Finds a sheet by exact name; NULL when absent. */
static flight_sheet_t *flight_find(const char *name)
{
    for (uint32_t i = 0; i < H.flight_count; ++i)
        if (strcmp(H.flights[i].name, name) == 0) return &H.flights[i];
    return NULL;
}

#define STATE_FILE_VERSION 1u
#define STATE_FILE_MAX_BYTES (8u * 1024u * 1024u)

/* ------------------------------------------------------- pinned sheets */

static pin_slot_t *pin_find(const uint8_t id[FLEET_NODE_ID_LEN])
{
    for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i)
        if (H.pins[i].used &&
            memcmp(H.pins[i].node_id, id, FLEET_NODE_ID_LEN) == 0)
            return &H.pins[i];
    return NULL;
}

static const char *pin_get(const uint8_t id[FLEET_NODE_ID_LEN])
{
    pin_slot_t *p = pin_find(id);
    return (p && p->name[0]) ? p->name : NULL;
}

static bool pin_set(const uint8_t id[FLEET_NODE_ID_LEN], const char *name)
{
    pin_slot_t *p = pin_find(id);
    if (!name || !name[0]) {
        if (p) memset(p, 0, sizeof *p);
        return true;
    }
    if (strlen(name) >= FLEET_NAME_MAX) return false;
    if (!p) {
        for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i) {
            if (!H.pins[i].used) {
                p = &H.pins[i];
                memset(p, 0, sizeof *p);
                p->used = true;
                memcpy(p->node_id, id, FLEET_NODE_ID_LEN);
                break;
            }
        }
    }
    if (!p) return false;
    fleet_id_to_hex(p->node_id, p->key_hex);
    snprintf(p->name, sizeof p->name, "%s", name);
    return true;
}

/* ------------------------------------------- benchmark registry (MS1) */

/* True when `algo` is a miner-reported algorithm name present in the active
 * coin table (override table if loaded, else the generated built-in table). */
static bool algo_known(const char *algo)
{
    if (!algo || !*algo) return false;
    if (H.coins_override.active) {
        for (uint32_t i = 0; i < H.coins_override.coin_count; ++i)
            if (strcmp(H.coins_override.coins[i].algo, algo) == 0) return true;
        return false;
    }
    for (size_t i = 0; i < FLEET_COIN_COUNT; ++i)
        if (strcmp(fleet_coin_table[i].algo, algo) == 0) return true;
    return false;
}

/* Device keys are a closed namespace: "cpu" or "gpu:<n>" with 0 <= n <
 * FLEET_MAX_GPUS. Rejecting arbitrary keys keeps the private store bounded
 * and makes (node_id, device_key, algo) a clean, predictable upsert key. */
static bool bench_device_key_valid(const char *k)
{
    if (!k || !*k) return false;
    if (strcmp(k, "cpu") == 0) return true;
    if (strncmp(k, "gpu:", 4) != 0) return false;
    const char *d = k + 4;
    if (!*d) return false;
    unsigned long v = 0;
    for (const char *p = d; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        v = v * 10 + (unsigned long)(*p - '0');
        if (v >= FLEET_MAX_GPUS) return false;
    }
    return true;
}

/* http(s) URL, bounded, printable, no whitespace. */
static bool bench_url_legacy_default(const char *u)
{
    return strcmp(u, "https://htn-dl.foztor.net/fleet/benchmarks.json") == 0 ||
           strcmp(u, "https://hooxpu.foztor.net/fleet/benchmarks.json") == 0 ||
           strcmp(u, "https://hooxpu.foztor.net/api/v1/benchmarks") == 0;
}

static bool bench_url_valid(const char *u)
{
    if (!u) return false;
    size_t n = strlen(u);
    if (n == 0 || n >= 256) return false;
    if (strncmp(u, "http://", 7) != 0 && strncmp(u, "https://", 8) != 0)
        return false;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)u[i];
        if (c <= 0x20 || c >= 0x7f) return false;
    }
    return true;
}

/* Parses and validates one benchmark entry object (shared by the report
 * endpoint and the state-file loader). On failure *why names the reason. */
static bool bench_entry_parse(yyjson_val *o, fleet_bench_entry_t *e,
                              const char **why)
{
    if (why) *why = "bad_request";
    if (!o || !yyjson_is_obj(o)) return false;
    memset(e, 0, sizeof *e);

    yyjson_val *nv = yyjson_obj_get(o, "node_id");
    if (!nv) nv = yyjson_obj_get(o, "id");
    if (!nv || !yyjson_is_str(nv) || yyjson_get_len(nv) != 32) {
        if (why) *why = "bad_node_id";
        return false;
    }
    char hex[2 * FLEET_NODE_ID_LEN + 1];
    memcpy(hex, yyjson_get_str(nv), 32);
    hex[32] = '\0';
    uint8_t id[FLEET_NODE_ID_LEN];
    if (fleet_hex_to_id(hex, id) != FLEET_OK) {
        if (why) *why = "bad_node_id";
        return false;
    }
    fleet_id_to_hex(id, e->node_id_hex);

    yyjson_val *v = yyjson_obj_get(o, "device_key");
    if (!v || !yyjson_is_str(v)) {
        if (why) *why = "bad_device_key";
        return false;
    }
    size_t l = yyjson_get_len(v);
    if (l == 0 || l >= sizeof e->device_key) {
        if (why) *why = "bad_device_key";
        return false;
    }
    memcpy(e->device_key, yyjson_get_str(v), l);
    e->device_key[l] = '\0';
    if (!bench_device_key_valid(e->device_key)) {
        if (why) *why = "bad_device_key";
        return false;
    }

    v = yyjson_obj_get(o, "device_model");
    if (v && !yyjson_is_null(v)) {
        if (!yyjson_is_str(v)) {
            if (why) *why = "bad_device_model";
            return false;
        }
        l = yyjson_get_len(v);
        if (l >= sizeof e->device_model) {
            if (why) *why = "bad_device_model";
            return false;
        }
        const char *s = yyjson_get_str(v);
        for (size_t i = 0; i < l; ++i) {
            unsigned char c = (unsigned char)s[i];
            if (c < 0x20 || c >= 0x7f) {
                if (why) *why = "bad_device_model";
                return false;
            }
        }
        memcpy(e->device_model, s, l);
        e->device_model[l] = '\0';
    }

    v = yyjson_obj_get(o, "algo");
    if (!v || !yyjson_is_str(v)) {
        if (why) *why = "unknown_algo";
        return false;
    }
    l = yyjson_get_len(v);
    if (l == 0 || l >= sizeof e->algo) {
        if (why) *why = "unknown_algo";
        return false;
    }
    memcpy(e->algo, yyjson_get_str(v), l);
    e->algo[l] = '\0';
    if (!algo_known(e->algo)) {
        if (why) *why = "unknown_algo";
        return false;
    }

    v = yyjson_obj_get(o, "rate_hs");
    if (!v || !yyjson_is_num(v)) {
        if (why) *why = "bad_rate";
        return false;
    }
    e->rate_hs = yyjson_get_num(v);
    /* NaN fails the comparison; +inf/-inf fail the upper bound. */
    if (!(e->rate_hs > 0.0 && e->rate_hs <= 1e18)) {
        if (why) *why = "bad_rate";
        return false;
    }

    e->power_w = 0.0;
    v = yyjson_obj_get(o, "power_w");
    if (v && !yyjson_is_null(v)) {
        if (!yyjson_is_num(v)) {
            if (why) *why = "bad_power";
            return false;
        }
        e->power_w = yyjson_get_num(v);
        if (!(e->power_w >= 0.0 && e->power_w <= 1e6)) {
            if (why) *why = "bad_power";
            return false;
        }
    }

    e->duration_s = 0;
    v = yyjson_obj_get(o, "duration_s");
    if (v && !yyjson_is_null(v)) {
        if (yyjson_is_uint(v)) {
            uint64_t d = yyjson_get_uint(v);
            if (d > FLEET_BENCH_DURATION_MAX_S) {
                if (why) *why = "bad_duration";
                return false;
            }
            e->duration_s = (uint32_t)d;
        } else if (yyjson_is_sint(v) && yyjson_get_sint(v) >= 0 &&
                   (uint64_t)yyjson_get_sint(v) <= FLEET_BENCH_DURATION_MAX_S) {
            e->duration_s = (uint32_t)yyjson_get_sint(v);
        } else {
            if (why) *why = "bad_duration";
            return false;
        }
    }

    e->source[0] = '\0'; /* caller assigns the default ("local"/"manual") */
    v = yyjson_obj_get(o, "source");
    if (v && !yyjson_is_null(v)) {
        if (!yyjson_is_str(v)) {
            if (why) *why = "bad_source";
            return false;
        }
        l = yyjson_get_len(v);
        if (l == 0 || l >= sizeof e->source) {
            if (why) *why = "bad_source";
            return false;
        }
        memcpy(e->source, yyjson_get_str(v), l);
        e->source[l] = '\0';
        if (strcmp(e->source, "local") != 0 &&
            strcmp(e->source, "manual") != 0 &&
            strcmp(e->source, "public") != 0) {
            if (why) *why = "bad_source";
            return false;
        }
    }

    e->updated_at = 0; /* caller assigns (state load may preserve its own) */
    return true;
}

static fleet_bench_entry_t *bench_find(const char *node_hex,
                                       const char *device_key,
                                       const char *algo)
{
    for (uint32_t i = 0; i < H.bench_count; ++i) {
        fleet_bench_entry_t *e = &H.bench[i];
        if (strcmp(e->node_id_hex, node_hex) == 0 &&
            strcmp(e->device_key, device_key) == 0 &&
            strcmp(e->algo, algo) == 0)
            return e;
    }
    return NULL;
}

/* Upsert by (node_id, device_key, algo). Returns 0 on success, -1 on full. */
static int bench_upsert(const fleet_bench_entry_t *e)
{
    fleet_bench_entry_t *slot = bench_find(e->node_id_hex, e->device_key,
                                           e->algo);
    if (!slot) {
        if (H.bench_count >= FLEET_HUB_BENCH_MAX) return -1;
        slot = &H.bench[H.bench_count++];
    }
    *slot = *e;
    return 0;
}

static void bench_add_json(yyjson_mut_doc *doc, yyjson_mut_val *arr,
                           const fleet_bench_entry_t *e)
{
    yyjson_mut_val *o = yyjson_mut_arr_add_obj(doc, arr);
    if (!o) return;
    yyjson_mut_obj_add_strn(doc, o, "node_id", e->node_id_hex,
                            strlen(e->node_id_hex));
    yyjson_mut_obj_add_strn(doc, o, "device_key", e->device_key,
                            strlen(e->device_key));
    yyjson_mut_obj_add_strn(doc, o, "device_model", e->device_model,
                            strlen(e->device_model));
    yyjson_mut_obj_add_strn(doc, o, "algo", e->algo, strlen(e->algo));
    yyjson_mut_obj_add_real(doc, o, "rate_hs", e->rate_hs);
    yyjson_mut_obj_add_real(doc, o, "power_w", e->power_w);
    yyjson_mut_obj_add_uint(doc, o, "duration_s", e->duration_s);
    yyjson_mut_obj_add_uint(doc, o, "updated_at", e->updated_at);
    yyjson_mut_obj_add_strn(doc, o, "source", e->source, strlen(e->source));
}

/* --------------------------------------- public benchmark sync (MS5) */

static void public_bench_clear(void)
{
    H.public_bench_count = 0;
}

static uint64_t public_bench_interval_ms(void)
{
    const char *e = getenv("FLEET_PUBLIC_BENCH_INTERVAL_MS");
    if (e && *e) {
        unsigned long long v = strtoull(e, NULL, 10);
        if (v >= 1000ull && v <= 86400000ull) return v;
    }
    return FLEET_PUBLIC_BENCH_INTERVAL_MS;
}

static uint64_t public_bench_first_ms(void)
{
    const char *e = getenv("FLEET_PUBLIC_BENCH_FIRST_MS");
    if (e && *e) {
        unsigned long long v = strtoull(e, NULL, 10);
        if (v >= 100ull && v <= 60000ull) return v;
    }
    return FLEET_PUBLIC_BENCH_FIRST_MS;
}

static const char *public_bench_status_str(void)
{
    if (!H.bench_prefs.use_public_fallback) return "disabled";
    if (!H.public_attempted)
        return H.public_ever_ok ? "stale" : "idle";
    if (!H.public_attempt_ok)
        return H.public_ever_ok ? "stale" : "error";
    if (H.public_last_ok_ms &&
        H.now_ms > H.public_last_ok_ms + public_bench_interval_ms() * 3ull)
        return "stale";
    return "ok";
}

static node_slot_t *node_find_hex(const char *hex)
{
    if (!hex || strlen(hex) != 2 * FLEET_NODE_ID_LEN) return NULL;
    uint8_t id[FLEET_NODE_ID_LEN];
    if (fleet_hex_to_id(hex, id) != FLEET_OK) return NULL;
    return node_find(id);
}

/* Parses a community DB payload: either a bare array of records or
 * {"v":1,"benchmarks":[...]}. Per record only device_model/algo/rate_hs/
 * power_w are used; malformed rows are skipped. */
static bool public_bench_parse(const char *buf, size_t len,
                               fleet_yield_public_bench_t *out, size_t max,
                               size_t *out_count, char *err, size_t errcap)
{
    *out_count = 0;
    yyjson_doc *doc = yyjson_read(buf, len, 0);
    if (!doc) {
        if (err && errcap) snprintf(err, errcap, "invalid JSON");
        return false;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *arr = NULL;
    if (root && yyjson_is_arr(root)) {
        arr = root;
    } else if (root && yyjson_is_obj(root)) {
        arr = yyjson_obj_get(root, "benchmarks");
    }
    if (!arr || !yyjson_is_arr(arr)) {
        yyjson_doc_free(doc);
        if (err && errcap) snprintf(err, errcap, "missing benchmarks array");
        return false;
    }
    size_t cnt = yyjson_arr_size(arr);
    if (cnt > max) {
        yyjson_doc_free(doc);
        if (err && errcap) snprintf(err, errcap, "too many public benchmarks");
        return false;
    }
    size_t n = 0;
    for (size_t i = 0; i < cnt; ++i) {
        yyjson_val *o = yyjson_arr_get(arr, i);
        if (!o || !yyjson_is_obj(o)) continue;
        yyjson_val *mv = yyjson_obj_get(o, "device_model");
        yyjson_val *av = yyjson_obj_get(o, "algo");
        yyjson_val *rv = yyjson_obj_get(o, "rate_hs");
        if (!mv || !yyjson_is_str(mv) || !av || !yyjson_is_str(av) ||
            !rv || !yyjson_is_num(rv))
            continue;
        size_t ml = yyjson_get_len(mv), al = yyjson_get_len(av);
        if (ml == 0 || ml >= sizeof out[n].device_model ||
            al == 0 || al >= sizeof out[n].algo)
            continue;
        char algo[FLEET_BENCH_ALGO_MAX];
        memcpy(algo, yyjson_get_str(av), al);
        algo[al] = '\0';
        if (!algo_known(algo)) continue;
        double rate = yyjson_get_num(rv);
        if (!(rate > 0.0 && rate <= 1e18)) continue;
        double power = 0.0;
        yyjson_val *pv = yyjson_obj_get(o, "power_w");
        if (pv && !yyjson_is_null(pv)) {
            if (!yyjson_is_num(pv)) continue;
            power = yyjson_get_num(pv);
            if (!(power >= 0.0 && power <= 1e6)) continue;
        }
        fleet_yield_public_bench_t *d = &out[n];
        memset(d, 0, sizeof *d);
        memcpy(d->device_model, yyjson_get_str(mv), ml);
        d->device_model[ml] = '\0';
        snprintf(d->algo, sizeof d->algo, "%s", algo);
        d->rate_hs = rate;
        d->power_w = power;
        n++;
    }
    yyjson_doc_free(doc);
    if (n == 0) {
        if (err && errcap) snprintf(err, errcap, "no valid public benchmarks");
        return false;
    }
    *out_count = n;
    return true;
}

static int public_bench_fetch_now(char *err, size_t errcap)
{
    if (!H.bench_prefs.use_public_fallback) {
        public_bench_clear();
        if (err && errcap) snprintf(err, errcap, "public_fallback_disabled");
        return -1;
    }
    const char *url = H.bench_prefs.public_db_url[0]
                          ? H.bench_prefs.public_db_url
                          : FLEET_DEFAULT_PUBLIC_BENCH_URL;
    H.public_attempted = true;
    H.public_last_attempt_ms = H.now_ms;
    unsigned char *buf = NULL;
    size_t len = 0;
    int status = 0;
    char lerr[160] = "";
    int rc = content_http_get(url, H.cfg.update_ca_file, &buf, &len,
                              FLEET_HUB_PUBLIC_BENCH_MAX_BYTES, &status,
                              lerr, sizeof lerr);
    if (rc != 0 || status != 200) {
        if (err && errcap) {
            if (rc != 0)
                snprintf(err, errcap, "%s",
                         lerr[0] ? lerr : "fetch failed");
            else
                snprintf(err, errcap, "HTTP %d", status);
        }
        H.public_attempt_ok = false;
        snprintf(H.public_error, sizeof H.public_error, "%s",
                 err && err[0] ? err : "public fetch failed");
        free(buf);
        return -1;
    }
    fleet_yield_public_bench_t *tmp =
        calloc(FLEET_HUB_PUBLIC_BENCH_MAX, sizeof *tmp);
    if (!tmp) {
        free(buf);
        H.public_attempt_ok = false;
        snprintf(H.public_error, sizeof H.public_error, "out of memory");
        if (err && errcap) snprintf(err, errcap, "out of memory");
        return -1;
    }
    size_t n = 0;
    char perr[160] = "";
    bool ok = public_bench_parse((const char *)buf, len, tmp,
                                 FLEET_HUB_PUBLIC_BENCH_MAX, &n,
                                 perr, sizeof perr);
    free(buf);
    if (!ok) {
        free(tmp);
        H.public_attempt_ok = false;
        snprintf(H.public_error, sizeof H.public_error, "%s",
                 perr[0] ? perr : "invalid public benchmark feed");
        if (err && errcap)
            snprintf(err, errcap, "%s",
                     perr[0] ? perr : "invalid public benchmark feed");
        return -1;
    }
    memcpy(H.public_bench, tmp, n * sizeof *tmp);
    free(tmp);
    H.public_bench_count = (uint32_t)n;
    H.public_attempt_ok = true;
    H.public_ever_ok = true;
    H.public_last_ok_ms = H.now_ms;
    H.public_error[0] = '\0';
    return 0;
}

/* Uploads only anonymized records: device_model, algo, rate_hs, power_w,
 * miner_version, os. Never node_id, device_key, hostname, bus_id, pool_url
 * or IP addresses. */
static int public_bench_upload_now(char *err, size_t errcap,
                                   size_t *uploaded_out)
{
    if (uploaded_out) *uploaded_out = 0;
    if (!H.bench_prefs.share_public) {
        if (err && errcap) snprintf(err, errcap, "share_public_disabled");
        return -1;
    }
    H.public_last_upload_ms = H.now_ms;
    if (H.bench_count == 0) {
        H.public_last_uploaded = 0;
        H.public_last_upload_error[0] = '\0';
        return 0;
    }
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        if (err && errcap) snprintf(err, errcap, "out of memory");
        return -1;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool oom = !yyjson_mut_obj_add_uint(doc, root, "v", 1);
    yyjson_mut_val *arr = oom ? NULL
                              : yyjson_mut_obj_add_arr(doc, root,
                                                       "benchmarks");
    if (!arr) oom = true;
    size_t records = 0;
    for (uint32_t i = 0; !oom && i < H.bench_count; ++i) {
        const fleet_bench_entry_t *e = &H.bench[i];
        if (!(e->rate_hs > 0.0 && e->rate_hs <= 1e18)) continue;
        yyjson_mut_val *o = yyjson_mut_arr_add_obj(doc, arr);
        if (!o) { oom = true; break; }
        const char *ver = FL_HUB_VERSION;
        const char *os = "Linux";
        node_slot_t *ns = node_find_hex(e->node_id_hex);
        if (ns && ns->tele.version[0]) ver = ns->tele.version;
        if (ns && ns->tele.os[0]) os = ns->tele.os;
        if (!yyjson_mut_obj_add_strn(doc, o, "device_model",
                                     e->device_model,
                                     strlen(e->device_model)) ||
            !yyjson_mut_obj_add_strn(doc, o, "algo", e->algo,
                                     strlen(e->algo)) ||
            !yyjson_mut_obj_add_real(doc, o, "rate_hs", e->rate_hs) ||
            !yyjson_mut_obj_add_real(doc, o, "power_w", e->power_w) ||
            !yyjson_mut_obj_add_strn(doc, o, "miner_version", ver,
                                     strlen(ver)) ||
            !yyjson_mut_obj_add_strn(doc, o, "os", os, strlen(os))) {
            oom = true;
            break;
        }
        records++;
    }
    size_t len = 0;
    char *body = oom ? NULL : yyjson_mut_write(doc, 0, &len);
    yyjson_mut_doc_free(doc);
    if (!body) {
        if (err && errcap) snprintf(err, errcap, "out of memory");
        return -1;
    }
    const char *url = H.bench_prefs.public_db_url[0]
                          ? H.bench_prefs.public_db_url
                          : FLEET_DEFAULT_PUBLIC_BENCH_URL;
    unsigned char *resp = NULL;
    size_t resp_len = 0;
    int status = 0;
    char lerr[160] = "";
    int rc = content_http_post_json(url, H.cfg.update_ca_file, body, len,
                                    &resp, &resp_len, 64u * 1024u,
                                    &status, lerr, sizeof lerr);
    free(resp);
    free(body);
    if (rc != 0 || status < 200 || status >= 300) {
        if (err && errcap) {
            if (rc != 0)
                snprintf(err, errcap, "%s",
                         lerr[0] ? lerr : "upload failed");
            else
                snprintf(err, errcap, "HTTP %d", status);
        }
        snprintf(H.public_last_upload_error,
                 sizeof H.public_last_upload_error, "%s",
                 err && err[0] ? err : "public upload failed");
        return -1;
    }
    H.public_last_uploaded = (uint32_t)records;
    H.public_last_upload_error[0] = '\0';
    if (uploaded_out) *uploaded_out = records;
    return 0;
}

/* Manual/periodic sync helper: upload if share_public, fetch if
 * use_public_fallback. Returns 0 only when every requested action worked. */
static int public_bench_sync(char *err, size_t errcap, size_t *uploaded,
                             size_t *fetched)
{
    if (uploaded) *uploaded = 0;
    if (fetched) *fetched = 0;
    if (!H.bench_prefs.share_public && !H.bench_prefs.use_public_fallback) {
        if (err && errcap) snprintf(err, errcap, "sync_disabled");
        return -1;
    }
    int rc = 0;
    char first_err[160] = "";
    if (H.bench_prefs.share_public) {
        size_t up = 0;
        char uerr[160] = "";
        if (public_bench_upload_now(uerr, sizeof uerr, &up) != 0) {
            rc = -1;
            if (!first_err[0])
                snprintf(first_err, sizeof first_err, "%s",
                         uerr[0] ? uerr : "upload failed");
        }
        if (uploaded) *uploaded = up;
    }
    if (H.bench_prefs.use_public_fallback) {
        char ferr[160] = "";
        if (public_bench_fetch_now(ferr, sizeof ferr) != 0) {
            rc = -1;
            if (!first_err[0])
                snprintf(first_err, sizeof first_err, "%s",
                         ferr[0] ? ferr : "fetch failed");
        } else if (fetched) {
            *fetched = H.public_bench_count;
        }
    }
    if (rc != 0 && err && errcap)
        snprintf(err, errcap, "%s", first_err);
    return rc;
}

/* ------------------------------------------- market/nethash feed (MS3) */

static bool market_active_at(size_t i, const char **id, const char **display,
                             const char **algo, bool *gpu, bool *cpu)
{
    if (H.coins_override.active) {
        if (i >= H.coins_override.coin_count) return false;
        const hub_coin_t *c = &H.coins_override.coins[i];
        if (id) *id = c->id;
        if (display) *display = c->display[0] ? c->display : c->id;
        if (algo) *algo = c->algo;
        if (gpu) *gpu = c->gpu;
        if (cpu) *cpu = c->cpu;
        return true;
    }
    if (i >= FLEET_COIN_COUNT) return false;
    const fleet_coin_t *c = &fleet_coin_table[i];
    if (id) *id = c->id;
    if (display) *display = c->display;
    if (algo) *algo = c->algo;
    if (gpu) *gpu = c->gpu;
    if (cpu) *cpu = c->cpu;
    return true;
}

static bool market_active_exists(const char *id)
{
    if (!id) return false;
    for (size_t i = 0;; ++i) {
        const char *cid = NULL;
        if (!market_active_at(i, &cid, NULL, NULL, NULL, NULL)) break;
        if (strcmp(cid, id) == 0) return true;
    }
    return false;
}

static coin_market_t *market_find(const char *id)
{
    if (!id) return NULL;
    for (uint32_t i = 0; i < H.market_count; ++i)
        if (strcmp(H.market[i].coin_id, id) == 0) return &H.market[i];
    return NULL;
}

static coin_market_t *market_find_or_add(const char *id)
{
    coin_market_t *e = market_find(id);
    if (e) return e;
    if (H.market_count >= FLEET_MARKET_MAX_COINS) return NULL;
    e = &H.market[H.market_count++];
    memset(e, 0, sizeof *e);
    snprintf(e->coin_id, sizeof e->coin_id, "%s", id);
    return e;
}

/* Creates missing entries for the active coin table using the static
 * fallback metadata in fleet_coins.h (block time/reward) so the market API
 * and calculator work before the first live fetch. */
static void market_sync_active(void)
{
    for (size_t i = 0;; ++i) {
        const char *id = NULL;
        if (!market_active_at(i, &id, NULL, NULL, NULL, NULL)) break;
        if (market_find(id)) continue;
        coin_market_t *e = market_find_or_add(id);
        if (!e) continue;
        const fleet_coin_t *fc = fleet_coin_find(id);
        e->block_time_s = fc ? fc->block_time_s : 0.0;
        e->block_reward = fc ? fc->block_reward : 0.0;
        if (e->block_time_s > 0.0)
            e->emission_24h = (86400.0 / e->block_time_s) * e->block_reward;
        e->listed = false;
        e->stale = true;
    }
}

static fleet_spec_override_t *spec_find(const char *id, bool create)
{
    if (!id) return NULL;
    for (uint32_t i = 0; i < H.spec_count; ++i)
        if (strcmp(H.spec_overrides[i].coin_id, id) == 0)
            return &H.spec_overrides[i];
    if (!create || H.spec_count >= FLEET_MARKET_MAX_COINS) return NULL;
    fleet_spec_override_t *s = &H.spec_overrides[H.spec_count++];
    memset(s, 0, sizeof *s);
    snprintf(s->coin_id, sizeof s->coin_id, "%s", id);
    return s;
}

static bool spec_default_enabled(const char *id)
{
    const fleet_coin_t *fc = fleet_coin_find(id);
    return fc ? fc->default_spec_mode : false;
}

static uint64_t market_interval_ms(void)
{
    const char *e = getenv("FLEET_MARKET_INTERVAL_MS");
    if (e && *e) {
        unsigned long long v = strtoull(e, NULL, 10);
        if (v >= 1000ull && v <= 86400000ull) return v;
    }
    return FLEET_MARKET_INTERVAL_MS;
}

static uint64_t market_stale_ms(void)
{
    const char *e = getenv("FLEET_MARKET_STALE_MS");
    if (e && *e) {
        unsigned long long v = strtoull(e, NULL, 10);
        if (v >= 1000ull && v <= 86400000ull) return v;
    }
    uint64_t v = market_interval_ms() * 3ull;
    return v < 60000ull ? 60000ull : v;
}

/* Accepts JSON numbers only (NaN/±inf/negative rejected via range checks). */
static bool market_num(yyjson_val *v, double lo, double hi, double *out)
{
    if (!v || !yyjson_is_num(v)) return false;
    double d = yyjson_get_num(v);
    if (!(d >= lo && d <= hi)) return false;
    *out = d;
    return true;
}

/* Parses one coin entry from market.json or a saved state market object. */
static bool market_parse_coin(const char *id, yyjson_val *o,
                              uint64_t def_fetched_at, bool stale,
                              coin_market_t *out, char *err, size_t errcap)
{
    if (!o || !yyjson_is_obj(o)) {
        if (err && errcap) snprintf(err, errcap, "coin %s not an object", id);
        return false;
    }
    memset(out, 0, sizeof *out);
    snprintf(out->coin_id, sizeof out->coin_id, "%s", id);
    yyjson_val *v;
    if (!(v = yyjson_obj_get(o, "nethash_hs")) ||
        !market_num(v, 0.0, 1e30, &out->nethash_hs)) {
        if (err && errcap) snprintf(err, errcap, "coin %s bad nethash_hs", id);
        return false;
    }
    out->difficulty = 0.0;
    if ((v = yyjson_obj_get(o, "difficulty")) && !yyjson_is_null(v) &&
        !market_num(v, 0.0, 1e30, &out->difficulty)) {
        if (err && errcap) snprintf(err, errcap, "coin %s bad difficulty", id);
        return false;
    }
    if (!(v = yyjson_obj_get(o, "block_time_s")) ||
        !market_num(v, 1e-6, 3.2e9, &out->block_time_s) ||
        out->block_time_s <= 0.0) {
        if (err && errcap) snprintf(err, errcap, "coin %s bad block_time_s", id);
        return false;
    }
    if (!(v = yyjson_obj_get(o, "block_reward")) ||
        !market_num(v, 0.0, 1e15, &out->block_reward)) {
        if (err && errcap) snprintf(err, errcap, "coin %s bad block_reward", id);
        return false;
    }
    out->emission_24h = (86400.0 / out->block_time_s) * out->block_reward;
    if ((v = yyjson_obj_get(o, "emission_24h")) && !yyjson_is_null(v)) {
        double em = 0.0;
        if (!market_num(v, 0.0, 1e24, &em)) {
            if (err && errcap) snprintf(err, errcap, "coin %s bad emission_24h", id);
            return false;
        }
        if (em > 0.0) out->emission_24h = em;
    }
    bool have_price = false;
    out->price_usd = 0.0;
    if ((v = yyjson_obj_get(o, "price_usd")) && !yyjson_is_null(v)) {
        if (!market_num(v, 0.0, 1e12, &out->price_usd)) {
            if (err && errcap) snprintf(err, errcap, "coin %s bad price_usd", id);
            return false;
        }
        have_price = true;
    }
    if ((v = yyjson_obj_get(o, "listed")) && !yyjson_is_null(v)) {
        if (!yyjson_is_bool(v)) {
            if (err && errcap) snprintf(err, errcap, "coin %s bad listed", id);
            return false;
        }
        out->listed = yyjson_get_bool(v);
    } else {
        out->listed = have_price && out->price_usd > 0.0;
    }
    out->fetched_at = def_fetched_at;
    if ((v = yyjson_obj_get(o, "fetched_at")) && yyjson_is_uint(v))
        out->fetched_at = yyjson_get_uint(v);
    out->stale = stale;
    return true;
}

/* Applies a market.json feed document atomically. Returns false (leaving the
 * previous values untouched) when the document has no valid known coins. */
static bool market_apply_feed(const char *json, size_t len,
                              char *err, size_t errcap)
{
    yyjson_doc *doc = yyjson_read(json, len, 0);
    if (!doc) {
        if (err && errcap) snprintf(err, errcap, "invalid JSON");
        return false;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *coins = yyjson_is_obj(root) ? yyjson_obj_get(root, "coins") : NULL;
    if (!yyjson_is_obj(root) || !coins || !yyjson_is_obj(coins)) {
        yyjson_doc_free(doc);
        if (err && errcap) snprintf(err, errcap, "missing coins object");
        return false;
    }
    yyjson_val *vv = yyjson_obj_get(root, "v");
    if (vv && (!yyjson_is_uint(vv) || yyjson_get_uint(vv) != 1)) {
        yyjson_doc_free(doc);
        if (err && errcap) snprintf(err, errcap, "unsupported feed version");
        return false;
    }
    uint64_t now_s = (uint64_t)time(NULL);
    uint64_t updated_at = now_s;
    yyjson_val *uv = yyjson_obj_get(root, "updated_at");
    if (uv && yyjson_is_uint(uv)) updated_at = yyjson_get_uint(uv);

    market_sync_active();
    coin_market_t parsed[FLEET_MARKET_MAX_COINS];
    size_t nparsed = 0;
    size_t idx, max;
    yyjson_val *k, *v;
    yyjson_obj_foreach(coins, idx, max, k, v) {
        if (!yyjson_is_str(k)) continue;
        char id[FLEET_NAME_MAX];
        size_t kl = yyjson_get_len(k);
        if (kl == 0 || kl >= sizeof id) continue;
        memcpy(id, yyjson_get_str(k), kl);
        id[kl] = '\0';
        if (!market_active_exists(id)) continue;
        if (nparsed >= FLEET_MARKET_MAX_COINS) continue;
        char cerr[128] = "";
        if (!market_parse_coin(id, v, now_s, false, &parsed[nparsed],
                               cerr, sizeof cerr)) {
            fprintf(stderr, "[FLEET] market feed ignoring %s\n", cerr);
            continue;
        }
        nparsed++;
    }
    if (nparsed == 0) {
        yyjson_doc_free(doc);
        if (err && errcap) snprintf(err, errcap, "no valid coin entries");
        return false;
    }
    /* Mark every active coin stale, then apply the fresh rows. */
    for (uint32_t i = 0; i < H.market_count; ++i)
        if (market_active_exists(H.market[i].coin_id))
            H.market[i].stale = true;
    for (size_t i = 0; i < nparsed; ++i) {
        coin_market_t *e = market_find_or_add(parsed[i].coin_id);
        if (e) *e = parsed[i];
    }
    H.market_updated_at = updated_at;
    H.market_last_fetched = now_s;
    yyjson_doc_free(doc);
    return true;
}

static void market_mark_failure(const char *errmsg)
{
    H.market_attempted = true;
    H.market_attempt_ok = false;
    H.market_last_attempt_ms = H.now_ms;
    snprintf(H.market_error, sizeof H.market_error, "%s",
             errmsg && errmsg[0] ? errmsg : "market fetch failed");
    for (uint32_t i = 0; i < H.market_count; ++i)
        if (market_active_exists(H.market[i].coin_id))
            H.market[i].stale = true;
}

static int market_fetch_now(char *err, size_t errcap)
{
    if (H.cfg.no_market_check) {
        if (err && errcap) snprintf(err, errcap, "market_check_disabled");
        return -1;
    }
    const char *url = H.cfg.market_url[0] ? H.cfg.market_url
                                          : FLEET_DEFAULT_MARKET_URL;
    unsigned char *buf = NULL;
    size_t len = 0;
    int status = 0;
    char lerr[160] = "";
    int rc = content_http_get(url, H.cfg.update_ca_file, &buf, &len,
                              FLEET_MARKET_MAX_BYTES, &status,
                              lerr, sizeof lerr);
    if (rc != 0) {
        if (err && errcap)
            snprintf(err, errcap, "%s", lerr[0] ? lerr : "fetch failed");
        market_mark_failure(err ? err : lerr);
        return -1;
    }
    if (status != 200) {
        if (err && errcap) snprintf(err, errcap, "HTTP %d", status);
        free(buf);
        market_mark_failure(err ? err : "HTTP error");
        return -1;
    }
    char ferr[160] = "";
    bool ok = market_apply_feed((const char *)buf, len, ferr, sizeof ferr);
    free(buf);
    if (!ok) {
        if (err && errcap)
            snprintf(err, errcap, "%s", ferr[0] ? ferr : "invalid market feed");
        market_mark_failure(err ? err : ferr);
        return -1;
    }
    H.market_attempted = true;
    H.market_attempt_ok = true;
    H.market_last_attempt_ms = H.now_ms;
    H.market_last_ok_ms = H.now_ms;
    H.market_ever_ok = true;
    H.market_error[0] = '\0';
    H.state_dirty = true;
    state_save();
    return 0;
}

static const char *market_status_str(void)
{
    if (H.cfg.no_market_check) return "disabled";
    if (!H.market_attempted)
        return H.market_ever_ok ? "stale" : "idle";
    if (!H.market_attempt_ok)
        return H.market_ever_ok ? "stale" : "error";
    if (H.market_last_ok_ms &&
        H.now_ms > H.market_last_ok_ms + market_stale_ms())
        return "stale";
    return "ok";
}

/* --------------------------------------------------- persistent state */

static rig_oc_slot_t *rig_oc_lookup(const uint8_t id[FLEET_NODE_ID_LEN],
                                    const char *sheet, int gpu, bool create);

static bool state_parse_sheet(yyjson_val *o, flight_sheet_t *s)
{
    memset(s, 0, sizeof *s);
    yyjson_val *v;
    size_t l;
    if ((v = yyjson_obj_get(o, "name")) && yyjson_is_str(v) &&
        (l = yyjson_get_len(v)) && l < sizeof s->name)
        memcpy(s->name, yyjson_get_str(v), l);
    if ((v = yyjson_obj_get(o, "algo")) && yyjson_is_str(v) &&
        (l = yyjson_get_len(v)) && l < sizeof s->algo)
        memcpy(s->algo, yyjson_get_str(v), l);
    if ((v = yyjson_obj_get(o, "url")) && yyjson_is_str(v) &&
        (l = yyjson_get_len(v)) && l < sizeof s->url)
        memcpy(s->url, yyjson_get_str(v), l);
    if ((v = yyjson_obj_get(o, "user")) && yyjson_is_str(v) &&
        (l = yyjson_get_len(v)) && l < sizeof s->user)
        memcpy(s->user, yyjson_get_str(v), l);
    if ((v = yyjson_obj_get(o, "pass")) && yyjson_is_str(v) &&
        (l = yyjson_get_len(v)) < sizeof s->pass)
        memcpy(s->pass, yyjson_get_str(v), l);

    if (!s->name[0] || !s->algo[0] || !s->url[0] || !s->user[0]) {
        fprintf(stderr, "[FLEET] state-file: skipping sheet missing "
                "name/algo/url/user\n");
        return false;
    }
    v = yyjson_obj_get(o, "cpu_only");
    if (v) {
        if (!yyjson_is_bool(v)) {
            fprintf(stderr, "[FLEET] state-file: skipping sheet with "
                    "invalid cpu_only\n");
            return false;
        }
        s->cpu_only = yyjson_get_bool(v);
    }
    bool has_dual = false;
    if (!flight_role_from_json(o, "dual", s->dual_algo,
                               sizeof s->dual_algo, s->dual_url,
                               sizeof s->dual_url, s->dual_user,
                               sizeof s->dual_user, s->dual_pass,
                               sizeof s->dual_pass, &has_dual) ||
        !flight_cpu_from_json(o, s)) {
        fprintf(stderr, "[FLEET] state-file: skipping sheet with "
                "malformed dual/cpu\n");
        return false;
    }
    const char *why = flight_check_sheet(s);
    if (why) {
        fprintf(stderr, "[FLEET] state-file: skipping invalid sheet '%s' "
                "(%s)\n", s->name, why);
        return false;
    }
    return true;
}

/* Loads --state-file at startup: versioned JSON object
 *   {"v":1,"flights":[...],"pins":{id:name},"rigs":[telemetry...]}
 * Missing file = first run. Malformed entries are skipped loudly.
 * Remembered rigs come back marked offline until their next heartbeat. */
#define STATE_LOAD_OK      0
#define STATE_LOAD_MISSING 1
#define STATE_LOAD_ERROR  -1

static int state_load(void)
{
    FILE *f = fopen(H.cfg.state_file, "rb");
    if (!f) {
        if (errno == ENOENT) return STATE_LOAD_MISSING;
        fprintf(stderr, "[FLEET] state-file unreadable (%s): %s\n",
                strerror(errno), H.cfg.state_file);
        return STATE_LOAD_ERROR;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "[FLEET] state-file seek failed: %s\n", H.cfg.state_file);
        fclose(f);
        return STATE_LOAD_ERROR;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fprintf(stderr, "[FLEET] state-file ftell failed: %s\n", H.cfg.state_file);
        fclose(f);
        return STATE_LOAD_ERROR;
    }
    rewind(f);
    if ((unsigned long)sz > STATE_FILE_MAX_BYTES) {
        fprintf(stderr, "[FLEET] state-file too large (max %u): %s\n",
                (unsigned)STATE_FILE_MAX_BYTES, H.cfg.state_file);
        fclose(f);
        return STATE_LOAD_ERROR;
    }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return STATE_LOAD_ERROR; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    if (ferror(f)) {
        fprintf(stderr, "[FLEET] state-file read error: %s\n", H.cfg.state_file);
        free(buf);
        fclose(f);
        return STATE_LOAD_ERROR;
    }
    fclose(f);
    buf[n] = '\0';
    yyjson_doc *doc = yyjson_read(buf, n, 0);
    free(buf);
    if (!doc) {
        fprintf(stderr, "[FLEET] state-file is not valid JSON: %s\n",
                H.cfg.state_file);
        return STATE_LOAD_ERROR;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *ver = (root && yyjson_is_obj(root))
                          ? yyjson_obj_get(root, "v") : NULL;
    if (!ver || !yyjson_is_uint(ver) ||
        yyjson_get_uint(ver) != STATE_FILE_VERSION) {
        fprintf(stderr, "[FLEET] state-file: missing or unsupported "
                "version: %s\n", H.cfg.state_file);
        yyjson_doc_free(doc);
        return STATE_LOAD_ERROR;
    }

    /* flight sheets */
    yyjson_val *fl = yyjson_obj_get(root, "flights");
    if (fl && yyjson_is_arr(fl)) {
        size_t cnt = yyjson_arr_size(fl);
        for (size_t i = 0; i < cnt; ++i) {
            yyjson_val *o = yyjson_arr_get(fl, i);
            if (!o || !yyjson_is_obj(o)) continue;
            flight_sheet_t fs;
            if (!state_parse_sheet(o, &fs)) continue;
            if (H.flight_count >= FLEET_HUB_FLIGHTS_MAX) {
                fprintf(stderr, "[FLEET] state-file: flight store full "
                        "(max %u), rest skipped\n", FLEET_HUB_FLIGHTS_MAX);
                break;
            }
            H.flights[H.flight_count++] = fs;
        }
    }

    /* pins */
    yyjson_val *pm = yyjson_obj_get(root, "pins");
    if (pm && yyjson_is_obj(pm)) {
        size_t idx, max;
        yyjson_val *k, *v;
        yyjson_obj_foreach(pm, idx, max, k, v) {
            if (!yyjson_is_str(k) || yyjson_get_len(k) != 32 ||
                !yyjson_is_str(v) || yyjson_get_len(v) == 0 ||
                yyjson_get_len(v) >= FLEET_NAME_MAX)
                continue;
            char hex[33];
            memcpy(hex, yyjson_get_str(k), 32);
            hex[32] = '\0';
            uint8_t id[FLEET_NODE_ID_LEN];
            if (fleet_hex_to_id(hex, id) != FLEET_OK) continue;
            char name[FLEET_NAME_MAX];
            size_t l = yyjson_get_len(v);
            memcpy(name, yyjson_get_str(v), l);
            name[l] = '\0';
            pin_set(id, name);
        }
    }

    /* remembered rigs (full telemetry; displayed offline until re-seen) */
    yyjson_val *ra = yyjson_obj_get(root, "rigs");
    if (ra && yyjson_is_arr(ra)) {
        uint64_t now = mono_ms();
        size_t cnt = yyjson_arr_size(ra);
        for (size_t i = 0; i < cnt; ++i) {
            yyjson_val *o = yyjson_arr_get(ra, i);
            if (!o || !yyjson_is_obj(o)) continue;
            size_t jl = 0;
            char *js = yyjson_val_write(o, 0, &jl);
            if (!js) continue;
            fleet_telemetry_t t;
            int rc = fleet_telemetry_from_json(js, jl, &t);
            free(js);
            if (rc != FLEET_OK) {
                fprintf(stderr, "[FLEET] state-file: skipping malformed "
                        "rig entry\n");
                continue;
            }
            if (node_find(t.node_id)) continue;
            node_slot_t *slot = NULL;
            for (size_t k = 0; k < FLEET_HUB_MAX_NODES; ++k) {
                if (!H.nodes[k].used) { slot = &H.nodes[k]; break; }
            }
            if (!slot) {
                fprintf(stderr, "[FLEET] state-file: rig registry full "
                        "(max %u), rest skipped\n", FLEET_HUB_MAX_NODES);
                break;
            }
            memset(slot, 0, sizeof *slot);
            slot->used = true;
            slot->remembered = true;
            slot->tele = t;
            slot->tele.flight[0] = '\0'; /* transient switch marker */
            slot->last_ms = (now > H.offline_ms)
                                ? now - H.offline_ms - 1 : 0;
        }
    }

    /* per-rig, per-sheet OC overrides (optional; newer state files) */
    yyjson_val *roa = yyjson_obj_get(root, "rig_oc");
    if (roa && yyjson_is_arr(roa)) {
        size_t cnt = yyjson_arr_size(roa);
        for (size_t i = 0; i < cnt; ++i) {
            yyjson_val *o = yyjson_arr_get(roa, i);
            if (!o || !yyjson_is_obj(o)) continue;
            yyjson_val *nv = yyjson_obj_get(o, "node");
            yyjson_val *sv = yyjson_obj_get(o, "sheet");
            yyjson_val *gv = yyjson_obj_get(o, "gpu");
            if (!nv || !yyjson_is_str(nv) || yyjson_get_len(nv) != 32 ||
                !sv || !yyjson_is_str(sv) ||
                yyjson_get_len(sv) >= FLEET_NAME_MAX ||
                !gv || !yyjson_is_int(gv))
                continue;
            char hex[33];
            memcpy(hex, yyjson_get_str(nv), 32);
            hex[32] = '\0';
            uint8_t id[FLEET_NODE_ID_LEN];
            if (fleet_hex_to_id(hex, id) != FLEET_OK) continue;
            char sheet[FLEET_NAME_MAX];
            size_t sl = yyjson_get_len(sv);
            memcpy(sheet, yyjson_get_str(sv), sl);
            sheet[sl] = '\0';
            int gpu = (int)yyjson_get_int(gv);
            rig_oc_slot_t *e = rig_oc_lookup(id, sheet, gpu, true);
            if (!e) continue;
            struct { const char *k; int *p; } fields[] = {
                {"cl", &e->oc.core_lock}, {"ml", &e->oc.mem_lock},
                {"co", &e->oc.core_off}, {"mo", &e->oc.mem_off},
                {"fan", &e->oc.fan_pct}, {"pw", &e->oc.power_limit_w},
            };
            for (size_t k = 0; k < sizeof fields / sizeof fields[0]; ++k) {
                yyjson_val *v = yyjson_obj_get(o, fields[k].k);
                if (v && yyjson_is_int(v))
                    *fields[k].p = (int)yyjson_get_int(v);
            }
        }
    }

    /* private benchmark registry (MS1; optional, absent in older files) */
    yyjson_val *ba = yyjson_obj_get(root, "benchmarks");
    if (ba && yyjson_is_arr(ba)) {
        size_t cnt = yyjson_arr_size(ba);
        for (size_t i = 0; i < cnt; ++i) {
            yyjson_val *o = yyjson_arr_get(ba, i);
            if (!o || !yyjson_is_obj(o)) continue;
            fleet_bench_entry_t be;
            const char *why = NULL;
            if (!bench_entry_parse(o, &be, &why)) {
                fprintf(stderr, "[FLEET] state-file: skipping benchmark "
                        "entry (%s)\n", why ? why : "bad");
                continue;
            }
            if (!be.source[0])
                snprintf(be.source, sizeof be.source, "local");
            yyjson_val *uv = yyjson_obj_get(o, "updated_at");
            if (uv && yyjson_is_uint(uv))
                be.updated_at = yyjson_get_uint(uv);
            else if (uv && yyjson_is_sint(uv) && yyjson_get_sint(uv) >= 0)
                be.updated_at = (uint64_t)yyjson_get_sint(uv);
            if (bench_upsert(&be) != 0) {
                fprintf(stderr, "[FLEET] state-file: benchmark store full "
                        "(max %u), rest skipped\n", FLEET_HUB_BENCH_MAX);
                break;
            }
        }
    }

    /* benchmark sharing prefs (optional; defaults are private/opt-out) */
    yyjson_val *bp = yyjson_obj_get(root, "bench_prefs");
    if (bp && yyjson_is_obj(bp)) {
        yyjson_val *v = yyjson_obj_get(bp, "share_public");
        if (v && yyjson_is_bool(v))
            H.bench_prefs.share_public = yyjson_get_bool(v);
        else if (v)
            fprintf(stderr, "[FLEET] state-file: ignoring non-bool "
                    "bench_prefs.share_public\n");
        v = yyjson_obj_get(bp, "use_public_fallback");
        if (v && yyjson_is_bool(v))
            H.bench_prefs.use_public_fallback = yyjson_get_bool(v);
        else if (v)
            fprintf(stderr, "[FLEET] state-file: ignoring non-bool "
                    "bench_prefs.use_public_fallback\n");
        v = yyjson_obj_get(bp, "public_db_url");
        if (v && yyjson_is_str(v)) {
            size_t l = yyjson_get_len(v);
            char url[256];
            if (l < sizeof url) {
                memcpy(url, yyjson_get_str(v), l);
                url[l] = '\0';
                if (bench_url_valid(url) && bench_url_legacy_default(url)) {
                    snprintf(H.bench_prefs.public_db_url,
                             sizeof H.bench_prefs.public_db_url, "%s",
                             FLEET_DEFAULT_PUBLIC_BENCH_URL);
                    H.state_dirty = true;
                    fprintf(stderr, "[FLEET] state-file: migrated legacy "
                            "bench_prefs.public_db_url to %s\n",
                            FLEET_DEFAULT_PUBLIC_BENCH_URL);
                } else if (bench_url_valid(url))
                    snprintf(H.bench_prefs.public_db_url,
                             sizeof H.bench_prefs.public_db_url, "%s", url);
                else
                    fprintf(stderr, "[FLEET] state-file: ignoring invalid "
                            "bench_prefs.public_db_url\n");
            } else {
                fprintf(stderr, "[FLEET] state-file: ignoring oversized "
                        "bench_prefs.public_db_url\n");
            }
        } else if (v) {
            fprintf(stderr, "[FLEET] state-file: ignoring non-string "
                    "bench_prefs.public_db_url\n");
        }
        v = yyjson_obj_get(bp, "power_usd_kwh");
        if (v && yyjson_is_num(v)) {
            double kwh = yyjson_get_num(v);
            if (kwh >= 0.0 && kwh <= 1e6)
                H.bench_prefs.power_usd_kwh = kwh;
            else
                fprintf(stderr, "[FLEET] state-file: ignoring invalid "
                        "bench_prefs.power_usd_kwh\n");
        } else if (v) {
            fprintf(stderr, "[FLEET] state-file: ignoring non-number "
                    "bench_prefs.power_usd_kwh\n");
        }
    }

    /* market snapshot cache (MS3, optional) */
    yyjson_val *mkt = yyjson_obj_get(root, "market");
    if (mkt && yyjson_is_obj(mkt)) {
        uint64_t mupd = 0, mfetch = 0;
        yyjson_val *mv = yyjson_obj_get(mkt, "updated_at");
        if (mv && yyjson_is_uint(mv)) mupd = yyjson_get_uint(mv);
        mv = yyjson_obj_get(mkt, "fetched_at");
        if (mv && yyjson_is_uint(mv)) mfetch = yyjson_get_uint(mv);
        yyjson_val *mc = yyjson_obj_get(mkt, "coins");
        size_t restored = 0;
        if (mc && yyjson_is_obj(mc)) {
            size_t idx, max;
            yyjson_val *k, *v;
            yyjson_obj_foreach(mc, idx, max, k, v) {
                if (!yyjson_is_str(k)) continue;
                char id[FLEET_NAME_MAX];
                size_t kl = yyjson_get_len(k);
                if (kl == 0 || kl >= sizeof id) continue;
                memcpy(id, yyjson_get_str(k), kl);
                id[kl] = '\0';
                if (!market_active_exists(id)) continue;
                coin_market_t parsed;
                char cerr[128] = "";
                if (!market_parse_coin(id, v, mfetch, true, &parsed,
                                       cerr, sizeof cerr)) {
                    fprintf(stderr, "[FLEET] state-file: skipping market "
                            "entry (%s)\n", cerr);
                    continue;
                }
                coin_market_t *e = market_find_or_add(id);
                if (e) {
                    *e = parsed;
                    restored++;
                }
            }
        }
        if (restored) {
            H.market_updated_at = mupd;
            H.market_last_fetched = mfetch;
            H.market_ever_ok = true;
            H.market_attempted = false;
            H.market_attempt_ok = false;
        }
    }

    /* spec-mining overrides (MS3, optional) */
    yyjson_val *so = yyjson_obj_get(root, "spec_overrides");
    if (so && yyjson_is_obj(so)) {
        size_t idx, max;
        yyjson_val *k, *v;
        yyjson_obj_foreach(so, idx, max, k, v) {
            if (!yyjson_is_str(k)) continue;
            char id[FLEET_NAME_MAX];
            size_t kl = yyjson_get_len(k);
            if (kl == 0 || kl >= sizeof id) continue;
            memcpy(id, yyjson_get_str(k), kl);
            id[kl] = '\0';
            if (!market_active_exists(id)) continue;
            if (!yyjson_is_obj(v)) {
                fprintf(stderr, "[FLEET] state-file: skipping malformed "
                        "spec override for %s\n", id);
                continue;
            }
            fleet_spec_override_t tmp;
            memset(&tmp, 0, sizeof tmp);
            snprintf(tmp.coin_id, sizeof tmp.coin_id, "%s", id);
            tmp.spec_enabled = spec_default_enabled(id);
            yyjson_val *f;
            bool ok = true;
            if ((f = yyjson_obj_get(v, "spec_enabled"))) {
                if (!yyjson_is_bool(f)) ok = false;
                else tmp.spec_enabled = yyjson_get_bool(f);
            }
            if (ok && (f = yyjson_obj_get(v, "spec_price_usd")) &&
                !yyjson_is_null(f)) {
                if (!market_num(f, 0.0, 1e12, &tmp.spec_price_usd)) ok = false;
            }
            if (ok && (f = yyjson_obj_get(v, "nethash_override_hs")) &&
                !yyjson_is_null(f)) {
                if (!market_num(f, 0.0, 1e30, &tmp.nethash_override_hs))
                    ok = false;
            }
            if (!ok) {
                fprintf(stderr, "[FLEET] state-file: skipping malformed "
                        "spec override for %s\n", id);
                continue;
            }
            fleet_spec_override_t *dst = spec_find(id, true);
            if (dst) *dst = tmp;
        }
    }

    /* admin password hash (never load or persist plaintext passwords) */
    yyjson_val *adm = yyjson_obj_get(root, "admin");
    if (adm && yyjson_is_obj(adm)) {
        yyjson_val *sv = yyjson_obj_get(adm, "salt");
        yyjson_val *hv = yyjson_obj_get(adm, "hash");
        if (sv && yyjson_is_str(sv) && yyjson_get_len(sv) == 32 &&
            hv && yyjson_is_str(hv) && yyjson_get_len(hv) == 64) {
            char shex[33], hhex[65];
            memcpy(shex, yyjson_get_str(sv), 32);
            shex[32] = '\0';
            memcpy(hhex, yyjson_get_str(hv), 64);
            hhex[64] = '\0';
            if (fleet_hex_to_id(shex, H.admin_salt) == FLEET_OK &&
                hex32_decode(hhex, H.admin_hash) == 0) {
                memcpy(H.admin_salt_hex, shex, 33);
                memcpy(H.admin_hash_hex, hhex, 65);
                H.admin_ready = true;
                yyjson_val *dv = yyjson_obj_get(adm, "default");
                bool has_legacy_pw = yyjson_obj_get(adm, "pw") != NULL ||
                                     yyjson_obj_get(adm, "initial_pw") != NULL;
                if (dv && yyjson_is_bool(dv))
                    H.admin_is_default = yyjson_get_bool(dv);
                else if (yyjson_obj_get(adm, "initial_pw"))
                    H.admin_is_default = true;
                if (has_legacy_pw) {
                    H.state_dirty = true;
                    if (!H.admin_is_default)
                        fprintf(stderr,
                                "[FLEET] WARNING: migrated legacy admin state "
                                "(removed plaintext password). Rotate any "
                                "password previously recorded in logs or backups.\n");
                }
            }
        }
    }

    yyjson_doc_free(doc);
    if (getenv("FLEET_HUB_DEBUG"))
        fprintf(stderr, "[HUBDBG] loaded state from %s: %u flight(s)\n",
                H.cfg.state_file, H.flight_count);
    return STATE_LOAD_OK;
}

/* Atomic save (tmp + rename) of the full state object on change. Returns true
 * on success (or when state persistence is disabled). */
static bool state_save(void)
{
    if (!H.cfg.state_file[0] || !H.state_dirty) return true;

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) return false;
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    int oom = 0;
    if (!yyjson_mut_obj_add_uint(doc, root, "v", STATE_FILE_VERSION))
        oom = 1;
    yyjson_mut_val *fl = NULL;
    if (!oom) {
        fl = yyjson_mut_obj_add_arr(doc, root, "flights");
        if (!fl) oom = 1;
    }
    for (uint32_t i = 0; i < H.flight_count && !oom; ++i) {
        const flight_sheet_t *s = &H.flights[i];
        yyjson_mut_val *o = yyjson_mut_arr_add_obj(doc, fl);
        if (!o) { oom = 1; break; }
        oom = !yyjson_mut_obj_add_strn(doc, o, "name", s->name,
                                       strlen(s->name)) ||
              !yyjson_mut_obj_add_strn(doc, o, "algo", s->algo,
                                       strlen(s->algo)) ||
              !yyjson_mut_obj_add_strn(doc, o, "url", s->url,
                                       strlen(s->url)) ||
              !yyjson_mut_obj_add_strn(doc, o, "user", s->user,
                                       strlen(s->user)) ||
              !yyjson_mut_obj_add_strn(doc, o, "pass", s->pass,
                                       strlen(s->pass));
        if (!oom && s->cpu_only)
            oom = !yyjson_mut_obj_add_bool(doc, o, "cpu_only", true);
        if (!oom && s->dual_algo[0]) {
            yyjson_mut_val *d = yyjson_mut_obj_add_obj(doc, o, "dual");
            oom = !d ||
                  !yyjson_mut_obj_add_strn(doc, d, "algo", s->dual_algo,
                                           strlen(s->dual_algo)) ||
                  !yyjson_mut_obj_add_strn(doc, d, "url", s->dual_url,
                                           strlen(s->dual_url)) ||
                  !yyjson_mut_obj_add_strn(doc, d, "user", s->dual_user,
                                           strlen(s->dual_user)) ||
                  !yyjson_mut_obj_add_strn(doc, d, "pass", s->dual_pass,
                                           strlen(s->dual_pass));
        }
        if (!oom && s->cpu_algo[0]) {
            yyjson_mut_val *p = yyjson_mut_obj_add_obj(doc, o, "cpu");
            oom = !p ||
                  !yyjson_mut_obj_add_strn(doc, p, "algo", s->cpu_algo,
                                           strlen(s->cpu_algo)) ||
                  !yyjson_mut_obj_add_strn(doc, p, "url", s->cpu_url,
                                           strlen(s->cpu_url)) ||
                  !yyjson_mut_obj_add_strn(doc, p, "user", s->cpu_user,
                                           strlen(s->cpu_user)) ||
                  !yyjson_mut_obj_add_strn(doc, p, "pass", s->cpu_pass,
                                           strlen(s->cpu_pass));
        } else if (!oom && s->cpu_explicit && !s->cpu_only) {
            oom = !yyjson_mut_obj_add_null(doc, o, "cpu");
        }
    }

    yyjson_mut_val *pm = NULL;
    if (!oom) {
        pm = yyjson_mut_obj_add_obj(doc, root, "pins");
        if (!pm) oom = 1;
    }
    for (size_t i = 0; i < FLEET_HUB_MAX_NODES && !oom; ++i) {
        const pin_slot_t *p = &H.pins[i];
        if (!p->used || !p->name[0]) continue;
        /* key_hex lives in the persistent pin slot (yyjson keys are
         * referenced, not copied; the doc is written before this stack
         * frame ends) */
        oom = !yyjson_mut_obj_add_strn(doc, pm, p->key_hex, p->name,
                                       strlen(p->name));
    }

    yyjson_mut_val *ra = NULL;
    if (!oom) {
        ra = yyjson_mut_obj_add_arr(doc, root, "rigs");
        if (!ra) oom = 1;
    }
    char *tbuf = oom ? NULL : malloc(FLEET_MAX_JSON);
    if (!oom && !tbuf) oom = 1;
    for (size_t i = 0; i < FLEET_HUB_MAX_NODES && !oom; ++i) {
        const node_slot_t *ns = &H.nodes[i];
        if (!ns->used) continue;
        size_t tl = 0;
        if (fleet_telemetry_to_json(&ns->tele, tbuf, FLEET_MAX_JSON,
                                    &tl) != FLEET_OK)
            continue;
        yyjson_mut_val *rv = yyjson_mut_rawcpy(doc, tbuf);
        if (!rv || !yyjson_mut_arr_add_val(ra, rv)) oom = 1;
    }
    free(tbuf);

    /* per-rig, per-active-sheet OC overrides */
    if (!oom) {
        yyjson_mut_val *oa = yyjson_mut_obj_add_arr(doc, root, "rig_oc");
        if (!oa) oom = 1;
        for (size_t i = 0; i < FLEET_HUB_RIG_OC_MAX && !oom; ++i) {
            const rig_oc_slot_t *e = &H.rig_oc[i];
            if (!e->used) continue;
            char hex[2 * FLEET_NODE_ID_LEN + 1];
            fleet_id_to_hex(e->node_id, hex);
            yyjson_mut_val *o = yyjson_mut_arr_add_obj(doc, oa);
            oom = !o ||
                  !yyjson_mut_obj_add_strn(doc, o, "node", hex,
                                           strlen(hex)) ||
                  !yyjson_mut_obj_add_strn(doc, o, "sheet", e->sheet,
                                           strlen(e->sheet)) ||
                  !yyjson_mut_obj_add_int(doc, o, "gpu", e->oc.gpu_id) ||
                  !yyjson_mut_obj_add_int(doc, o, "cl", e->oc.core_lock) ||
                  !yyjson_mut_obj_add_int(doc, o, "ml", e->oc.mem_lock) ||
                  !yyjson_mut_obj_add_int(doc, o, "co", e->oc.core_off) ||
                  !yyjson_mut_obj_add_int(doc, o, "mo", e->oc.mem_off) ||
                  !yyjson_mut_obj_add_int(doc, o, "fan", e->oc.fan_pct) ||
                  !yyjson_mut_obj_add_int(doc, o, "pw",
                                          e->oc.power_limit_w);
        }
    }

    /* private benchmark registry + sharing prefs (MS1) */
    yyjson_mut_val *ba = NULL;
    if (!oom) {
        ba = yyjson_mut_obj_add_arr(doc, root, "benchmarks");
        if (!ba) oom = 1;
    }
    for (uint32_t i = 0; i < H.bench_count && !oom; ++i)
        bench_add_json(doc, ba, &H.bench[i]);

    if (!oom) {
        yyjson_mut_val *bp = yyjson_mut_obj_add_obj(doc, root,
                                                    "bench_prefs");
        oom = !bp ||
              !yyjson_mut_obj_add_bool(doc, bp, "share_public",
                                       H.bench_prefs.share_public) ||
              !yyjson_mut_obj_add_bool(doc, bp, "use_public_fallback",
                                       H.bench_prefs.use_public_fallback) ||
              !yyjson_mut_obj_add_strn(doc, bp, "public_db_url",
                                       H.bench_prefs.public_db_url,
                                       strlen(H.bench_prefs.public_db_url)) ||
              !yyjson_mut_obj_add_real(doc, bp, "power_usd_kwh",
                                       H.bench_prefs.power_usd_kwh);
    }

    /* market snapshot cache + spec overrides (MS3) */
    if (!oom) {
        yyjson_mut_val *mk = yyjson_mut_obj_add_obj(doc, root, "market");
        if (!mk) oom = 1;
        else {
            yyjson_mut_obj_add_uint(doc, mk, "updated_at",
                                    H.market_updated_at);
            yyjson_mut_obj_add_uint(doc, mk, "fetched_at",
                                    H.market_last_fetched);
            yyjson_mut_val *mc = yyjson_mut_obj_add_obj(doc, mk, "coins");
            if (!mc) oom = 1;
            for (uint32_t i = 0; i < H.market_count && !oom; ++i) {
                const coin_market_t *e = &H.market[i];
                if (e->fetched_at == 0) continue;
                yyjson_mut_val *o = yyjson_mut_obj_add_obj(doc, mc,
                                                           e->coin_id);
                if (!o) { oom = 1; break; }
                if (!yyjson_mut_obj_add_real(doc, o, "nethash_hs",
                                             e->nethash_hs) ||
                    !yyjson_mut_obj_add_real(doc, o, "difficulty",
                                             e->difficulty) ||
                    !yyjson_mut_obj_add_real(doc, o, "block_time_s",
                                             e->block_time_s) ||
                    !yyjson_mut_obj_add_real(doc, o, "block_reward",
                                             e->block_reward) ||
                    !yyjson_mut_obj_add_real(doc, o, "emission_24h",
                                             e->emission_24h) ||
                    !yyjson_mut_obj_add_real(doc, o, "price_usd",
                                             e->price_usd) ||
                    !yyjson_mut_obj_add_bool(doc, o, "listed", e->listed) ||
                    !yyjson_mut_obj_add_uint(doc, o, "fetched_at",
                                             e->fetched_at)) {
                    oom = 1;
                }
            }
        }
    }
    if (!oom) {
        yyjson_mut_val *so = yyjson_mut_obj_add_obj(doc, root,
                                                    "spec_overrides");
        if (!so) oom = 1;
        for (uint32_t i = 0; i < H.spec_count && !oom; ++i) {
            const fleet_spec_override_t *s = &H.spec_overrides[i];
            yyjson_mut_val *o = yyjson_mut_obj_add_obj(doc, so, s->coin_id);
            if (!o) { oom = 1; break; }
            if (!yyjson_mut_obj_add_bool(doc, o, "spec_enabled",
                                         s->spec_enabled) ||
                !yyjson_mut_obj_add_real(doc, o, "spec_price_usd",
                                         s->spec_price_usd) ||
                !yyjson_mut_obj_add_real(doc, o, "nethash_override_hs",
                                         s->nethash_override_hs)) {
                oom = 1;
            }
        }
    }

    if (!oom && H.admin_ready) {
        yyjson_mut_val *adm = yyjson_mut_obj_add_obj(doc, root, "admin");
        oom = !adm ||
              !yyjson_mut_obj_add_strn(doc, adm, "salt", H.admin_salt_hex,
                                       strlen(H.admin_salt_hex)) ||
              !yyjson_mut_obj_add_strn(doc, adm, "hash", H.admin_hash_hex,
                                       strlen(H.admin_hash_hex)) ||
              !yyjson_mut_obj_add_bool(doc, adm, "default", H.admin_is_default);
    }

    bool ok = false;
    if (!oom) {
        size_t len = 0;
        char *json = yyjson_mut_write(doc, 0, &len);
        if (json) {
            char tmp[300];
            if (snprintf(tmp, sizeof tmp, "%s.tmp",
                         H.cfg.state_file) < (int)sizeof tmp) {
                FILE *f = fopen(tmp, "wb");
                if (f) {
                    (void)fchmod(fileno(f), 0600);
                    size_t off = 0;
                    while (off < len) {
                        size_t w = fwrite(json + off, 1, len - off, f);
                        if (w == 0) break;
                        off += w;
                    }
                    bool wrote = off == len && fputc('\n', f) != EOF;
                    if (fclose(f) != 0) wrote = false;
                    if (wrote && rename(tmp, H.cfg.state_file) == 0)
                        ok = true;
                    else
                        unlink(tmp);
                }
            }
            free(json);
        }
    }
    yyjson_mut_doc_free(doc);
    if (ok) H.state_dirty = false;
    else fprintf(stderr, "[FLEET] state-file save FAILED: %s\n",
                 H.cfg.state_file);
    return ok;
}

static const char *node_active_sheet_name(const node_slot_t *n)
{
    if (n->active_sheet[0]) return n->active_sheet;
    const char *pn = pin_get(n->tele.node_id);
    return pn ? pn : "";
}

static rig_oc_slot_t *rig_oc_lookup(const uint8_t id[FLEET_NODE_ID_LEN],
                                    const char *sheet, int gpu, bool create)
{
    if (!sheet || !sheet[0] || gpu < 0 || gpu >= FLEET_MAX_GPUS) return NULL;
    rig_oc_slot_t *free_slot = NULL;
    for (size_t i = 0; i < FLEET_HUB_RIG_OC_MAX; ++i) {
        rig_oc_slot_t *e = &H.rig_oc[i];
        if (!e->used) {
            if (!free_slot) free_slot = e;
            continue;
        }
        if (e->oc.gpu_id == gpu &&
            memcmp(e->node_id, id, FLEET_NODE_ID_LEN) == 0 &&
            strcmp(e->sheet, sheet) == 0)
            return e;
    }
    if (!create || !free_slot) return NULL;
    memset(free_slot, 0, sizeof *free_slot);
    free_slot->used = true;
    memcpy(free_slot->node_id, id, FLEET_NODE_ID_LEN);
    snprintf(free_slot->sheet, sizeof free_slot->sheet, "%s", sheet);
    free_slot->oc.gpu_id = gpu;
    free_slot->oc.core_lock = FLEET_OC_UNSET;
    free_slot->oc.mem_lock = FLEET_OC_UNSET;
    free_slot->oc.core_off = FLEET_OC_UNSET;
    free_slot->oc.mem_off = FLEET_OC_UNSET;
    free_slot->oc.fan_pct = FLEET_OC_UNSET;
    free_slot->oc.power_limit_w = FLEET_OC_UNSET;
    return free_slot;
}

static bool rig_oc_record(node_slot_t *n, int gpu,
                          const fleet_oc_entry_t *vals)
{
    if (!n || gpu < 0 || gpu >= FLEET_MAX_GPUS) return false;
    const char *sheet = node_active_sheet_name(n);
    if (!sheet || !sheet[0]) return false;
    rig_oc_slot_t *e = rig_oc_lookup(n->tele.node_id, sheet, gpu, true);
    if (!e) return false;
    if (vals->core_lock != FLEET_OC_UNSET) e->oc.core_lock = vals->core_lock;
    if (vals->mem_lock != FLEET_OC_UNSET) e->oc.mem_lock = vals->mem_lock;
    if (vals->core_off != FLEET_OC_UNSET) e->oc.core_off = vals->core_off;
    if (vals->mem_off != FLEET_OC_UNSET) e->oc.mem_off = vals->mem_off;
    if (vals->fan_pct != FLEET_OC_UNSET) e->oc.fan_pct = vals->fan_pct;
    if (vals->power_limit_w != FLEET_OC_UNSET)
        e->oc.power_limit_w = vals->power_limit_w;
    return true;
}

static void flight_cmd_attach_oc(fleet_cmd_t *d, const node_slot_t *n,
                                 const char *sheet)
{
    d->flight_oc_count = 0;
    if (!sheet || !sheet[0]) return;
    for (size_t i = 0; i < FLEET_HUB_RIG_OC_MAX; ++i) {
        const rig_oc_slot_t *e = &H.rig_oc[i];
        if (!e->used || strcmp(e->sheet, sheet) != 0 ||
            memcmp(e->node_id, n->tele.node_id, FLEET_NODE_ID_LEN) != 0)
            continue;
        if (d->flight_oc_count >= FLEET_MAX_GPUS) break;
        d->flight_oc[d->flight_oc_count++] = e->oc;
    }
}

/* Fill a wire set_flight command from a sheet. cmd_id == 0 is the synthetic
 * "pinned sheet" command; queued commands use >= 1. */
static void flight_cmd_from_sheet(fleet_cmd_t *d, const flight_sheet_t *fs,
                                  uint64_t cmd_id)
{
    memset(d, 0, sizeof *d);
    d->type = FLEET_CMD_SET_FLIGHT;
    d->cmd_id = cmd_id;
    d->gpu_id = FLEET_CMD_ALL_GPUS;
    snprintf(d->flight_name, sizeof d->flight_name, "%s", fs->name);
    snprintf(d->flight_algo, sizeof d->flight_algo, "%s", fs->algo);
    snprintf(d->pool_url, sizeof d->pool_url, "%s", fs->url);
    snprintf(d->pool_user, sizeof d->pool_user, "%s", fs->user);
    snprintf(d->flight_pass, sizeof d->flight_pass, "%s", fs->pass);
    d->flight_cpu_only = fs->cpu_only;
    d->flight_cpu_set = fs->cpu_explicit;
    snprintf(d->flight_dual_algo, sizeof d->flight_dual_algo, "%s",
             fs->dual_algo);
    snprintf(d->flight_dual_url, sizeof d->flight_dual_url, "%s", fs->dual_url);
    snprintf(d->flight_dual_user, sizeof d->flight_dual_user, "%s",
             fs->dual_user);
    snprintf(d->flight_dual_pass, sizeof d->flight_dual_pass, "%s",
             fs->dual_pass);
    snprintf(d->flight_cpu_algo, sizeof d->flight_cpu_algo, "%s",
             fs->cpu_algo);
    snprintf(d->flight_cpu_url, sizeof d->flight_cpu_url, "%s", fs->cpu_url);
    snprintf(d->flight_cpu_user, sizeof d->flight_cpu_user, "%s",
             fs->cpu_user);
    snprintf(d->flight_cpu_pass, sizeof d->flight_cpu_pass, "%s",
             fs->cpu_pass);
}

/* POST /api/v1/rig/pin {"id":"<hex>","name":"<sheet>"|""} — pin a stored
 * sheet to a registered rig (empty/null name unpins). */
/* Verify worker HMAC for /heartbeat and /rig/pin/check.
 * Proxied requests under --read-only-proxy require HMAC even when the hub
 * uses --fleet-no-auth on the LAN (rejecting with 403 if no secret is set).
 * Returns true if authorized and sets *sign_key (NULL when unsigned). */
static bool verify_worker_sig(const conn_t *c, const char *body, size_t blen,
                              const uint8_t **sign_key)
{
    *sign_key = NULL;
    bool proxied_ro = H.cfg.read_only_proxy && c->have_xff;
    if (H.cfg.no_auth && !proxied_ro) return true;
    if (proxied_ro && H.cfg.no_auth && !H.cfg.have_worker_secret) return false;

    uint8_t sig[FLEET_HMAC_LEN];
    if (!c->have_sig || hex32_decode(c->sig, sig) != 0) return false;
    if (H.cfg.have_secret &&
        fleet_verify_envelope(H.cfg.keys.worker, body, blen, sig)) {
        *sign_key = H.cfg.keys.worker;
        return true;
    }
    if (H.cfg.have_worker_secret &&
        fleet_verify_envelope(H.cfg.worker_keys.worker, body, blen, sig)) {
        *sign_key = H.cfg.worker_keys.worker;
        return true;
    }
    return false;
}

static void h_rig_pin(conn_t *c, const char *body, size_t blen)
{
    static const char err_bad[] = "{\"error\":\"bad_request\"}";
    static const char err_rig[] = "{\"error\":\"unknown_rig\"}";
    static const char err_flight[] = "{\"error\":\"unknown_flight\"}";
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED), NULL);
        return;
    }
    if (blen == 0 || blen > BODY_MAX) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    char hex[2 * FLEET_NODE_ID_LEN + 1];
    char name[FLEET_NAME_MAX];
    name[0] = '\0';
    bool ok = root && yyjson_is_obj(root) &&
              jreq_str(root, "id", hex, sizeof hex) &&
              strlen(hex) == 2 * FLEET_NODE_ID_LEN;
    if (ok) {
        yyjson_val *nv = yyjson_obj_get(root, "name");
        if (nv && !yyjson_is_null(nv)) {
            if (!yyjson_is_str(nv) ||
                yyjson_get_len(nv) >= sizeof name) {
                ok = false;
            } else {
                size_t l = yyjson_get_len(nv);
                memcpy(name, yyjson_get_str(nv), l);
                name[l] = '\0';
            }
        }
    }
    yyjson_doc_free(doc);
    uint8_t id[FLEET_NODE_ID_LEN];
    if (!ok || fleet_hex_to_id(hex, id) != FLEET_OK) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    if (!node_find(id)) {
        respond(c, 404, CT_JSON, err_rig, strlen(err_rig), NULL);
        return;
    }
    if (name[0] && !flight_find(name)) {
        respond(c, 404, CT_JSON, err_flight, strlen(err_flight), NULL);
        return;
    }
    if (!pin_set(id, name)) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    { node_slot_t *ns = node_find(id); if (ns) ns->pin_override = false; }
    H.state_dirty = true;
    state_save();
    static const char ok_body[] = "{\"ok\":true}";
    respond(c, 200, CT_JSON, ok_body, sizeof ok_body - 1, NULL);
}

/* POST /api/v1/rig/pin/check {"v":1,"id":"<hex>"} — worker-authenticated
 * pinned-sheet lookup (same X-Fleet-Sig envelope as heartbeat requests).
 * Returns a signed {"v":1,"cmds":[...]} with one id=0 set_flight command
 * when the node has a valid pinned sheet, else an empty cmds list. */
static void h_pin_check(conn_t *c, const char *body, size_t blen)
{
    static const char err_bad[] = "{\"error\":\"bad_request\"}";
    const uint8_t *sign_key = NULL;
    if (!verify_worker_sig(c, body, blen, &sign_key)) {
        respond(c, 403, CT_JSON, ERR403, strlen(ERR403), NULL);
        return;
    }
    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    char hex[2 * FLEET_NODE_ID_LEN + 1];
    bool ok = root && yyjson_is_obj(root) &&
              jreq_str(root, "id", hex, sizeof hex) &&
              strlen(hex) == 2 * FLEET_NODE_ID_LEN;
    yyjson_doc_free(doc);
    uint8_t id[FLEET_NODE_ID_LEN];
    if (!ok || fleet_hex_to_id(hex, id) != FLEET_OK) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    fleet_cmd_t pin;
    node_slot_t *ns = node_find(id);
    const char *pname = (ns && ns->pin_override) ? NULL : pin_get(id);
    const flight_sheet_t *fs = pname ? flight_find(pname) : NULL;
    if (fs) {
        flight_cmd_from_sheet(&pin, fs, 0);
        if (ns) flight_cmd_attach_oc(&pin, ns, fs->name);
    }
    static char buf[FLEET_MAX_JSON];
    size_t olen = 0;
    if (fleet_cmds_to_json(fs ? &pin : NULL, fs ? 1 : 0, buf, sizeof buf,
                           &olen) != FLEET_OK) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    char extra[128];
    if (!sign_key) {
        extra[0] = '\0';
    } else {
        uint8_t sig[FLEET_HMAC_LEN];
        char sh[65];
        fleet_sign_envelope(sign_key, buf, olen, sig);
        hex32_encode(sig, sh);
        snprintf(extra, sizeof extra, "X-Fleet-Sig: %s\r\n", sh);
    }
    respond(c, 200, CT_JSON, buf, olen, extra);
}

/* GET /api/v1/flights */
static void sanitize_user(const char *in, char *out, size_t cap)
{
    const char *dot = strchr(in, '.');
    if (dot && dot[1])
        snprintf(out, cap, "demo-wallet.%s", dot + 1);
    else
        snprintf(out, cap, "demo-wallet");
}

static void h_flights_get(conn_t *c)
{
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_uint(doc, root, "count", H.flight_count);
    yyjson_mut_val *arr = yyjson_mut_obj_add_arr(doc, root, "sheets");
    const bool ro = H.cfg.read_only_proxy && c->have_xff;
    if (arr) {
        for (uint32_t i = 0; i < H.flight_count; ++i) {
            const flight_sheet_t *s = &H.flights[i];
            yyjson_mut_val *o = yyjson_mut_arr_add_obj(doc, arr);
            if (!o) goto oom;
            char ubuf[FLEET_STR_MAX];
            const char *u = s->user;
            const char *pw = ro ? "x" : s->pass;
            if (ro) { sanitize_user(s->user, ubuf, sizeof ubuf); u = ubuf; }
            yyjson_mut_obj_add_strn(doc, o, "name", s->name,
                                    strlen(s->name));
            yyjson_mut_obj_add_strn(doc, o, "algo", s->algo,
                                    strlen(s->algo));
            yyjson_mut_obj_add_strn(doc, o, "url", s->url, strlen(s->url));
            yyjson_mut_obj_add_strncpy(doc, o, "user", u, strlen(u));
            yyjson_mut_obj_add_strn(doc, o, "pass", pw, strlen(pw));
            if (s->cpu_only)
                yyjson_mut_obj_add_bool(doc, o, "cpu_only", true);
            if (s->dual_algo[0]) {
                yyjson_mut_val *d = yyjson_mut_obj_add_obj(doc, o, "dual");
                if (!d) goto oom;
                char dubuf[FLEET_STR_MAX];
                const char *du = s->dual_user;
                const char *dpw = ro ? "x" : s->dual_pass;
                if (ro) { sanitize_user(s->dual_user, dubuf, sizeof dubuf); du = dubuf; }
                yyjson_mut_obj_add_strn(doc, d, "algo", s->dual_algo,
                                        strlen(s->dual_algo));
                yyjson_mut_obj_add_strn(doc, d, "url", s->dual_url,
                                        strlen(s->dual_url));
                yyjson_mut_obj_add_strncpy(doc, d, "user", du, strlen(du));
                yyjson_mut_obj_add_strn(doc, d, "pass", dpw, strlen(dpw));
            }
            if (s->cpu_algo[0]) {
                yyjson_mut_val *p = yyjson_mut_obj_add_obj(doc, o, "cpu");
                if (!p) goto oom;
                char cubuf[FLEET_STR_MAX];
                const char *cu = s->cpu_user;
                const char *cpw = ro ? "x" : s->cpu_pass;
                if (ro) { sanitize_user(s->cpu_user, cubuf, sizeof cubuf); cu = cubuf; }
                yyjson_mut_obj_add_strn(doc, p, "algo", s->cpu_algo,
                                        strlen(s->cpu_algo));
                yyjson_mut_obj_add_strn(doc, p, "url", s->cpu_url,
                                        strlen(s->cpu_url));
                yyjson_mut_obj_add_strncpy(doc, p, "user", cu, strlen(cu));
                yyjson_mut_obj_add_strn(doc, p, "pass", cpw, strlen(cpw));
            } else if (s->cpu_explicit && !s->cpu_only) {
                yyjson_mut_obj_add_null(doc, o, "cpu");
            }
        }
    } else {
        goto oom;
    }

    {
        size_t len = 0;
        char *s = yyjson_mut_write(doc, 0, &len);
        if (!s) goto oom;
        respond(c, 200, CT_JSON, s, len, NULL);
        free(s);
    }
    yyjson_mut_doc_free(doc);
    return;

oom:
    yyjson_mut_doc_free(doc);
    respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
}

/* POST /api/v1/flights — upsert {name, algo, url, user, pass?}.
 * `algo` is validated against the build-time coin table (fleet_coins.h)
 * so a typo never reaches a rig (plan §2.4). */
static void h_flights_post(conn_t *c, const char *body, size_t blen)
{
    static const char err_bad[]  = "{\"error\":\"bad_request\"}";
    static const char err_algo[] = "{\"error\":\"unknown_algo\"}";
    static const char err_full[] = "{\"error\":\"store_full\"}";
    static const char err_name[] = "{\"error\":\"bad_name\"}";
    static const char err_dual[] = "{\"error\":\"invalid_dual\"}";
    static const char err_cpu[]  = "{\"error\":\"invalid_cpu\"}";
    static const char err_combo[] = "{\"error\":\"invalid_combo\"}";

    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED), NULL);
        return;
    }
    if (blen == 0 || blen > BODY_MAX) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }

    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }

    flight_sheet_t s;
    memset(&s, 0, sizeof s);
    int rc = 0;
    const char *err = err_bad;
    do {
        if (!jreq_str(root, "name", s.name, sizeof s.name) ||
            !jreq_str(root, "algo", s.algo, sizeof s.algo) ||
            !jreq_str(root, "url", s.url, sizeof s.url) ||
            !jreq_str(root, "user", s.user, sizeof s.user)) {
            rc = 400;
            break;
        }
        /* pass is optional ("" default) */
        {
            yyjson_val *pv = yyjson_obj_get(root, "pass");
            size_t l;
            if (pv && yyjson_is_str(pv) &&
                (l = yyjson_get_len(pv)) < sizeof s.pass) {
                memcpy(s.pass, yyjson_get_str(pv), l);
                s.pass[l] = '\0';
            } else if (pv) {
                rc = 400;
                break;
            }
        }
        if (!s.name[0]) { rc = 400; err = err_name; break; }
        yyjson_val *cov = yyjson_obj_get(root, "cpu_only");
        if (cov) {
            if (!yyjson_is_bool(cov)) break;
            s.cpu_only = yyjson_get_bool(cov);
        }
        bool has_dual = false;
        if (!flight_role_from_json(root, "dual", s.dual_algo,
                                   sizeof s.dual_algo, s.dual_url,
                                   sizeof s.dual_url, s.dual_user,
                                   sizeof s.dual_user, s.dual_pass,
                                   sizeof s.dual_pass, &has_dual) ||
            !flight_cpu_from_json(root, &s)) {
            rc = 400;
            break;
        }
        const char *why = flight_check_sheet(&s);
        if (why) {
            rc = 400;
            if (!strcmp(why, "unknown_algo")) err = err_algo;
            else if (!strcmp(why, "invalid_dual")) err = err_dual;
            else if (!strcmp(why, "invalid_cpu")) err = err_cpu;
            else if (!strcmp(why, "invalid_combo")) err = err_combo;
            break;
        }

        /* upsert by name */
        flight_sheet_t *old = flight_find(s.name);
        if (old) {
            *old = s;
        } else if (H.flight_count < FLEET_HUB_FLIGHTS_MAX) {
            H.flights[H.flight_count++] = s;
        } else {
            rc = 400;
            err = err_full;
            break;
        }
        H.state_dirty = true;
        state_save();
    } while (0);
    yyjson_doc_free(doc);

    if (rc != 0) {
        respond(c, rc, CT_JSON, err, strlen(err), NULL);
        return;
    }

    char out[64];
    int ol = snprintf(out, sizeof out,
                      "{\"ok\":true,\"count\":%u}", H.flight_count);
    respond(c, 200, CT_JSON, out, (size_t)ol, NULL);
}

/* ------------------------------------------- benchmark registry handlers */

/* Error bodies are built from internal token literals only (never user text). */
static void respond_err_token(conn_t *c, int code, const char *token)
{
    char eb[96];
    snprintf(eb, sizeof eb, "{\"error\":\"%s\"}", token);
    respond(c, code, CT_JSON, eb, strlen(eb), NULL);
}

static void bench_prefs_add_json(yyjson_mut_doc *doc, yyjson_mut_val *obj)
{
    yyjson_mut_obj_add_bool(doc, obj, "share_public",
                            H.bench_prefs.share_public);
    yyjson_mut_obj_add_bool(doc, obj, "use_public_fallback",
                            H.bench_prefs.use_public_fallback);
    yyjson_mut_obj_add_strn(doc, obj, "public_db_url",
                            H.bench_prefs.public_db_url,
                            strlen(H.bench_prefs.public_db_url));
    yyjson_mut_obj_add_real(doc, obj, "power_usd_kwh",
                            H.bench_prefs.power_usd_kwh);
}

/* GET /api/v1/benchmarks — private registry + sharing prefs (web auth). */
static void h_benchmarks_get(conn_t *c)
{
    /* Private registry: never expose it to public/demo proxied requests. */
    if (H.cfg.read_only_proxy && c->have_xff) {
        static const char err[] = "{\"error\":\"read_only_demo\"}";
        respond(c, 403, CT_JSON, err, sizeof err - 1, NULL);
        return;
    }
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_val *prefs = yyjson_mut_obj_add_obj(doc, root, "prefs");
    yyjson_mut_val *arr = yyjson_mut_obj_add_arr(doc, root, "benchmarks");
    if (!prefs || !arr) goto oom;
    bench_prefs_add_json(doc, prefs);
    yyjson_mut_obj_add_uint(doc, root, "count", H.bench_count);
    for (uint32_t i = 0; i < H.bench_count; ++i)
        bench_add_json(doc, arr, &H.bench[i]);

    {
        size_t len = 0;
        char *s = yyjson_mut_write(doc, 0, &len);
        if (!s) goto oom;
        respond(c, 200, CT_JSON, s, len, NULL);
        free(s);
    }
    yyjson_mut_doc_free(doc);
    return;
oom:
    yyjson_mut_doc_free(doc);
    respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
}

/* POST /api/v1/benchmarks/report — worker HMAC-signed or admin-auth upsert
 * of one entry or {"benchmarks":[...]} (max 64 per request). Upsert key is
 * (node_id, device_key, algo); all fields are validated before any write so
 * a malformed batch is rejected atomically. */
static void h_benchmark_report(conn_t *c, const char *body, size_t blen)
{
    const uint8_t *sign_key = NULL;
    bool worker_ok = verify_worker_sig(c, body, blen, &sign_key);
    bool admin_ok = false;
    if (!worker_ok) {
        if (!auth_web(c)) {
            respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
            return;
        }
        if (!auth_admin_touch(c)) {
            respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED,
                    strlen(ERR_ADMIN_LOCKED), NULL);
            return;
        }
        admin_ok = true;
    }
    (void)sign_key;
    (void)admin_ok;

    if (blen == 0 || blen > BODY_MAX) {
        respond_err_token(c, 400, "bad_request");
        return;
    }
    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond_err_token(c, 400, "bad_request");
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        respond_err_token(c, 400, "bad_request");
        return;
    }

    fleet_bench_entry_t entries[FLEET_BENCH_REPORT_BATCH_MAX];
    size_t n = 0;
    int rc = 0;
    const char *err = "bad_request";
    const char *why = NULL;

    yyjson_val *batch = yyjson_obj_get(root, "benchmarks");
    if (batch) {
        if (!yyjson_is_arr(batch)) {
            rc = 400;
        } else {
            size_t cnt = yyjson_arr_size(batch);
            if (cnt == 0) rc = 400;
            else if (cnt > FLEET_BENCH_REPORT_BATCH_MAX) {
                rc = 400;
                err = "too_many";
            } else {
                for (size_t i = 0; i < cnt; ++i) {
                    yyjson_val *o = yyjson_arr_get(batch, i);
                    if (!bench_entry_parse(o, &entries[i], &why)) {
                        rc = 400;
                        err = why ? why : "bad_request";
                        break;
                    }
                    n++;
                }
            }
        }
    } else if (!bench_entry_parse(root, &entries[0], &why)) {
        rc = 400;
        err = why ? why : "bad_request";
    } else {
        n = 1;
    }

    /* Node must be known to the hub (online, stale or remembered). */
    for (size_t i = 0; i < n && !rc; ++i) {
        uint8_t nid[FLEET_NODE_ID_LEN];
        if (fleet_hex_to_id(entries[i].node_id_hex, nid) != FLEET_OK ||
            !node_find(nid)) {
            rc = 404;
            err = "unknown_rig";
        }
    }

    /* Capacity check before applying so a full store is atomic too. */
    if (!rc) {
        uint32_t added = 0;
        for (size_t i = 0; i < n; ++i) {
            if (bench_find(entries[i].node_id_hex, entries[i].device_key,
                           entries[i].algo))
                continue;
            bool dup = false;
            for (size_t j = 0; j < i; ++j) {
                if (strcmp(entries[j].node_id_hex,
                           entries[i].node_id_hex) == 0 &&
                    strcmp(entries[j].device_key,
                           entries[i].device_key) == 0 &&
                    strcmp(entries[j].algo, entries[i].algo) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup) added++;
        }
        if (H.bench_count + added > FLEET_HUB_BENCH_MAX) {
            rc = 400;
            err = "store_full";
        }
    }
    yyjson_doc_free(doc);

    if (rc != 0) {
        respond_err_token(c, rc, err);
        return;
    }

    const char *def_src = (admin_ok && !worker_ok) ? "manual" : "local";
    for (size_t i = 0; i < n; ++i) {
        if (!entries[i].source[0])
            snprintf(entries[i].source, sizeof entries[i].source, "%s",
                     def_src);
        entries[i].updated_at = wall_ms();
        if (bench_upsert(&entries[i]) != 0) {
            respond_err_token(c, 400, "store_full");
            return;
        }
    }
    if (n) {
        H.state_dirty = true;
        state_save();
    }

    char out[128];
    int ol = snprintf(out, sizeof out,
                      "{\"ok\":true,\"upserted\":%zu,\"total\":%u}",
                      n, H.bench_count);
    respond(c, 200, CT_JSON, out, (size_t)ol, NULL);
}

/* DELETE /api/v1/benchmarks — admin-auth clear for a rig (optionally
 * narrowed by device_key/algo) or {"all":true} to wipe the private store. */
static void h_benchmarks_delete(conn_t *c, const char *body, size_t blen)
{
    static const char err_bad[] = "{\"error\":\"bad_request\"}";
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED),
                NULL);
        return;
    }
    if (blen == 0 || blen > BODY_MAX) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    bool ok = root && yyjson_is_obj(root);
    bool all = false;
    char hex[2 * FLEET_NODE_ID_LEN + 1] = "";
    char dkey[FLEET_BENCH_DEVICE_KEY_MAX] = "";
    char algo[FLEET_BENCH_ALGO_MAX] = "";
    if (ok) {
        yyjson_val *v;
        if ((v = yyjson_obj_get(root, "all"))) {
            if (!yyjson_is_bool(v)) ok = false;
            else all = yyjson_get_bool(v);
        }
        if ((v = yyjson_obj_get(root, "id")) ||
            (v = yyjson_obj_get(root, "node_id"))) {
            if (!yyjson_is_str(v) ||
                yyjson_get_len(v) != 2 * FLEET_NODE_ID_LEN) ok = false;
            else {
                memcpy(hex, yyjson_get_str(v), 2 * FLEET_NODE_ID_LEN);
                hex[2 * FLEET_NODE_ID_LEN] = '\0';
            }
        }
        if ((v = yyjson_obj_get(root, "device_key"))) {
            size_t l = yyjson_is_str(v) ? yyjson_get_len(v) : 0;
            if (!yyjson_is_str(v) || l == 0 || l >= sizeof dkey) ok = false;
            else {
                memcpy(dkey, yyjson_get_str(v), l);
                dkey[l] = '\0';
                if (!bench_device_key_valid(dkey)) ok = false;
            }
        }
        if ((v = yyjson_obj_get(root, "algo"))) {
            size_t l = yyjson_is_str(v) ? yyjson_get_len(v) : 0;
            if (!yyjson_is_str(v) || l == 0 || l >= sizeof algo ||
                !algo_known(yyjson_get_str(v))) {
                ok = false;
            } else {
                memcpy(algo, yyjson_get_str(v), l);
                algo[l] = '\0';
            }
        }
    }
    yyjson_doc_free(doc);
    uint8_t nid[FLEET_NODE_ID_LEN];
    if (ok) {
        if (all) {
            if (hex[0] || dkey[0] || algo[0]) ok = false;
        } else {
            if (!hex[0] || fleet_hex_to_id(hex, nid) != FLEET_OK)
                ok = false;
            else
                fleet_id_to_hex(nid, hex);
        }
    }
    if (!ok) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }

    uint32_t removed = 0, w = 0;
    for (uint32_t i = 0; i < H.bench_count; ++i) {
        const fleet_bench_entry_t *e = &H.bench[i];
        bool match = all ||
            (strcmp(e->node_id_hex, hex) == 0 &&
             (!dkey[0] || strcmp(e->device_key, dkey) == 0) &&
             (!algo[0] || strcmp(e->algo, algo) == 0));
        if (match) {
            removed++;
            continue;
        }
        if (w != i) H.bench[w] = H.bench[i];
        w++;
    }
    H.bench_count = w;
    if (removed) {
        H.state_dirty = true;
        state_save();
    }
    char out[128];
    int ol = snprintf(out, sizeof out,
                      "{\"ok\":true,\"removed\":%u,\"total\":%u}",
                      removed, H.bench_count);
    respond(c, 200, CT_JSON, out, (size_t)ol, NULL);
}

/* POST /api/v1/benchmarks/prefs — admin-auth update of the two public-DB
 * opt-ins (both default false) and the public DB URL. */
static void h_benchmark_prefs(conn_t *c, const char *body, size_t blen)
{
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED),
                NULL);
        return;
    }
    if (blen == 0 || blen > BODY_MAX) {
        respond_err_token(c, 400, "bad_request");
        return;
    }
    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond_err_token(c, 400, "bad_request");
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    fleet_bench_prefs_t np = H.bench_prefs;
    bool any = false;
    const char *err = "bad_request";
    int rc = 0;
    if (!root || !yyjson_is_obj(root)) {
        rc = 400;
    } else {
        yyjson_val *v;
        if ((v = yyjson_obj_get(root, "share_public"))) {
            if (!yyjson_is_bool(v)) rc = 400;
            else {
                np.share_public = yyjson_get_bool(v);
                any = true;
            }
        }
        if (!rc && (v = yyjson_obj_get(root, "use_public_fallback"))) {
            if (!yyjson_is_bool(v)) rc = 400;
            else {
                np.use_public_fallback = yyjson_get_bool(v);
                any = true;
            }
        }
        if (!rc && (v = yyjson_obj_get(root, "public_db_url"))) {
            if (!yyjson_is_str(v)) {
                rc = 400;
            } else {
                size_t l = yyjson_get_len(v);
                if (l >= sizeof np.public_db_url) {
                    rc = 400;
                    err = "bad_url";
                } else if (l == 0) {
                    snprintf(np.public_db_url, sizeof np.public_db_url,
                             "%s", FLEET_DEFAULT_PUBLIC_BENCH_URL);
                    any = true;
                } else {
                    char url[256];
                    memcpy(url, yyjson_get_str(v), l);
                    url[l] = '\0';
                    if (!bench_url_valid(url)) {
                        rc = 400;
                        err = "bad_url";
                    } else {
                        snprintf(np.public_db_url,
                                 sizeof np.public_db_url, "%s", url);
                        any = true;
                    }
                }
            }
        }
        if (!rc && (v = yyjson_obj_get(root, "power_usd_kwh"))) {
            if (!yyjson_is_num(v)) {
                rc = 400;
                err = "bad_power_price";
            } else {
                double kwh = yyjson_get_num(v);
                if (!(kwh >= 0.0 && kwh <= 1e6)) {
                    rc = 400;
                    err = "bad_power_price";
                } else {
                    np.power_usd_kwh = kwh;
                    any = true;
                }
            }
        }
        if (!rc && !any) rc = 400;
    }
    yyjson_doc_free(doc);
    if (rc != 0) {
        respond_err_token(c, rc, err);
        return;
    }
    bool prev_fb = H.bench_prefs.use_public_fallback;
    bool url_changed =
        strcmp(H.bench_prefs.public_db_url, np.public_db_url) != 0;
    H.bench_prefs = np;
    if (!np.use_public_fallback) {
        public_bench_clear();
        H.public_next_check_ms = 0;
    } else if (!prev_fb || url_changed) {
        if (url_changed) public_bench_clear();
        H.public_next_check_ms = H.now_ms + 1000ull;
    }
    H.state_dirty = true;
    state_save();

    yyjson_mut_doc *out = yyjson_mut_doc_new(NULL);
    if (!out) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *r = yyjson_mut_obj(out);
    yyjson_mut_doc_set_root(out, r);
    yyjson_mut_obj_add_bool(out, r, "ok", true);
    yyjson_mut_val *po = yyjson_mut_obj_add_obj(out, r, "prefs");
    if (!po) {
        yyjson_mut_doc_free(out);
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    bench_prefs_add_json(out, po);
    {
        size_t len = 0;
        char *s = yyjson_mut_write(out, 0, &len);
        yyjson_mut_doc_free(out);
        if (!s) {
            respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
            return;
        }
        respond(c, 200, CT_JSON, s, len, NULL);
        free(s);
    }
}

/* POST /api/v1/benchmarks/sync — admin-auth manual sync/upload trigger.
 * Returns 400 sync_disabled when both sharing opt-ins are false. */
static void h_benchmark_sync(conn_t *c)
{
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED),
                NULL);
        return;
    }
    if (!H.bench_prefs.share_public && !H.bench_prefs.use_public_fallback) {
        respond_err_token(c, 400, "sync_disabled");
        return;
    }
    char err[192] = "";
    size_t uploaded = 0, fetched = 0;
    int rc = public_bench_sync(err, sizeof err, &uploaded, &fetched);
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_bool(doc, root, "ok", rc == 0);
    if (rc != 0) {
        yyjson_mut_obj_add_strcpy(doc, root, "error", "sync_failed");
        yyjson_mut_obj_add_strcpy(doc, root, "detail",
                                  err[0] ? err : "sync failed");
    }
    yyjson_mut_obj_add_uint(doc, root, "uploaded", uploaded);
    yyjson_mut_obj_add_uint(doc, root, "fetched", fetched);
    yyjson_mut_obj_add_uint(doc, root, "public_count",
                            H.public_bench_count);
    yyjson_mut_obj_add_strcpy(doc, root, "public_status",
                              public_bench_status_str());
    yyjson_mut_obj_add_strcpy(doc, root, "public_last_error",
                              H.public_error);
    yyjson_mut_obj_add_bool(doc, root, "share_public",
                            H.bench_prefs.share_public);
    yyjson_mut_obj_add_bool(doc, root, "use_public_fallback",
                            H.bench_prefs.use_public_fallback);
    yyjson_mut_obj_add_strcpy(doc, root, "public_db_url",
                              H.bench_prefs.public_db_url);
    size_t len = 0;
    char *s = yyjson_mut_write(doc, 0, &len);
    yyjson_mut_doc_free(doc);
    if (!s) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    respond(c, rc == 0 ? 200 : 502, CT_JSON, s, len, NULL);
    free(s);
}

/* POST /api/v1/rig/benchmark — admin-auth enqueue of FLEET_CMD_BENCHMARK
 * (MS2). Body: {"node":"<32hex>", "algos":[...]?, "duration_s":20?,
 * "include_gpu":true?, "include_cpu":true?}. Defaults: every known algo,
 * 20 s, both lanes. The resolved plan is snapshotted in H.bench_plans[] and
 * the compact per-node queue carries only its slot index. */
static void h_rig_benchmark(conn_t *c, const char *body, size_t blen)
{
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED),
                NULL);
        return;
    }
    if (blen == 0 || blen > BODY_MAX) {
        respond_err_token(c, 400, "bad_request");
        return;
    }
    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond_err_token(c, 400, "bad_request");
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    bench_plan_t plan;
    memset(&plan, 0, sizeof plan);
    plan.duration_s = 20;
    plan.include_gpu = true;
    plan.include_cpu = true;
    char node_hex[33] = "";
    const char *err = "bad_request";
    int rc = 0;
    if (!root || !yyjson_is_obj(root)) {
        rc = 400;
    } else {
        yyjson_val *v = yyjson_obj_get(root, "node");
        if (!v) v = yyjson_obj_get(root, "id");
        if (!v || !yyjson_is_str(v) ||
            yyjson_get_len(v) != 32) {
            rc = 400;
            err = "bad_node_id";
        } else {
            memcpy(node_hex, yyjson_get_str(v), 32);
            node_hex[32] = '\0';
            uint8_t id[FLEET_NODE_ID_LEN];
            if (fleet_hex_to_id(node_hex, id) != FLEET_OK) {
                rc = 400;
                err = "bad_node_id";
            } else {
                fleet_id_to_hex(id, node_hex);
            }
        }

        if (!rc && (v = yyjson_obj_get(root, "duration_s"))) {
            if (!yyjson_is_int(v)) {
                rc = 400;
                err = "bad_duration";
            } else {
                int64_t d = yyjson_get_int(v);
                if (d < (int64_t)FLEET_BENCH_DURATION_MIN ||
                    d > (int64_t)FLEET_BENCH_DURATION_MAX) {
                    rc = 400;
                    err = "bad_duration";
                } else {
                    plan.duration_s = (uint16_t)d;
                }
            }
        }

        if (!rc && (v = yyjson_obj_get(root, "include_gpu"))) {
            if (!yyjson_is_bool(v)) rc = 400;
            else plan.include_gpu = yyjson_get_bool(v);
        }
        if (!rc && (v = yyjson_obj_get(root, "include_cpu"))) {
            if (!yyjson_is_bool(v)) rc = 400;
            else plan.include_cpu = yyjson_get_bool(v);
        }
        if (!rc && !plan.include_gpu && !plan.include_cpu) {
            rc = 400;
            err = "no_lanes";
        }

        if (!rc && (v = yyjson_obj_get(root, "algos"))) {
            if (!v || !yyjson_is_arr(v) || yyjson_arr_size(v) == 0 ||
                yyjson_arr_size(v) > FLEET_BENCH_MAX_ALGOS) {
                rc = 400;
                err = "bad_algos";
            } else {
                size_t n = yyjson_arr_size(v);
                for (size_t i = 0; i < n && !rc; ++i) {
                    yyjson_val *av = yyjson_arr_get(v, i);
                    if (!av || !yyjson_is_str(av)) {
                        rc = 400;
                        err = "bad_algos";
                        break;
                    }
                    size_t al = yyjson_get_len(av);
                    char name[FLEET_BENCH_ALGO_LEN];
                    if (al == 0 || al >= sizeof name) {
                        rc = 400;
                        err = "unknown_algo";
                        break;
                    }
                    memcpy(name, yyjson_get_str(av), al);
                    name[al] = '\0';
                    if (!fleet_algo_known(name)) {
                        rc = 400;
                        err = "unknown_algo";
                        break;
                    }
                    bool dup = false;
                    for (uint8_t j = 0; j < plan.algo_count; ++j)
                        if (strcmp(plan.algos[j], name) == 0) dup = true;
                    if (dup) continue;
                    memcpy(plan.algos[plan.algo_count], name, al + 1);
                    plan.algo_count++;
                }
                if (!rc && plan.algo_count == 0) {
                    rc = 400;
                    err = "bad_algos";
                }
            }
        } else if (!rc) {
            for (size_t i = 0; i < FLEET_ALGO_COUNT &&
                               plan.algo_count < FLEET_BENCH_MAX_ALGOS; ++i) {
                snprintf(plan.algos[plan.algo_count],
                         FLEET_BENCH_ALGO_LEN, "%s",
                         fleet_algo_table[i]);
                plan.algo_count++;
            }
        }
    }
    yyjson_doc_free(doc);
    if (rc != 0) {
        respond_err_token(c, rc, err);
        return;
    }

    uint8_t id[FLEET_NODE_ID_LEN];
    if (fleet_hex_to_id(node_hex, id) != FLEET_OK) {
        respond_err_token(c, 400, "bad_node_id");
        return;
    }
    node_slot_t *n = node_find(id);
    if (!n) {
        respond_err_token(c, 404, "unknown_rig");
        return;
    }

    uint8_t slot = (uint8_t)(H.bench_plan_wr++ % 32u);
    H.bench_plans[slot] = plan;
    qcmd_t cmd;
    memset(&cmd, 0, sizeof cmd);
    cmd.type = (uint8_t)FLEET_CMD_BENCHMARK;
    cmd.gpu_id = FLEET_CMD_ALL_GPUS;
    cmd.bench_slot = slot;
    cmd.cmd_id = H.cmd_next++;
    unsigned dropped = 0;
    cmd_enqueue(n, &cmd, &dropped);

    char out[256];
    int ol = snprintf(out, sizeof out,
                      "{\"ok\":true,\"queued\":1,\"duration_s\":%u,"
                      "\"algos\":%u,\"include_gpu\":%s,\"include_cpu\":%s}",
                      (unsigned)plan.duration_s,
                      (unsigned)plan.algo_count,
                      plan.include_gpu ? "true" : "false",
                      plan.include_cpu ? "true" : "false");
    respond(c, 200, CT_JSON, out, (size_t)ol, NULL);
}

/* ------------------------------------------- market feed handlers (MS3) */

static void market_emit_json(yyjson_mut_doc *doc, yyjson_mut_val *root)
{
    market_sync_active();
    yyjson_mut_val *arr = yyjson_mut_obj_add_arr(doc, root, "coins");
    if (!arr) return;
    uint64_t now_s = (uint64_t)time(NULL);
    uint64_t stale_s = market_stale_ms() / 1000ull;
    for (size_t i = 0;; ++i) {
        const char *id = NULL, *display = NULL, *algo = NULL;
        bool gpu = false, cpu = false;
        if (!market_active_at(i, &id, &display, &algo, &gpu, &cpu)) break;
        const coin_market_t *e = market_find(id);
        const fleet_coin_t *fc = fleet_coin_find(id);
        double bt = e ? e->block_time_s : (fc ? fc->block_time_s : 0.0);
        double br = e ? e->block_reward : (fc ? fc->block_reward : 0.0);
        double em = e ? e->emission_24h
                      : (bt > 0.0 ? (86400.0 / bt) * br : 0.0);
        bool stale = true;
        if (e && e->fetched_at > 0) {
            stale = e->stale ||
                (stale_s && now_s > e->fetched_at + stale_s);
        }
        const fleet_spec_override_t *so = spec_find(id, false);
        bool spec_enabled = so ? so->spec_enabled : spec_default_enabled(id);
        double spec_price = so ? so->spec_price_usd : 0.0;
        double spec_hash = so ? so->nethash_override_hs : 0.0;

        yyjson_mut_val *o = yyjson_mut_arr_add_obj(doc, arr);
        if (!o) return;
        yyjson_mut_obj_add_strn(doc, o, "id", id, strlen(id));
        yyjson_mut_obj_add_strn(doc, o, "display", display, strlen(display));
        yyjson_mut_obj_add_strn(doc, o, "algo", algo, strlen(algo));
        yyjson_mut_obj_add_bool(doc, o, "gpu", gpu);
        yyjson_mut_obj_add_bool(doc, o, "cpu", cpu);
        yyjson_mut_obj_add_real(doc, o, "nethash_hs",
                                e ? e->nethash_hs : 0.0);
        yyjson_mut_obj_add_real(doc, o, "difficulty",
                                e ? e->difficulty : 0.0);
        yyjson_mut_obj_add_real(doc, o, "block_time_s", bt);
        yyjson_mut_obj_add_real(doc, o, "block_reward", br);
        yyjson_mut_obj_add_real(doc, o, "emission_24h", em);
        yyjson_mut_obj_add_real(doc, o, "price_usd",
                                e ? e->price_usd : 0.0);
        bool listed = e ? e->listed : false;
        yyjson_mut_obj_add_bool(doc, o, "listed", listed);
        yyjson_mut_obj_add_bool(doc, o, "spec_eligible", !listed);
        yyjson_mut_obj_add_uint(doc, o, "fetched_at",
                                e ? e->fetched_at : 0);
        yyjson_mut_obj_add_bool(doc, o, "stale", stale);
        yyjson_mut_val *sp = yyjson_mut_obj_add_obj(doc, o, "spec");
        if (!sp) return;
        yyjson_mut_obj_add_bool(doc, sp, "enabled", spec_enabled);
        yyjson_mut_obj_add_real(doc, sp, "price_usd", spec_price);
        yyjson_mut_obj_add_real(doc, sp, "nethash_override_hs", spec_hash);
    }
    const char *status = market_status_str();
    yyjson_mut_obj_add_uint(doc, root, "last_fetched_at",
                            H.market_last_fetched);
    yyjson_mut_obj_add_uint(doc, root, "updated_at", H.market_updated_at);
    yyjson_mut_obj_add_strn(doc, root, "status", status, strlen(status));
    yyjson_mut_obj_add_bool(doc, root, "stale",
                            strcmp(status, "stale") == 0 ||
                            strcmp(status, "error") == 0);
    yyjson_mut_obj_add_strn(doc, root, "last_error", H.market_error,
                            strlen(H.market_error));
    const char *url = H.cfg.market_url[0] ? H.cfg.market_url
                                          : FLEET_DEFAULT_MARKET_URL;
    yyjson_mut_obj_add_strn(doc, root, "market_url", url, strlen(url));
    yyjson_mut_obj_add_uint(doc, root, "refresh_interval_s",
                            market_interval_ms() / 1000ull);
}

static void h_market_get(conn_t *c)
{
    if (H.cfg.read_only_proxy && c->have_xff) {
        static const char err[] = "{\"error\":\"read_only_demo\"}";
        respond(c, 403, CT_JSON, err, sizeof err - 1, NULL);
        return;
    }
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    market_emit_json(doc, root);
    size_t len = 0;
    char *s = yyjson_mut_write(doc, 0, &len);
    yyjson_mut_doc_free(doc);
    if (!s) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    respond(c, 200, CT_JSON, s, len, NULL);
    free(s);
}

/* ------------------------------------------- gross yield handler (MS4) */

static int yield_rig_sort_cmp(const void *a, const void *b)
{
    const fleet_yield_rig_in_t *x = (const fleet_yield_rig_in_t *)a;
    const fleet_yield_rig_in_t *y = (const fleet_yield_rig_in_t *)b;
    int rc = strcmp(x->node_id_hex, y->node_id_hex);
    if (rc) return rc;
    return strcmp(x->hostname, y->hostname);
}

/* GET /api/v1/yield — per-rig and per-device (GPU/CPU) gross-profit
 * advisory built from active coins, the market cache, spec overrides,
 * private benchmark results and live telemetry. Private data: blocked for
 * proxied read-only/demo requests. */
static void h_yield_get(conn_t *c)
{
    if (H.cfg.read_only_proxy && c->have_xff) {
        static const char err[] = "{\"error\":\"read_only_demo\"}";
        respond(c, 403, CT_JSON, err, sizeof err - 1, NULL);
        return;
    }
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    market_sync_active();

    fleet_yield_coin_in_t coins[FLEET_YIELD_MAX_COINS];
    size_t ncoins = 0;
    uint64_t now_s = (uint64_t)time(NULL);
    uint64_t stale_s = market_stale_ms() / 1000ull;
    memset(coins, 0, sizeof coins);
    for (size_t i = 0; i < FLEET_YIELD_MAX_COINS; ++i) {
        const char *id = NULL, *display = NULL, *algo = NULL;
        bool gpu = false, cpu = false;
        if (!market_active_at(i, &id, &display, &algo, &gpu, &cpu)) break;
        fleet_yield_coin_in_t *ci = &coins[ncoins++];
        snprintf(ci->coin_id, sizeof ci->coin_id, "%s", id);
        snprintf(ci->display, sizeof ci->display, "%s", display);
        snprintf(ci->algo, sizeof ci->algo, "%s", algo);
        ci->gpu = gpu;
        ci->cpu = cpu;
        const coin_market_t *e = market_find(id);
        const fleet_coin_t *fc = fleet_coin_find(id);
        double bt = e ? e->block_time_s : (fc ? fc->block_time_s : 0.0);
        double br = e ? e->block_reward : (fc ? fc->block_reward : 0.0);
        ci->block_time_s = bt;
        ci->block_reward = br;
        ci->emission_24h = e ? e->emission_24h
                             : (bt > 0.0 ? (86400.0 / bt) * br : 0.0);
        ci->nethash_hs = e ? e->nethash_hs : 0.0;
        ci->price_usd = e ? e->price_usd : 0.0;
        ci->listed = e ? e->listed : false;
        bool stale = true;
        if (e && e->fetched_at > 0) {
            stale = e->stale ||
                (stale_s && now_s > e->fetched_at + stale_s);
        }
        ci->stale = stale;
        const fleet_spec_override_t *so = spec_find(id, false);
        ci->spec_enabled = so ? so->spec_enabled
                              : spec_default_enabled(id);
        ci->spec_price_usd = so ? so->spec_price_usd : 0.0;
        ci->nethash_override_hs = so ? so->nethash_override_hs : 0.0;
    }

    size_t nrigs = 0;
    for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i)
        if (H.nodes[i].used) nrigs++;

    fleet_yield_rig_in_t *rigs = NULL;
    if (nrigs) {
        rigs = calloc(nrigs, sizeof *rigs);
        if (!rigs) {
            respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
            return;
        }
    }
    size_t ri = 0;
    for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i) {
        const node_slot_t *s = &H.nodes[i];
        if (!s->used) continue;
        fleet_yield_rig_in_t *r = &rigs[ri++];
        fleet_id_to_hex(s->tele.node_id, r->node_id_hex);
        snprintf(r->hostname, sizeof r->hostname, "%s", s->tele.hostname);
        r->online = strcmp(node_status(s), "online") == 0;
        snprintf(r->current_algo, sizeof r->current_algo, "%s",
                 s->tele.algo);
        uint32_t nd = 0;
        for (uint32_t g = 0; g < s->tele.gpu_count &&
                             nd + 1 < FLEET_YIELD_MAX_DEVICES; ++g) {
            const fleet_gpu_t *tg = &s->tele.gpus[g];
            fleet_yield_device_in_t *d = &r->devices[nd++];
            snprintf(d->device_key, sizeof d->device_key, "gpu:%d", tg->id);
            snprintf(d->device_model, sizeof d->device_model, "%s",
                     tg->name);
            d->is_cpu = false;
            d->live_rate_hs = r->online ? (double)tg->rate_hs : 0.0;
            d->live_power_w = r->online ? tg->power_w : 0.0;
            snprintf(d->live_algo, sizeof d->live_algo, "%s", s->tele.algo);
        }
        if (nd < FLEET_YIELD_MAX_DEVICES) {
            fleet_yield_device_in_t *d = &r->devices[nd++];
            snprintf(d->device_key, sizeof d->device_key, "cpu");
            snprintf(d->device_model, sizeof d->device_model, "%s",
                     s->tele.cpu_model[0] ? s->tele.cpu_model : "CPU");
            d->is_cpu = true;
            d->live_rate_hs = r->online ? s->tele.cpu_khs * 1000.0 : 0.0;
            d->live_power_w = 0.0;
            snprintf(d->live_algo, sizeof d->live_algo, "%s",
                     s->tele.cpu_algo);
        }
        r->device_count = nd;
    }
    if (nrigs > 1) qsort(rigs, nrigs, sizeof *rigs, yield_rig_sort_cmp);

    fleet_yield_input_t yin;
    memset(&yin, 0, sizeof yin);
    yin.coins = coins;
    yin.coin_count = ncoins;
    yin.bench = H.bench;
    yin.bench_count = H.bench_count;
    yin.public_bench = H.bench_prefs.use_public_fallback
                           ? H.public_bench : NULL;
    yin.public_bench_count = H.bench_prefs.use_public_fallback
                                 ? H.public_bench_count : 0;
    yin.use_public_fallback = H.bench_prefs.use_public_fallback;
    yin.rigs = rigs;
    yin.rig_count = nrigs;
    yin.power_usd_kwh = H.bench_prefs.power_usd_kwh;

    fleet_yield_result_t yres;
    memset(&yres, 0, sizeof yres);
    if (fleet_yield_compute(&yin, &yres) != 0) {
        free(rigs);
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    free(rigs);

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        fleet_yield_free(&yres);
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool oom = false;
    yyjson_mut_obj_add_uint(doc, root, "v", FLEET_PROTO_VERSION);
    yyjson_mut_obj_add_uint(doc, root, "now_ms", H.now_ms);
    yyjson_mut_obj_add_bool(doc, root, "use_public_fallback",
                            H.bench_prefs.use_public_fallback);
    yyjson_mut_obj_add_uint(doc, root, "public_benchmarks_count",
                            H.bench_prefs.use_public_fallback
                                ? H.public_bench_count : 0);
    yyjson_mut_obj_add_strcpy(doc, root, "public_status",
                              public_bench_status_str());
    yyjson_mut_obj_add_strcpy(doc, root, "public_last_error",
                              H.public_error);
    yyjson_mut_obj_add_strcpy(doc, root, "market_status",
                              market_status_str());
    yyjson_mut_obj_add_real(doc, root, "current_gp_usd_day",
                            yres.current_gp_usd_day);
    yyjson_mut_obj_add_real(doc, root, "best_gp_usd_day",
                            yres.best_gp_usd_day);
    yyjson_mut_obj_add_real(doc, root, "delta_usd_day",
                            yres.delta_usd_day);
    yyjson_mut_obj_add_real(doc, root, "delta_pct", yres.delta_pct);
    yyjson_mut_obj_add_real(doc, root, "power_usd_kwh",
                            H.bench_prefs.power_usd_kwh);

    yyjson_mut_val *rigs_json = yyjson_mut_obj_add_arr(doc, root, "rigs");
    if (!rigs_json) oom = true;
    for (size_t r = 0; !oom && r < yres.rig_count; ++r) {
        const fleet_yield_rig_out_t *ro = &yres.rigs[r];
        yyjson_mut_val *rj = yyjson_mut_arr_add_obj(doc, rigs_json);
        if (!rj) { oom = true; break; }
        yyjson_mut_obj_add_strcpy(doc, rj, "id", ro->node_id_hex);
        yyjson_mut_obj_add_strcpy(doc, rj, "hostname", ro->hostname);
        yyjson_mut_obj_add_bool(doc, rj, "online", ro->online);
        yyjson_mut_obj_add_strcpy(doc, rj, "current_coin",
                                  ro->current_coin);
        yyjson_mut_obj_add_real(doc, rj, "current_gp_usd_day",
                                ro->current_gp_usd_day);
        yyjson_mut_obj_add_strcpy(doc, rj, "best_coin", ro->best_coin);
        yyjson_mut_obj_add_real(doc, rj, "best_gp_usd_day",
                                ro->best_gp_usd_day);
        yyjson_mut_obj_add_real(doc, rj, "delta_usd_day",
                                ro->delta_usd_day);
        yyjson_mut_obj_add_real(doc, rj, "delta_pct", ro->delta_pct);
        yyjson_mut_val *dj = yyjson_mut_obj_add_arr(doc, rj, "devices");
        if (!dj) { oom = true; break; }
        for (uint32_t d = 0; d < ro->device_count; ++d) {
            const fleet_yield_device_out_t *dout = &ro->devices[d];
            yyjson_mut_val *doj = yyjson_mut_arr_add_obj(doc, dj);
            if (!doj) { oom = true; break; }
            yyjson_mut_obj_add_strcpy(doc, doj, "device_key",
                                      dout->device_key);
            yyjson_mut_obj_add_strcpy(doc, doj, "device_model",
                                      dout->device_model);
            yyjson_mut_obj_add_bool(doc, doj, "is_cpu", dout->is_cpu);
            yyjson_mut_obj_add_strcpy(doc, doj, "current_coin",
                                      dout->current_coin);
            yyjson_mut_obj_add_real(doc, doj, "current_gp_usd_day",
                                    dout->current_gp_usd_day);
            yyjson_mut_obj_add_strcpy(doc, doj, "best_coin",
                                      dout->best_coin);
            yyjson_mut_obj_add_real(doc, doj, "best_gp_usd_day",
                                    dout->best_gp_usd_day);
            yyjson_mut_obj_add_real(doc, doj, "delta_usd_day",
                                    dout->delta_usd_day);
            yyjson_mut_obj_add_real(doc, doj, "delta_pct",
                                    dout->delta_pct);
            bool has_rated = false;
            for (uint32_t o = 0; o < dout->option_count; ++o) {
                if (dout->options[o].rate_hs > 0.0 &&
                    strcmp(dout->options[o].rate_source,
                           "unbenchmarked") != 0) {
                    has_rated = true;
                    break;
                }
            }
            yyjson_mut_obj_add_bool(doc, doj, "needs_benchmark",
                                    !has_rated);
            yyjson_mut_val *oj = yyjson_mut_obj_add_arr(doc, doj,
                                                       "options");
            if (!oj) { oom = true; break; }
            for (uint32_t o = 0; o < dout->option_count; ++o) {
                const fleet_yield_option_t *opt = &dout->options[o];
                yyjson_mut_val *oobj = yyjson_mut_arr_add_obj(doc, oj);
                if (!oobj) { oom = true; break; }
                yyjson_mut_obj_add_strcpy(doc, oobj, "coin_id",
                                          opt->coin_id);
                yyjson_mut_obj_add_strcpy(doc, oobj, "display",
                                          opt->display);
                yyjson_mut_obj_add_strcpy(doc, oobj, "algo", opt->algo);
                yyjson_mut_obj_add_real(doc, oobj, "rate_hs",
                                        opt->rate_hs);
                yyjson_mut_obj_add_strcpy(doc, oobj, "rate_source",
                                          opt->rate_source);
                yyjson_mut_obj_add_real(doc, oobj, "power_w",
                                        opt->power_w);
                yyjson_mut_obj_add_real(doc, oobj, "coins_day",
                                        opt->coins_day);
                yyjson_mut_obj_add_real(doc, oobj, "gp_usd_day",
                                        opt->gp_usd_day);
                yyjson_mut_obj_add_real(doc, oobj, "power_usd_day",
                                        opt->power_usd_day);
                yyjson_mut_obj_add_real(doc, oobj, "np_usd_day",
                                        opt->np_usd_day);
                yyjson_mut_obj_add_strcpy(doc, oobj, "market_status",
                                          opt->market_status);
            }
        }
    }
    fleet_yield_free(&yres);

    if (oom) {
        yyjson_mut_doc_free(doc);
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    size_t len = 0;
    char *s = yyjson_mut_write(doc, 0, &len);
    yyjson_mut_doc_free(doc);
    if (!s) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    respond(c, 200, CT_JSON, s, len, NULL);
    free(s);
}

static void h_market_refresh(conn_t *c)
{
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED),
                NULL);
        return;
    }
    if (H.cfg.no_market_check) {
        respond_err_token(c, 400, "market_check_disabled");
        return;
    }
    char err[160] = "";
    if (market_fetch_now(err, sizeof err) == 0) {
        static const char ok[] = "{\"ok\":true,\"status\":\"ok\"}";
        respond(c, 200, CT_JSON, ok, sizeof ok - 1, NULL);
        return;
    }
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 502, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_strn(doc, root, "error", "market_fetch_failed",
                            strlen("market_fetch_failed"));
    yyjson_mut_obj_add_strn(doc, root, "detail", err, strlen(err));
    const char *st = market_status_str();
    yyjson_mut_obj_add_strn(doc, root, "status", st, strlen(st));
    size_t len = 0;
    char *s = yyjson_mut_write(doc, 0, &len);
    yyjson_mut_doc_free(doc);
    if (!s) {
        respond(c, 502, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    respond(c, 502, CT_JSON, s, len, NULL);
    free(s);
}

static void h_market_spec(conn_t *c, const char *body, size_t blen)
{
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED),
                NULL);
        return;
    }
    if (blen == 0 || blen > BODY_MAX) {
        respond_err_token(c, 400, "bad_request");
        return;
    }
    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond_err_token(c, 400, "bad_request");
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    char id[FLEET_NAME_MAX] = "";
    int rc = 0;
    const char *err = "bad_request";
    bool have_any = false;
    fleet_spec_override_t np;
    memset(&np, 0, sizeof np);
    if (!root || !yyjson_is_obj(root)) {
        rc = 400;
    } else {
        yyjson_val *v = yyjson_obj_get(root, "coin");
        if (!v) v = yyjson_obj_get(root, "id");
        if (!v || !yyjson_is_str(v) || yyjson_get_len(v) == 0 ||
            yyjson_get_len(v) >= sizeof id) {
            rc = 400;
            err = "bad_coin";
        } else {
            memcpy(id, yyjson_get_str(v), yyjson_get_len(v));
            id[yyjson_get_len(v)] = '\0';
            if (!market_active_exists(id)) {
                rc = 404;
                err = "unknown_coin";
            }
        }
        if (!rc) {
            const fleet_spec_override_t *cur = spec_find(id, false);
            if (cur) {
                np = *cur;
            } else {
                snprintf(np.coin_id, sizeof np.coin_id, "%s", id);
                np.spec_enabled = spec_default_enabled(id);
            }
        }
        if (!rc && (v = yyjson_obj_get(root, "spec_enabled"))) {
            if (!yyjson_is_bool(v)) rc = 400;
            else {
                np.spec_enabled = yyjson_get_bool(v);
                have_any = true;
            }
        }
        if (!rc && (v = yyjson_obj_get(root, "spec_price_usd"))) {
            if (yyjson_is_null(v)) {
                np.spec_price_usd = 0.0;
                have_any = true;
            } else if (!market_num(v, 0.0, 1e12, &np.spec_price_usd)) {
                rc = 400;
            } else {
                have_any = true;
            }
        }
        if (!rc && (v = yyjson_obj_get(root, "nethash_override_hs"))) {
            if (yyjson_is_null(v)) {
                np.nethash_override_hs = 0.0;
                have_any = true;
            } else if (!market_num(v, 0.0, 1e30,
                                   &np.nethash_override_hs)) {
                rc = 400;
            } else {
                have_any = true;
            }
        }
        if (!rc && !have_any) rc = 400;
    }
    yyjson_doc_free(doc);
    if (rc != 0) {
        respond_err_token(c, rc, err);
        return;
    }
    fleet_spec_override_t *dst = spec_find(id, true);
    if (!dst) {
        respond_err_token(c, 500, "store_full");
        return;
    }
    *dst = np;
    H.state_dirty = true;
    state_save();

    yyjson_mut_doc *out = yyjson_mut_doc_new(NULL);
    if (!out) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *r = yyjson_mut_obj(out);
    yyjson_mut_doc_set_root(out, r);
    yyjson_mut_obj_add_bool(out, r, "ok", true);
    yyjson_mut_obj_add_strn(out, r, "coin", id, strlen(id));
    yyjson_mut_val *sp = yyjson_mut_obj_add_obj(out, r, "spec");
    if (!sp) {
        yyjson_mut_doc_free(out);
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_obj_add_bool(out, sp, "enabled", np.spec_enabled);
    yyjson_mut_obj_add_real(out, sp, "price_usd", np.spec_price_usd);
    yyjson_mut_obj_add_real(out, sp, "nethash_override_hs",
                            np.nethash_override_hs);
    size_t len = 0;
    char *s = yyjson_mut_write(out, 0, &len);
    yyjson_mut_doc_free(out);
    if (!s) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    respond(c, 200, CT_JSON, s, len, NULL);
    free(s);
}

/* --------------------------------------------------------- route handlers */

static void h_heartbeat(conn_t *c, const char *body, size_t blen)
{
    /* auth BEFORE parse: tampered/unsigned payloads are rejected before
     * any JSON work (plan §1.7, "dropped silently before JSON parsing") */
    const uint8_t *sign_key = NULL;
    if (!verify_worker_sig(c, body, blen, &sign_key)) {
        respond(c, 403, CT_JSON, ERR403, strlen(ERR403), NULL);
        return;
    }

    fleet_telemetry_t tele;
    int rc = fleet_telemetry_from_json(body, blen, &tele);
    if (rc != FLEET_OK) {
        respond(c, 400, CT_JSON, ERR400, strlen(ERR400), NULL);
        return;
    }

    /* replay protection in BOTH modes (dead-CMOS-safe: mono_seq only) */
    if (!fleet_replay_check(&H.replay, tele.node_id, tele.mono_seq)) {
        respond(c, 403, CT_JSON, ERR403, strlen(ERR403), NULL);
        return;
    }

    node_slot_t *n = node_upsert(&tele);
    if (!H.cfg.standalone) {
        if (!memcmp(tele.node_id, H.cfg.local_id, FLEET_NODE_ID_LEN))
            atomic_store(&local_seen, true);
        else atomic_store(&peer_seen, true);
    }

    /* drain the node's pending command queue into the response:
     * compact qcmd_t slots materialize into full wire fleet_cmd_t
     * entries (set_flight pulls its strings from the order-time
     * snapshot ring H.resolved[]) */
    fleet_cmd_t drained[CMDQ_CAP + 1];
    uint32_t dn = n->qc < CMDQ_CAP ? n->qc : CMDQ_CAP;
    if (getenv("FLEET_HUB_DEBUG"))
        fprintf(stderr, "[HUBDBG] hb host=%s beats=%llu qc=%u dn=%u\n",
                tele.hostname, (unsigned long long)n->beats, n->qc, dn);
    for (uint32_t i = 0; i < dn; ++i) {
        const qcmd_t *qs = &n->q[(n->qh + i) % CMDQ_CAP];
        fleet_cmd_t *d = &drained[i];
        memset(d, 0, sizeof *d);
        d->type = (fleet_cmd_type_t)qs->type;
        d->cmd_id = qs->cmd_id;
        d->gpu_id = qs->gpu_id;
        d->core_lock = qs->core_lock;
        d->mem_lock = qs->mem_lock;
        d->core_off = qs->core_off;
        d->mem_off = qs->mem_off;
        d->fan_pct = qs->fan_pct;
        d->power_limit_w = qs->power_limit_w;
        d->enable = qs->enable != 0;
        if (qs->type == FLEET_CMD_SET_FLIGHT &&
            qs->flight_slot < 32u) {
            flight_cmd_from_sheet(d, &H.resolved[qs->flight_slot],
                                  qs->cmd_id);
            flight_cmd_attach_oc(d, n,
                                 H.resolved[qs->flight_slot].name);
        } else if (qs->type == FLEET_CMD_BENCHMARK &&
                   qs->bench_slot < 32u) {
            const bench_plan_t *bp = &H.bench_plans[qs->bench_slot];
            memcpy(d->bench_algos, bp->algos, sizeof d->bench_algos);
            d->bench_algo_count = bp->algo_count;
            d->bench_duration_s = bp->duration_s;
            d->bench_include_gpu = bp->include_gpu;
            d->bench_include_cpu = bp->include_cpu;
        } else if (qs->type == FLEET_CMD_SET_POOL) {
            snprintf(d->pool_url, sizeof d->pool_url, "%s", qs->url);
            snprintf(d->pool_user, sizeof d->pool_user, "%s", qs->user);
        }
    }
    uint32_t qd = dn; /* queued commands drained; pin is synthetic only */
    /* Declarative pinned sheet: appended every heartbeat as synthetic
     * cmd_id=0 so live pin changes reconcile without a queue entry. */
    {
        const char *pn = n->pin_override ? NULL : pin_get(tele.node_id);
        const flight_sheet_t *pfs = pn ? flight_find(pn) : NULL;
        if (pfs && dn < CMDQ_CAP + 1) {
            flight_cmd_from_sheet(&drained[dn], pfs, 0);
            flight_cmd_attach_oc(&drained[dn], n, pfs->name);
            snprintf(n->active_sheet, sizeof n->active_sheet, "%s", pfs->name);
            dn++;
        }
    }
    n->qh = (n->qh + qd) % CMDQ_CAP;
    n->qc -= qd;

    static char buf[FLEET_MAX_JSON];
    size_t olen = 0;
    if (fleet_cmds_to_json(drained, dn, buf, sizeof buf, &olen) != FLEET_OK) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }

    /* Include the responding embedded hub and sequence in the signed
     * response, so a handover probe cannot accept a stale empty command list. */
    if (!H.cfg.standalone && !H.cfg.no_auth && olen && buf[olen-1] == '}') {
        char id[33];
        fleet_id_to_hex(H.cfg.local_id, id);
        int len = snprintf(buf + olen - 1, sizeof buf - olen + 1,
                           ",\"hub\":\"%s\",\"ack\":%llu}", id,
                           (unsigned long long)tele.mono_seq);
        if (len < 0 || (size_t)len >= sizeof buf - olen + 1) {
            respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
            return;
        }
        olen += (size_t)len - 1;
    }
    char extra[128];
    if (!sign_key) {
        extra[0] = '\0';
    } else {
        uint8_t sig[FLEET_HMAC_LEN];
        char hex[65];
        fleet_sign_envelope(sign_key, buf, olen, sig);
        hex32_encode(sig, hex);
        snprintf(extra, sizeof extra, "X-Fleet-Sig: %s\r\n", hex);
    }
    respond(c, 200, CT_JSON, buf, olen, extra);
}

typedef struct {
    char algo[FLEET_NAME_MAX];
    uint64_t hs;
    double w;
    unsigned rigs, online;
} algo_sum_t;
enum { ALGO_SUM_CAP = 64 };

static algo_sum_t *algo_bucket(algo_sum_t *asum, size_t *n, const char *tag)
{
    size_t i = 0;
    while (i < *n && strcmp(asum[i].algo, tag) != 0) ++i;
    if (i == *n) {
        if (*n >= ALGO_SUM_CAP) return NULL;
        memset(&asum[i], 0, sizeof asum[i]);
        snprintf(asum[i].algo, sizeof asum[i].algo, "%s", tag);
        (*n)++;
    }
    return &asum[i];
}

static void h_fleet(conn_t *c)
{
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    algo_sum_t asum[ALGO_SUM_CAP];
    size_t asum_n = 0;

    unsigned n_online = 0, n_stale = 0, n_offline = 0, n_used = 0;
    for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i) {
        const node_slot_t *s = &H.nodes[i];
        if (!s->used) continue;
        n_used++;
        const char *st = node_status(s);
        bool online = strcmp(st, "online") == 0;
        if (online) n_online++;
        else if (strcmp(st, "stale") == 0) n_stale++;
        else n_offline++;

        /* Per-coin breakdown: GPU primary coin and independent CPU coin
         * are separate buckets when the worker reports cpu_algo. Legacy
         * frames without cpu_algo keep CPU rate folded into the primary. */
        const char *tag = s->tele.algo[0] ? s->tele.algo : "unknown";
        algo_sum_t *pb = algo_bucket(asum, &asum_n, tag);
        if (pb) {
            pb->rigs++;
            if (online) {
                pb->online++;
                for (uint32_t g = 0; g < s->tele.gpu_count; ++g) {
                    pb->hs += s->tele.gpus[g].rate_hs;
                    pb->w += s->tele.gpus[g].power_w;
                }
            }
        }
        /* Old workers without cpu_algo still get a separate CPU bucket
         * when they report a CPU hashrate, so CPU work is never credited
         * to the GPU coin. New workers report the actual CPU coin ticker. */
        const char *ctag = s->tele.cpu_algo[0] ? s->tele.cpu_algo
                            : (s->tele.cpu_khs > 0.0 ? "CPU" : NULL);
        if (ctag) {
            algo_sum_t *cb = algo_bucket(asum, &asum_n, ctag);
            if (cb) {
                if (strcmp(ctag, tag) != 0) cb->rigs++;
                if (online) {
                    if (strcmp(ctag, tag) != 0) cb->online++;
                    cb->hs += (uint64_t)(s->tele.cpu_khs * 1000.0);
                }
            }
        }
    }
    /* Busiest coin first; name breaks ties so the order is deterministic. */
    for (size_t i = 1; i < asum_n; ++i) {
        algo_sum_t key = asum[i];
        size_t j = i;
        while (j > 0 && (asum[j - 1].hs < key.hs ||
                         (asum[j - 1].hs == key.hs &&
                          strcmp(asum[j - 1].algo, key.algo) > 0))) {
            asum[j] = asum[j - 1];
            j--;
        }
        asum[j] = key;
    }

    yyjson_mut_obj_add_uint(doc, root, "v", FLEET_PROTO_VERSION);
    yyjson_mut_obj_add_bool(doc, root, "auth_required", !H.cfg.no_auth && !(H.cfg.read_only_proxy && c->have_xff));
    if (H.cfg.read_only_proxy && c->have_xff)
        yyjson_mut_obj_add_bool(doc, root, "read_only", true);
    else {
        bool admin = auth_admin(c);
        yyjson_mut_obj_add_bool(doc, root, "admin_unlocked", admin);
        if (!H.cfg.state_file[0])
            yyjson_mut_obj_add_bool(doc, root, "ephemeral_state", true);
        if (H.admin_is_default && H.admin_pw[0])
            yyjson_mut_obj_add_strn(doc, root, "admin_initial_pw",
                                    H.admin_pw,
                                    strlen(H.admin_pw));
        if (admin) {
            if (H.cfg.have_worker_secret && H.cfg.worker_secret[0])
                yyjson_mut_obj_add_strn(doc, root, "worker_secret",
                                        H.cfg.worker_secret,
                                        strlen(H.cfg.worker_secret));
            if (H.cfg.public_url[0])
                yyjson_mut_obj_add_strn(doc, root, "public_url",
                                        H.cfg.public_url,
                                        strlen(H.cfg.public_url));
        }
    }
    yyjson_mut_obj_add_bool(doc, root, "bulk_flights", H.cfg.standalone);
    yyjson_mut_obj_add_strn(doc, root, "hub_ver", FL_HUB_VERSION,
                            strlen(FL_HUB_VERSION));
    yyjson_mut_obj_add_strn(doc, root, "content_version",
                            active_content_version(),
                            strlen(active_content_version()));
    if (H.override_active)
        yyjson_mut_obj_add_bool(doc, root, "content_override", true);
    yyjson_mut_obj_add_uint(doc, root, "now_ms", H.now_ms);
    yyjson_mut_obj_add_uint(doc, root, "stale_ms", H.stale_ms);
    yyjson_mut_obj_add_uint(doc, root, "offline_ms", H.offline_ms);
    yyjson_mut_obj_add_uint(doc, root, "online", n_online);
    yyjson_mut_obj_add_uint(doc, root, "stale", n_stale);
    yyjson_mut_obj_add_uint(doc, root, "offline", n_offline);
    yyjson_mut_obj_add_uint(doc, root, "nodes", n_used);

    yyjson_mut_val *rigs = yyjson_mut_obj_add_arr(doc, root, "rigs");
    if (!rigs) goto oom;
    for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i) {
        const node_slot_t *s = &H.nodes[i];
        if (!s->used) continue;

        yyjson_mut_val *r = yyjson_mut_arr_add_obj(doc, rigs);
        if (!r) goto oom;
        char hex[2 * FLEET_NODE_ID_LEN + 1];
        fleet_id_to_hex(s->tele.node_id, hex);
        const char *st = node_status(s);

        /* yyjson's mutable API stores strings BY REFERENCE: a stack buffer
         * (like `hex`) dangles by the time yyjson_mut_write runs — the
         * _strncpy variant copies into the doc. Never use _strn with
         * stack lifetime here (Sprint 3 bug found by the 3-worker gate). */
        yyjson_mut_obj_add_strncpy(doc, r, "id", hex,
                                    2 * FLEET_NODE_ID_LEN);
        yyjson_mut_obj_add_strn(doc, r, "host", s->tele.hostname,
                                strlen(s->tele.hostname));
        yyjson_mut_obj_add_strn(doc, r, "os", s->tele.os, strlen(s->tele.os));
        yyjson_mut_obj_add_strn(doc, r, "ver", s->tele.version,
                                 strlen(s->tele.version));
        yyjson_mut_obj_add_strn(doc, r, "algo", s->tele.algo,
                                strlen(s->tele.algo));
        yyjson_mut_obj_add_strn(doc, r, "pool", s->tele.pool_url,
                                strlen(s->tele.pool_url));
        yyjson_mut_obj_add_uint(doc, r, "up", s->tele.uptime_s);
        yyjson_mut_obj_add_uint(doc, r, "seq", s->tele.mono_seq);
        yyjson_mut_obj_add_int(doc, r, "cpu_t", s->tele.cpu_temp);
        yyjson_mut_obj_add_real(doc, r, "cpu_khs", s->tele.cpu_khs);
        yyjson_mut_obj_add_strn(doc, r, "cpu_algo", s->tele.cpu_algo,
                                strlen(s->tele.cpu_algo));
        if (s->tele.drv[0])
            yyjson_mut_obj_add_strn(doc, r, "drv", s->tele.drv,
                                    strlen(s->tele.drv));
        yyjson_mut_obj_add_uint(doc, r, "beats", s->beats);
        yyjson_mut_obj_add_uint(doc, r, "ago_ms", H.now_ms - s->last_ms);
        yyjson_mut_obj_add_strn(doc, r, "status", st, strlen(st));
        yyjson_mut_obj_add_uint(doc, r, "queued", s->qc);
        {
            const char *pn = pin_get(s->tele.node_id);
            if (pn && flight_find(pn))
                yyjson_mut_obj_add_strn(doc, r, "pin", pn, strlen(pn));
        }
        /* flight-switch marker (§2.4): present only while a rig is
         * between "switch ordered" and "re-registered" so the UI can
         * show "switching…" instead of a stale/offline flap. */
        if (s->tele.flight[0])
            yyjson_mut_obj_add_strn(doc, r, "flight", s->tele.flight,
                                    strlen(s->tele.flight));
        if (s->tele.bench_status[0])
            yyjson_mut_obj_add_strn(doc, r, "bench_status",
                                    s->tele.bench_status,
                                    strlen(s->tele.bench_status));

        yyjson_mut_val *garr = yyjson_mut_obj_add_arr(doc, r, "gpus");
        if (!garr) goto oom;
        for (uint32_t g = 0; g < s->tele.gpu_count; ++g) {
            yyjson_mut_val *gobj = yyjson_mut_arr_add_obj(doc, garr);
            if (!gobj) goto oom;
            fleet_gpu_add_to_obj(doc, gobj, &s->tele.gpus[g]);
        }
    }

    /* Per-coin split of the online fleet rate: [{"algo","hs","w","rigs",
     * "online"}], busiest first. Older clients ignore the additive key. */
    {
        yyjson_mut_val *arr = yyjson_mut_obj_add_arr(doc, root, "algos");
        if (!arr) goto oom;
        for (size_t i = 0; i < asum_n; ++i) {
            yyjson_mut_val *o = yyjson_mut_arr_add_obj(doc, arr);
            if (!o) goto oom;
            yyjson_mut_obj_add_strncpy(doc, o, "algo", asum[i].algo,
                                       strlen(asum[i].algo));
            yyjson_mut_obj_add_uint(doc, o, "hs", asum[i].hs);
            yyjson_mut_obj_add_real(doc, o, "w", asum[i].w);
            yyjson_mut_obj_add_uint(doc, o, "rigs", asum[i].rigs);
            yyjson_mut_obj_add_uint(doc, o, "online", asum[i].online);
        }
    }

    /* 15-minute fleet hashrate / watt history ring (oldest first) */
    {
        yyjson_mut_val *hist = yyjson_mut_obj_add_obj(doc, root, "hist");
        if (!hist) goto oom;
        yyjson_mut_obj_add_uint(doc, hist, "step_ms", FLEET_HIST_INTERVAL_MS);
        yyjson_mut_val *ha = yyjson_mut_obj_add_arr(doc, hist, "hs");
        yyjson_mut_val *wa = yyjson_mut_obj_add_arr(doc, hist, "w");
        if (!ha || !wa) goto oom;
        uint32_t start = (H.hist_len == FLEET_HIST_SAMPLES) ? H.hist_pos : 0;
        for (uint32_t i = 0; i < H.hist_len; ++i) {
            uint32_t idx = (start + i) % FLEET_HIST_SAMPLES;
            yyjson_mut_arr_add_uint(doc, ha, H.hist_hs[idx]);
            yyjson_mut_arr_add_real(doc, wa, H.hist_w[idx]);
        }
    }

    {
        size_t len = 0;
        char *s = yyjson_mut_write(doc, 0, &len);
        if (!s) goto oom;
        respond(c, 200, CT_JSON, s, len, NULL);
        free(s);
    }
    yyjson_mut_doc_free(doc);
    return;

oom:
    yyjson_mut_doc_free(doc);
    respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
}

static void h_login(conn_t *c, const char *body, size_t blen)
{
    static const char ok_body[] = "{\"ok\":true}";
    static const char noauth_body[] = "{\"ok\":true,\"note\":\"no-auth mode\"}";

    /* zero-auth mode: no login flow at all (§2.2) */
    if (H.cfg.no_auth) {
        respond(c, 200, CT_JSON, noauth_body, sizeof noauth_body - 1, NULL);
        return;
    }

    uint32_t ip = client_ip(c);
    if (rl_blocked(ip)) {
        respond(c, 429, CT_JSON, ERR429, strlen(ERR429), NULL);
        return;
    }

    /* parse {"token": "..."} */
    char tok[128];
    bool tok_ok = false;
    if (blen > 0 && blen <= BODY_MAX) {
        yyjson_doc *doc = yyjson_read(body, blen, 0);
        if (doc) {
            yyjson_val *root = yyjson_doc_get_root(doc);
            yyjson_val *tv = yyjson_is_obj(root)
                                 ? yyjson_obj_get(root, "token")
                                 : NULL;
            if (tv && yyjson_is_str(tv) && yyjson_get_len(tv) < sizeof tok) {
                memcpy(tok, yyjson_get_str(tv), yyjson_get_len(tv));
                tok[yyjson_get_len(tv)] = '\0';
                tok_ok = true;
            }
            yyjson_doc_free(doc);
        }
    }
    if (!tok_ok) {
        rl_fail(ip);
        respond(c, 401, CT_JSON, ERR_BAD_TOKEN, strlen(ERR_BAD_TOKEN), NULL);
        return;
    }

    size_t tl = strlen(tok);
    size_t wl = strlen(H.cfg.web_token);
    if (tl == 0 || tl != wl || CRYPTO_memcmp(tok, H.cfg.web_token, tl) != 0) {
        rl_fail(ip);
        respond(c, 401, CT_JSON, ERR_BAD_TOKEN, strlen(ERR_BAD_TOKEN), NULL);
        return;
    }

    rl_reset(ip);
    uint8_t sid[32];
    if (RAND_bytes(sid, (int)sizeof sid) != 1) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    session_add(sid, H.now_ms + SESSION_TTL_MS);

    char hex[65];
    hex32_encode(sid, hex);
    char extra[256];
    snprintf(extra, sizeof extra,
             "Set-Cookie: hooxpu_session=%s; Path=/; HttpOnly; "
             "SameSite=Strict%s; Max-Age=86400\r\n",
             hex, conn_is_https(c) ? "; Secure" : "");
    respond(c, 200, CT_JSON, ok_body, sizeof ok_body - 1, extra);
}

static void h_admin_unlock(conn_t *c, const char *body, size_t blen)
{
    static const char ok_body[] = "{\"ok\":true}";
    static const char err_bad[] = "{\"error\":\"Invalid admin password\"}";
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    uint32_t ip = client_ip(c);
    if (rl_blocked(ip)) {
        respond(c, 429, CT_JSON, ERR429, strlen(ERR429), NULL);
        return;
    }
    char pw[128];
    bool pw_ok = false;
    bool idle_timeout = false;
    if (blen > 0 && blen <= BODY_MAX) {
        yyjson_doc *doc = yyjson_read(body, blen, 0);
        if (doc) {
            yyjson_val *root = yyjson_doc_get_root(doc);
            yyjson_val *pv = yyjson_is_obj(root)
                                 ? yyjson_obj_get(root, "password")
                                 : NULL;
            if (pv && yyjson_is_str(pv) && yyjson_get_len(pv) < sizeof pw) {
                memcpy(pw, yyjson_get_str(pv), yyjson_get_len(pv));
                pw[yyjson_get_len(pv)] = '\0';
                pw_ok = true;
            }
            yyjson_val *iv = yyjson_is_obj(root)
                                 ? yyjson_obj_get(root, "idle_timeout")
                                 : NULL;
            if (iv && yyjson_is_bool(iv))
                idle_timeout = yyjson_get_bool(iv);
            yyjson_doc_free(doc);
        }
    }
    if (!pw_ok || !admin_verify_password(pw, strlen(pw))) {
        OPENSSL_cleanse(pw, sizeof pw);
        rl_fail(ip);
        respond(c, 403, CT_JSON, err_bad, sizeof err_bad - 1, NULL);
        return;
    }
    OPENSSL_cleanse(pw, sizeof pw);
    rl_reset(ip);
    uint8_t sid[32];
    if (RAND_bytes(sid, (int)sizeof sid) != 1) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    admin_session_add(sid, H.now_ms + SESSION_TTL_MS, idle_timeout);
    char hex[65];
    hex32_encode(sid, hex);
    char extra[256];
    snprintf(extra, sizeof extra,
             "Set-Cookie: hooxpu_admin=%s; Path=/; HttpOnly; "
             "SameSite=Strict%s; Max-Age=86400\r\n",
             hex, conn_is_https(c) ? "; Secure" : "");
    respond(c, 200, CT_JSON, ok_body, sizeof ok_body - 1, extra);
}

static void h_admin_lock(conn_t *c)
{
    static const char ok_body[] = "{\"ok\":true}";
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (c->have_cookie) {
        const char *p = c->cookie;
        while ((p = strstr(p, "hooxpu_admin=")) != NULL) {
            p += strlen("hooxpu_admin=");
            if (strlen(p) >= 64) {
                char hex[65];
                memcpy(hex, p, 64);
                hex[64] = '\0';
                admin_session_revoke_hex(hex);
            }
            p = strchr(p, ';');
            if (!p) break;
            p++;
        }
    }
    char extra[160];
    snprintf(extra, sizeof extra,
             "Set-Cookie: hooxpu_admin=; Path=/; HttpOnly; "
             "SameSite=Strict%s; Max-Age=0\r\n",
             conn_is_https(c) ? "; Secure" : "");
    respond(c, 200, CT_JSON, ok_body, sizeof ok_body - 1, extra);
}

static void h_admin_password(conn_t *c, const char *body, size_t blen)
{
    static const char ok_body[] = "{\"ok\":true}";
    static const char err_bad[] = "{\"error\":\"bad_request\"}";
    static const char err_short[] = "{\"error\":\"Password must be at least 6 characters\"}";
    static const char err_cur[] = "{\"error\":\"Current password is incorrect\"}";
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED), NULL);
        return;
    }
    uint32_t ip = client_ip(c);
    if (rl_blocked(ip)) {
        respond(c, 429, CT_JSON, ERR429, strlen(ERR429), NULL);
        return;
    }
    char cur[128], npw[128];
    bool parsed = false;
    if (blen > 0 && blen <= BODY_MAX) {
        yyjson_doc *doc = yyjson_read(body, blen, 0);
        if (doc) {
            yyjson_val *root = yyjson_doc_get_root(doc);
            yyjson_val *cv = yyjson_is_obj(root)
                                 ? yyjson_obj_get(root, "current")
                                 : NULL;
            yyjson_val *nv = yyjson_is_obj(root)
                                 ? yyjson_obj_get(root, "password")
                                 : NULL;
            if (cv && yyjson_is_str(cv) && yyjson_get_len(cv) < sizeof cur &&
                nv && yyjson_is_str(nv) && yyjson_get_len(nv) < sizeof npw) {
                memcpy(cur, yyjson_get_str(cv), yyjson_get_len(cv));
                cur[yyjson_get_len(cv)] = '\0';
                memcpy(npw, yyjson_get_str(nv), yyjson_get_len(nv));
                npw[yyjson_get_len(nv)] = '\0';
                parsed = true;
            }
            yyjson_doc_free(doc);
        }
    }
    if (!parsed) {
        OPENSSL_cleanse(cur, sizeof cur);
        OPENSSL_cleanse(npw, sizeof npw);
        respond(c, 400, CT_JSON, err_bad, sizeof err_bad - 1, NULL);
        return;
    }
    if (strlen(npw) < 6) {
        OPENSSL_cleanse(cur, sizeof cur);
        OPENSSL_cleanse(npw, sizeof npw);
        respond(c, 400, CT_JSON, err_short, sizeof err_short - 1, NULL);
        return;
    }
    if (!admin_verify_password(cur, strlen(cur))) {
        OPENSSL_cleanse(cur, sizeof cur);
        OPENSSL_cleanse(npw, sizeof npw);
        rl_fail(ip);
        respond(c, 403, CT_JSON, err_cur, sizeof err_cur - 1, NULL);
        return;
    }
    OPENSSL_cleanse(cur, sizeof cur);
    rl_reset(ip);

    uint8_t old_salt[16], old_hash[32];
    char old_salt_hex[33], old_hash_hex[65], old_pw[128];
    bool old_default = H.admin_is_default;
    memcpy(old_salt, H.admin_salt, sizeof old_salt);
    memcpy(old_hash, H.admin_hash, sizeof old_hash);
    memcpy(old_salt_hex, H.admin_salt_hex, sizeof old_salt_hex);
    memcpy(old_hash_hex, H.admin_hash_hex, sizeof old_hash_hex);
    memcpy(old_pw, H.admin_pw, sizeof old_pw);

    if (!admin_set_password(npw, strlen(npw))) {
        OPENSSL_cleanse(npw, sizeof npw);
        OPENSSL_cleanse(old_salt, sizeof old_salt);
        OPENSSL_cleanse(old_hash, sizeof old_hash);
        OPENSSL_cleanse(old_pw, sizeof old_pw);
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    OPENSSL_cleanse(npw, sizeof npw);
    OPENSSL_cleanse(H.admin_pw, sizeof H.admin_pw);
    H.admin_is_default = false;
    if (H.cfg.state_file[0]) {
        H.state_dirty = true;
        if (!state_save()) {
            memcpy(H.admin_salt, old_salt, sizeof old_salt);
            memcpy(H.admin_hash, old_hash, sizeof old_hash);
            memcpy(H.admin_salt_hex, old_salt_hex, sizeof old_salt_hex);
            memcpy(H.admin_hash_hex, old_hash_hex, sizeof old_hash_hex);
            memcpy(H.admin_pw, old_pw, sizeof old_pw);
            H.admin_is_default = old_default;
            H.state_dirty = false;
            OPENSSL_cleanse(old_salt, sizeof old_salt);
            OPENSSL_cleanse(old_hash, sizeof old_hash);
            OPENSSL_cleanse(old_pw, sizeof old_pw);
            static const char err_save[] =
                "{\"error\":\"Failed to persist admin password\"}";
            respond(c, 500, CT_JSON, err_save, sizeof err_save - 1, NULL);
            return;
        }
    }
    OPENSSL_cleanse(old_salt, sizeof old_salt);
    OPENSSL_cleanse(old_hash, sizeof old_hash);
    OPENSSL_cleanse(old_pw, sizeof old_pw);

    /* Keep idle_timeout preference from current session if any, then revoke
     * all previous admin sessions and issue a fresh 24h cookie. */
    bool keep_idle = false;
    if (c->have_cookie) {
        const char *p = c->cookie;
        while ((p = strstr(p, "hooxpu_admin=")) != NULL) {
            p += strlen("hooxpu_admin=");
            if (strlen(p) >= 64) {
                char chex[65];
                uint8_t cid[32];
                memcpy(chex, p, 64);
                chex[64] = '\0';
                if (hex32_decode(chex, cid) == 0) {
                    for (int i = 0; i < SESSION_CAP; ++i) {
                        if (H.admin_sessions[i].used &&
                            CRYPTO_memcmp(H.admin_sessions[i].id, cid, 32) == 0)
                            keep_idle = H.admin_sessions[i].idle_timeout;
                    }
                }
            }
            p = strchr(p, ';');
            if (!p) break;
            p++;
        }
    }
    memset(H.admin_sessions, 0, sizeof H.admin_sessions);
    uint8_t sid[32];
    if (RAND_bytes(sid, (int)sizeof sid) != 1) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    admin_session_add(sid, H.now_ms + SESSION_TTL_MS, keep_idle);
    char hex[65];
    hex32_encode(sid, hex);
    char extra[256];
    snprintf(extra, sizeof extra,
             "Set-Cookie: hooxpu_admin=%s; Path=/; HttpOnly; "
             "SameSite=Strict%s; Max-Age=86400\r\n",
             hex, conn_is_https(c) ? "; Secure" : "");
    respond(c, 200, CT_JSON, ok_body, sizeof ok_body - 1, extra);
}

/* ------------------------------------- /api/v1/content-update (Phase 3) */

static bool content_pending_available(void)
{
    if (!H.pending_valid) return false;
    if (strcmp(H.pending.content_version, active_content_version()) != 0)
        return true;
    if (!hex64_equal(H.pending.ui_sha256, active_content_sha())) return true;
    return false;
}

static bool content_pending_compatible(void)
{
    if (!H.pending_valid) return false;
    if (H.pending.requires_backend) return false;
    return version_at_least(FL_HUB_VERSION, H.pending.min_hub_version);
}

static void content_status_fill(yyjson_mut_doc *doc, yyjson_mut_val *root,
                                bool with_ok)
{
    if (with_ok)
        yyjson_mut_obj_add_bool(doc, root, "ok", true);
    yyjson_mut_obj_add_strn(doc, root, "content_version",
                            active_content_version(),
                            strlen(active_content_version()));
    yyjson_mut_obj_add_strn(doc, root, "current_sha256",
                            active_content_sha(), strlen(active_content_sha()));
    yyjson_mut_obj_add_strn(doc, root, "hub_ver", FL_HUB_VERSION,
                            strlen(FL_HUB_VERSION));
    yyjson_mut_obj_add_bool(doc, root, "override_active", H.override_active);
    yyjson_mut_obj_add_bool(doc, root, "builtin_ui", H.cfg.builtin_ui);
    yyjson_mut_obj_add_bool(doc, root, "updates_disabled",
                            H.cfg.no_update_check);
    yyjson_mut_obj_add_bool(doc, root, "checked", H.update_checked);
    yyjson_mut_obj_add_bool(doc, root, "update_available",
                            content_pending_available());
    yyjson_mut_obj_add_strn(doc, root, "last_check_error",
                            H.last_update_error, strlen(H.last_update_error));
    if (H.pending_valid) {
        yyjson_mut_obj_add_strn(doc, root, "available_version",
                                H.pending.content_version,
                                strlen(H.pending.content_version));
        yyjson_mut_obj_add_strn(doc, root, "changelog", H.pending.changelog,
                                strlen(H.pending.changelog));
        yyjson_mut_obj_add_bool(doc, root, "requires_backend",
                                H.pending.requires_backend);
        yyjson_mut_obj_add_strn(doc, root, "backend_reason",
                                H.pending.backend_reason,
                                strlen(H.pending.backend_reason));
        yyjson_mut_obj_add_strn(doc, root, "sha256", H.pending.ui_sha256,
                                strlen(H.pending.ui_sha256));
        yyjson_mut_obj_add_strn(doc, root, "min_hub_version",
                                H.pending.min_hub_version,
                                strlen(H.pending.min_hub_version));
        yyjson_mut_obj_add_bool(doc, root, "compatible",
                                content_pending_compatible());
        yyjson_mut_val *pm = yyjson_mut_obj_add_obj(doc, root,
                                                    "pending_manifest");
        if (pm) {
            yyjson_mut_obj_add_strn(doc, pm, "content_version",
                                    H.pending.content_version,
                                    strlen(H.pending.content_version));
            yyjson_mut_obj_add_strn(doc, pm, "min_hub_version",
                                    H.pending.min_hub_version,
                                    strlen(H.pending.min_hub_version));
            yyjson_mut_obj_add_bool(doc, pm, "requires_backend",
                                    H.pending.requires_backend);
            yyjson_mut_obj_add_strn(doc, pm, "backend_reason",
                                    H.pending.backend_reason,
                                    strlen(H.pending.backend_reason));
            yyjson_mut_obj_add_strn(doc, pm, "ui_url", H.pending.ui_url,
                                    strlen(H.pending.ui_url));
            yyjson_mut_obj_add_strn(doc, pm, "ui_sha256",
                                    H.pending.ui_sha256,
                                    strlen(H.pending.ui_sha256));
            yyjson_mut_obj_add_strn(doc, pm, "coins_url", H.pending.coins_url,
                                    strlen(H.pending.coins_url));
            yyjson_mut_obj_add_strn(doc, pm, "coins_sha256",
                                    H.pending.coins_sha256,
                                    strlen(H.pending.coins_sha256));
            yyjson_mut_obj_add_strn(doc, pm, "changelog",
                                    H.pending.changelog,
                                    strlen(H.pending.changelog));
            if (H.pending.sig[0])
                yyjson_mut_obj_add_bool(doc, pm, "signature_verified",
                                        H.pending.signature_verified);
            yyjson_mut_obj_add_bool(doc, pm, "compatible",
                                    content_pending_compatible());
        }
    } else {
        yyjson_mut_obj_add_null(doc, root, "pending_manifest");
    }
}

static void content_status_respond(conn_t *c, int code, bool with_ok)
{
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    content_status_fill(doc, root, with_ok);
    size_t len = 0;
    char *js = yyjson_mut_write(doc, 0, &len);
    yyjson_mut_doc_free(doc);
    if (!js) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    respond(c, code, CT_JSON, js, len, NULL);
    free(js);
}

static void content_error_detail(conn_t *c, int code, const char *error,
                                 const char *key, const char *val,
                                 const char *detail)
{
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_strn(doc, root, "error", error, strlen(error));
    if (key && val)
        yyjson_mut_obj_add_strn(doc, root, key, val, strlen(val));
    if (detail)
        yyjson_mut_obj_add_strn(doc, root, "detail", detail, strlen(detail));
    size_t len = 0;
    char *js = yyjson_mut_write(doc, 0, &len);
    yyjson_mut_doc_free(doc);
    if (!js) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    respond(c, code, CT_JSON, js, len, NULL);
    free(js);
}

static bool content_require_admin(conn_t *c)
{
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return false;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED),
                NULL);
        return false;
    }
    return true;
}

static void h_content_update_get(conn_t *c)
{
    if (!content_require_admin(c)) return;
    content_status_respond(c, 200, false);
}

static void h_content_update_check(conn_t *c)
{
    if (!content_require_admin(c)) return;
    if (H.cfg.no_update_check) {
        static const char e[] = "{\"error\":\"update_check_disabled\"}";
        respond(c, 403, CT_JSON, e, sizeof e - 1, NULL);
        return;
    }
    content_manifest_t m;
    char err[192] = "";
    bool ok = content_fetch_manifest(&m, err, sizeof err);
    H.update_checked = true;
    H.last_update_check_ms = H.now_ms;
    if (ok) {
        H.pending = m;
        H.pending_valid = true;
        H.last_update_error[0] = '\0';
    } else {
        H.pending_valid = false;
        memset(&H.pending, 0, sizeof H.pending);
        snprintf(H.last_update_error, sizeof H.last_update_error, "%s", err);
    }
    content_status_respond(c, ok ? 200 : 502, ok);
}

static void h_content_update_apply(conn_t *c)
{
    if (!content_require_admin(c)) return;
    if (H.cfg.no_update_check) {
        static const char e[] = "{\"error\":\"update_check_disabled\"}";
        respond(c, 403, CT_JSON, e, sizeof e - 1, NULL);
        return;
    }
    if (H.cfg.builtin_ui) {
        static const char e[] = "{\"error\":\"builtin_ui_forced\"}";
        respond(c, 409, CT_JSON, e, sizeof e - 1, NULL);
        return;
    }
    if (!H.cfg.content_dir[0]) {
        static const char e[] = "{\"error\":\"content_dir_not_configured\"}";
        respond(c, 409, CT_JSON, e, sizeof e - 1, NULL);
        return;
    }
    content_manifest_t m;
    char err[192] = "";
    bool ok = content_fetch_manifest(&m, err, sizeof err);
    H.update_checked = true;
    H.last_update_check_ms = H.now_ms;
    if (!ok) {
        H.pending_valid = false;
        memset(&H.pending, 0, sizeof H.pending);
        snprintf(H.last_update_error, sizeof H.last_update_error, "%s", err);
        content_error_detail(c, 502, "manifest_fetch_failed", NULL, NULL, err);
        return;
    }
    H.pending = m;
    H.pending_valid = true;
    H.last_update_error[0] = '\0';

    if (m.requires_backend) {
        content_error_detail(c, 409, "backend_update_required",
                             "backend_reason", m.backend_reason,
                             "Binary/backend update required");
        return;
    }
    if (!version_at_least(FL_HUB_VERSION, m.min_hub_version)) {
        content_error_detail(c, 409, "hub_version_too_old",
                             "min_hub_version", m.min_hub_version,
                             "Fleet Hub binary upgrade required");
        return;
    }

    unsigned char *ui = NULL;
    size_t uilen = 0;
    if (!content_download_verified(m.ui_url, H.cfg.update_ca_file,
                                   m.ui_sha256, CONTENT_MAX_BYTES,
                                   &ui, &uilen, err, sizeof err)) {
        int code = strcmp(err, "checksum_mismatch") == 0 ? 400 : 502;
        const char *ecode = code == 400 ? "checksum_mismatch"
                                        : "ui_fetch_failed";
        content_error_detail(c, code, ecode, NULL, NULL, err);
        return;
    }
    if (uilen < 2 || ui[0] != 0x1f || ui[1] != 0x8b) {
        free(ui);
        content_error_detail(c, 400, "invalid_ui_payload", NULL, NULL,
                             "UI bundle is not gzip data");
        return;
    }

    hub_coin_table_t coins;
    memset(&coins, 0, sizeof coins);
    unsigned char *cbuf = NULL;
    size_t clen = 0;
    bool have_coins = m.coins_url[0] != '\0';
    if (have_coins) {
        if (!content_download_verified(m.coins_url, H.cfg.update_ca_file,
                                       m.coins_sha256,
                                       CONTENT_COINS_MAX_BYTES,
                                       &cbuf, &clen, err, sizeof err)) {
            int code = strcmp(err, "checksum_mismatch") == 0 ? 400 : 502;
            const char *ecode = code == 400 ? "checksum_mismatch"
                                            : "coins_fetch_failed";
            free(ui);
            content_error_detail(c, code, ecode, NULL, NULL, err);
            return;
        }
        if (!content_parse_coins(cbuf, clen, &coins, err, sizeof err)) {
            free(cbuf);
            free(ui);
            content_error_detail(c, 400, "invalid_coins_payload", NULL, NULL,
                                 err);
            return;
        }
    }

    if (mkdir(H.cfg.content_dir, 0755) != 0 && errno != EEXIST) {
        free(cbuf);
        free(ui);
        snprintf(err, sizeof err, "mkdir %.80s: %.60s", H.cfg.content_dir,
                 strerror(errno));
        content_error_detail(c, 500, "content_write_failed", NULL, NULL, err);
        return;
    }
    char ui_path[560], coins_path[560], meta_path[560];
    snprintf(ui_path, sizeof ui_path, "%s/%s", H.cfg.content_dir,
             CONTENT_OVERRIDE_UI);
    snprintf(coins_path, sizeof coins_path, "%s/%s", H.cfg.content_dir,
             CONTENT_OVERRIDE_COINS);
    snprintf(meta_path, sizeof meta_path, "%s/%s", H.cfg.content_dir,
             CONTENT_OVERRIDE_META);
    if (!content_write_atomic(ui_path, ui, uilen, err, sizeof err)) {
        free(cbuf);
        free(ui);
        content_error_detail(c, 500, "content_write_failed", NULL, NULL, err);
        return;
    }
    if (have_coins) {
        if (!content_write_atomic(coins_path, cbuf, clen, err, sizeof err)) {
            free(cbuf);
            free(ui);
            content_error_detail(c, 500, "content_write_failed", NULL, NULL,
                                 err);
            return;
        }
    } else {
        if (unlink(coins_path) != 0 && errno != ENOENT)
            fprintf(stderr, "[FLEET] content apply: cannot remove stale %s\n",
                    coins_path);
    }
    size_t mlen = 0;
    char *meta_js = content_meta_json(&m, &mlen);
    if (!meta_js) {
        free(cbuf);
        free(ui);
        content_error_detail(c, 500, "content_write_failed", NULL, NULL,
                             "cannot serialize content metadata");
        return;
    }
    if (!content_write_atomic(meta_path, (const unsigned char *)meta_js,
                              mlen, err, sizeof err)) {
        free(meta_js);
        free(cbuf);
        free(ui);
        content_error_detail(c, 500, "content_write_failed", NULL, NULL, err);
        return;
    }
    free(meta_js);
    free(cbuf);

    content_clear_override();
    H.override_ui = ui;
    H.override_ui_len = uilen;
    H.override_meta = m;
    H.override_meta.present = true;
    if (have_coins) H.coins_override = coins;
    H.override_active = true;
    printf("[FLEET] content applied: v%s (ui %zu bytes%s)\n",
           H.override_meta.content_version, H.override_ui_len,
           have_coins ? ", dynamic coin table" : "");
    fflush(stdout);

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_bool(doc, root, "ok", true);
    yyjson_mut_obj_add_bool(doc, root, "override_active", true);
    yyjson_mut_obj_add_strn(doc, root, "content_version",
                            H.override_meta.content_version,
                            strlen(H.override_meta.content_version));
    size_t len = 0;
    char *js = yyjson_mut_write(doc, 0, &len);
    yyjson_mut_doc_free(doc);
    if (!js) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    respond(c, 200, CT_JSON, js, len, NULL);
    free(js);
}

static void h_content_update_revert(conn_t *c)
{
    if (!content_require_admin(c)) return;
    if (H.cfg.content_dir[0]) {
        char path[560];
        snprintf(path, sizeof path, "%s/%s", H.cfg.content_dir,
                 CONTENT_OVERRIDE_META);
        if (unlink(path) != 0 && errno != ENOENT)
            fprintf(stderr, "[FLEET] revert: cannot remove %s: %s\n", path,
                    strerror(errno));
        snprintf(path, sizeof path, "%s/%s", H.cfg.content_dir,
                 CONTENT_OVERRIDE_UI);
        if (unlink(path) != 0 && errno != ENOENT)
            fprintf(stderr, "[FLEET] revert: cannot remove %s: %s\n", path,
                    strerror(errno));
        snprintf(path, sizeof path, "%s/%s", H.cfg.content_dir,
                 CONTENT_OVERRIDE_COINS);
        if (unlink(path) != 0 && errno != ENOENT)
            fprintf(stderr, "[FLEET] revert: cannot remove %s: %s\n", path,
                    strerror(errno));
    }
    content_clear_override();
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_bool(doc, root, "ok", true);
    yyjson_mut_obj_add_bool(doc, root, "override_active", false);
    yyjson_mut_obj_add_strn(doc, root, "content_version",
                            fleet_builtin_content_version,
                            strlen(fleet_builtin_content_version));
    size_t len = 0;
    char *js = yyjson_mut_write(doc, 0, &len);
    yyjson_mut_doc_free(doc);
    if (!js) {
        respond(c, 500, CT_JSON, ERR500, strlen(ERR500), NULL);
        return;
    }
    respond(c, 200, CT_JSON, js, len, NULL);
    free(js);
}

static void h_events(conn_t *c)
{
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    respond_sse(c);
}

/* ---- /api/v1/cmd parsing helpers --------------------------------------- */

static bool jopt_int(yyjson_val *o, const char *k, int *out, bool *present)
{
    yyjson_val *v = yyjson_obj_get(o, k);
    if (!v) {
        *present = false;
        return true;
    }
    if (!yyjson_is_int(v)) return false;
    int64_t x = yyjson_get_int(v);
    if (x < INT32_MIN || x > INT32_MAX) return false;
    *out = (int)x;
    *present = true;
    return true;
}

static bool jreq_int(yyjson_val *o, const char *k, int *out)
{
    bool present;
    return jopt_int(o, k, out, &present) && present;
}

static bool jreq_str(yyjson_val *o, const char *k, char *dst, size_t cap)
{
    yyjson_val *v = yyjson_obj_get(o, k);
    if (!v || !yyjson_is_str(v)) return false;
    size_t l = yyjson_get_len(v);
    if (l >= cap) return false;
    memcpy(dst, yyjson_get_str(v), l);
    dst[l] = '\0';
    return true;
}

static int cmd_type_from_tag(const char *s, size_t l)
{
    if (l == 6 && memcmp(s, "set_oc", 6) == 0) return FLEET_CMD_SET_OC;
    if (l == 6 && memcmp(s, "gpu_on", 6) == 0) return FLEET_CMD_SET_GPU_ENABLE;
    if (l == 7 && memcmp(s, "restart", 7) == 0) return FLEET_CMD_RESTART_MINER;
    if (l == 4 && memcmp(s, "idle", 4) == 0) return FLEET_CMD_IDLE;
    if (l == 6 && memcmp(s, "reboot", 6) == 0) return FLEET_CMD_REBOOT_HOST;
    if (l == 8 && memcmp(s, "set_pool", 8) == 0) return FLEET_CMD_SET_POOL;
    if (l == 4 && memcmp(s, "sync", 4) == 0) return FLEET_CMD_REQUEST_FULL_SYNC;
    if (l == 10 && memcmp(s, "set_flight", 10) == 0)
        return FLEET_CMD_SET_FLIGHT;
    return 0;
}

/* POST /api/v1/rig/delete {"id":"<node hex>"} — drops a stale/offline rig
 * from the registry (frees its node slot and any queued commands). An
 * online rig cannot be removed; stop it or let it expire first. */
static void h_rig_delete(conn_t *c, const char *body, size_t blen)
{
    static const char err_bad[] = "{\"error\":\"bad_request\"}";
    static const char err_unknown[] = "{\"error\":\"unknown_rig\"}";
    static const char err_online[] = "{\"error\":\"rig_online\"}";
    static const char ok_body[] = "{\"deleted\":true}";

    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED), NULL);
        return;
    }
    if (blen == 0 || blen > BODY_MAX) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    char hex[2 * FLEET_NODE_ID_LEN + 1];
    bool ok = root && yyjson_is_obj(root) &&
              jreq_str(root, "id", hex, sizeof hex) &&
              strlen(hex) == 2 * FLEET_NODE_ID_LEN;
    yyjson_doc_free(doc);
    uint8_t id[FLEET_NODE_ID_LEN];
    if (!ok || fleet_hex_to_id(hex, id) != FLEET_OK) {
        respond(c, 400, CT_JSON, err_bad, strlen(err_bad), NULL);
        return;
    }
    node_slot_t *s = node_find(id);
    if (!s || !s->used) {
        respond(c, 404, CT_JSON, err_unknown, strlen(err_unknown), NULL);
        return;
    }
    if (strcmp(node_status(s), "online") == 0) {
        respond(c, 409, CT_JSON, err_online, strlen(err_online), NULL);
        return;
    }
    if (pin_find(id)) pin_set(id, "");
    memset(s, 0, sizeof *s);
    H.state_dirty = true;
    state_save();
    respond(c, 200, CT_JSON, ok_body, sizeof ok_body - 1, NULL);
}

static void h_cmd(conn_t *c, const char *body, size_t blen)
{
    bool override_pin = false;
    static const char err_flight[] = "{\"error\":\"unknown_flight\"}";
    if (!auth_web(c)) {
        respond(c, 401, CT_JSON, ERR401, strlen(ERR401), NULL);
        return;
    }
    if (!auth_admin_touch(c)) {
        respond(c, 403, CT_JSON, ERR_ADMIN_LOCKED, strlen(ERR_ADMIN_LOCKED), NULL);
        return;
    }
    if (blen == 0 || blen > BODY_MAX) {
        respond(c, 400, CT_JSON, ERR400, strlen(ERR400), NULL);
        return;
    }

    yyjson_doc *doc = yyjson_read(body, blen, 0);
    if (!doc) {
        respond(c, 400, CT_JSON, ERR400, strlen(ERR400), NULL);
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    int rc_code = 0;
    const char *rc_body = ERR400;

    node_slot_t *targets[FLEET_HUB_MAX_NODES];
    uint32_t n_targets = 0;
    unsigned skipped = 0, queued = 0, dropped = 0;
    bool explicit_targets = false;

    do { /* single-exit error handling block */
        if (!yyjson_is_obj(root)) break;

        yyjson_val *tagv = yyjson_obj_get(root, "cmd");
        if (!tagv || !yyjson_is_str(tagv)) break;
        int type =
            cmd_type_from_tag(yyjson_get_str(tagv), yyjson_get_len(tagv));
        if (type == 0) break;

        yyjson_val *nodev = yyjson_obj_get(root, "node");
        yyjson_val *nodesv = yyjson_obj_get(root, "nodes");
        if ((nodev && nodesv) || (nodev && !yyjson_is_str(nodev)) ||
            (nodesv && (!yyjson_is_arr(nodesv) || !yyjson_arr_size(nodesv) ||
                        yyjson_arr_size(nodesv) > FLEET_HUB_MAX_NODES))) break;
        yyjson_val *batch = yyjson_obj_get(root, "targets");
        if (batch && (nodev || nodesv || yyjson_obj_get(root, "gpu") ||
                      (type != FLEET_CMD_SET_OC && type != FLEET_CMD_SET_GPU_ENABLE) ||
                      !yyjson_is_arr(batch) || !yyjson_arr_size(batch) ||
                      yyjson_arr_size(batch) > FLEET_HUB_MAX_NODES)) break;
        if (type == FLEET_CMD_SET_FLIGHT && !H.cfg.standalone && !nodev &&
            (!nodesv || yyjson_arr_size(nodesv) != 1)) {
            rc_code = 409;
            rc_body = "{\"error\":\"Bulk flights require a dedicated non-mining hooxpu-hub; target one node instead\",\"queued\":0}";
            break;
        }

        qcmd_t base;
        memset(&base, 0, sizeof base);
        base.type = (uint8_t)type;
        base.gpu_id = FLEET_CMD_ALL_GPUS;

        bool present;
        if (!jopt_int(root, "gpu", &base.gpu_id, &present)) break;

        if (type == FLEET_CMD_SET_OC) {
            if (!jreq_int(root, "cl", &base.core_lock)) break;
            if (!jreq_int(root, "ml", &base.mem_lock)) break;
            if (!jreq_int(root, "co", &base.core_off)) break;
            if (!jreq_int(root, "mo", &base.mem_off)) break;
            if (!jreq_int(root, "fan", &base.fan_pct)) break;
            if (!jreq_int(root, "pw", &base.power_limit_w)) break;
        } else if (type == FLEET_CMD_SET_GPU_ENABLE || type == FLEET_CMD_IDLE) {
            yyjson_val *on = yyjson_obj_get(root, "on");
            if (!on || !yyjson_is_bool(on)) break;
            base.enable = yyjson_get_bool(on) ? 1u : 0u;
        } else if (type == FLEET_CMD_SET_DUAL_BALANCE) {
            if (!jreq_str(root, "mode", base.url, sizeof base.url) ||
                (strcmp(base.url, "balanced") != 0 &&
                 strcmp(base.url, "primary") != 0 &&
                 strcmp(base.url, "secondary") != 0)) {
                break;
            }
        } else if (type == FLEET_CMD_SET_POOL) {
            if (!jreq_str(root, "url", base.url, sizeof base.url))
                break;
            if (!jreq_str(root, "user", base.user, sizeof base.user))
                break;
        } else if (type == FLEET_CMD_SET_FLIGHT) {
            yyjson_val *opv = yyjson_obj_get(root, "override_pin");
            if (opv && yyjson_is_bool(opv)) override_pin = yyjson_get_bool(opv);
            /* {"cmd":"set_flight","node":...,"name":"<sheet>"} — the
             * hub resolves the sheet, snapshots the FULL fields into
             * H.resolved[] at ORDER time and queues only the snapshot
             * index: the rig receives complete closed-schema fields on
             * delivery and never depends on hub availability beyond
             * queue delivery (plan §2.4), while the per-node queue
             * slots stay compact (15 MB RSS gate). */
            char sheet[FLEET_NAME_MAX];
            if (!jreq_str(root, "name", sheet, sizeof sheet)) break;
            const flight_sheet_t *fs = flight_find(sheet);
            if (!fs) {
                yyjson_doc_free(doc);
                respond(c, 404, CT_JSON, err_flight, strlen(err_flight),
                        NULL);
                return;
            }
            base.flight_slot =
                (uint8_t)(H.resolved_wr++ % 32u);
            H.resolved[base.flight_slot] = *fs;
        }

        /* target resolution: "node" | "nodes" | entire fleet */
        /* Resolve the entire selection before enqueueing any GPU. */
        int devices[FLEET_HUB_MAX_NODES];
        if (batch) {
            size_t count = yyjson_arr_size(batch);
            for (size_t i = 0; i < count; ++i) {
                yyjson_val *item = yyjson_arr_get(batch, i);
                char hex[33];
                uint8_t id[16];
                int gpu;
                if (!jreq_str(item, "node", hex, sizeof hex) || strlen(hex) != 32 ||
                    fleet_hex_to_id(hex, id) != FLEET_OK ||
                    !jreq_int(item, "gpu", &gpu) || gpu < 0) break;
                node_slot_t *slot = node_find(id);
                if (!slot || strcmp(node_status(slot), "online")) break;
                uint32_t g = 0, needed = 1;
                while (g < slot->tele.gpu_count && slot->tele.gpus[g].id != gpu) ++g;
                if (g == slot->tele.gpu_count) break;
                bool duplicate = false;
                for (size_t j = 0; j < i; ++j) {
                    if (targets[j] != slot) continue;
                    ++needed;
                    if (devices[j] == gpu) duplicate = true;
                }
                if (duplicate || slot->qc + needed > CMDQ_CAP) break;
                devices[i] = gpu;
                targets[n_targets++] = slot;
            }
            if (n_targets != count) break;
        } else if (nodev && yyjson_is_str(nodev)) {
            explicit_targets = true;
            uint8_t id[FLEET_NODE_ID_LEN];
            char hex[2 * FLEET_NODE_ID_LEN + 1];
            if (yyjson_get_len(nodev) != 2 * FLEET_NODE_ID_LEN) {
                skipped++;
            } else {
                memcpy(hex, yyjson_get_str(nodev), 2 * FLEET_NODE_ID_LEN);
                hex[2 * FLEET_NODE_ID_LEN] = '\0';
                node_slot_t *s = (fleet_hex_to_id(hex, id) == FLEET_OK)
                                     ? node_find(id)
                                     : NULL;
                if (s) targets[n_targets++] = s;
                else skipped++;
            }
        } else if (nodesv && yyjson_is_arr(nodesv)) {
            explicit_targets = true;
            size_t cnt = yyjson_arr_size(nodesv);
            for (size_t i = 0; i < cnt; ++i) {
                yyjson_val *nv = yyjson_arr_get(nodesv, i);
                if (!nv || !yyjson_is_str(nv) ||
                    yyjson_get_len(nv) != 2 * FLEET_NODE_ID_LEN) {
                    skipped++;
                    continue;
                }
                char hex[2 * FLEET_NODE_ID_LEN + 1];
                memcpy(hex, yyjson_get_str(nv), 2 * FLEET_NODE_ID_LEN);
                hex[2 * FLEET_NODE_ID_LEN] = '\0';
                uint8_t id[FLEET_NODE_ID_LEN];
                node_slot_t *s = (fleet_hex_to_id(hex, id) == FLEET_OK)
                                     ? node_find(id)
                                     : NULL;
                if (s) targets[n_targets++] = s;
                else skipped++;
            }
        } else {
            for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i)
                if (H.nodes[i].used) targets[n_targets++] = &H.nodes[i];
        }

        if (explicit_targets && n_targets == 0) {
            rc_code = 404;
            rc_body = ERR404;
            break;
        }

        bool oc_changed = false;
        for (uint32_t i = 0; i < n_targets; ++i) {
            qcmd_t cmd = base;
            if (batch) cmd.gpu_id = devices[i];
            cmd.cmd_id = H.cmd_next++;
            if (type == FLEET_CMD_SET_FLIGHT)
                targets[i]->pin_override = override_pin;
            cmd_enqueue(targets[i], &cmd, &dropped);
            if (type == FLEET_CMD_SET_FLIGHT && base.flight_slot < 32u) {
                snprintf(targets[i]->active_sheet,
                         sizeof targets[i]->active_sheet, "%s",
                         H.resolved[base.flight_slot].name);
            }
            if (type == FLEET_CMD_SET_OC) {
                fleet_oc_entry_t ov;
                memset(&ov, 0, sizeof ov);
                ov.gpu_id = cmd.gpu_id;
                ov.core_lock = base.core_lock;
                ov.mem_lock = base.mem_lock;
                ov.core_off = base.core_off;
                ov.mem_off = base.mem_off;
                ov.fan_pct = base.fan_pct;
                ov.power_limit_w = base.power_limit_w;
                if (cmd.gpu_id >= 0) {
                    if (rig_oc_record(targets[i], cmd.gpu_id, &ov))
                        oc_changed = true;
                } else {
                    for (uint32_t g = 0;
                         g < targets[i]->tele.gpu_count; ++g) {
                        if (rig_oc_record(targets[i],
                                          targets[i]->tele.gpus[g].id, &ov))
                            oc_changed = true;
                    }
                }
            }
            if (getenv("FLEET_HUB_DEBUG")) {
                char hx[2 * FLEET_NODE_ID_LEN + 1];
                fleet_id_to_hex(targets[i]->tele.node_id, hx);
                fprintf(stderr,
                        "[HUBDBG] cmd %s queued to node %.8s.. qc=%u\n",
                        yyjson_get_str(tagv), hx, targets[i]->qc);
            }
            queued++;
        }
        if (oc_changed) {
            H.state_dirty = true;
            state_save();
        }

        char out[96];
        int ol = snprintf(out, sizeof out,
                          "{\"queued\":%u,\"dropped\":%u,\"skipped\":%u}",
                          queued, dropped, skipped);
        if (ol < 0 || (size_t)ol >= sizeof out) {
            rc_code = 500;
            rc_body = ERR500;
        } else {
            rc_code = 200;
            respond(c, 200, CT_JSON, out, (size_t)ol, NULL);
            yyjson_doc_free(doc);
            return;
        }
    } while (0);

    respond(c, rc_code ? rc_code : 400, CT_JSON, rc_body, strlen(rc_body),
            NULL);
    yyjson_doc_free(doc);
}

/* --------------------------------------------------------------- dispatch */

static void handle_request(conn_t *c)
{
    const char *body = c->body_ext ? c->body_ext : c->in + c->hdr_end;
    size_t blen = c->cl;

    if (c->te_rejected) {
        c->conn_close = true;
        respond(c, 501, CT_JSON, ERR501, strlen(ERR501), NULL);
        return;
    }

    /* plain HTTP on the TLS port: 301 redirect (GET/HEAD only) */
    if (c->redirect_only) {
        respond_https_redirect(c);
        return;
    }

    /* zero-auth mode: private-source guardrail on EVERY route (§2.2),
     * honoring X-Forwarded-For when --trust-proxy is set; the --allow-ip
     * list extends the accepted sources for non-trivial topologies */
    if (H.cfg.no_auth && !fleet_peer_allowed_ipv4(client_ip(c)) &&
        !fleet_ip_allowlist_contains(H.cfg.allow_ips, H.cfg.allow_ip_count,
                                     client_ip(c))) {
        respond(c, 403, CT_JSON, ERR403, strlen(ERR403), NULL);
        return;
    }

    /* --web-base stripping (hub-side, canonical per plan §6) */
    const char *p = c->path;
    const char *base = H.cfg.web_base;
    if (base[0]) {
        size_t bl = strlen(base);
        char loc[128];
        if (strcmp(p, base) == 0) {
            snprintf(loc, sizeof loc, "%s/", base);
            respond_redirect(c, loc);
            return;
        }
        if (strncmp(p, base, bl) == 0 && p[bl] == '/') {
            p += bl;
        } else if (strcmp(p, "/") == 0) {
            snprintf(loc, sizeof loc, "%s/", base);
            respond_redirect(c, loc);
            return;
        } else {
            respond(c, 404, CT_JSON, ERR404, strlen(ERR404), NULL);
            return;
        }
    }

    if (c->method == M_GET && strcmp(p, "/favicon.ico") == 0) {
        respond(c, 200, CT_ICON, (const char *)fleet_web_favicon,
                sizeof fleet_web_favicon,
                "Cache-Control: public, max-age=86400\r\n");
        return;
    }
    if (c->method == M_GET && strcmp(p, "/favicon-32.png") == 0) {
        respond(c, 200, CT_PNG, (const char *)fleet_web_favicon_png32,
                sizeof fleet_web_favicon_png32,
                "Cache-Control: public, max-age=86400\r\n");
        return;
    }
    if (c->method == M_GET && strcmp(p, "/favicon-192.png") == 0) {
        respond(c, 200, CT_PNG, (const char *)fleet_web_favicon_png192,
                sizeof fleet_web_favicon_png192,
                "Cache-Control: public, max-age=86400\r\n");
        return;
    }
    if (c->method == M_GET && strcmp(p, "/") == 0) {
        size_t uilen = 0;
        const unsigned char *ui = active_ui_data(&uilen);
        respond(c, 200, CT_HTML, (const char *)ui, uilen,
                "Content-Encoding: gzip\r\nCache-Control: no-store\r\n");
        return;
    }
    if (c->method == M_GET && strcmp(p, "/api/v1/fleet") == 0) {
        h_fleet(c);
        return;
    }
    if (c->method == M_GET && strcmp(p, "/api/v1/events") == 0) {
        h_events(c);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/heartbeat") == 0) {
        h_heartbeat(c, body, blen);
        return;
    }
    if (H.cfg.read_only_proxy && c->have_xff &&
        (c->method == M_POST || c->method == M_DELETE) &&
        (strcmp(p, "/api/v1/cmd") == 0 || strcmp(p, "/api/v1/flights") == 0 ||
         strcmp(p, "/api/v1/rig/delete") == 0 || strcmp(p, "/api/v1/rig/pin") == 0 ||
         strcmp(p, "/api/v1/rig/benchmark") == 0 ||
         strcmp(p, "/api/v1/benchmarks") == 0 ||
         strcmp(p, "/api/v1/benchmarks/report") == 0 ||
         strcmp(p, "/api/v1/benchmarks/prefs") == 0 ||
         strcmp(p, "/api/v1/benchmarks/sync") == 0 ||
         strcmp(p, "/api/v1/market/refresh") == 0 ||
         strcmp(p, "/api/v1/market/spec") == 0 ||
         strcmp(p, "/api/v1/login") == 0 ||
         strcmp(p, "/api/v1/admin/unlock") == 0 ||
         strcmp(p, "/api/v1/admin/lock") == 0 ||
         strcmp(p, "/api/v1/admin/password") == 0 ||
         strcmp(p, "/api/v1/content-update/check") == 0 ||
         strcmp(p, "/api/v1/content-update/apply") == 0 ||
         strcmp(p, "/api/v1/content-update/revert") == 0)) {
        static const char ro_err[] = "{\"error\":\"read_only_demo\"}";
        respond(c, 403, CT_JSON, ro_err, sizeof ro_err - 1, NULL);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/cmd") == 0) {
        h_cmd(c, body, blen);
        return;
    }
    if (c->method == M_GET && strcmp(p, "/api/v1/flights") == 0) {
        h_flights_get(c);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/flights") == 0) {
        h_flights_post(c, body, blen);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/login") == 0) {
        h_login(c, body, blen);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/admin/unlock") == 0) {
        h_admin_unlock(c, body, blen);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/admin/lock") == 0) {
        h_admin_lock(c);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/admin/password") == 0) {
        h_admin_password(c, body, blen);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/rig/delete") == 0) {
        h_rig_delete(c, body, blen);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/rig/pin") == 0) {
        h_rig_pin(c, body, blen);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/rig/pin/check") == 0) {
        h_pin_check(c, body, blen);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/rig/benchmark") == 0) {
        h_rig_benchmark(c, body, blen);
        return;
    }
    if (c->method == M_GET && strcmp(p, "/api/v1/benchmarks") == 0) {
        h_benchmarks_get(c);
        return;
    }
    if (c->method == M_POST &&
        strcmp(p, "/api/v1/benchmarks/report") == 0) {
        h_benchmark_report(c, body, blen);
        return;
    }
    if (c->method == M_DELETE && strcmp(p, "/api/v1/benchmarks") == 0) {
        h_benchmarks_delete(c, body, blen);
        return;
    }
    if (c->method == M_POST &&
        strcmp(p, "/api/v1/benchmarks/prefs") == 0) {
        h_benchmark_prefs(c, body, blen);
        return;
    }
    if (c->method == M_POST &&
        strcmp(p, "/api/v1/benchmarks/sync") == 0) {
        h_benchmark_sync(c);
        return;
    }
    if (c->method == M_GET && strcmp(p, "/api/v1/market") == 0) {
        h_market_get(c);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/market/refresh") == 0) {
        h_market_refresh(c);
        return;
    }
    if (c->method == M_POST && strcmp(p, "/api/v1/market/spec") == 0) {
        h_market_spec(c, body, blen);
        return;
    }
    if (c->method == M_GET && strcmp(p, "/api/v1/yield") == 0) {
        h_yield_get(c);
        return;
    }
    if (c->method == M_GET && strcmp(p, "/api/v1/content-update") == 0) {
        h_content_update_get(c);
        return;
    }
    if (c->method == M_POST &&
        strcmp(p, "/api/v1/content-update/check") == 0) {
        h_content_update_check(c);
        return;
    }
    if (c->method == M_POST &&
        strcmp(p, "/api/v1/content-update/apply") == 0) {
        h_content_update_apply(c);
        return;
    }
    if (c->method == M_POST &&
        strcmp(p, "/api/v1/content-update/revert") == 0) {
        h_content_update_revert(c);
        return;
    }
    if (strcmp(p, "/api/v1/fleet") == 0 || strcmp(p, "/api/v1/events") == 0 ||
        strcmp(p, "/api/v1/heartbeat") == 0 ||
        strcmp(p, "/api/v1/cmd") == 0 || strcmp(p, "/api/v1/login") == 0 ||
        strcmp(p, "/api/v1/admin/unlock") == 0 ||
        strcmp(p, "/api/v1/admin/lock") == 0 ||
        strcmp(p, "/api/v1/admin/password") == 0 ||
        strcmp(p, "/api/v1/flights") == 0 ||
        strcmp(p, "/api/v1/rig/delete") == 0 ||
        strcmp(p, "/api/v1/rig/pin") == 0 ||
        strcmp(p, "/api/v1/rig/pin/check") == 0 ||
        strcmp(p, "/api/v1/rig/benchmark") == 0 ||
        strcmp(p, "/api/v1/benchmarks") == 0 ||
        strcmp(p, "/api/v1/benchmarks/report") == 0 ||
        strcmp(p, "/api/v1/benchmarks/prefs") == 0 ||
        strcmp(p, "/api/v1/benchmarks/sync") == 0 ||
        strcmp(p, "/api/v1/market") == 0 ||
        strcmp(p, "/api/v1/market/refresh") == 0 ||
        strcmp(p, "/api/v1/market/spec") == 0 ||
        strcmp(p, "/api/v1/yield") == 0 ||
        strcmp(p, "/api/v1/content-update") == 0 ||
        strcmp(p, "/api/v1/content-update/check") == 0 ||
        strcmp(p, "/api/v1/content-update/apply") == 0 ||
        strcmp(p, "/api/v1/content-update/revert") == 0) {
        respond(c, 405, CT_JSON, ERR405, strlen(ERR405), NULL);
        return;
    }
    respond(c, 404, CT_JSON, ERR404, strlen(ERR404), NULL);
}

/* ------------------------------------------------------------ event loop */

static void accept_all(void)
{
    for (;;) {
        struct sockaddr_in pa;
        socklen_t pl = sizeof pa;
        int fd = accept(H.lfd, (struct sockaddr *)&pa, &pl);
        if (fd < 0) return; /* EAGAIN or transient error */

        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

        if (fd >= MAX_FDS) {
            close(fd);
            continue;
        }
        conn_t *c = NULL;
        for (int i = 0; i < MAX_CONNS; ++i) {
            if (!H.conns[i].in_use) {
                c = &H.conns[i];
                break;
            }
        }
        if (!c) {
            close(fd);
            continue;
        }
        memset(c, 0, sizeof *c);
        c->fd = fd;
        c->in_use = true;
        c->state = C_READ;
        c->keep_alive = true; /* HTTP/1.1 default; refined at parse */
        c->peer = ntohl(pa.sin_addr.s_addr);
        c->last_ms = H.now_ms;
        H.by_fd[fd] = c;

        struct epoll_event ev;
        memset(&ev, 0, sizeof ev);
        ev.events = EPOLLIN;
        ev.data.fd = fd;
        epoll_ctl(H.epfd, EPOLL_CTL_ADD, fd, &ev);
    }
}

static void tick(void)
{
    /* fleet history sample + SSE delta + status-transition alerts (2 s) */
    if (H.now_ms - H.last_hist_ms >= FLEET_HIST_INTERVAL_MS) {
        H.last_hist_ms = H.now_ms;
        uint64_t hs = 0;
        double w = 0.0;
        unsigned on = 0, st = 0, off = 0;
        for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i) {
            node_slot_t *s = &H.nodes[i];
            if (!s->used) continue;
            const char *sts = node_status(s);
            int code = strcmp(sts, "online") == 0   ? 1
                       : strcmp(sts, "stale") == 0  ? 2
                                                   : 3;
            if (code == 1) on++;
            else if (code == 2) st++;
            else off++;

            if (s->prev_status == 0) {
                s->prev_status = (uint8_t)code;
            } else if (code != s->prev_status) {
                char hex[2 * FLEET_NODE_ID_LEN + 1];
                fleet_id_to_hex(s->tele.node_id, hex);
                if (code == 3)
                    sse_alert("RIG_OFFLINE", hex, s->tele.hostname);
                else if (code == 2 && s->prev_status == 1)
                    sse_alert("RIG_STALE", hex, s->tele.hostname);
                else
                    sse_alert("RIG_ONLINE", hex, s->tele.hostname);
                s->prev_status = (uint8_t)code;
            }

            if (code != 3) {
                for (uint32_t g = 0; g < s->tele.gpu_count; ++g) {
                    hs += s->tele.gpus[g].rate_hs;
                    w += s->tele.gpus[g].power_w;
                }
            }
        }
        for (uint32_t a = 0; a < H.algo_hist_n; ++a)
            H.algo_hist[a].hs[H.hist_pos] = 0;
        for (size_t i = 0; i < FLEET_HUB_MAX_NODES; ++i) {
            const node_slot_t *s = &H.nodes[i];
            if (!s->used || strcmp(node_status(s), "online") != 0) continue;
            const char *raw_tag = s->tele.algo[0] ? s->tele.algo : "unknown";
            const char *tag = strcmp(raw_tag, "MERCAHASH2") == 0 ? "MCA" : raw_tag;
            uint64_t ghs = 0;
            for (uint32_t g = 0; g < s->tele.gpu_count; ++g) ghs += s->tele.gpus[g].rate_hs;
            if (ghs > 0 && strcmp(tag, "IDLE") != 0) {
                uint32_t ai = 0;
                while (ai < H.algo_hist_n && strcmp(H.algo_hist[ai].algo, tag) != 0) ++ai;
                if (ai == H.algo_hist_n && H.algo_hist_n < 64) {
                    memset(&H.algo_hist[ai], 0, sizeof H.algo_hist[ai]);
                    snprintf(H.algo_hist[ai].algo, sizeof H.algo_hist[ai].algo, "%s", tag);
                    H.algo_hist_n++;
                }
                if (ai < H.algo_hist_n) H.algo_hist[ai].hs[H.hist_pos] += ghs;
            }
            const char *raw_ctag = s->tele.cpu_algo[0] ? s->tele.cpu_algo
                                : (s->tele.cpu_khs > 0.0 ? "CPU" : NULL);
            const char *ctag = (raw_ctag && strcmp(raw_ctag, "MERCAHASH2") == 0) ? "MCA" : raw_ctag;
            if (ctag && s->tele.cpu_khs > 0.0) {
                uint32_t ai = 0;
                while (ai < H.algo_hist_n && strcmp(H.algo_hist[ai].algo, ctag) != 0) ++ai;
                if (ai == H.algo_hist_n && H.algo_hist_n < 64) {
                    memset(&H.algo_hist[ai], 0, sizeof H.algo_hist[ai]);
                    snprintf(H.algo_hist[ai].algo, sizeof H.algo_hist[ai].algo, "%s", ctag);
                    H.algo_hist_n++;
                }
                if (ai < H.algo_hist_n)
                    H.algo_hist[ai].hs[H.hist_pos] += (uint64_t)(s->tele.cpu_khs * 1000.0);
            }
        }
        H.hist_hs[H.hist_pos] = hs;
        H.hist_w[H.hist_pos] = w;
        H.hist_pos = (H.hist_pos + 1) % FLEET_HIST_SAMPLES;
        if (H.hist_len < FLEET_HIST_SAMPLES) H.hist_len++;
        H.agg_hs = hs;
        H.agg_w = w;
        H.agg_online = on;
        H.agg_stale = st;
        H.agg_offline = off;

        char frame[512];
        int l = snprintf(frame, sizeof frame,
                         "event: delta\ndata: {\"hs\":%llu,\"w\":%.1f,"
                         "\"online\":%u,\"stale\":%u,\"offline\":%u,"
                         "\"nodes\":%u}\n\n",
                         (unsigned long long)hs, w, on, st, off,
                         on + st + off);
        if (l > 0) sse_broadcast(frame, (size_t)l);
    }

    /* periodic market/nethash refresh (MS3); throttled like content updates */
    if (!H.cfg.no_market_check && H.next_market_check_ms &&
        H.now_ms >= H.next_market_check_ms) {
        H.next_market_check_ms = H.now_ms + market_interval_ms();
        char merr[160] = "";
        if (market_fetch_now(merr, sizeof merr) != 0)
            fprintf(stderr, "[FLEET] market refresh failed: %s\n", merr);
    }

    /* periodic public benchmark fallback refresh (MS5, opt-in only) */
    if (H.bench_prefs.use_public_fallback && H.public_next_check_ms &&
        H.now_ms >= H.public_next_check_ms) {
        H.public_next_check_ms = H.now_ms + public_bench_interval_ms();
        char perr[160] = "";
        if (public_bench_fetch_now(perr, sizeof perr) != 0)
            fprintf(stderr, "[FLEET] public benchmark refresh failed: %s\n",
                    perr[0] ? perr : "error");
    }

    /* periodic content-update phone-home (first check after 2 min so
     * short/offline test runs never block on outbound DNS/TLS) */
    if (!H.cfg.no_update_check && H.next_update_check_ms &&
        H.now_ms >= H.next_update_check_ms) {
        H.next_update_check_ms = H.now_ms + 24ull * 3600ull * 1000ull;
        content_manifest_t m;
        char err[192] = "";
        H.update_checked = true;
        H.last_update_check_ms = H.now_ms;
        if (content_fetch_manifest(&m, err, sizeof err)) {
            H.pending = m;
            H.pending_valid = true;
            H.last_update_error[0] = '\0';
        } else {
            H.pending_valid = false;
            memset(&H.pending, 0, sizeof H.pending);
            snprintf(H.last_update_error, sizeof H.last_update_error,
                     "%s", err);
        }
    }

    /* idle-connection reap (slowloris hygiene) */
    if (H.now_ms - H.last_sweep_ms >= 1000) {
        H.last_sweep_ms = H.now_ms;
        for (int i = 0; i < MAX_CONNS; ++i) {
            conn_t *c = &H.conns[i];
            if (c->in_use && H.now_ms - c->last_ms > IDLE_MS)
                close_conn(c);
        }
    }
}

/* ------------------------------------------------------- TLS server setup */

/* Ephemeral self-signed P-256 certificate, generated in RAM (plan §2.2).
 * OpenSSL 3.5 (x86-64 deps) has the one-shot generator; the pinned 1.1.1w
 * ARM64 archives use the classic EVP_PKEY_CTX path. */
static int tls_selfsigned_cert(SSL_CTX *ctx)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!pkey) return -1;
#else
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!kc) return -1;
    if (EVP_PKEY_keygen_init(kc) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kc, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(kc, &pkey) <= 0) {
        EVP_PKEY_CTX_free(kc);
        return -1;
    }
    EVP_PKEY_CTX_free(kc);
#endif

    X509 *x = X509_new();
    if (!x) {
        EVP_PKEY_free(pkey);
        return -1;
    }

    if (X509_set_version(x, 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(x), (long)time(NULL)) != 1 ||
        !X509_gmtime_adj(X509_getm_notBefore(x), -3600) ||
        !X509_gmtime_adj(X509_getm_notAfter(x), 825L * 24L * 3600L))
        goto fail;

    X509_NAME *name = X509_get_subject_name(x);
    if (!name) goto fail;
    if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"hooxpu-hub", -1,
                                   -1, 0) != 1)
        goto fail;
    if (X509_set_issuer_name(x, name) != 1) goto fail;
    if (X509_set_pubkey(x, pkey) != 1) goto fail;

    /* Browsers require subjectAltName, not CN */
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(
        NULL, NULL, NID_subject_alt_name, "DNS:hooxpu.local,DNS:localhost");
    if (ext) {
        X509_add_ext(x, ext, -1);
        X509_EXTENSION_free(ext);
    }

    if (X509_sign(x, pkey, EVP_sha256()) == 0) goto fail;
    if (SSL_CTX_use_certificate(ctx, x) != 1) goto fail;
    if (SSL_CTX_use_PrivateKey(ctx, pkey) != 1) goto fail;

    X509_free(x);
    EVP_PKEY_free(pkey);
    return 0;

fail:
    X509_free(x);
    EVP_PKEY_free(pkey);
    return -1;
}

/* ------------------------------------------------------- public lifecycle */

int fleet_hub_parse_bind(const char *spec, char *host, size_t host_cap,
                         uint16_t *port)
{
    char tmp[80];
    if (!spec || !*spec || !host || host_cap == 0 || !port) return -1;
    if (strlen(spec) >= sizeof tmp) return -1;
    strcpy(tmp, spec);

    char *colon = strrchr(tmp, ':');
    long port_val = 8440;

    if (colon) {
        *colon = '\0';
        if (*tmp) {
            if (strlen(tmp) >= host_cap) return -1;
            snprintf(host, host_cap, "%s", tmp);
        } else {
            snprintf(host, host_cap, "0.0.0.0");
        }
        char *e = NULL;
        port_val = strtol(colon + 1, &e, 10);
        if (!e || *e != '\0' || port_val < 1 || port_val > 65535) return -1;
    } else {
        int all_digits = 1;
        for (const char *p = tmp; *p; ++p)
            if (*p < '0' || *p > '9') { all_digits = 0; break; }
        if (all_digits && *tmp) {
            char *e = NULL;
            port_val = strtol(tmp, &e, 10);
            if (!e || *e != '\0' || port_val < 1 || port_val > 65535)
                return -1;
            snprintf(host, host_cap, "0.0.0.0");
        } else {
            if (strlen(tmp) >= host_cap) return -1;
            snprintf(host, host_cap, "%s", tmp);
        }
    }

    struct in_addr ia;
    if (inet_pton(AF_INET, host, &ia) != 1) return -1;
    *port = (uint16_t)port_val;
    return 0;
}

bool fleet_hub_singleton(void)
{
    return atomic_load(&local_seen) && !atomic_load(&peer_seen) &&
           mono_ms() >= atomic_load(&singleton_after);
}

int fleet_hub_start(const fleet_hub_cfg_t *cfg)
{
    atomic_store(&local_seen, false);
    atomic_store(&peer_seen, false);
    atomic_store(&singleton_after, mono_ms() + 6000);
    memset(&H, 0, sizeof H);
    H.lfd = H.epfd = -1;
    H.cfg = *cfg;
    H.cmd_next = 1;
    H.stale_ms = FLEET_HUB_DEFAULT_STALE_MS;
    H.offline_ms = FLEET_HUB_DEFAULT_OFFLINE_MS;
    H.admin_idle_ms = ADMIN_IDLE_TTL_MS;
    H.bench_prefs.share_public = false;
    H.bench_prefs.use_public_fallback = false;
    H.bench_prefs.power_usd_kwh = 0.0;
    snprintf(H.bench_prefs.public_db_url, sizeof H.bench_prefs.public_db_url,
             "%s", FLEET_DEFAULT_PUBLIC_BENCH_URL);

    /* test hook (documented in fleet_hub.h): scale thresholds for suites */
    const char *e = getenv("FLEET_STALE_MS");
    if (e && *e) {
        uint64_t v = strtoull(e, NULL, 10);
        if (v >= 100) H.stale_ms = v;
    }
    e = getenv("FLEET_OFFLINE_MS");
    if (e && *e) {
        uint64_t v = strtoull(e, NULL, 10);
        if (v >= 100) H.offline_ms = v;
    }
    e = getenv("FLEET_ADMIN_IDLE_MS");
    if (e && *e) {
        uint64_t v = strtoull(e, NULL, 10);
        if (v >= 100) H.admin_idle_ms = v;
    }
    if (H.offline_ms < H.stale_ms) H.offline_ms = H.stale_ms;

    /* Content override loads before state so saved flight sheets using
     * dynamically supplied coins validate against the active coin table. */
    (void)sha256_buf_hex(fleet_web_ui, sizeof fleet_web_ui,
                         H.builtin_ui_sha);
    content_load_override();
    market_sync_active();
    if (H.cfg.content_dir[0])
        printf("[FLEET] content: v%s (sha256 %.12s...)\n",
               active_content_version(), active_content_sha());

    /* --state-file: load flights, pins and remembered rigs at startup */
    H.now_ms = mono_ms();
    if (H.cfg.state_file[0]) {
        int sl = state_load();
        if (sl == STATE_LOAD_ERROR) return -1;
        if (H.state_dirty && !state_save()) return -1;
    }
    if (!H.admin_ready || H.admin_is_default) {
        char init_pw[17];
        if (!admin_gen_initial_password(init_pw) ||
            !admin_set_password(init_pw, strlen(init_pw))) {
            OPENSSL_cleanse(init_pw, sizeof init_pw);
            return -1;
        }
        snprintf(H.admin_pw, sizeof H.admin_pw, "%s", init_pw);
        H.admin_is_default = true;
        if (H.cfg.state_file[0]) {
            H.state_dirty = true;
            if (!state_save()) {
                OPENSSL_cleanse(init_pw, sizeof init_pw);
                OPENSSL_cleanse(H.admin_pw, sizeof H.admin_pw);
                return -1;
            }
        }
        printf("[FLEET] Admin password: %s (temporary setup; change in Admin)\n",
               init_pw);
        fflush(stdout);
        OPENSSL_cleanse(init_pw, sizeof init_pw);
    } else {
        printf("[FLEET] Admin unlock: enabled (configured password loaded from state)\n");
        fflush(stdout);
    }

    if (!H.cfg.no_update_check) {
        if (!H.cfg.update_url[0])
            snprintf(H.cfg.update_url, sizeof H.cfg.update_url, "%s",
                     FLEET_DEFAULT_UPDATE_URL);
        H.next_update_check_ms = mono_ms() + 120000ull;
    }
    if (!H.cfg.no_market_check) {
        if (!H.cfg.market_url[0])
            snprintf(H.cfg.market_url, sizeof H.cfg.market_url, "%s",
                     FLEET_DEFAULT_MARKET_URL);
        H.next_market_check_ms = mono_ms() + FLEET_MARKET_FIRST_MS;
    }
    if (H.bench_prefs.use_public_fallback)
        H.public_next_check_ms = mono_ms() + public_bench_first_ms();

    /* TLS 1.3 context (Sprint 2); -2 = TLS setup failure, -1 = socket/bind */
    if (cfg->tls) {
        H.ssl_ctx = SSL_CTX_new(TLS_server_method());
        if (!H.ssl_ctx) return -2;
        SSL_CTX_set_min_proto_version(H.ssl_ctx, TLS1_3_VERSION);
        SSL_CTX_set_mode(H.ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
                                       SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        if (cfg->tls_selfsigned) {
            if (tls_selfsigned_cert(H.ssl_ctx) != 0) {
                SSL_CTX_free(H.ssl_ctx);
                H.ssl_ctx = NULL;
                return -2;
            }
        } else {
            if (SSL_CTX_use_certificate_chain_file(H.ssl_ctx,
                                                  cfg->tls_cert) != 1 ||
                SSL_CTX_use_PrivateKey_file(H.ssl_ctx, cfg->tls_key,
                                            SSL_FILETYPE_PEM) != 1 ||
                SSL_CTX_check_private_key(H.ssl_ctx) != 1) {
                SSL_CTX_free(H.ssl_ctx);
                H.ssl_ctx = NULL;
                return -2;
            }
        }
    }

    struct in_addr ia;
    if (inet_pton(AF_INET, cfg->bind_host, &ia) != 1) return -1;

    H.lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (H.lfd < 0) return -1;
    int one = 1;
    setsockopt(H.lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(cfg->port);
    sa.sin_addr = ia;
    if (bind(H.lfd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        close(H.lfd);
        H.lfd = -1;
        return -1;
    }
    if (listen(H.lfd, 512) != 0) {
        close(H.lfd);
        H.lfd = -1;
        return -1;
    }
    int fl = fcntl(H.lfd, F_GETFL, 0);
    fcntl(H.lfd, F_SETFL, (fl >= 0 ? fl : 0) | O_NONBLOCK);

    H.epfd = epoll_create(1);
    if (H.epfd < 0) {
        close(H.lfd);
        H.lfd = -1;
        return -1;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof ev);
    ev.events = EPOLLIN;
    ev.data.fd = H.lfd;
    epoll_ctl(H.epfd, EPOLL_CTL_ADD, H.lfd, &ev);
    return 0;
}

void fleet_hub_run(void)
{
    struct epoll_event evs[64];
    while (!H.stop) {
        /* Wake at the sample deadline even on a quiet fleet. Timestamp
         * received frames after the wait, not up to one tick before it. */
        uint64_t now = mono_ms();
        uint64_t due = H.last_hist_ms + FLEET_HIST_INTERVAL_MS;
        int timeout = due <= now ? 0 : due - now < TICK_MS ? (int)(due - now) : TICK_MS;
        int n = epoll_wait(H.epfd, evs, 64, timeout);
        H.now_ms = mono_ms();
        if (n < 0) {
            if (errno == EINTR) {
                tick();
                continue;
            }
            break;
        }
        for (int i = 0; i < n; ++i) {
            int fd = evs[i].data.fd;
            uint32_t re = evs[i].events;
            if (fd == H.lfd) {
                accept_all();
                continue;
            }
            conn_t *c = (fd >= 0 && fd < MAX_FDS) ? H.by_fd[fd] : NULL;
            if (!c) continue;
            if (re & (EPOLLHUP | EPOLLERR)) {
                close_conn(c);
                continue;
            }
            if ((re & EPOLLIN) && c->state == C_SSE) sse_drain(c);
            else if ((re & EPOLLIN) && c->state == C_READ) on_readable(c);
            if (fd < MAX_FDS && H.by_fd[fd] != c) continue; /* closed */
            if (re & EPOLLOUT) {
                if (c->state == C_WRITE || c->state == C_SSE ||
                    c->cout_len > c->cout_sent)
                    flush_out(c);
            }
        }
        tick();
    }
}

void fleet_hub_stop(void)
{
    H.stop = 1;
}

void fleet_hub_shutdown(void)
{
    for (int i = 0; i < MAX_CONNS; ++i) {
        conn_t *c = &H.conns[i];
        if (c->in_use) close_conn(c);
    }
    /* clean shutdown captures the latest telemetry snapshot too */
    if (H.cfg.state_file[0]) {
        H.state_dirty = true;
        state_save();
    }
    if (H.lfd >= 0) {
        close(H.lfd);
        H.lfd = -1;
    }
    if (H.epfd >= 0) {
        close(H.epfd);
        H.epfd = -1;
    }
    if (H.ssl_ctx) {
        SSL_CTX_free(H.ssl_ctx);
        H.ssl_ctx = NULL;
    }
    content_clear_override();
    OPENSSL_cleanse(H.admin_pw, sizeof H.admin_pw);
    OPENSSL_cleanse(H.admin_salt, sizeof H.admin_salt);
    OPENSSL_cleanse(H.admin_hash, sizeof H.admin_hash);
}

int fleet_hub_reset_admin_password(const char *state_file)
{
    if (!state_file || !state_file[0]) {
        fprintf(stderr, "[FLEET] --reset-admin-password requires a state file\n");
        return 2;
    }
    FILE *f = fopen(state_file, "rb");
    if (!f) {
        if (errno == ENOENT) {
            printf("[FLEET] No state file at %s; next startup will generate a temporary setup password.\n",
                   state_file);
            return 0;
        }
        fprintf(stderr, "[FLEET] Cannot read state file %s: %s\n",
                state_file, strerror(errno));
        return 1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "[FLEET] Seek failed on %s\n", state_file);
        fclose(f);
        return 1;
    }
    long sz = ftell(f);
    if (sz < 0 || (unsigned long)sz > STATE_FILE_MAX_BYTES) {
        fprintf(stderr, "[FLEET] Invalid size for %s\n", state_file);
        fclose(f);
        return 1;
    }
    rewind(f);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return 1; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    if (ferror(f)) {
        fprintf(stderr, "[FLEET] Read error on %s\n", state_file);
        free(buf);
        fclose(f);
        return 1;
    }
    fclose(f);
    buf[n] = '\0';

    yyjson_doc *doc = yyjson_read(buf, n, 0);
    free(buf);
    if (!doc) {
        fprintf(stderr, "[FLEET] State file %s is not valid JSON\n", state_file);
        return 1;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *ver = (root && yyjson_is_obj(root))
                          ? yyjson_obj_get(root, "v") : NULL;
    if (!ver || !yyjson_is_uint(ver) ||
        yyjson_get_uint(ver) != STATE_FILE_VERSION) {
        fprintf(stderr, "[FLEET] Unsupported or missing version in %s\n",
                state_file);
        yyjson_doc_free(doc);
        return 1;
    }

    yyjson_mut_doc *mdoc = yyjson_doc_mut_copy(doc, NULL);
    yyjson_doc_free(doc);
    if (!mdoc) return 1;
    yyjson_mut_val *mroot = yyjson_mut_doc_get_root(mdoc);
    yyjson_mut_obj_remove_key(mroot, "admin");

    size_t out_len = 0;
    char *out = yyjson_mut_write(mdoc, 0, &out_len);
    yyjson_mut_doc_free(mdoc);
    if (!out) return 1;

    char tmp[300];
    bool ok = false;
    if (snprintf(tmp, sizeof tmp, "%s.tmp", state_file) < (int)sizeof tmp) {
        FILE *wf = fopen(tmp, "wb");
        if (wf) {
            (void)fchmod(fileno(wf), 0600);
            size_t off = 0;
            while (off < out_len) {
                size_t w = fwrite(out + off, 1, out_len - off, wf);
                if (w == 0) break;
                off += w;
            }
            bool wrote = off == out_len && fputc('\n', wf) != EOF;
            if (fclose(wf) != 0) wrote = false;
            if (wrote && rename(tmp, state_file) == 0) ok = true;
            else unlink(tmp);
        }
    }
    free(out);
    if (!ok) {
        fprintf(stderr, "[FLEET] Failed to write %s\n", state_file);
        return 1;
    }
    printf("[FLEET] Admin password reset in %s (fleet data preserved). Start the hub to generate a new temporary setup password.\n",
           state_file);
    return 0;
}
