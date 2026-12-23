#ifndef HOO_FLEET_PROTO_H
#define HOO_FLEET_PROTO_H
/*
 * Fleet wire protocol (HOOXPU-FLEET-PLAN.md §2.1 / Sprint 0):
 *   - worker telemetry  (worker -> hub, POST /api/v1/heartbeat body)
 *   - command arrays    (hub -> worker, piggybacked on heartbeat response)
 * built on the in-tree vendored yyjson 0.11 with a hard document size cap
 * and strictly bounded field reads — hostile input can never allocate
 * unbounded memory or overflow a fixed-size destination.
 *
 * Compact key names keep flaky-Wi-Fi payloads small. Every field written by
 * the encoder is required by the decoder; extra unknown fields are ignored
 * (forward compatibility). Unknown COMMAND types are skipped by the
 * decoder so a newer hub can talk to an older worker.
 */

#include "fleet.h"
#include "yyjson.h"

/* ---- Wire sizing --------------------------------------------------------- */

#define FLEET_MAX_GPUS  32  /* wire headroom; hooXpu itself caps at 12      */
#define FLEET_NAME_MAX  64
#define FLEET_BUSID_MAX 32
#define FLEET_STR_MAX   160 /* pool URLs / pool users                        */
#define FLEET_MAX_JSON  65536 /* hard cap on any fleet JSON document        */

/* Yield calculator benchmark command (MS2). Closed algorithm namespace from
 * fleet_coins.h (fleet_algo_table); duration is the total timed window per
 * lane with the worker using a short internal warm-up. */
#define FLEET_BENCH_MAX_ALGOS   16u
#define FLEET_BENCH_ALGO_LEN    32u
#define FLEET_BENCH_STATUS_MAX  96u
#define FLEET_BENCH_DURATION_MIN 5u
#define FLEET_BENCH_DURATION_MAX 300u

/* "no change / unset" for OC integer fields */
#define FLEET_OC_UNSET     (-1)
/* gpu_id meaning "all GPUs on the rig" */
#define FLEET_CMD_ALL_GPUS (-1)

typedef struct {
    int      id;
    char     name[FLEET_NAME_MAX];
    char     bus_id[FLEET_BUSID_MAX];
    uint64_t rate_hs;
    uint64_t avg60_hs;
    double   power_w;
    double   kh_per_w;
    int      temp_c;
    int      mem_temp_c;
    int      fan_pct;
    int      core_mhz;
    int      mem_mhz;
    int      core_lock; /* FLEET_OC_UNSET == unlocked */
    int      mem_lock;
    int      core_off;
    int      mem_off;
    uint64_t accepted;
    uint64_t rejected;
    uint64_t hw_err;
    bool     enabled;
} fleet_gpu_t;

typedef struct {
    uint8_t     node_id[FLEET_NODE_ID_LEN];
    uint64_t    mono_seq; /* monotonic, wall-clock independent */
    char        hostname[FLEET_NAME_MAX];
    char        os[FLEET_NAME_MAX];
    char        version[FLEET_NAME_MAX];
    uint64_t    uptime_s;
    char        algo[FLEET_NAME_MAX];
    char        pool_url[FLEET_STR_MAX];
    int         cpu_temp; /* -1 == unknown */
    double      cpu_khs;
    /* Additive optional field: independent CPU coin ticker (e.g. "MCA");
     * empty on older workers or when no CPU coin is configured. */
    char        cpu_algo[FLEET_NAME_MAX];
    /* Additive optional CPU model string (e.g. "AMD Ryzen 9 5950X ..."),
     * used by the MS4 yield engine for cross-rig CPU model matching. */
    char        cpu_model[FLEET_NAME_MAX];
    char        drv[FLEET_NAME_MAX];
    uint32_t    gpu_count; /* <= FLEET_MAX_GPUS */
    fleet_gpu_t gpus[FLEET_MAX_GPUS];

    /* Sprint 3.5 (plan §2.4): additive, OPTIONAL field. Set on the one
     * final heartbeat a worker sends right before its supervised
     * self-restart, so the hub/dashboard shows "switching…" instead of
     * flapping the rig offline. Absent => no switch in progress. Older
     * hubs ignore the unknown key; this decoder treats it as optional
     * so pre-3.5 worker frames still decode. */
    char        flight[FLEET_NAME_MAX];

    /* Yield benchmark status (MS2, additive OPTIONAL): "" when idle,
     * "running:<algo>:<idx>/<total>", "done", or "error:<reason>". */
    char        bench_status[FLEET_BENCH_STATUS_MAX];
} fleet_telemetry_t;

typedef enum {
    FLEET_CMD_SET_OC = 1,    /* "set_oc":  OC fields (worker-allowed by default) */
    FLEET_CMD_SET_GPU_ENABLE, /* "gpu_on": pause/resume a GPU                  */
    FLEET_CMD_RESTART_MINER,  /* "restart": restart_threads() (confirmed)      */
    FLEET_CMD_REBOOT_HOST,    /* "reboot":  gated by --fleet-allow-reboot       */
    FLEET_CMD_SET_POOL,       /* "set_pool": gated by --fleet-allow-pool        */
    FLEET_CMD_REQUEST_FULL_SYNC, /* "sync": full telemetry resync             */
    FLEET_CMD_SET_FLIGHT,     /* "set_flight": HiveOS-style coin switch,       */
                              /* gated by --fleet-allow-pool (Sprint 3.5 §2.4) */
    FLEET_CMD_IDLE,           /* "idle": re-exec with --fleet-idle / resume    */
                              /* (uses `enable`: true=idle, false=resume)      */
    FLEET_CMD_SET_DUAL_BALANCE, /* "dual_balance": balanced/primary/secondary  */
    FLEET_CMD_BENCHMARK,      /* "benchmark": timed yield benchmark (MS2)      */
} fleet_cmd_type_t;

typedef struct {
    int gpu_id;
    int core_lock;
    int mem_lock;
    int core_off;
    int mem_off;
    int fan_pct;
    int power_limit_w;
} fleet_oc_entry_t;

typedef struct {
    fleet_cmd_type_t type;
    uint64_t cmd_id; /* hub-assigned, worker echoes in acks */
    int      gpu_id; /* FLEET_CMD_ALL_GPUS == all GPUs on the rig */

    /* set_oc: FLEET_OC_UNSET == leave unchanged */
    int core_lock;
    int mem_lock;
    int core_off;
    int mem_off;
    int fan_pct;
    int power_limit_w;

    /* set_gpu_enable */
    bool enable;

    /* set_pool */
    char pool_url[FLEET_STR_MAX];
    char pool_user[FLEET_STR_MAX];

    /* set_flight (Sprint 3.5, plan §2.4): CLOSED schema — exactly
     * {name, algo, url, user, pass} and nothing else rides the wire.
     * url/user reuse the pool_url/pool_user fields above; the worker
     * resolves algo -> argv via the build-time-generated coin table
     * (fleet/fleet_coins.h), so a remote party can never inject a flag
     * the miner didn't ship with. Gated by --fleet-allow-pool like
     * set_pool (it *is* wallet/coin redirection). */
    char flight_name[FLEET_NAME_MAX];
    char flight_algo[FLEET_NAME_MAX];
    char flight_pass[FLEET_STR_MAX];

    /* set_flight extended layout (additive, optional on the wire; older
     * workers ignore the new keys and decode primary-only). All fields
     * are closed-schema strings validated against fleet_coins.h.
     *   cpu_only: primary algo is a CPU coin; no GPU/dual/cpu fields.
     *   dual:     second GPU coin on the same cards (core primary first).
     *   cpu:      independent CPU coin (alongside GPU, or none). */
    bool flight_cpu_only;
    bool flight_cpu_set; /* explicit CPU layout (off when algo empty) */
    char flight_dual_algo[FLEET_NAME_MAX];
    char flight_dual_url[FLEET_STR_MAX];
    char flight_dual_user[FLEET_STR_MAX];
    char flight_dual_pass[FLEET_STR_MAX];
    char flight_cpu_algo[FLEET_NAME_MAX];
    char flight_cpu_url[FLEET_STR_MAX];
    char flight_cpu_user[FLEET_STR_MAX];
    char flight_cpu_pass[FLEET_STR_MAX];

    /* dual_balance: "balanced", "primary", or "secondary" */
    char dual_balance[16];

    /* benchmark (MS2): closed algos[] list + duration + lane inclusion.
     * Algo names must be in fleet_algo_table (fleet_coins.h). */
    char     bench_algos[FLEET_BENCH_MAX_ALGOS][FLEET_BENCH_ALGO_LEN];
    uint8_t  bench_algo_count;
    uint16_t bench_duration_s;
    bool     bench_include_gpu;
    bool     bench_include_cpu;

    /* set_flight (per-rig persisted OC settings): optional additive array.
     * Older workers ignore unknown keys and keep their boot OC flags. */
    uint8_t flight_oc_count;
    fleet_oc_entry_t flight_oc[FLEET_MAX_GPUS];
} fleet_cmd_t;

/* node_id <-> 32-char lowercase hex (telemetry JSON "id" field). */
void fleet_id_to_hex(const uint8_t id[FLEET_NODE_ID_LEN],
                     char out[2 * FLEET_NODE_ID_LEN + 1]);
int  fleet_hex_to_id(const char *hex, uint8_t id[FLEET_NODE_ID_LEN]);

/* ---- --allow-ip topology helpers (plan §2.2; impl below) ---------------- */

/*
 * Parses one --allow-ip spec into a range entry. Accepts "a.b.c.d" (/32)
 * and "a.b.c.d/prefix" (0..32), plus comma-separated lists. Appends up to
 * FLEET_ALLOW_IPS_MAX entries. Returns entries added, or -1 on a malformed
 * token (offending token copied into `err` when given).
 */
int fleet_ip_allowlist_add(fleet_ip_range_t *list, uint32_t *count,
                           const char *spec, char *err, size_t err_cap);

/* True when `hip` (host byte order) falls inside any allow-list entry. */
bool fleet_ip_allowlist_contains(const fleet_ip_range_t *list, uint32_t count,
                                 uint32_t hip);

/* Appends one GPU object (short-key schema) to a mutable yyjson object.
 * Shared by the telemetry encoder and the hub's fleet snapshot so the
 * wire schema lives in exactly one place. */
void fleet_gpu_add_to_obj(yyjson_mut_doc *doc, yyjson_mut_val *obj,
                          const fleet_gpu_t *g);

/* ---- Telemetry JSON (worker -> hub) --------------------------------------- */

/* Returns FLEET_OK, FLEET_ERR_SMALL, FLEET_ERR_NOMEM, or FLEET_ERR_RANGE. */
int fleet_telemetry_to_json(const fleet_telemetry_t *t,
                            char *buf, size_t buf_cap, size_t *out_len);

/* Returns FLEET_OK, FLEET_ERR_PARSE, FLEET_ERR_RANGE, or FLEET_ERR_TOO_BIG. */
int fleet_telemetry_from_json(const char *json, size_t json_len,
                              fleet_telemetry_t *out);

/* ---- Command array JSON (hub -> worker) ----------------------------------- */

/* Returns FLEET_OK, FLEET_ERR_SMALL, FLEET_ERR_NOMEM, or FLEET_ERR_RANGE. */
int fleet_cmds_to_json(const fleet_cmd_t *cmds, uint32_t count,
                        char *buf, size_t buf_cap, size_t *out_len);

/*
 * Returns FLEET_OK, FLEET_ERR_PARSE, FLEET_ERR_SMALL (more commands than
 * `cap`), or FLEET_ERR_TOO_BIG. *out_count receives the number of
 * successfully parsed commands; unknown future command types and malformed
 * single entries are skipped so one bad element never drops the batch.
 */
int fleet_cmds_from_json(const char *json, size_t json_len,
                         fleet_cmd_t *cmds, uint32_t cap,
                         uint32_t *out_count);

#endif /* HOO_FLEET_PROTO_H */
