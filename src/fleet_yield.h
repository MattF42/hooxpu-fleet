#ifndef HOO_FLEET_YIELD_H
#define HOO_FLEET_YIELD_H
/*
 * Fleet gross yield / profit advisory engine (MS4).
 *
 * Pure, deterministic calculation module with no hub globals, sockets or I/O.
 * The hub builds the inputs from telemetry, private benchmarks, the market
 * cache and spec overrides; unit tests construct them directly.
 *
 * Gross-only formula (per device d, coin c):
 *   rate_hs     = resolved benchmark / live hashrate for c.algo
 *   coins_day   = (rate_hs / effective_nethash) * emission_24h
 *   gp_usd_day  = coins_day * effective_price
 *   power_usd_day = (power_w / 1000) * 24 * power_usd_kwh
 *   np_usd_day  = gp_usd_day - power_usd_day
 * All calculations are guarded against zero divisors, NaN and Inf.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "fleet.h"
#include "fleet_proto.h"
#include "fleet_hub.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FLEET_YIELD_MAX_COINS   64u
#define FLEET_YIELD_MAX_DEVICES (FLEET_MAX_GPUS + 1u) /* GPUs + one CPU */

/* Optional community benchmark row (MS5 will supply fetched public rows). */
typedef struct {
    char   device_model[64];
    char   algo[32];
    double rate_hs;
    double power_w;
} fleet_yield_public_bench_t;

/* One active coin with its raw market + spec-override inputs. */
typedef struct {
    char   coin_id[64];
    char   display[128];
    char   algo[32];          /* miner-reported algo, e.g. "hoohash" */
    bool   gpu;
    bool   cpu;
    double nethash_hs;        /* live/fallback network hashrate            */
    double block_time_s;
    double block_reward;
    double emission_24h;      /* computed or supplied by hub               */
    double price_usd;         /* live/feed price (0 when unlisted)         */
    bool   listed;
    bool   stale;
    bool   spec_enabled;
    double spec_price_usd;
    double nethash_override_hs;
} fleet_yield_coin_in_t;

/* One GPU or CPU device being evaluated. */
typedef struct {
    char   device_key[64];    /* "gpu:<id>" or "cpu"                      */
    char   device_model[64];  /* normalized later inside the engine       */
    bool   is_cpu;
    double live_rate_hs;      /* current telemetry hashrate (0 if idle)   */
    double live_power_w;
    char   live_algo[FLEET_NAME_MAX]; /* raw telemetry algo label, e.g.
                                         "HOOHASH", "MCA", "XELISV3"       */
} fleet_yield_device_in_t;

typedef struct {
    char   node_id_hex[FLEET_BENCH_NODE_HEX_LEN];
    char   hostname[FLEET_NAME_MAX];
    bool   online;
    char   current_algo[FLEET_NAME_MAX]; /* rig primary algo label       */
    uint32_t device_count;
    fleet_yield_device_in_t devices[FLEET_YIELD_MAX_DEVICES];
} fleet_yield_rig_in_t;

typedef struct {
    const fleet_yield_coin_in_t *coins;
    size_t coin_count;
    const fleet_bench_entry_t *bench; /* private per-node benchmark rows */
    size_t bench_count;
    const fleet_yield_public_bench_t *public_bench;
    size_t public_bench_count;
    bool use_public_fallback;
    const fleet_yield_rig_in_t *rigs;
    size_t rig_count;
    double power_usd_kwh; /* electricity price (USD/kWh), 0 disables cost */
} fleet_yield_input_t;

typedef struct {
    char   coin_id[64];
    char   display[128];
    char   algo[32];
    double rate_hs;
    char   rate_source[16]; /* "local" | "live" | "public" | "unbenchmarked" */
    double power_w;
    double power_usd_day;
    double coins_day;
    double gp_usd_day;
    double np_usd_day;
    char   market_status[16]; /* "live" | "spec" | "stale" | "unlisted" |
                                 "no_price" */
} fleet_yield_option_t;

typedef struct {
    char   device_key[64];
    char   device_model[64];
    bool   is_cpu;
    char   current_coin[64];
    double current_gp_usd_day;
    char   best_coin[64];
    double best_gp_usd_day;
    double delta_usd_day;
    double delta_pct;
    uint32_t option_count;
    fleet_yield_option_t *options; /* heap; freed by fleet_yield_free() */
} fleet_yield_device_out_t;

typedef struct {
    char   node_id_hex[FLEET_BENCH_NODE_HEX_LEN];
    char   hostname[FLEET_NAME_MAX];
    bool   online;
    char   current_coin[64];
    double current_gp_usd_day;
    char   best_coin[64]; /* coin id, "mixed", or "" when no candidate */
    double best_gp_usd_day;
    double delta_usd_day;
    double delta_pct;
    uint32_t device_count;
    fleet_yield_device_out_t *devices; /* heap; freed by fleet_yield_free() */
} fleet_yield_rig_out_t;

typedef struct {
    size_t rig_count;
    fleet_yield_rig_out_t *rigs; /* heap; freed by fleet_yield_free() */
    double current_gp_usd_day;
    double best_gp_usd_day;
    double delta_usd_day;
    double delta_pct;
} fleet_yield_result_t;

/*
 * Computes per-device and per-rig gross yield rankings.
 * Returns 0 on success (out must be freed with fleet_yield_free), -1 on
 * invalid arguments or allocation failure.
 */
int fleet_yield_compute(const fleet_yield_input_t *in,
                        fleet_yield_result_t *out);

void fleet_yield_free(fleet_yield_result_t *out);

/* Normalizes a device model string for cross-rig/public matching. Exposed
 * for tests; returns an empty string for empty input. */
void fleet_yield_norm_model(const char *in, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* HOO_FLEET_YIELD_H */
