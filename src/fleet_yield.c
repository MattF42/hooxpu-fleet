/* fleet/fleet_yield.c — deterministic gross yield calculator (MS4). */

#include "fleet_yield.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define YIELD_MAX_VAL 1e30

static double finite_nonneg(double v)
{
    return (v >= 0.0 && v <= YIELD_MAX_VAL) ? v : 0.0;
}

static double finite_signed(double v)
{
    return (v >= -YIELD_MAX_VAL && v <= YIELD_MAX_VAL) ? v : 0.0;
}

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!cap) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void lower_trim(const char *in, char *out, size_t cap)
{
    if (!cap) return;
    if (!in) { out[0] = '\0'; return; }
    while (*in && isspace((unsigned char)*in)) in++;
    size_t n = strlen(in);
    while (n && isspace((unsigned char)in[n - 1])) n--;
    size_t o = 0;
    for (size_t i = 0; i < n && o + 1 < cap; ++i)
        out[o++] = (char)tolower((unsigned char)in[i]);
    out[o] = '\0';
}

/* Normalizes vendor/format noise so "NVIDIA GeForce RTX 4090",
 * "GeForce RTX 4090" and "RTX 4090" compare equal, as do
 * "AMD Ryzen 9 5950X 16-Core Processor" and the raw /proc/cpuinfo string. */
void fleet_yield_norm_model(const char *in, char *out, size_t cap)
{
    if (!cap) return;
    out[0] = '\0';
    if (!in || !*in) return;
    static const char *const skip[] = {
        "nvidia", "geforce", "amd", "intel", "radeon", "gpu", "cpu",
        "corporation", "inc", "processor", NULL
    };
    char norm[256];
    size_t no = 0;
    const char *p = in;
    while (*p) {
        while (*p && !isalnum((unsigned char)*p)) p++;
        if (!*p) break;
        const char *s = p;
        while (*p && isalnum((unsigned char)*p)) p++;
        size_t tl = (size_t)(p - s);
        if (tl > 63) tl = 63;
        char tok[64];
        for (size_t i = 0; i < tl; ++i)
            tok[i] = (char)tolower((unsigned char)s[i]);
        tok[tl] = '\0';
        bool skipped = false;
        for (size_t k = 0; skip[k]; ++k)
            if (strcmp(tok, skip[k]) == 0) { skipped = true; break; }
        if (skipped) continue;
        if (no && no + 1 < sizeof norm) norm[no++] = ' ';
        if (no + tl >= sizeof norm) tl = sizeof norm - no - 1;
        memcpy(norm + no, tok, tl);
        no += tl;
        norm[no] = '\0';
    }
    norm[no] = '\0';
    copy_str(out, cap, norm);
}

typedef struct { const char *alias, *coin; } yield_alias_t;

static const yield_alias_t g_aliases[] = {
    {"hoohash", "htn"}, {"hoosat", "htn"}, {"htn", "htn"},
    {"pepepow", "pepew"}, {"pepew", "pepew"},
    {"merca", "mca"}, {"mercahash", "mca"}, {"mercahash2", "mca"},
    {"mercahash v2", "mca"}, {"mca", "mca"}, {"mercatura", "mca"},
    {"xelis", "xel"}, {"xelisv3", "xel"}, {"xel", "xel"},
    {"fdcxhash", "fdcx"}, {"fdcx", "fdcx"}, {"feardc", "fdcx"},
    {"powm", "powm"}, {"machinahash-g", "powm"}, {"machinahash", "powm"},
    {"powmachina", "powm"},
    {"emberpow", "ember"}, {"ember", "ember"}, {"nember", "ember"},
    {"pearlhash", "prl"}, {"pearl", "prl"}, {"prl", "prl"},
    {"quantus", "qtc"}, {"qtc", "qtc"},
    {"z0", "z0"}, {"z0 network", "z0"}, {"qpow", "z0"},
    {"tenrai", "trai"}, {"tenq", "trai"}, {"trai", "trai"},
    {"qubiqoin", "qbq"}, {"qbq", "qbq"}, {"kryptohash", "qbq"},
};

/* Maps a telemetry algo/coin label to an index in the active coin list.
 * Handles combined dual-mining labels like "HTN+POWM" by trying the primary
 * token as well as the full label. */
static int match_coin_label(const fleet_yield_coin_in_t *coins, size_t n,
                            const char *label)
{
    if (!coins || !label || !*label) return -1;
    char l[96];
    lower_trim(label, l, sizeof l);
    if (!l[0]) return -1;

    char prim[96];
    copy_str(prim, sizeof prim, l);
    char *sep = strpbrk(prim, "+:");
    if (sep) {
        *sep = '\0';
        size_t pl = strlen(prim);
        while (pl && isspace((unsigned char)prim[pl - 1])) prim[--pl] = '\0';
    }
    const char *candidates[2] = { l, prim[0] ? prim : NULL };

    for (size_t ci = 0; ci < 2; ++ci) {
        const char *cand = candidates[ci];
        if (!cand || !cand[0]) continue;
        if (ci == 1 && strcmp(cand, l) == 0) continue;
        for (size_t i = 0; i < sizeof g_aliases / sizeof g_aliases[0]; ++i) {
            if (strcmp(g_aliases[i].alias, cand) != 0) continue;
            for (size_t c = 0; c < n; ++c)
                if (strcasecmp(coins[c].coin_id, g_aliases[i].coin) == 0)
                    return (int)c;
            break;
        }
        for (size_t c = 0; c < n; ++c)
            if (strcasecmp(coins[c].coin_id, cand) == 0) return (int)c;
        for (size_t c = 0; c < n; ++c)
            if (strcasecmp(coins[c].algo, cand) == 0) return (int)c;
    }

    /* Display label prefix before " · " or first space. */
    for (size_t c = 0; c < n; ++c) {
        char d[128];
        lower_trim(coins[c].display, d, sizeof d);
        char *ds = strstr(d, " · ");
        if (!ds) ds = strchr(d, ' ');
        if (ds) *ds = '\0';
        if (d[0] && (strcmp(d, l) == 0 || (prim[0] && strcmp(d, prim) == 0)))
            return (int)c;
    }
    return -1;
}

/* Resolves hashrate + power for (device, coin.algo) in the plan's order:
 *   1. own private benchmark (node_id, device_key, algo)
 *   2. another hub rig's private benchmark with normalized model + algo
 *   3. live telemetry rate while mining that algo
 *   4. public benchmark (only with use_public_fallback)
 *   5. unbenchmarked
 */
static const char *resolve_rate(const fleet_yield_input_t *in,
                                const fleet_yield_coin_in_t *coin,
                                const fleet_yield_rig_in_t *rig,
                                const fleet_yield_device_in_t *dev,
                                const char *dev_model,
                                double *rate_out, double *power_out)
{
    *rate_out = 0.0;
    *power_out = 0.0;

    /* 1. Own private benchmark. */
    for (size_t i = 0; in->bench && i < in->bench_count; ++i) {
        const fleet_bench_entry_t *b = &in->bench[i];
        if (strcasecmp(b->algo, coin->algo) != 0) continue;
        if (!(b->rate_hs > 0.0 && b->rate_hs <= YIELD_MAX_VAL)) continue;
        if (strcasecmp(b->node_id_hex, rig->node_id_hex) == 0 &&
            strcmp(b->device_key, dev->device_key) == 0) {
            *rate_out = b->rate_hs;
            *power_out = finite_nonneg(b->power_w);
            return "local";
        }
    }

    /* 2. Private benchmark from another rig, normalized model match. */
    if (dev_model[0]) {
        for (size_t i = 0; in->bench && i < in->bench_count; ++i) {
            const fleet_bench_entry_t *b = &in->bench[i];
            if (strcasecmp(b->algo, coin->algo) != 0) continue;
            if (!(b->rate_hs > 0.0 && b->rate_hs <= YIELD_MAX_VAL)) continue;
            if (strcasecmp(b->node_id_hex, rig->node_id_hex) == 0) continue;
            char bm[128];
            fleet_yield_norm_model(b->device_model, bm, sizeof bm);
            if (bm[0] && strcmp(bm, dev_model) == 0) {
                *rate_out = b->rate_hs;
                *power_out = finite_nonneg(b->power_w);
                return "local";
            }
        }
    }

    /* 3. Live telemetry hashrate if this device is mining coin.algo. */
    if (dev->live_rate_hs > 0.0 && dev->live_rate_hs <= YIELD_MAX_VAL) {
        int li = match_coin_label(in->coins, in->coin_count, dev->live_algo);
        if (li >= 0 && strcasecmp(in->coins[li].algo, coin->algo) == 0) {
            *rate_out = dev->live_rate_hs;
            *power_out = finite_nonneg(dev->live_power_w);
            return "live";
        }
    }

    /* 4. Public community benchmark (opt-in only). */
    if (in->use_public_fallback && dev_model[0]) {
        for (size_t i = 0; in->public_bench &&
                            i < in->public_bench_count; ++i) {
            const fleet_yield_public_bench_t *pb = &in->public_bench[i];
            if (strcasecmp(pb->algo, coin->algo) != 0) continue;
            if (!(pb->rate_hs > 0.0 && pb->rate_hs <= YIELD_MAX_VAL))
                continue;
            char pm[128];
            fleet_yield_norm_model(pb->device_model, pm, sizeof pm);
            if (pm[0] && strcmp(pm, dev_model) == 0) {
                *rate_out = pb->rate_hs;
                *power_out = finite_nonneg(pb->power_w);
                return "public";
            }
        }
    }
    return "unbenchmarked";
}

static void fill_option(const fleet_yield_coin_in_t *coin,
                        double rate_hs, double power_w, const char *source,
                        double power_usd_kwh, fleet_yield_option_t *o)
{
    memset(o, 0, sizeof *o);
    copy_str(o->coin_id, sizeof o->coin_id, coin->coin_id);
    copy_str(o->display, sizeof o->display, coin->display);
    copy_str(o->algo, sizeof o->algo, coin->algo);
    copy_str(o->rate_source, sizeof o->rate_source, source);
    o->rate_hs = finite_nonneg(rate_hs);
    o->power_w = finite_nonneg(power_w);

    double nethash = finite_nonneg(coin->nethash_override_hs > 0.0
                                       ? coin->nethash_override_hs
                                       : coin->nethash_hs);
    double emission = finite_nonneg(coin->emission_24h);
    if (emission <= 0.0) {
        double bt = finite_nonneg(coin->block_time_s);
        if (bt > 0.0)
            emission = finite_nonneg((86400.0 / bt) *
                                     finite_nonneg(coin->block_reward));
    }

    double price = 0.0;
    const char *status = "unlisted";
    if (coin->spec_enabled && finite_nonneg(coin->spec_price_usd) > 0.0) {
        price = finite_nonneg(coin->spec_price_usd);
        status = "spec";
    } else if (coin->listed && finite_nonneg(coin->price_usd) > 0.0) {
        price = finite_nonneg(coin->price_usd);
        status = coin->stale ? "stale" : "live";
    } else if (!coin->listed) {
        status = "unlisted";
    } else {
        status = "no_price";
    }
    copy_str(o->market_status, sizeof o->market_status, status);

    double coins_day = 0.0;
    if (o->rate_hs > 0.0 && nethash > 0.0 && emission > 0.0) {
        coins_day = (o->rate_hs / nethash) * emission;
        if (!(coins_day >= 0.0 && coins_day <= YIELD_MAX_VAL))
            coins_day = 0.0;
    }
    double gp = 0.0;
    if (coins_day > 0.0 && price > 0.0) {
        gp = coins_day * price;
        if (!(gp >= 0.0 && gp <= YIELD_MAX_VAL)) gp = 0.0;
    }
    double cost = 0.0;
    double price_kwh = finite_nonneg(power_usd_kwh);
    if (price_kwh > 0.0 && o->power_w > 0.0) {
        cost = (o->power_w / 1000.0) * 24.0 * price_kwh;
        if (!(cost >= 0.0 && cost <= YIELD_MAX_VAL)) cost = 0.0;
    }
    o->coins_day = coins_day;
    o->gp_usd_day = gp;
    o->power_usd_day = cost;
    o->np_usd_day = finite_signed(gp - cost);
}

static int option_cmp(const void *a, const void *b)
{
    const fleet_yield_option_t *x = (const fleet_yield_option_t *)a;
    const fleet_yield_option_t *y = (const fleet_yield_option_t *)b;
    bool xu = strcmp(x->rate_source, "unbenchmarked") == 0;
    bool yu = strcmp(y->rate_source, "unbenchmarked") == 0;
    if (xu != yu) return xu ? 1 : -1;
    bool xr = x->rate_hs > 0.0 && x->coins_day > 0.0;
    bool yr = y->rate_hs > 0.0 && y->coins_day > 0.0;
    if (xr != yr) return xr ? -1 : 1;
    if (x->gp_usd_day > y->gp_usd_day) return -1;
    if (x->gp_usd_day < y->gp_usd_day) return 1;
    if (x->coins_day > y->coins_day) return -1;
    if (x->coins_day < y->coins_day) return 1;
    return strcmp(x->coin_id, y->coin_id);
}

static int compute_device(const fleet_yield_input_t *in,
                          const fleet_yield_rig_in_t *rig,
                          const fleet_yield_device_in_t *dev,
                          fleet_yield_device_out_t *out)
{
    memset(out, 0, sizeof *out);
    copy_str(out->device_key, sizeof out->device_key, dev->device_key);
    copy_str(out->device_model, sizeof out->device_model, dev->device_model);
    out->is_cpu = dev->is_cpu;

    char dev_model[128];
    fleet_yield_norm_model(dev->device_model, dev_model, sizeof dev_model);

    size_t eligible = 0;
    for (size_t i = 0; i < in->coin_count && i < FLEET_YIELD_MAX_COINS; ++i) {
        const fleet_yield_coin_in_t *c = &in->coins[i];
        if (dev->is_cpu ? c->cpu : c->gpu) eligible++;
    }
    if (eligible) {
        out->options = calloc(eligible, sizeof *out->options);
        if (!out->options) return -1;
    }
    uint32_t n = 0;
    for (size_t i = 0; i < in->coin_count && i < FLEET_YIELD_MAX_COINS; ++i) {
        const fleet_yield_coin_in_t *c = &in->coins[i];
        if (!(dev->is_cpu ? c->cpu : c->gpu)) continue;
        double rate = 0.0, power = 0.0;
        const char *src = resolve_rate(in, c, rig, dev, dev_model,
                                       &rate, &power);
        fill_option(c, rate, power, src, in->power_usd_kwh,
                    &out->options[n++]);
    }
    out->option_count = n;
    if (n > 1) qsort(out->options, n, sizeof *out->options, option_cmp);

    int cur_idx = match_coin_label(in->coins, in->coin_count, dev->live_algo);
    if (cur_idx >= 0) {
        copy_str(out->current_coin, sizeof out->current_coin,
                 in->coins[cur_idx].coin_id);
        for (uint32_t i = 0; i < n; ++i) {
            if (strcmp(out->options[i].coin_id, out->current_coin) == 0) {
                out->current_gp_usd_day = out->options[i].gp_usd_day;
                break;
            }
        }
    } else {
        out->current_coin[0] = '\0';
    }
    for (uint32_t i = 0; i < n; ++i) {
        const fleet_yield_option_t *o = &out->options[i];
        if (strcmp(o->rate_source, "unbenchmarked") == 0) continue;
        if (!(o->rate_hs > 0.0) || !(o->coins_day > 0.0)) continue;
        if (!(o->gp_usd_day > 0.0)) continue;
        copy_str(out->best_coin, sizeof out->best_coin, o->coin_id);
        out->best_gp_usd_day = o->gp_usd_day;
        break;
    }
    out->delta_usd_day = finite_signed(out->best_gp_usd_day -
                                       out->current_gp_usd_day);
    if (out->current_gp_usd_day > 0.0) {
        double pct = (out->delta_usd_day / out->current_gp_usd_day) * 100.0;
        out->delta_pct = finite_signed(pct);
    } else {
        out->delta_pct = 0.0;
    }
    return 0;
}

int fleet_yield_compute(const fleet_yield_input_t *in,
                        fleet_yield_result_t *out)
{
    if (!in || !out) return -1;
    memset(out, 0, sizeof *out);
    if (in->coin_count > FLEET_YIELD_MAX_COINS) return -1;
    if (!in->coins && in->coin_count) return -1;
    if (!in->rigs && in->rig_count) return -1;

    if (in->rig_count) {
        out->rigs = calloc(in->rig_count, sizeof *out->rigs);
        if (!out->rigs) return -1;
    }
    out->rig_count = in->rig_count;

    for (size_t ri = 0; ri < in->rig_count; ++ri) {
        const fleet_yield_rig_in_t *rin = &in->rigs[ri];
        fleet_yield_rig_out_t *rout = &out->rigs[ri];
        copy_str(rout->node_id_hex, sizeof rout->node_id_hex,
                 rin->node_id_hex);
        copy_str(rout->hostname, sizeof rout->hostname, rin->hostname);
        rout->online = rin->online;
        uint32_t nd = rin->device_count;
        if (nd > FLEET_YIELD_MAX_DEVICES) nd = FLEET_YIELD_MAX_DEVICES;
        if (nd) {
            rout->devices = calloc(nd, sizeof *rout->devices);
            if (!rout->devices) goto fail;
        }
        rout->device_count = nd;
        const char *rig_best = NULL;
        bool mixed = false;
        for (uint32_t di = 0; di < nd; ++di) {
            if (compute_device(in, rin, &rin->devices[di],
                               &rout->devices[di]) != 0)
                goto fail;
            rout->current_gp_usd_day +=
                rout->devices[di].current_gp_usd_day;
            rout->best_gp_usd_day += rout->devices[di].best_gp_usd_day;
            const char *bc = rout->devices[di].best_coin;
            if (bc[0]) {
                if (!rig_best) rig_best = bc;
                else if (strcmp(rig_best, bc) != 0) mixed = true;
            }
        }
        int rc = match_coin_label(in->coins, in->coin_count, rin->current_algo);
        if (rc >= 0) {
            copy_str(rout->current_coin, sizeof rout->current_coin,
                     in->coins[rc].coin_id);
        } else if (nd && rout->devices[0].current_coin[0]) {
            copy_str(rout->current_coin, sizeof rout->current_coin,
                     rout->devices[0].current_coin);
        }
        if (rig_best) {
            if (mixed) copy_str(rout->best_coin, sizeof rout->best_coin,
                                "mixed");
            else copy_str(rout->best_coin, sizeof rout->best_coin, rig_best);
        }
        rout->delta_usd_day = finite_signed(rout->best_gp_usd_day -
                                            rout->current_gp_usd_day);
        if (rout->current_gp_usd_day > 0.0) {
            double pct = (rout->delta_usd_day /
                          rout->current_gp_usd_day) * 100.0;
            rout->delta_pct = finite_signed(pct);
        } else {
            rout->delta_pct = 0.0;
        }
        out->current_gp_usd_day += rout->current_gp_usd_day;
        out->best_gp_usd_day += rout->best_gp_usd_day;
    }
    out->delta_usd_day = finite_signed(out->best_gp_usd_day -
                                       out->current_gp_usd_day);
    if (out->current_gp_usd_day > 0.0) {
        double pct = (out->delta_usd_day / out->current_gp_usd_day) * 100.0;
        out->delta_pct = finite_signed(pct);
    } else {
        out->delta_pct = 0.0;
    }
    return 0;

fail:
    fleet_yield_free(out);
    return -1;
}

void fleet_yield_free(fleet_yield_result_t *out)
{
    if (!out) return;
    for (size_t i = 0; i < out->rig_count; ++i) {
        fleet_yield_rig_out_t *r = &out->rigs[i];
        if (!r->devices) continue;
        for (uint32_t d = 0; d < r->device_count; ++d)
            free(r->devices[d].options);
        free(r->devices);
    }
    free(out->rigs);
    memset(out, 0, sizeof *out);
}
