/*
 * Fleet wire protocol — yyjson-based telemetry / command codecs plus the
 * shared fleet CLI option validation (HOOXPU-FLEET-PLAN.md §2.1, §2.2).
 *
 * Hardening rules (plan Sprint 0):
 *   - every input document is rejected above FLEET_MAX_JSON bytes
 *   - every string read is capacity-checked (oversized => FLEET_ERR_RANGE,
 *     never a silent truncation)
 *   - GPU arrays are rejected above FLEET_MAX_GPUS entries
 *   - unknown command types are skipped, not fatal
 */

#define _POSIX_C_SOURCE 200809L /* strtok_r, inet_pton */

#include "fleet_proto.h"
#include "fleet_coins.h"

#include "yyjson.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- node_id <-> hex ------------------------------------------------------ */

static const char fleet_hexdig[] = "0123456789abcdef";

void fleet_id_to_hex(const uint8_t id[FLEET_NODE_ID_LEN],
                     char out[2 * FLEET_NODE_ID_LEN + 1])
{
    for (size_t i = 0; i < FLEET_NODE_ID_LEN; ++i) {
        out[2 * i]     = fleet_hexdig[id[i] >> 4];
        out[2 * i + 1] = fleet_hexdig[id[i] & 0x0fu];
    }
    out[2 * FLEET_NODE_ID_LEN] = '\0';
}

static int fleet_hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int fleet_hex_to_id(const char *hex, uint8_t id[FLEET_NODE_ID_LEN])
{
    if (!hex || strlen(hex) != 2 * FLEET_NODE_ID_LEN) return FLEET_ERR_PARSE;
    for (size_t i = 0; i < FLEET_NODE_ID_LEN; ++i) {
        int hi = fleet_hexval(hex[2 * i]);
        int lo = fleet_hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return FLEET_ERR_PARSE;
        id[i] = (uint8_t)((hi << 4) | lo);
    }
    return FLEET_OK;
}

/* ---- --allow-ip topology helpers (plan §2.2) --------------------------- */

int fleet_ip_allowlist_add(fleet_ip_range_t *list, uint32_t *count,
                           const char *spec, char *err, size_t err_cap)
{
    if (!list || !count || !spec || !*spec) {
        if (err && err_cap)
            snprintf(err, err_cap, "empty --allow-ip spec");
        return -1;
    }
    if (strlen(spec) >= 256) {
        if (err && err_cap)
            snprintf(err, err_cap, "--allow-ip spec too long");
        return -1;
    }

    char work[256];
    strcpy(work, spec);
    int added = 0;
    char *save = NULL;
    for (char *tok = strtok_r(work, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ' || *tok == '\t') tok++;

        int bits = 32;
        char *slash = strchr(tok, '/');
        if (slash) {
            *slash = '\0';
            char *e = NULL;
            long v = strtol(slash + 1, &e, 10);
            if (!e || *e != '\0' || v < 0 || v > 32) {
                if (err && err_cap)
                    snprintf(err, err_cap, "bad prefix in '%s'", tok);
                return -1;
            }
            bits = (int)v;
        }

        struct in_addr ia;
        if (inet_pton(AF_INET, tok, &ia) != 1) {
            if (err && err_cap)
                snprintf(err, err_cap, "bad IPv4 '%s'", tok);
            return -1;
        }
        if (*count >= FLEET_ALLOW_IPS_MAX) {
            if (err && err_cap)
                snprintf(err, err_cap,
                         "--allow-ip list full (max %d)",
                         FLEET_ALLOW_IPS_MAX);
            return -1;
        }

        uint32_t mask = (bits >= 32) ? 0xffffffffu
                        : (bits <= 0)  ? 0u
                                       : (0xffffffffu << (32 - bits));
        list[*count].addr = ntohl(ia.s_addr) & mask;
        list[*count].mask = mask;
        (*count)++;
        added++;
    }
    return added;
}

bool fleet_ip_allowlist_contains(const fleet_ip_range_t *list, uint32_t count,
                                 uint32_t hip)
{
    for (uint32_t i = 0; i < count; ++i)
        if ((hip & list[i].mask) == list[i].addr) return true;
    return false;
}

/* ---- shared CLI option validation (fleet.h) ------------------------------ */

int fleet_validate_opts(const fleet_opts_t *opts, char *hint, size_t hint_cap)
{
    static const char both_msg[] =
        "--fleet-secret and --fleet-no-auth are mutually exclusive; pick one.";
    static const char need_one_msg[] =
        "fleet mode (--fleet-lan / --fleet-hub / --fleet-join) requires "
        "authentication: pass --fleet-secret <psk> (recommended) or "
        "--fleet-no-auth (trusted private LAN only).";

    if (!opts) return FLEET_ERR_RANGE;

    if (opts->have_secret && opts->no_auth) {
        if (hint && hint_cap) snprintf(hint, hint_cap, "%s", both_msg);
        return FLEET_ERR_RANGE;
    }
    if ((opts->lan || opts->hub || opts->join) && !opts->have_secret &&
        !opts->no_auth) {
        if (hint && hint_cap) snprintf(hint, hint_cap, "%s", need_one_msg);
        return FLEET_ERR_RANGE;
    }
    if (hint && hint_cap) hint[0] = '\0';
    return FLEET_OK;
}

/* ---- bounded read helpers ------------------------------------------------ */

static int rd_uint(yyjson_val *obj, const char *key, uint64_t *out)
{
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!v || !yyjson_is_int(v)) return FLEET_ERR_PARSE;
    *out = yyjson_get_uint(v);
    return FLEET_OK;
}

static int rd_int(yyjson_val *obj, const char *key, int *out)
{
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!v || !yyjson_is_int(v)) return FLEET_ERR_PARSE;
    int64_t x = yyjson_get_int(v);
    if (x < INT32_MIN || x > INT32_MAX) return FLEET_ERR_RANGE;
    *out = (int)x;
    return FLEET_OK;
}

static int rd_dbl(yyjson_val *obj, const char *key, double *out)
{
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!v) return FLEET_ERR_PARSE;
    if (yyjson_is_real(v)) {
        *out = yyjson_get_real(v);
        return FLEET_OK;
    }
    if (yyjson_is_int(v)) {
        *out = (double)yyjson_get_int(v);
        return FLEET_OK;
    }
    return FLEET_ERR_PARSE;
}

static int rd_bool(yyjson_val *obj, const char *key, bool *out)
{
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!v || !yyjson_is_bool(v)) return FLEET_ERR_PARSE;
    *out = yyjson_get_bool(v);
    return FLEET_OK;
}

/* Capacity-checked string read: oversized => FLEET_ERR_RANGE, never truncate. */
static int rd_str(yyjson_val *obj, const char *key, char *dst, size_t cap)
{
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!v || !yyjson_is_str(v)) return FLEET_ERR_PARSE;
    size_t len = yyjson_get_len(v);
    if (len >= cap) return FLEET_ERR_RANGE;
    memcpy(dst, yyjson_get_str(v), len);
    dst[len] = '\0';
    return FLEET_OK;
}

/* ---- serialization helpers ------------------------------------------------ */

static int write_doc_to_buf(yyjson_mut_doc *doc, char *buf, size_t buf_cap,
                             size_t *out_len)
{
    size_t len = 0;
    char *s = yyjson_mut_write(doc, 0, &len);
    if (!s) return FLEET_ERR_NOMEM;
    if (len >= buf_cap) {
        free(s);
        return FLEET_ERR_SMALL;
    }
    memcpy(buf, s, len);
    buf[len] = '\0';
    free(s);
    if (out_len) *out_len = len;
    return FLEET_OK;
}

/* ---- telemetry encode ----------------------------------------------------- */

static void gpu_to_obj(yyjson_mut_doc *doc, yyjson_mut_val *obj,
                       const fleet_gpu_t *g)
{
    yyjson_mut_obj_add_int(doc, obj, "id", g->id);
    yyjson_mut_obj_add_strn(doc, obj, "name", g->name, strlen(g->name));
    yyjson_mut_obj_add_strn(doc, obj, "bus", g->bus_id, strlen(g->bus_id));
    yyjson_mut_obj_add_uint(doc, obj, "hs", g->rate_hs);
    yyjson_mut_obj_add_uint(doc, obj, "avg", g->avg60_hs);
    yyjson_mut_obj_add_real(doc, obj, "w", g->power_w);
    yyjson_mut_obj_add_real(doc, obj, "khw", g->kh_per_w);
    yyjson_mut_obj_add_int(doc, obj, "t", g->temp_c);
    yyjson_mut_obj_add_int(doc, obj, "mt", g->mem_temp_c);
    yyjson_mut_obj_add_int(doc, obj, "fan", g->fan_pct);
    yyjson_mut_obj_add_int(doc, obj, "cm", g->core_mhz);
    yyjson_mut_obj_add_int(doc, obj, "mm", g->mem_mhz);
    yyjson_mut_obj_add_int(doc, obj, "cl", g->core_lock);
    yyjson_mut_obj_add_int(doc, obj, "ml", g->mem_lock);
    yyjson_mut_obj_add_int(doc, obj, "co", g->core_off);
    yyjson_mut_obj_add_int(doc, obj, "mo", g->mem_off);
    yyjson_mut_obj_add_uint(doc, obj, "acc", g->accepted);
    yyjson_mut_obj_add_uint(doc, obj, "rej", g->rejected);
    yyjson_mut_obj_add_uint(doc, obj, "err", g->hw_err);
    yyjson_mut_obj_add_bool(doc, obj, "on", g->enabled);
}

void fleet_gpu_add_to_obj(yyjson_mut_doc *doc, yyjson_mut_val *obj,
                          const fleet_gpu_t *g)
{
    gpu_to_obj(doc, obj, g);
}

int fleet_telemetry_to_json(const fleet_telemetry_t *t, char *buf,
                            size_t buf_cap, size_t *out_len)
{
    if (!t || !buf || buf_cap == 0) return FLEET_ERR_SMALL;
    if (t->gpu_count > FLEET_MAX_GPUS) return FLEET_ERR_RANGE;

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) return FLEET_ERR_NOMEM;

    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    char hex[2 * FLEET_NODE_ID_LEN + 1];
    fleet_id_to_hex(t->node_id, hex);

    yyjson_mut_obj_add_uint(doc, root, "v", FLEET_PROTO_VERSION);
    /* _strncpy (copies): the hex stack buffer must not be referenced past
     * this scope — yyjson's mutable _strn variant stores by reference. */
    yyjson_mut_obj_add_strncpy(doc, root, "id", hex, 2 * FLEET_NODE_ID_LEN);
    yyjson_mut_obj_add_uint(doc, root, "seq", t->mono_seq);
    yyjson_mut_obj_add_strn(doc, root, "host", t->hostname, strlen(t->hostname));
    yyjson_mut_obj_add_strn(doc, root, "os", t->os, strlen(t->os));
    yyjson_mut_obj_add_strn(doc, root, "ver", t->version, strlen(t->version));
    yyjson_mut_obj_add_uint(doc, root, "up", t->uptime_s);
    yyjson_mut_obj_add_strn(doc, root, "algo", t->algo, strlen(t->algo));
    yyjson_mut_obj_add_strn(doc, root, "pool", t->pool_url, strlen(t->pool_url));
    yyjson_mut_obj_add_int(doc, root, "cpu_t", t->cpu_temp);
    yyjson_mut_obj_add_real(doc, root, "cpu_khs", t->cpu_khs);
    if (t->cpu_algo[0])
        yyjson_mut_obj_add_strn(doc, root, "cpu_algo", t->cpu_algo,
                                strlen(t->cpu_algo));
    if (t->cpu_model[0])
        yyjson_mut_obj_add_strn(doc, root, "cpu_model", t->cpu_model,
                                strlen(t->cpu_model));
    if (t->drv[0])
        yyjson_mut_obj_add_strn(doc, root, "drv", t->drv, strlen(t->drv));

    /* Sprint 3.5 (§2.4): additive marker, written only while a flight
     * switch is in flight so ordinary frames stay byte-identical with
     * the pre-3.5 encoder (older hubs ignore the unknown key). */
    if (t->flight[0])
        yyjson_mut_obj_add_strn(doc, root, "flight", t->flight,
                                strlen(t->flight));

    /* MS2 additive optional benchmark status marker (empty = idle/omitted
     * so ordinary frames stay byte-identical and old hubs ignore it). */
    if (t->bench_status[0])
        yyjson_mut_obj_add_strn(doc, root, "bench_status", t->bench_status,
                                strlen(t->bench_status));

    yyjson_mut_val *garr = yyjson_mut_obj_add_arr(doc, root, "gpus");
    int rc = FLEET_OK;
    if (!garr) {
        rc = FLEET_ERR_NOMEM;
    } else {
        for (uint32_t i = 0; i < t->gpu_count; ++i) {
            yyjson_mut_val *gobj = yyjson_mut_arr_add_obj(doc, garr);
            if (!gobj) {
                rc = FLEET_ERR_NOMEM;
                break;
            }
            gpu_to_obj(doc, gobj, &t->gpus[i]);
        }
    }
    if (rc == FLEET_OK) rc = write_doc_to_buf(doc, buf, buf_cap, out_len);

    yyjson_mut_doc_free(doc);
    return rc;
}

/* ---- telemetry decode ------------------------------------------------------ */

static int gpu_from_obj(yyjson_val *obj, fleet_gpu_t *g)
{
    int rc;
    if ((rc = rd_int(obj, "id", &g->id))) return rc;
    if ((rc = rd_str(obj, "name", g->name, sizeof g->name))) return rc;
    if ((rc = rd_str(obj, "bus", g->bus_id, sizeof g->bus_id))) return rc;
    if ((rc = rd_uint(obj, "hs", &g->rate_hs))) return rc;
    if ((rc = rd_uint(obj, "avg", &g->avg60_hs))) return rc;
    if ((rc = rd_dbl(obj, "w", &g->power_w))) return rc;
    if ((rc = rd_dbl(obj, "khw", &g->kh_per_w))) return rc;
    if ((rc = rd_int(obj, "t", &g->temp_c))) return rc;
    if ((rc = rd_int(obj, "mt", &g->mem_temp_c))) return rc;
    if ((rc = rd_int(obj, "fan", &g->fan_pct))) return rc;
    if ((rc = rd_int(obj, "cm", &g->core_mhz))) return rc;
    if ((rc = rd_int(obj, "mm", &g->mem_mhz))) return rc;
    if ((rc = rd_int(obj, "cl", &g->core_lock))) return rc;
    if ((rc = rd_int(obj, "ml", &g->mem_lock))) return rc;
    if ((rc = rd_int(obj, "co", &g->core_off))) return rc;
    if ((rc = rd_int(obj, "mo", &g->mem_off))) return rc;
    if ((rc = rd_uint(obj, "acc", &g->accepted))) return rc;
    if ((rc = rd_uint(obj, "rej", &g->rejected))) return rc;
    if ((rc = rd_uint(obj, "err", &g->hw_err))) return rc;
    if ((rc = rd_bool(obj, "on", &g->enabled))) return rc;
    return FLEET_OK;
}

static int telemetry_from_root(yyjson_val *root, fleet_telemetry_t *out)
{
    int rc;
    uint64_t v = 0;
    char hex[2 * FLEET_NODE_ID_LEN + 1];

    if ((rc = rd_uint(root, "v", &v))) return rc;
    if (v != FLEET_PROTO_VERSION) return FLEET_ERR_RANGE;
    if ((rc = rd_str(root, "id", hex, sizeof hex))) return rc;
    if ((rc = fleet_hex_to_id(hex, out->node_id))) return rc;
    if ((rc = rd_uint(root, "seq", &out->mono_seq))) return rc;
    if ((rc = rd_str(root, "host", out->hostname, sizeof out->hostname)))
        return rc;
    if ((rc = rd_str(root, "os", out->os, sizeof out->os))) return rc;
    if ((rc = rd_str(root, "ver", out->version, sizeof out->version)))
        return rc;
    if ((rc = rd_uint(root, "up", &out->uptime_s))) return rc;
    if ((rc = rd_str(root, "algo", out->algo, sizeof out->algo))) return rc;
    if ((rc = rd_str(root, "pool", out->pool_url, sizeof out->pool_url)))
        return rc;
    if ((rc = rd_int(root, "cpu_t", &out->cpu_temp))) return rc;
    if ((rc = rd_dbl(root, "cpu_khs", &out->cpu_khs))) return rc;
    {
        yyjson_val *ca = yyjson_obj_get(root, "cpu_algo");
        if (ca && !yyjson_is_null(ca)) {
            if (!yyjson_is_str(ca)) return FLEET_ERR_PARSE;
            size_t cl = yyjson_get_len(ca);
            if (cl >= sizeof out->cpu_algo) return FLEET_ERR_RANGE;
            memcpy(out->cpu_algo, yyjson_get_str(ca), cl);
            out->cpu_algo[cl] = '\0';
        }
    }
    {
        yyjson_val *cm = yyjson_obj_get(root, "cpu_model");
        if (cm && !yyjson_is_null(cm)) {
            if (!yyjson_is_str(cm)) return FLEET_ERR_PARSE;
            size_t ml = yyjson_get_len(cm);
            if (ml >= sizeof out->cpu_model) return FLEET_ERR_RANGE;
            memcpy(out->cpu_model, yyjson_get_str(cm), ml);
            out->cpu_model[ml] = '\0';
        }
    }
    {
        yyjson_val *dv = yyjson_obj_get(root, "drv");
        if (dv && !yyjson_is_null(dv)) {
            if (!yyjson_is_str(dv)) return FLEET_ERR_PARSE;
            size_t dl = yyjson_get_len(dv);
            if (dl >= sizeof out->drv) return FLEET_ERR_RANGE;
            memcpy(out->drv, yyjson_get_str(dv), dl);
            out->drv[dl] = '\0';
        }
    }

    /* Sprint 3.5 flight marker: OPTIONAL so pre-3.5 worker frames
     * (and frames without a pending switch) still decode. */
    {
        yyjson_val *fv = yyjson_obj_get(root, "flight");
        if (fv && yyjson_is_str(fv)) {
            size_t fl = yyjson_get_len(fv);
            if (fl >= sizeof out->flight) return FLEET_ERR_RANGE;
            memcpy(out->flight, yyjson_get_str(fv), fl);
            out->flight[fl] = '\0';
        }
    }

    /* MS2 benchmark status: OPTIONAL additive string. */
    {
        yyjson_val *bv = yyjson_obj_get(root, "bench_status");
        if (bv && !yyjson_is_null(bv)) {
            if (!yyjson_is_str(bv)) return FLEET_ERR_PARSE;
            size_t bl = yyjson_get_len(bv);
            if (bl >= sizeof out->bench_status) return FLEET_ERR_RANGE;
            memcpy(out->bench_status, yyjson_get_str(bv), bl);
            out->bench_status[bl] = '\0';
        }
    }

    yyjson_val *garr = yyjson_obj_get(root, "gpus");
    if (!garr || !yyjson_is_arr(garr)) return FLEET_ERR_PARSE;
    size_t n = yyjson_arr_size(garr);
    if (n > FLEET_MAX_GPUS) return FLEET_ERR_RANGE;
    out->gpu_count = (uint32_t)n;
    for (size_t i = 0; i < n; ++i) {
        yyjson_val *g = yyjson_arr_get(garr, i);
        if (!g || !yyjson_is_obj(g)) return FLEET_ERR_PARSE;
        if ((rc = gpu_from_obj(g, &out->gpus[i]))) return rc;
    }
    return FLEET_OK;
}

int fleet_telemetry_from_json(const char *json, size_t json_len,
                              fleet_telemetry_t *out)
{
    if (!json || !out) return FLEET_ERR_PARSE;
    if (json_len > FLEET_MAX_JSON) return FLEET_ERR_TOO_BIG;

    /* zero FIRST: the "flight" marker is optional (Sprint 3.5), so a
     * frame without the key must decode with an empty marker rather
     * than dragging uninitialized bytes into the hub's registry (the
     * valgrind gate caught exactly this). */
    memset(out, 0, sizeof *out);

    yyjson_doc *doc = yyjson_read(json, json_len, 0);
    if (!doc) return FLEET_ERR_PARSE;

    yyjson_val *root = yyjson_doc_get_root(doc);
    int rc = yyjson_is_obj(root) ? telemetry_from_root(root, out)
                                 : FLEET_ERR_PARSE;
    yyjson_doc_free(doc);
    return rc;
}

/* ---- command encode -------------------------------------------------------- */

static const char *cmd_tag(fleet_cmd_type_t t)
{
    switch (t) {
    case FLEET_CMD_SET_OC:           return "set_oc";
    case FLEET_CMD_SET_GPU_ENABLE:   return "gpu_on";
    case FLEET_CMD_RESTART_MINER:    return "restart";
    case FLEET_CMD_REBOOT_HOST:      return "reboot";
    case FLEET_CMD_SET_POOL:         return "set_pool";
    case FLEET_CMD_REQUEST_FULL_SYNC: return "sync";
    case FLEET_CMD_SET_FLIGHT:       return "set_flight";
    case FLEET_CMD_IDLE:             return "idle";
    case FLEET_CMD_SET_DUAL_BALANCE: return "dual_balance";
    case FLEET_CMD_BENCHMARK:        return "benchmark";
    }
    return NULL;
}

static bool cmd_to_obj(yyjson_mut_doc *doc, yyjson_mut_val *obj,
                       const fleet_cmd_t *c)
{
    const char *tag = cmd_tag(c->type);
    if (!tag) return false;
    if (!yyjson_mut_obj_add_strn(doc, obj, "cmd", tag, strlen(tag)))
        return false;
    if (!yyjson_mut_obj_add_uint(doc, obj, "id", c->cmd_id)) return false;
    if (!yyjson_mut_obj_add_int(doc, obj, "gpu", c->gpu_id)) return false;

    switch (c->type) {
    case FLEET_CMD_SET_OC:
        return yyjson_mut_obj_add_int(doc, obj, "cl", c->core_lock) &&
               yyjson_mut_obj_add_int(doc, obj, "ml", c->mem_lock) &&
               yyjson_mut_obj_add_int(doc, obj, "co", c->core_off) &&
               yyjson_mut_obj_add_int(doc, obj, "mo", c->mem_off) &&
               yyjson_mut_obj_add_int(doc, obj, "fan", c->fan_pct) &&
               yyjson_mut_obj_add_int(doc, obj, "pw", c->power_limit_w);
    case FLEET_CMD_SET_GPU_ENABLE:
    case FLEET_CMD_IDLE:
        return yyjson_mut_obj_add_bool(doc, obj, "on", c->enable);
    case FLEET_CMD_SET_POOL:
        return yyjson_mut_obj_add_strn(doc, obj, "url", c->pool_url,
                                       strlen(c->pool_url)) &&
               yyjson_mut_obj_add_strn(doc, obj, "user", c->pool_user,
                                       strlen(c->pool_user));
    case FLEET_CMD_SET_FLIGHT:
        /* closed schema (§2.4): primary name/algo/url/user/pass, plus
         * optional additive cpu_only / dual / cpu from the extended layout */
        if (!yyjson_mut_obj_add_strn(doc, obj, "name", c->flight_name,
                                     strlen(c->flight_name)) ||
            !yyjson_mut_obj_add_strn(doc, obj, "algo", c->flight_algo,
                                     strlen(c->flight_algo)) ||
            !yyjson_mut_obj_add_strn(doc, obj, "url", c->pool_url,
                                     strlen(c->pool_url)) ||
            !yyjson_mut_obj_add_strn(doc, obj, "user", c->pool_user,
                                     strlen(c->pool_user)) ||
            !yyjson_mut_obj_add_strn(doc, obj, "pass", c->flight_pass,
                                     strlen(c->flight_pass)))
            return false;
        if (c->flight_cpu_only &&
            !yyjson_mut_obj_add_bool(doc, obj, "cpu_only", true))
            return false;
        if (c->flight_cpu_set &&
            !yyjson_mut_obj_add_bool(doc, obj, "cpu_set", true))
            return false;
        if (c->flight_dual_algo[0]) {
            yyjson_mut_val *d = yyjson_mut_obj_add_obj(doc, obj, "dual");
            if (!d ||
                !yyjson_mut_obj_add_strn(doc, d, "algo", c->flight_dual_algo,
                                         strlen(c->flight_dual_algo)) ||
                !yyjson_mut_obj_add_strn(doc, d, "url", c->flight_dual_url,
                                         strlen(c->flight_dual_url)) ||
                !yyjson_mut_obj_add_strn(doc, d, "user", c->flight_dual_user,
                                         strlen(c->flight_dual_user)) ||
                !yyjson_mut_obj_add_strn(doc, d, "pass", c->flight_dual_pass,
                                         strlen(c->flight_dual_pass)))
                return false;
        }
        if (c->flight_cpu_algo[0]) {
            yyjson_mut_val *p = yyjson_mut_obj_add_obj(doc, obj, "cpu");
            if (!p ||
                !yyjson_mut_obj_add_strn(doc, p, "algo", c->flight_cpu_algo,
                                         strlen(c->flight_cpu_algo)) ||
                !yyjson_mut_obj_add_strn(doc, p, "url", c->flight_cpu_url,
                                         strlen(c->flight_cpu_url)) ||
                !yyjson_mut_obj_add_strn(doc, p, "user", c->flight_cpu_user,
                                         strlen(c->flight_cpu_user)) ||
                !yyjson_mut_obj_add_strn(doc, p, "pass", c->flight_cpu_pass,
                                         strlen(c->flight_cpu_pass)))
                return false;
        }
        if (c->flight_oc_count) {
            if (c->flight_oc_count > FLEET_MAX_GPUS) return false;
            yyjson_mut_val *oa = yyjson_mut_obj_add_arr(doc, obj, "oc");
            if (!oa) return false;
            for (uint8_t i = 0; i < c->flight_oc_count; ++i) {
                const fleet_oc_entry_t *oe = &c->flight_oc[i];
                yyjson_mut_val *eo = yyjson_mut_arr_add_obj(doc, oa);
                if (!eo ||
                    !yyjson_mut_obj_add_int(doc, eo, "gpu", oe->gpu_id) ||
                    !yyjson_mut_obj_add_int(doc, eo, "cl", oe->core_lock) ||
                    !yyjson_mut_obj_add_int(doc, eo, "ml", oe->mem_lock) ||
                    !yyjson_mut_obj_add_int(doc, eo, "co", oe->core_off) ||
                    !yyjson_mut_obj_add_int(doc, eo, "mo", oe->mem_off) ||
                    !yyjson_mut_obj_add_int(doc, eo, "fan", oe->fan_pct) ||
                    !yyjson_mut_obj_add_int(doc, eo, "pw", oe->power_limit_w))
                    return false;
            }
        }
        return true;
    case FLEET_CMD_SET_DUAL_BALANCE:
        return yyjson_mut_obj_add_strn(doc, obj, "mode", c->dual_balance,
                                       strlen(c->dual_balance));
    case FLEET_CMD_BENCHMARK: {
        if (c->bench_algo_count == 0 ||
            c->bench_algo_count > FLEET_BENCH_MAX_ALGOS)
            return false;
        yyjson_mut_val *aa = yyjson_mut_obj_add_arr(doc, obj, "algos");
        if (!aa) return false;
        for (uint8_t i = 0; i < c->bench_algo_count; ++i) {
            if (!fleet_algo_known(c->bench_algos[i])) return false;
            if (!yyjson_mut_arr_add_strn(doc, aa, c->bench_algos[i],
                                         strlen(c->bench_algos[i])))
                return false;
        }
        return yyjson_mut_obj_add_uint(doc, obj, "duration_s",
                                       c->bench_duration_s) &&
               yyjson_mut_obj_add_bool(doc, obj, "include_gpu",
                                       c->bench_include_gpu) &&
               yyjson_mut_obj_add_bool(doc, obj, "include_cpu",
                                       c->bench_include_cpu);
    }
    case FLEET_CMD_RESTART_MINER:
    case FLEET_CMD_REBOOT_HOST:
    case FLEET_CMD_REQUEST_FULL_SYNC:
        return true;
    }
    return false;
}

int fleet_cmds_to_json(const fleet_cmd_t *cmds, uint32_t count, char *buf,
                        size_t buf_cap, size_t *out_len)
{
    if (!buf || buf_cap == 0) return FLEET_ERR_SMALL;
    if (!cmds && count != 0) return FLEET_ERR_SMALL;

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) return FLEET_ERR_NOMEM;

    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_uint(doc, root, "v", FLEET_PROTO_VERSION);

    yyjson_mut_val *arr = yyjson_mut_obj_add_arr(doc, root, "cmds");
    int rc = FLEET_OK;
    if (!arr) {
        rc = FLEET_ERR_NOMEM;
    } else {
        for (uint32_t i = 0; i < count; ++i) {
            yyjson_mut_val *o = yyjson_mut_arr_add_obj(doc, arr);
            if (!o || !cmd_to_obj(doc, o, &cmds[i])) {
                rc = FLEET_ERR_RANGE;
                break;
            }
        }
    }
    if (rc == FLEET_OK) rc = write_doc_to_buf(doc, buf, buf_cap, out_len);

    yyjson_mut_doc_free(doc);
    return rc;
}

/* ---- command decode --------------------------------------------------------- */

static int cmd_from_obj(yyjson_val *obj, fleet_cmd_t *c)
{
    int rc;
    yyjson_val *tag = yyjson_obj_get(obj, "cmd");
    if (!tag || !yyjson_is_str(tag)) return FLEET_ERR_PARSE;

    if ((rc = rd_uint(obj, "id", &c->cmd_id))) return rc;
    if ((rc = rd_int(obj, "gpu", &c->gpu_id))) return rc;

    const char *s = yyjson_get_str(tag);
    size_t sl = yyjson_get_len(tag);

    if (sl == 6 && memcmp(s, "set_oc", 6) == 0) {
        c->type = FLEET_CMD_SET_OC;
        if ((rc = rd_int(obj, "cl", &c->core_lock))) return rc;
        if ((rc = rd_int(obj, "ml", &c->mem_lock))) return rc;
        if ((rc = rd_int(obj, "co", &c->core_off))) return rc;
        if ((rc = rd_int(obj, "mo", &c->mem_off))) return rc;
        if ((rc = rd_int(obj, "fan", &c->fan_pct))) return rc;
        if ((rc = rd_int(obj, "pw", &c->power_limit_w))) return rc;
        return FLEET_OK;
    }
    if (sl == 6 && memcmp(s, "gpu_on", 6) == 0) {
        c->type = FLEET_CMD_SET_GPU_ENABLE;
        return rd_bool(obj, "on", &c->enable);
    }
    if (sl == 4 && memcmp(s, "idle", 4) == 0) {
        c->type = FLEET_CMD_IDLE;
        return rd_bool(obj, "on", &c->enable);
    }
    if (sl == 12 && memcmp(s, "dual_balance", 12) == 0) {
        c->type = FLEET_CMD_SET_DUAL_BALANCE;
        return rd_str(obj, "mode", c->dual_balance, sizeof c->dual_balance);
    }
    if (sl == 7 && memcmp(s, "restart", 7) == 0) {
        c->type = FLEET_CMD_RESTART_MINER;
        return FLEET_OK;
    }
    if (sl == 6 && memcmp(s, "reboot", 6) == 0) {
        c->type = FLEET_CMD_REBOOT_HOST;
        return FLEET_OK;
    }
    if (sl == 8 && memcmp(s, "set_pool", 8) == 0) {
        c->type = FLEET_CMD_SET_POOL;
        if ((rc = rd_str(obj, "url", c->pool_url, sizeof c->pool_url)))
            return rc;
        if ((rc = rd_str(obj, "user", c->pool_user, sizeof c->pool_user)))
            return rc;
        return FLEET_OK;
    }
    if (sl == 10 && memcmp(s, "set_flight", 10) == 0) {
        /* closed schema (§2.4): all five fields required — pass may be
         * an empty string but the key must be present */
        c->type = FLEET_CMD_SET_FLIGHT;
        if ((rc = rd_str(obj, "name", c->flight_name,
                         sizeof c->flight_name)))
            return rc;
        if ((rc = rd_str(obj, "algo", c->flight_algo,
                         sizeof c->flight_algo)))
            return rc;
        if ((rc = rd_str(obj, "url", c->pool_url, sizeof c->pool_url)))
            return rc;
        if ((rc = rd_str(obj, "user", c->pool_user, sizeof c->pool_user)))
            return rc;
        if ((rc = rd_str(obj, "pass", c->flight_pass,
                         sizeof c->flight_pass)))
            return rc;
        yyjson_val *co = yyjson_obj_get(obj, "cpu_only");
        if (co) {
            if (!yyjson_is_bool(co)) return FLEET_ERR_PARSE;
            c->flight_cpu_only = yyjson_get_bool(co);
        }
        yyjson_val *cs = yyjson_obj_get(obj, "cpu_set");
        if (cs) {
            if (!yyjson_is_bool(cs)) return FLEET_ERR_PARSE;
            c->flight_cpu_set = yyjson_get_bool(cs);
        }
        yyjson_val *dv = yyjson_obj_get(obj, "dual");
        if (dv && !yyjson_is_null(dv)) {
            if (!yyjson_is_obj(dv)) return FLEET_ERR_PARSE;
            if ((rc = rd_str(dv, "algo", c->flight_dual_algo,
                             sizeof c->flight_dual_algo)) ||
                (rc = rd_str(dv, "url", c->flight_dual_url,
                             sizeof c->flight_dual_url)) ||
                (rc = rd_str(dv, "user", c->flight_dual_user,
                             sizeof c->flight_dual_user)) ||
                (rc = rd_str(dv, "pass", c->flight_dual_pass,
                             sizeof c->flight_dual_pass)))
                return rc;
        }
        yyjson_val *pv = yyjson_obj_get(obj, "cpu");
        if (pv && !yyjson_is_null(pv)) {
            if (!yyjson_is_obj(pv)) return FLEET_ERR_PARSE;
            if ((rc = rd_str(pv, "algo", c->flight_cpu_algo,
                             sizeof c->flight_cpu_algo)) ||
                (rc = rd_str(pv, "url", c->flight_cpu_url,
                             sizeof c->flight_cpu_url)) ||
                (rc = rd_str(pv, "user", c->flight_cpu_user,
                             sizeof c->flight_cpu_user)) ||
                (rc = rd_str(pv, "pass", c->flight_cpu_pass,
                             sizeof c->flight_cpu_pass)))
                return rc;
        }
        yyjson_val *oa = yyjson_obj_get(obj, "oc");
        if (oa && !yyjson_is_null(oa)) {
            if (!yyjson_is_arr(oa)) return FLEET_ERR_PARSE;
            size_t on = yyjson_arr_size(oa);
            if (on > FLEET_MAX_GPUS) return FLEET_ERR_RANGE;
            for (size_t i = 0; i < on; ++i) {
                yyjson_val *eo = yyjson_arr_get(oa, i);
                if (!eo || !yyjson_is_obj(eo)) return FLEET_ERR_PARSE;
                fleet_oc_entry_t *oe = &c->flight_oc[i];
                if ((rc = rd_int(eo, "gpu", &oe->gpu_id)) ||
                    (rc = rd_int(eo, "cl", &oe->core_lock)) ||
                    (rc = rd_int(eo, "ml", &oe->mem_lock)) ||
                    (rc = rd_int(eo, "co", &oe->core_off)) ||
                    (rc = rd_int(eo, "mo", &oe->mem_off)) ||
                    (rc = rd_int(eo, "fan", &oe->fan_pct)) ||
                    (rc = rd_int(eo, "pw", &oe->power_limit_w)))
                    return rc;
                c->flight_oc_count = (uint8_t)(i + 1);
            }
        }
        return FLEET_OK;
    }
    if (sl == 9 && memcmp(s, "benchmark", 9) == 0) {
        c->type = FLEET_CMD_BENCHMARK;
        yyjson_val *aa = yyjson_obj_get(obj, "algos");
        if (!aa || !yyjson_is_arr(aa)) return FLEET_ERR_PARSE;
        size_t n = yyjson_arr_size(aa);
        if (n == 0 || n > FLEET_BENCH_MAX_ALGOS) return FLEET_ERR_RANGE;
        for (size_t i = 0; i < n; ++i) {
            yyjson_val *av = yyjson_arr_get(aa, i);
            if (!av || !yyjson_is_str(av)) return FLEET_ERR_PARSE;
            size_t al = yyjson_get_len(av);
            if (al == 0 || al >= FLEET_BENCH_ALGO_LEN) return FLEET_ERR_RANGE;
            memcpy(c->bench_algos[i], yyjson_get_str(av), al);
            c->bench_algos[i][al] = '\0';
            if (!fleet_algo_known(c->bench_algos[i])) return FLEET_ERR_RANGE;
            for (size_t j = 0; j < i; ++j)
                if (strcmp(c->bench_algos[j], c->bench_algos[i]) == 0)
                    return FLEET_ERR_RANGE;
        }
        c->bench_algo_count = (uint8_t)n;
        uint64_t dur = 0;
        if ((rc = rd_uint(obj, "duration_s", &dur))) return rc;
        if (dur < FLEET_BENCH_DURATION_MIN ||
            dur > FLEET_BENCH_DURATION_MAX)
            return FLEET_ERR_RANGE;
        c->bench_duration_s = (uint16_t)dur;
        if ((rc = rd_bool(obj, "include_gpu", &c->bench_include_gpu)))
            return rc;
        if ((rc = rd_bool(obj, "include_cpu", &c->bench_include_cpu)))
            return rc;
        if (!c->bench_include_gpu && !c->bench_include_cpu)
            return FLEET_ERR_RANGE;
        return FLEET_OK;
    }
    if (sl == 4 && memcmp(s, "sync", 4) == 0) {
        c->type = FLEET_CMD_REQUEST_FULL_SYNC;
        return FLEET_OK;
    }

    /* Unknown command tag: caller skips (forward compatibility). */
    return FLEET_ERR_RANGE;
}

int fleet_cmds_from_json(const char *json, size_t json_len, fleet_cmd_t *cmds,
                         uint32_t cap, uint32_t *out_count)
{
    if (!json || !cmds) return FLEET_ERR_PARSE;
    if (json_len > FLEET_MAX_JSON) return FLEET_ERR_TOO_BIG;
    if (cap == 0) return FLEET_ERR_SMALL;

    yyjson_doc *doc = yyjson_read(json, json_len, 0);
    if (!doc) return FLEET_ERR_PARSE;

    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *arr = yyjson_is_obj(root) ? yyjson_obj_get(root, "cmds") : NULL;
    if (!arr || !yyjson_is_arr(arr)) {
        yyjson_doc_free(doc);
        return FLEET_ERR_PARSE;
    }

    int rc = FLEET_OK;
    size_t cnt = yyjson_arr_size(arr);
    if (cnt > cap) {
        rc = FLEET_ERR_SMALL;
    } else {
        uint32_t n = 0;
        for (size_t i = 0; i < cnt; ++i) {
            yyjson_val *o = yyjson_arr_get(arr, i);
            if (!o || !yyjson_is_obj(o)) {
                rc = FLEET_ERR_PARSE;
                break;
            }
            fleet_cmd_t c;
            memset(&c, 0, sizeof c);
            /* Unknown future commands and malformed single entries are
             * skipped so one bad element never drops the whole batch. */
            if (cmd_from_obj(o, &c) == FLEET_OK) cmds[n++] = c;
        }
        if (out_count) *out_count = n;
    }

    yyjson_doc_free(doc);
    return rc;
}
