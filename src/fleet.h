#ifndef HOO_FLEET_H
#define HOO_FLEET_H
/*
 * hooXpu Fleet Controller — shared core (HOOXPU-FLEET-PLAN.md Rev 3).
 * Compiled into both hooXpu (worker agent + embedded hub) and hooxpu-hub.
 *
 * Sprint 0 scope: common constants, return codes, zero-auth source filter,
 * and fleet CLI option validation. No sockets, no threads, no disk I/O.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FLEET_PROTO_VERSION 1u
#define FLEET_MAGIC          "HXFL"
#define FLEET_MAGIC_LEN      4u
#define FLEET_NODE_ID_LEN    16u /* 128-bit persistent node identity        */

/* Generic return codes shared by fleet_crypto / fleet_proto. */
#define FLEET_OK           0
#define FLEET_ERR_SMALL   (-1) /* caller buffer too small                  */
#define FLEET_ERR_NOMEM   (-2) /* internal allocation failed               */
#define FLEET_ERR_PARSE   (-3) /* malformed input document/packet          */
#define FLEET_ERR_RANGE   (-4) /* valid structure, out-of-range values      */
#define FLEET_ERR_CRYPTO  (-5) /* key derivation / signing failure          */
#define FLEET_ERR_TOO_BIG (-6) /* input document exceeds FLEET_MAX_JSON     */

/* ---- Trusted-source guardrail (Zero-Auth mode, plan §2.2) --------------- */

/*
 * IPv4 source filter used by the hub TCP accept path and the UDP beacon path
 * when --fleet-no-auth is active. Accepts loopback, RFC1918 private ranges,
 * and CGNAT/Tailscale 100.64.0.0/10; rejects everything else.
 *
 * `hip` is the peer address in HOST byte order (first octet in the most
 * significant byte) — callers pass ntohl(sin_addr.s_addr).
 */
static inline bool fleet_peer_allowed_ipv4(uint32_t hip)
{
    uint32_t a = (hip >> 24) & 0xffu; /* first octet  */
    uint32_t b = (hip >> 16) & 0xffu; /* second octet */

    if (a == 127u) return true;                          /* 127.0.0.0/8    */
    if (a == 10u)  return true;                           /* 10.0.0.0/8     */
    if (a == 172u && b >= 16u && b <= 31u) return true;   /* 172.16.0.0/12  */
    if (a == 192u && b == 168u) return true;             /* 192.168.0.0/16 */
    if (a == 100u && b >= 64u && b <= 127u) return true;  /* 100.64.0.0/10  */

    return false;
}

/* ---- --allow-ip extension (owner request 2026-12-21, plan §2.2) --------- */

#define FLEET_ALLOW_IPS_MAX 16

/* One allow-list entry: (addr & mask) == (peer & mask) means allowed. */
typedef struct {
    uint32_t addr; /* host byte order */
    uint32_t mask; /* host byte order, contiguous */
} fleet_ip_range_t;

/*
 * Parses one --allow-ip spec into a range entry. Accepts "a.b.c.d" (treated
 * as /32) and "a.b.c.d/prefix" (prefix 0..32). Also accepts comma-separated
 * lists within one spec ("ip1,ip2,cidr"). Appends to `list` up to
 * FLEET_ALLOW_IPS_MAX entries; returns the number added, or -1 on a
 * malformed entry (with the offending token copied into `err`, if given).
 * Implemented in fleet_proto.c.
 */
int fleet_ip_allowlist_add(fleet_ip_range_t *list, uint32_t *count,
                           const char *spec, char *err, size_t err_cap);

/* True when `hip` (host byte order) falls inside any allow-list entry. */
bool fleet_ip_allowlist_contains(const fleet_ip_range_t *list, uint32_t count,
                                 uint32_t hip);

/* ---- Shared fleet CLI option validation (plan §2.2) ------------------- */

typedef struct {
    bool lan;         /* --fleet-lan                              */
    bool hub;         /* --fleet-hub                              */
    bool join;        /* --fleet-join                             */
    bool have_secret; /* --fleet-secret / HOOXPU_FLEET_SECRET set */
    bool no_auth;     /* --fleet-no-auth set                      */
} fleet_opts_t;

/*
 * Enforces the §2.2 rule: --fleet-secret and --fleet-no-auth are mutually
 * exclusive, and ONE of the two is REQUIRED when any fleet mode
 * (--fleet-lan / --fleet-hub / --fleet-join) is active. Returns FLEET_OK or
 * FLEET_ERR_RANGE; on failure writes a human-readable hint into `hint`
 * (may be NULL). Implemented in fleet_proto.c so both binaries share it.
 */
int fleet_validate_opts(const fleet_opts_t *opts, char *hint, size_t hint_cap);

#endif /* HOO_FLEET_H */
