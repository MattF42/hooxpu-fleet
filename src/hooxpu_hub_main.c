/*
 * hooxpu-hub — standalone fleet hub entrypoint (HOOXPU-FLEET-PLAN.md §3).
 *
 * Fleet-mode CLI validation runs through fleet_validate_opts() exactly like
 * the miner (plan §2.2): --fleet-secret XOR --fleet-no-auth,
 * one required, hint-on-missing, exit code 2 on usage errors.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <strings.h>

#include "fleet.h"
#include "fleet_crypto.h"
#include "fleet_hub.h"
#include "fleet_lan.h"
#include <openssl/rand.h>

static void usage(FILE *f)
{
    fprintf(f,
        "hooxpu-hub — fleet controller hub\n\n"
        "Usage: hooxpu-hub [options]\n"
        "  --bind <host:port>      listen address (default 127.0.0.1:8440)\n"
        "  --fleet-lan             preferred LAN master (default HTTPS 0.0.0.0:8440)\n"
        "  --fleet-udp-port <port> discovery port (default 48440)\n"
        "  --fleet-mdns-name <name.local>  default hooxpu.local\n"
        "  --find                  listen for LAN announcements and exit\n"
        "  --fleet-secret <psk>    shared fleet secret (or HOOXPU_FLEET_SECRET env)\n"
        "  --fleet-no-auth         zero-auth trusted-LAN mode (mutually exclusive\n"
        "                          with --fleet-secret; private-source IPs only)\n"
        "  --web-token <tok>       override the derived Web UI token\n"
        "  --web-base <path>       URL prefix, e.g. /hooxpu (default: /)\n"
        "  --trust-proxy           honor X-Forwarded-For (only behind a proxy you\n"
        "                          control; a spoofable header otherwise)\n"
        "  --read-only-proxy       allow read-only dashboard via proxy (demo mode)\n"
        "  --worker-secret <psk>   separate HMAC secret for remote/untrusted workers\n"
        "  --public-url <url>      public reverse-proxy URL shown in Add rented Rig\n"
        "  --allow-ip <ip|cidr>    no-auth mode: extra accepted source ranges,\n"
        "                          repeatable / comma-separated (max 16)\n"
        "  --web-tls-cert <pem>    TLS certificate chain (with --web-tls-key)\n"
        "  --web-tls-key <pem>     TLS private key (with --web-tls-cert)\n"
        "  --web-tls-selfsigned    ephemeral in-RAM P-256 self-signed cert\n"
        "  --web-plain-http        plain HTTP (default on loopback)\n"
        "  --state-file <path>     hub state persistence (default:\n"
        "                          <binary-dir>/hooxpu-state.json; pass\n"
        "                          none for RAM-only)\n"
        "  --reset-admin-password  clear stored admin password in --state-file\n"
        "                          (hub stopped; preserves flights/pins/rigs)\n"
        "  --content-dir <dir>     content-update override directory (default:\n"
        "                          same directory as --state-file)\n"
        "  --builtin-ui            ignore any saved content override (serve the\n"
        "                          compiled-in UI/coin table)\n"
        "  --update-url <url>      content-manifest.json URL (default:\n"
        "                          " FLEET_DEFAULT_UPDATE_URL ")\n"
        "  --update-pubkey <pem>   require Ed25519 manifest signatures with this\n"
        "                          public key\n"
        "  --update-ca-file <pem>  extra CA bundle for HTTPS update fetches\n"
        "  --no-update-check       disable all outbound content-update checks\n"
        "  --market-url <url>      market/nethash feed URL (default:\n"
        "                          " FLEET_DEFAULT_MARKET_URL ")\n"
        "  --no-market-check       disable market/nethash feed fetching\n"
        "  --version               print version and exit\n"
        "  --help                  this text\n");
}

static void on_signal(int sig)
{
    (void)sig;
    fleet_hub_stop();
}


/* Normalizes "" or "/x[/]" -> "" or "/x"; bare "/" -> "". */
static int normalize_base(const char *in, char *out, size_t cap)
{
    if (!in || !*in) {
        out[0] = '\0';
        return 0;
    }
    if (in[0] != '/' || strlen(in) >= cap) return -1;
    snprintf(out, cap, "%s", in);
    for (size_t l = strlen(out); l > 1 && out[l - 1] == '/'; --l)
        out[l - 1] = '\0';
    if (strcmp(out, "/") == 0) out[0] = '\0';
    return 0;
}

int main(int argc, char **argv)
{
    const char *bind_spec = NULL, *mdns_name = NULL;
    bool lan = false, find = false;
    int udp_port = 48440;
    const char *secret = getenv("HOOXPU_FLEET_SECRET");
    const char *public_url = NULL;
    const char *worker_secret = NULL;
    const char *web_token_arg = NULL;
    const char *web_base_arg = "";
    const char *tls_cert = NULL;
    const char *tls_key = NULL;
    const char *allow_ip_specs[FLEET_ALLOW_IPS_MAX];
    int allow_ip_n = 0;
    bool no_auth = false;
    bool trust_proxy = false, read_only_proxy = false;
    bool tls_selfsigned = false;
    bool web_plain_http = false;
    bool reset_admin_pw = false;
    const char *state_file = NULL;
    const char *content_dir = NULL;
    const char *update_url = NULL;
    const char *update_pubkey = NULL;
    const char *update_ca_file = NULL;
    bool builtin_ui = false;
    bool no_update_check = false;
    const char *market_url = NULL;
    bool no_market_check = false;

    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        const char *next = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
            usage(stdout);
            return 0;
        } else if (!strcmp(a, "--version") || !strcmp(a, "-V")) {
#ifdef HUB_BUILD_ID
            printf("hooxpu-hub %s\n", HUB_BUILD_ID);
#else
            printf("hooxpu-hub dev\n");
#endif
            return 0;
        } else if (!strcmp(a, "--fleet-lan")) {
            lan = true;
        } else if (!strcmp(a, "--find")) {
            find = true;
        } else if (!strcmp(a, "--fleet-mdns-name")) {
            if (!next || !fleet_mdns_valid(next)) {
                fprintf(stderr, "[FLEET] expected --fleet-mdns-name name.local\n");
                return 2;
            }
            mdns_name = argv[++i];
        } else if (!strcmp(a, "--fleet-udp-port")) {
            if (!next || strlen(next) > 5 || strspn(next, "0123456789") != strlen(next)
                || (udp_port = atoi(next)) < 1 || udp_port > 65535) {
                fprintf(stderr, "[FLEET] invalid --fleet-udp-port\n");
                return 2;
            }
            ++i;
        } else if (!strcmp(a, "--bind")) {
            if (!next) { usage(stderr); return 2; }
            bind_spec = next;
            ++i;
        } else if (!strcmp(a, "--fleet-secret")) {
            if (!next) { usage(stderr); return 2; }
            secret = next;
            ++i;
        } else if (!strcmp(a, "--fleet-no-auth")) {
            no_auth = true;
        } else if (!strcmp(a, "--web-token")) {
            if (!next) { usage(stderr); return 2; }
            web_token_arg = next;
            ++i;
        } else if (!strcmp(a, "--web-base")) {
            if (!next) { usage(stderr); return 2; }
            web_base_arg = next;
            ++i;
        } else if (!strcmp(a, "--trust-proxy")) {
            trust_proxy = true;
        } else if (!strcmp(a, "--read-only-proxy")) {
            read_only_proxy = true;
        } else if (!strcmp(a, "--worker-secret")) {
            if (!next) { usage(stderr); return 2; }
            worker_secret = next;
            ++i;
        } else if (!strcmp(a, "--public-url")) {
            if (!next) { usage(stderr); return 2; }
            public_url = next;
            ++i;
        } else if (!strcmp(a, "--allow-ip")) {
            if (!next) { usage(stderr); return 2; }
            if (allow_ip_n >= FLEET_ALLOW_IPS_MAX) {
                fprintf(stderr,
                        "[FLEET] too many --allow-ip flags (max %d)\n",
                        FLEET_ALLOW_IPS_MAX);
                return 2;
            }
            allow_ip_specs[allow_ip_n++] = next;
            ++i;
        } else if (!strcmp(a, "--web-tls-cert")) {
            if (!next) { usage(stderr); return 2; }
            tls_cert = next;
            ++i;
        } else if (!strcmp(a, "--web-tls-key")) {
            if (!next) { usage(stderr); return 2; }
            tls_key = next;
            ++i;
        } else if (!strcmp(a, "--web-tls-selfsigned")) {
            tls_selfsigned = true;
        } else if (!strcmp(a, "--web-plain-http")) {
            web_plain_http = true;
        } else if (!strcmp(a, "--reset-admin-password")) {
            reset_admin_pw = true;
        } else if (!strcmp(a, "--state-file")) {
            if (!next) { usage(stderr); return 2; }
            state_file = next;
            ++i;
        } else if (!strcmp(a, "--content-dir")) {
            if (!next) { usage(stderr); return 2; }
            content_dir = next;
            ++i;
        } else if (!strcmp(a, "--builtin-ui")) {
            builtin_ui = true;
        } else if (!strcmp(a, "--update-url")) {
            if (!next) { usage(stderr); return 2; }
            update_url = next;
            ++i;
        } else if (!strcmp(a, "--update-pubkey")) {
            if (!next) { usage(stderr); return 2; }
            update_pubkey = next;
            ++i;
        } else if (!strcmp(a, "--update-ca-file")) {
            if (!next) { usage(stderr); return 2; }
            update_ca_file = next;
            ++i;
        } else if (!strcmp(a, "--no-update-check")) {
            no_update_check = true;
        } else if (!strcmp(a, "--market-url")) {
            if (!next) { usage(stderr); return 2; }
            market_url = next;
            ++i;
        } else if (!strcmp(a, "--no-market-check")) {
            no_market_check = true;
        } else {
            fprintf(stderr, "[FLEET] unknown option: %s\n", a);
            usage(stderr);
            return 2;
        }
    }

    /* TLS mode resolution (plan §2.2) */
    if (!bind_spec) bind_spec = lan ? "0.0.0.0:8440" : "127.0.0.1:8440";
    if (lan && !web_plain_http && !tls_cert && !tls_key) tls_selfsigned = true;
    bool tls = false;
    if (tls_cert || tls_key) {
        if (!tls_cert || !tls_key) {
            fprintf(stderr,
                    "[FLEET] --web-tls-cert and --web-tls-key must be used "
                    "together\n");
            return 2;
        }
        tls = true;
    } else if (tls_selfsigned) {
        tls = true;
    }
    if (web_plain_http && tls) {
        fprintf(stderr,
                "[FLEET] --web-plain-http is mutually exclusive with the "
                "TLS options\n");
        return 2;
    }
    if (tls_cert) {
        FILE *f = fopen(tls_cert, "r");
        if (!f) {
            fprintf(stderr, "[FLEET] cannot read cert file: %s\n", tls_cert);
            return 2;
        }
        fclose(f);
        f = fopen(tls_key, "r");
        if (!f) {
            fprintf(stderr, "[FLEET] cannot read key file: %s\n", tls_key);
            return 2;
        }
        fclose(f);
    }

    if (reset_admin_pw) {
        char sf[256];
        if (state_file && (!state_file[0] || !strcmp(state_file, "none"))) {
            fprintf(stderr, "[FLEET] --reset-admin-password requires a persistent --state-file\n");
            return 2;
        } else if (state_file) {
            if (strlen(state_file) >= sizeof sf) {
                fprintf(stderr, "[FLEET] --state-file path too long\n");
                return 2;
            }
            snprintf(sf, sizeof sf, "%s", state_file);
        } else {
            char exe[256];
            ssize_t el = readlink("/proc/self/exe", exe, sizeof exe - 1);
            if (el > 0) {
                exe[el] = '\0';
                char *sl = strrchr(exe, '/');
                if (sl) *sl = '\0';
                else snprintf(exe, sizeof exe, ".");
            } else {
                snprintf(exe, sizeof exe, ".");
            }
            if (snprintf(sf, sizeof sf, "%s/hooxpu-state.json", exe) >= (int)sizeof sf)
                snprintf(sf, sizeof sf, "hooxpu-state.json");
        }
        return fleet_hub_reset_admin_password(sf);
    }

    /* §2.2 CLI validation, shared with hooXpu (fleet_validate_opts) */
    fleet_opts_t fopts;
    memset(&fopts, 0, sizeof fopts);
    fopts.hub = true; /* the standalone hub is always fleet-active */
    fopts.have_secret = secret != NULL;
    fopts.no_auth = no_auth;
    char hint[256];
    if (fleet_validate_opts(&fopts, hint, sizeof hint) != FLEET_OK) {
        fprintf(stderr, "[FLEET] %s\n", hint);
        return 2;
    }

    fleet_hub_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    if (fleet_hub_parse_bind(bind_spec, cfg.bind_host, sizeof cfg.bind_host,
                             &cfg.port) != 0) {
        fprintf(stderr, "[FLEET] invalid --bind: %s\n", bind_spec);
        return 2;
    }
    if (normalize_base(web_base_arg, cfg.web_base, sizeof cfg.web_base) != 0) {
        fprintf(stderr, "[FLEET] invalid --web-base: %s\n", web_base_arg);
        return 2;
    }
    cfg.standalone = true;
    cfg.no_auth = no_auth;
    cfg.trust_proxy = trust_proxy;
    cfg.read_only_proxy = read_only_proxy;
    cfg.tls = tls;
    cfg.tls_selfsigned = tls_selfsigned;
    if (tls_cert) {
        snprintf(cfg.tls_cert, sizeof cfg.tls_cert, "%s", tls_cert);
        snprintf(cfg.tls_key, sizeof cfg.tls_key, "%s", tls_key);
    }

    /* --allow-ip: validate and populate the extended source list */
    for (int i = 0; i < allow_ip_n; ++i) {
        char err[128];
        if (fleet_ip_allowlist_add(cfg.allow_ips, &cfg.allow_ip_count,
                                   allow_ip_specs[i], err, sizeof err) < 0) {
            fprintf(stderr, "[FLEET] %s (--allow-ip %s)\n", err,
                    allow_ip_specs[i]);
            return 2;
        }
    }
    if (cfg.allow_ip_count)
        printf("[FLEET] allow-ip: %u extra source range(s) accepted in "
               "no-auth mode\n",
               cfg.allow_ip_count);

    /* persistent hub state (flights, pins, remembered rigs): defaults to
     * <binary-dir>/hooxpu-state.json unless --state-file none/"" is given */
    if (state_file && (!state_file[0] || !strcmp(state_file, "none"))) {
        cfg.state_file[0] = '\0';
        printf("[FLEET] state: NONE (RAM-only; admin password and changes will not persist)\n");
    } else if (state_file) {
        if (strlen(state_file) >= sizeof cfg.state_file) {
            fprintf(stderr, "[FLEET] --state-file path too long\n");
            return 2;
        }
        snprintf(cfg.state_file, sizeof cfg.state_file, "%s",
                 state_file);
        printf("[FLEET] state: %s (loaded at startup, saved "
               "atomically on change)\n", cfg.state_file);
    } else {
        char exe[256];
        ssize_t el = readlink("/proc/self/exe", exe, sizeof exe - 1);
        if (el > 0) {
            exe[el] = '\0';
            char *sl = strrchr(exe, '/');
            if (sl) *sl = '\0';
            else snprintf(exe, sizeof exe, ".");
        } else {
            snprintf(exe, sizeof exe, ".");
        }
        if (snprintf(cfg.state_file, sizeof cfg.state_file,
                     "%s/hooxpu-state.json", exe) >= (int)sizeof cfg.state_file)
            snprintf(cfg.state_file, sizeof cfg.state_file, "hooxpu-state.json");
        printf("[FLEET] state: %s (default; loaded at startup, saved "
               "atomically on change)\n", cfg.state_file);
    }

    /* --content-dir defaults next to --state-file; RAM-only state with no
     * explicit --content-dir disables disk overrides too. */
    if (content_dir && *content_dir) {
        if (strlen(content_dir) >= sizeof cfg.content_dir) {
            fprintf(stderr, "[FLEET] --content-dir path too long\n");
            return 2;
        }
        snprintf(cfg.content_dir, sizeof cfg.content_dir, "%s", content_dir);
    } else if (cfg.state_file[0]) {
        const char *sl = strrchr(cfg.state_file, '/');
        if (sl) {
            size_t dl = (size_t)(sl - cfg.state_file);
            if (dl == 0) dl = 1;
            if (dl >= sizeof cfg.content_dir) {
                fprintf(stderr, "[FLEET] derived content-dir path too long\n");
                return 2;
            }
            memcpy(cfg.content_dir, cfg.state_file, dl);
            cfg.content_dir[dl] = '\0';
        } else {
            snprintf(cfg.content_dir, sizeof cfg.content_dir, ".");
        }
    }
    if (cfg.content_dir[0])
        printf("[FLEET] content-dir: %s\n", cfg.content_dir);
    if (builtin_ui)
        printf("[FLEET] builtin-ui: ignoring saved content override\n");
    cfg.builtin_ui = builtin_ui;
    cfg.no_update_check = no_update_check;
    cfg.no_market_check = no_market_check;
    if (market_url && *market_url) {
        if (strlen(market_url) >= sizeof cfg.market_url ||
            (strncmp(market_url, "http://", 7) != 0 &&
             strncmp(market_url, "https://", 8) != 0)) {
            fprintf(stderr, "[FLEET] invalid --market-url\n");
            return 2;
        }
        snprintf(cfg.market_url, sizeof cfg.market_url, "%s", market_url);
    }
    if (update_url && *update_url) {
        if (strlen(update_url) >= sizeof cfg.update_url) {
            fprintf(stderr, "[FLEET] --update-url too long\n");
            return 2;
        }
        snprintf(cfg.update_url, sizeof cfg.update_url, "%s", update_url);
    }
    if (update_pubkey && *update_pubkey) {
        if (strlen(update_pubkey) >= sizeof cfg.update_pubkey) {
            fprintf(stderr, "[FLEET] --update-pubkey path too long\n");
            return 2;
        }
        snprintf(cfg.update_pubkey, sizeof cfg.update_pubkey, "%s",
                 update_pubkey);
    }
    if (update_ca_file && *update_ca_file) {
        if (strlen(update_ca_file) >= sizeof cfg.update_ca_file) {
            fprintf(stderr, "[FLEET] --update-ca-file path too long\n");
            return 2;
        }
        snprintf(cfg.update_ca_file, sizeof cfg.update_ca_file, "%s",
                 update_ca_file);
    }

    if (worker_secret && *worker_secret) {
        if (fleet_derive_keys((const uint8_t *)worker_secret,
                               strlen(worker_secret), &cfg.worker_keys) != FLEET_OK) {
            fprintf(stderr, "[FLEET] worker key derivation failed\n");
            return 1;
        }
        snprintf(cfg.worker_secret, sizeof cfg.worker_secret, "%s", worker_secret);
        cfg.have_worker_secret = true;
    }
    if (public_url && *public_url) {
        snprintf(cfg.public_url, sizeof cfg.public_url, "%s", public_url);
    }
    if (!no_auth) {
        if (fleet_derive_keys((const uint8_t *)secret, strlen(secret),
                               &cfg.keys) != FLEET_OK) {
            fprintf(stderr, "[FLEET] key derivation failed\n");
            return 1;
        }
        cfg.have_secret = true;
        if (web_token_arg) {
            snprintf(cfg.web_token, sizeof cfg.web_token, "%s", web_token_arg);
        } else {
            fleet_derive_web_token(cfg.keys.web, cfg.web_token);
        }
    } else if (web_token_arg) {
        fprintf(stderr,
                "[FLEET] note: --web-token ignored in --fleet-no-auth mode\n");
    }

    if (find) return fleet_lan_find(&cfg, udp_port);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    int start_rc = fleet_hub_start(&cfg);
    if (start_rc != 0) {
        if (start_rc == -2)
            fprintf(stderr,
                    "[FLEET] TLS setup failed (cert/key load or self-signed "
                    "generation) — check --web-tls-cert/--web-tls-key or "
                    "--web-tls-selfsigned\n");
        else
            fprintf(stderr, "[FLEET] bind failed on %s:%u: %s\n",
                    cfg.bind_host, cfg.port, strerror(errno));
        return 1;
    }

    setvbuf(stdout, NULL, _IOLBF, 0);
#ifdef HUB_BUILD_ID
    printf("[FLEET] hooxpu-hub %s (build %s)\n", "fleet hub", HUB_BUILD_ID);
#endif
    printf("[FLEET] hooxpu-hub listening on %s://%s:%u/\n",
           tls ? "https" : "http", cfg.bind_host, cfg.port);
    if (cfg.web_base[0])
        printf("[FLEET] web-base: %s\n", cfg.web_base);
    if (tls) {
        printf("[FLEET] TLS 1.3: %s\n",
               tls_selfsigned ? "ephemeral self-signed P-256 (in-RAM)"
                              : "certificate file");
    }
    if (trust_proxy)
        printf("[FLEET] trust-proxy: X-Forwarded-For honored "
               "(only run this behind a proxy you control)\n");
    if (!no_auth) {
        printf("[FLEET] Web UI token: %s\n", cfg.web_token);
    } else {
        printf("[FLEET] auth: ZERO-AUTH trusted-LAN mode "
               "(private source IPs only)\n");
    }
    if (!tls && strcmp(cfg.bind_host, "127.0.0.1") != 0) {
        printf("[FLEET] WARNING: plain HTTP on a non-loopback bind — "
               "use --web-tls-selfsigned or a reverse proxy with TLS "
               "before exposing this port.\n");
    }
    if (lan) {
        fleet_lan_cfg_t discovery = { .hub = cfg, .udp_port = udp_port,
            .mdns_name = mdns_name, .forced = true, .demote = fleet_hub_stop };
        /* A separate boot identity avoids collisions with a local miner. */
        if (RAND_bytes(discovery.id, sizeof discovery.id) != 1 ||
            fleet_lan_start(&discovery)) {
            fprintf(stderr, "[FLEET] discovery failed on UDP %d\n", udp_port);
            fleet_hub_shutdown();
            return 1;
        }
    }
    printf("[FLEET] hub ready.\n");

    fleet_hub_run();
    fleet_lan_stop();
    fleet_hub_shutdown();
    printf("[FLEET] hub stopped cleanly.\n");
    return 0;
}
