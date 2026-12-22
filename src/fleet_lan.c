#define _GNU_SOURCE
#include "fleet_lan.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <openssl/rand.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum {
    SLAVE = 1,
    MASTER,
    CLAIM,
    OFFER,
    BID,
    PREPARE,
    READY,
    COMMIT,
    LISTENING
};
enum { DEDICATED = 1, TLS_FLAG = 2 };
/* Network order. Byte arrays avoid alignment assumptions on datagrams. */
typedef struct {
    uint8_t magic[4], version, type, flags[2], id[16], uptime[4], port[2],
        gpus[2], seq[8], nonce[16], reserved[8], mac[32];
} beacon_t;
_Static_assert(sizeof(beacon_t) == 96, "HXFL v1");
static struct {
    fleet_lan_cfg_t cfg;
    int fd, role;
    beacon_t self, leader;
    fleet_replay_t replay;
    uint64_t boot, seq, deadline, next_send, yield_until;
    char local[INET_ADDRSTRLEN];
} L;
static pthread_t thread;
static atomic_bool stopping;
static atomic_bool started;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static char dashboard[192];

/* The LAN thread alone owns election state and listeners. The worker owns
 * curl and the exec decision. Atomic transitions publish the probe target
 * and reserve a non-promotable role until exec (or explicit cancellation). */
enum flight_state {
    IDLE,
    REQUEST,
    ELECT,
    VERIFY,
    VERIFIED,
    DENIED,
    COMMITTING,
    SAFE_WORKER,
    SAFE_SOLO,
    SAFE_HANDOFF,
    REFUSED
};
static _Atomic int flight;
static struct {
    uint8_t round[8];
    beacon_t winner;
    char url[64];
    uint64_t until, next, peer_until, staging_until;
    bool have_bid, nominated, staging;
} transfer;

static uint8_t successor[16];
static uint64_t accept_until, rapid_until;
static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static uint32_t bucket(const beacon_t *b)
{
    uint32_t n;
    memcpy(&n, b->uptime, 4);
    return ntohl(n) / 60;
}
static bool better(const beacon_t *a, const beacon_t *b)
{
    if ((a->flags[1] ^ b->flags[1]) & DEDICATED)
        return a->flags[1] & DEDICATED;
    if (bucket(a) != bucket(b))
        return bucket(a) > bucket(b);
    return memcmp(a->id, b->id, 16) < 0;
}
void fleet_lan_status(char *out, size_t cap)
{
    pthread_mutex_lock(&lock);
    snprintf(out, cap, "%s", dashboard[0] ? dashboard : "LAN listening");
    pthread_mutex_unlock(&lock);
}
static void target(const char *url, const char *worker, bool changed)
{
    pthread_mutex_lock(&lock);
    changed |= strcmp(dashboard, url) != 0;
    snprintf(dashboard, sizeof dashboard, "%s", url);
    pthread_mutex_unlock(&lock);
    if (changed) {
        if (L.cfg.retarget)
            L.cfg.retarget(worker);
        if (*url && L.cfg.dashboard)
            L.cfg.dashboard(url);
    }
}
static void select_hub(const beacon_t *b, const char *ip, bool local,
                       bool changed)
{
    char url[64], worker[64];
    uint16_t port;
    memcpy(&port, b->port, 2);
    const char *scheme = (b->flags[1] & TLS_FLAG) ? "https" : "http";
    snprintf(url, sizeof url, "%s://%s:%u", scheme, ip, ntohs(port));
    const char *host = L.cfg.hub.bind_host;
    if (!strcmp(host, "0.0.0.0"))
        host = "127.0.0.1";
    snprintf(worker, sizeof worker, "%s://%.15s:%u", scheme, host, ntohs(port));
    target(url, local ? worker : url, changed);
}
static void transmit(uint32_t addr)
{
    struct sockaddr_in dst = {.sin_family = AF_INET,
                              .sin_port = htons(L.cfg.udp_port),
                              .sin_addr.s_addr = addr};
    sendto(L.fd, &L.self, sizeof L.self, 0, (struct sockaddr *)&dst,
           sizeof dst);
}
static void emit(int type, const uint8_t *target)
{
    beacon_t *b = &L.self;
    b->type = type;
    uint64_t seq = ++L.seq;
    for (int i = 7; i >= 0; --i, seq >>= 8)
        b->seq[i] = (uint8_t)seq;
    if (target) {
        memcpy(b->reserved, transfer.round, 8);
        memcpy(b->nonce, target, 16);
    } else {
        memset(b->reserved, 0, 8);
        if (RAND_bytes(b->nonce, 16) != 1)
            return;
    }
    if (!L.cfg.hub.no_auth)
        fleet_sign_envelope(L.cfg.hub.keys.beacon, b, 64, b->mac);
    transmit(INADDR_BROADCAST);
    /* getifaddrs supplies the directed broadcast for each IPv4 address,
       including aliases; refresh on every round to follow DHCP changes. */
    struct ifaddrs *list;
    if (getifaddrs(&list))
        return;
    bool first = true;
    for (struct ifaddrs *i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET ||
            !(i->ifa_flags & IFF_UP) || !(i->ifa_flags & IFF_BROADCAST) ||
            !i->ifa_broadaddr)
            continue;
        if (first) {
            inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_addr)->sin_addr,
                      L.local, sizeof L.local);
            first = false;
        }
        transmit(((struct sockaddr_in *)i->ifa_broadaddr)->sin_addr.s_addr);
    }
    freeifaddrs(list);
}
static bool valid(const fleet_hub_cfg_t *h, fleet_replay_t *replay,
                  const beacon_t *packet, struct sockaddr_in src)
{
    const beacon_t b = *packet;
    uint32_t ip = ntohl(src.sin_addr.s_addr);
    if (h->no_auth) {
        if (!fleet_peer_allowed_ipv4(ip) &&
            !fleet_ip_allowlist_contains(h->allow_ips, h->allow_ip_count, ip))
            return false;
    } else if (!fleet_verify_envelope(h->keys.beacon, &b, 64, b.mac))
        return false;
    uint64_t seq = 0;
    for (int i = 0; i < 8; ++i)
        seq = (seq << 8) | b.seq[i];
    if (memcmp(b.magic, "HXFL", 4) || b.version != 1 || b.type < SLAVE ||
        b.type > COMMIT || b.flags[0] || b.flags[1] > 3 ||
        !(b.port[0] | b.port[1]) || !seq ||
        (b.type <= CLAIM && memcmp(b.reserved, (uint8_t[8]){0}, 8)) ||
        !fleet_replay_check(replay, b.id, seq))
        return false;
    return true;
}

static int discovery_socket(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(port)};
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one) ||
        bind(fd, (struct sockaddr *)&sa, sizeof sa)) {
        close(fd);
        return -1;
    }
    return fd;
}

int fleet_lan_find(const fleet_hub_cfg_t *hub, uint16_t port)
{
    struct pollfd p = {.fd = discovery_socket(port), .events = POLLIN};
    if (p.fd < 0) {
        perror("[FLEET] discovery bind");
        return 1;
    }
    static struct {
        beacon_t b;
        char ip[INET_ADDRSTRLEN];
    } nodes[FLEET_REPLAY_MAX_NODES];
    fleet_replay_t replay = {0};
    int count = 0, best = -1;
    uint64_t end = now_ms() + 3100, now;
    while ((now = now_ms()) < end) {
        if (poll(&p, 1, (int)(end - now)) <= 0)
            continue;
        struct sockaddr_in src;
        socklen_t len = sizeof src;
        beacon_t b;
        if (recvfrom(p.fd, &b, sizeof b, MSG_TRUNC, (struct sockaddr *)&src,
                     &len) != sizeof b ||
            !valid(hub, &replay, &b, src))
            continue;
        if (b.type > CLAIM)
            continue;
        int i = 0;
        while (i < count && memcmp(nodes[i].b.id, b.id, 16))
            ++i;
        if (i == FLEET_REPLAY_MAX_NODES)
            continue;
        if (i == count)
            ++count;
        nodes[i].b = b;
        inet_ntop(AF_INET, &src.sin_addr, nodes[i].ip, sizeof nodes[i].ip);
    }
    close(p.fd);
    puts("NODE_ID                           IPv4             ROLE       GPUs");
    for (int i = 0; i < count; i++) {
        beacon_t *b = &nodes[i].b;
        if (b->type == MASTER && (best < 0 || better(b, &nodes[best].b)))
            best = i;
        for (int j = 0; j < 16; j++)
            printf("%02x", b->id[j]);
        printf("  %-15s  %-9s  %u\n", nodes[i].ip,
               b->type == MASTER  ? "master"
               : b->type == CLAIM ? "candidate"
                                  : "worker",
               b->gpus[0] * 256u + b->gpus[1]);
    }
    if (best < 0) {
        fprintf(stderr,
                "[FLEET] No valid master heard on UDP %u (check secret and "
                "broadcast network)\n",
                port);
        return 1;
    }
    beacon_t *b = &nodes[best].b;
    printf("[FLEET] Dashboard active -> %s://%s:%u/\n",
           (b->flags[1] & TLS_FLAG) ? "https" : "http", nodes[best].ip,
           b->port[0] * 256u + b->port[1]);
    return 0;
}

static int mdns = -1;
static void stop_mdns(void)
{
    fleet_mdns_close(mdns);
    mdns = -1;
}
int fleet_lan_prepare_flight(bool (*probe)(const char *, const uint8_t *))
{
    int expected = IDLE;
    if (!started ||
        !atomic_compare_exchange_strong(&flight, &expected, REQUEST))
        return -1;
    while (!atomic_load(&stopping)) {
        int phase = atomic_load(&flight);
        if (phase == VERIFY) {
            bool ok = probe(transfer.url, transfer.winner.id);
            expected = VERIFY;
            atomic_compare_exchange_strong(&flight, &expected,
                                           ok ? VERIFIED : DENIED);
        } else if (phase == REFUSED) {
            atomic_store(&flight, IDLE);
            return -1;
        } else if (phase == SAFE_HANDOFF)
            return 1;
        else if (phase == SAFE_SOLO || phase == SAFE_WORKER)
            return 0;
        struct timespec delay = {0, 20000000L};
        nanosleep(&delay, NULL);
    }
    return -1;
}

void fleet_lan_cancel_flight(void) { atomic_store(&flight, IDLE); }

/* Control frames retain the v1 size and HMAC. Only types 4..8 use the
 * reserved bytes as an election round and nonce as a target node ID. */
static void control(int type, const uint8_t *target) { emit(type, target); }

static void unstage(void)
{
    if (transfer.staging) {
        L.cfg.demote();
        transfer.staging = false;
    }
}

static void handover_packet(const beacon_t *b, struct sockaddr_in src,
                            uint64_t now)
{
    if (L.cfg.hub.no_auth || !L.cfg.promote)
        return;
    if (b->type == COMMIT && L.role == SLAVE &&
        !memcmp(b->id, L.leader.id, 16)) {
        memcpy(successor, b->nonce, 16);
        accept_until = now + 5000;
    }
    int phase = atomic_load(&flight);
    bool mine = !memcmp(b->nonce, L.self.id, 16);
    bool round = !memcmp(transfer.round, b->reserved, 8);
    if (L.role == MASTER && phase == ELECT && mine && round &&
        now < transfer.until) {
        if (b->type == BID && !transfer.nominated &&
            (!transfer.have_bid || better(b, &transfer.winner))) {
            transfer.winner = *b;
            transfer.have_bid = true;
        } else if (b->type == READY && transfer.nominated &&
                   !memcmp(b->id, transfer.winner.id, 16)) {
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &src.sin_addr, ip, sizeof ip);
            snprintf(transfer.url, sizeof transfer.url, "%s://%s:%u",
                     (b->flags[1] & TLS_FLAG) ? "https" : "http", ip,
                     b->port[0] * 256u + b->port[1]);
            atomic_store(&flight, VERIFY);
        }
        return;
    }
    /* Only the authenticated current leader may nominate its own follower.
     * Explicit-join clients cannot host a replacement for the LAN. */
    if (L.role != SLAVE || phase != IDLE || L.cfg.fallback ||
        now >= L.deadline || memcmp(b->id, L.leader.id, 16))
        return;
    if (b->type == OFFER && !transfer.staging) {
        memcpy(transfer.round, b->reserved, 8);
        transfer.staging_until = now + 9000;
        control(BID, b->id);
    } else if (mine && round && now < transfer.staging_until) {
        if (b->type == PREPARE) {
            if (!transfer.staging) {
                if (L.cfg.promote(&L.cfg.hub)) {
                    transfer.staging_until = 0;
                    return;
                }
                transfer.staging = true;
            }
            control(READY, b->id);
        } else if (b->type == COMMIT && transfer.staging) {
            transfer.staging = false;
            rapid_until = now + 2500;
            L.role = MASTER;
            L.next_send = 0;
        }
    }
}

static void handover_tick(uint64_t now)
{
    if (transfer.staging && now >= transfer.staging_until)
        unstage();
    int phase = atomic_load(&flight);
    if (phase == REQUEST) {
        if (transfer.staging) {
            atomic_store(&flight, REFUSED);
            return;
        }
        if (L.role != MASTER) {
            atomic_store(&flight, SAFE_WORKER);
            return;
        }
        if (fleet_hub_singleton() && now >= transfer.peer_until) {
            atomic_store(&flight, SAFE_SOLO);
            return;
        }
        if (L.cfg.hub.no_auth || RAND_bytes(transfer.round, 8) != 1) {
            atomic_store(&flight, REFUSED);
            return;
        }
        transfer.nominated = transfer.have_bid = false;
        transfer.until = now + 1500;
        transfer.next = now;
        atomic_store(&flight, ELECT);
        phase = ELECT;
    }
    if (phase == ELECT && now >= transfer.until) {
        if (!transfer.have_bid || transfer.nominated) {
            atomic_store(&flight, REFUSED);
            return;
        }
        transfer.nominated = true;
        transfer.until = now + 2500;
        transfer.next = now;
    }
    if (phase == DENIED) {
        atomic_store(&flight, REFUSED);
        return;
    }
    if (phase == VERIFIED) {
        transfer.until = now + 2000;
        transfer.next = now;
        atomic_store(&flight, COMMITTING);
        phase = COMMITTING;
    }
    if (phase == COMMITTING && now >= transfer.until) {
        atomic_store(&flight, REFUSED);
        return;
    }
    if ((phase == ELECT || phase == COMMITTING) && now >= transfer.next) {
        if (phase == COMMITTING)
            control(COMMIT, transfer.winner.id);
        else if (transfer.nominated)
            control(PREPARE, transfer.winner.id);
        else
            control(OFFER, L.self.id);
        transfer.next = now + 250;
    }
}

static void receive_one(uint64_t now)
{
    beacon_t b;
    struct sockaddr_in src;
    socklen_t len = sizeof src;
    if (recvfrom(L.fd, &b, sizeof b, MSG_TRUNC, (struct sockaddr *)&src,
                 &len) != sizeof b)
        return;
    if (!valid(&L.cfg.hub, &L.replay, &b, src) || !memcmp(b.id, L.self.id, 16))
        return;
    if (b.type > CLAIM) {
        handover_packet(&b, src, now);
        return;
    }
    transfer.peer_until = now + 60000;
    if (b.type == CLAIM && better(&b, &L.self))
        L.yield_until = now + 1800;
    if (b.type != MASTER)
        return;
    bool same = L.role == SLAVE && !memcmp(b.id, L.leader.id, 16);
    int phase = atomic_load(&flight);
    bool planned = phase == COMMITTING && !memcmp(b.id, transfer.winner.id, 16);
    if (L.role == MASTER) {
        if (!planned && !better(&b, &L.self))
            return;
        if (!planned && phase >= ELECT && phase <= COMMITTING)
            atomic_store(&flight, REFUSED);
        stop_mdns();
        L.cfg.demote();
    } else if (L.role == SLAVE && !same && now < L.deadline &&
               !(now < accept_until && !memcmp(successor, b.id, 16)) &&
               !better(&b, &L.leader))
        return;
    if (!same) {
        unstage();
        accept_until = 0;
    }
    L.role = SLAVE;
    L.leader = b;
    L.deadline = now + 15000;
    char addr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &src.sin_addr, addr, sizeof addr);
    select_hub(&b, addr, false, !same);
    if (planned)
        atomic_store(&flight, SAFE_HANDOFF);
}
static void *run(void *unused)
{
    (void)unused;
    struct pollfd p[2] = {{.fd = L.fd, .events = POLLIN},
                          {.fd = -1, .events = POLLIN}};
    bool warned = false;
    L.boot = now_ms();
    L.role = L.cfg.forced ? MASTER : LISTENING;
    L.deadline = L.boot + 6000;
    if (L.cfg.fallback && !L.cfg.forced)
        target(L.cfg.fallback, L.cfg.fallback, true);
    while (!atomic_load(&stopping)) {
        uint64_t now = now_ms();
        uint32_t up = htonl((now - L.boot) / 1000);
        memcpy(L.self.uptime, &up, 4);
        if (p[0].revents & POLLIN)
            receive_one(now);
        if (mdns >= 0 && (p[1].revents & POLLIN))
            fleet_mdns_answer(mdns);
        handover_tick(now);
        if (L.role != MASTER && now >= L.deadline &&
            atomic_load(&flight) == IDLE && !transfer.staging) {
            if (L.cfg.fallback && !L.cfg.forced) {
                L.role = LISTENING;
                L.deadline = UINT64_MAX;
                target(L.cfg.fallback, L.cfg.fallback, false);
            } else if (L.role != CLAIM && !L.cfg.forced) {
                L.role = CLAIM;
                L.deadline = now + 1500;
                L.next_send = 0;
            } else if (now < L.yield_until && !L.cfg.forced) {
                L.role = LISTENING;
                L.deadline = L.yield_until;
            } else if (L.cfg.promote && !L.cfg.promote(&L.cfg.hub)) {
                L.role = MASTER;
                L.next_send = 0;
            } else {
                /* Don't keep winning claims when our listener cannot bind. */
                L.role = LISTENING;
                L.deadline = now + 30000;
            }
        }
        if (now >= L.next_send && atomic_load(&flight) != COMMITTING) {
            char prev[INET_ADDRSTRLEN];
            strcpy(prev, L.local);
            emit(L.role == LISTENING ? SLAVE : L.role, NULL);
            if (L.role == MASTER) {
                if (strcmp(prev, L.local))
                    stop_mdns();
                if (mdns < 0)
                    mdns = fleet_mdns_open(L.cfg.mdns_name, L.local);
                if (mdns < 0 && !warned) {
                    perror("[FLEET] mDNS unavailable");
                    warned = true;
                }
                select_hub(&L.self, L.local, true, !L.next_send);
            }
            L.next_send = now + (now < rapid_until ? 250
                                 : L.role == CLAIM ? 450
                                                   : 3000);
        }
        p[1].fd = mdns;
        poll(p, 2, 25);
    }
    stop_mdns();
    return NULL;
}
int fleet_lan_start(const fleet_lan_cfg_t *cfg)
{
    if (started)
        return -1;
    memset(&L, 0, sizeof L);
    memset(&transfer, 0, sizeof transfer);
    atomic_store(&flight, IDLE);
    accept_until = rapid_until = 0;
    L.cfg = *cfg;
    strcpy(L.local, "127.0.0.1");
    memcpy(L.self.id, cfg->id, 16);
    L.seq = cfg->seed;
    memcpy(L.self.magic, "HXFL", 4);
    L.self.version = 1;
    L.self.flags[1] =
        (cfg->forced ? DEDICATED : 0) | (cfg->hub.tls ? TLS_FLAG : 0);
    uint16_t port = htons(cfg->hub.port), gpus = htons(cfg->gpu_count);
    memcpy(L.self.port, &port, 2);
    memcpy(L.self.gpus, &gpus, 2);
    L.fd = discovery_socket(cfg->udp_port);
    if (L.fd < 0)
        return -1;
    atomic_store(&stopping, false);
    if (pthread_create(&thread, NULL, run, NULL)) {
        close(L.fd);
        return -1;
    }
    started = true;
    return 0;
}
void fleet_lan_stop(void)
{
    if (!started)
        return;
    atomic_store(&stopping, true);
    pthread_join(thread, NULL);
    close(L.fd);
    started = false;
}
