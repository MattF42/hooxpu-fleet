#define _GNU_SOURCE
#include "fleet_mdns.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

/* Fixed wire name and record, no resolver or heap on the receive path. */
static struct sockaddr_in group;
static struct in_addr address;
static unsigned char host[72];
static size_t host_len;

bool fleet_mdns_valid(const char *name)
{
    if (!name)
        return true;
    size_t n = strcspn(name, ".");
    if (!n || n > 63 || name[0] == '-' || name[n - 1] == '-')
        return false;
    if (name[n] && strcasecmp(name + n, ".local") &&
        strcasecmp(name + n, ".local."))
        return false;
    return strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01"
                        "23456789-") == n;
}

static void reply(int fd, const struct sockaddr_in *dst,
                  const unsigned char *query, unsigned ttl)
{
    unsigned char out[192] = {0};
    size_t n = 12;
    out[2] = 0x84; /* response, authoritative */
    out[7] = 1;
    if (query) { /* legacy DNS client: echo transaction ID and question */
        memcpy(out, query, 2);
        out[5] = 1;
        memcpy(out + n, query + 12, host_len + 4);
        n += host_len + 4;
    }
    memcpy(out + n, host, host_len);
    n += host_len;
    out[n + 1] = 1; /* A */
    out[n + 2] =
        query ? 0 : 0x80; /* cache flush for unique multicast records */
    out[n + 3] = 1;       /* IN */
    out[n + 7] = ttl;
    out[n + 9] = 4;
    memcpy(out + n + 10, &address, 4);
    sendto(fd, out, n + 14, 0, (const struct sockaddr *)dst, sizeof *dst);
}

int fleet_mdns_open(const char *name, const char *ip)
{
    if (!name)
        name = "hooxpu.local";
    if (!fleet_mdns_valid(name) || inet_pton(AF_INET, ip, &address) != 1)
        return -1;
    size_t n = strcspn(name, ".");
    host[0] = n;
    memcpy(host + 1, name, n);
    memcpy(host + 1 + n, "\005local", 7);
    host_len = n + 8;
    group =
        (struct sockaddr_in){.sin_family = AF_INET, .sin_port = htons(5353)};
    inet_pton(AF_INET, "224.0.0.251", &group.sin_addr);
    struct ip_mreq membership = {.imr_multiaddr = group.sin_addr,
                                 .imr_interface = address};
    struct sockaddr_in any = {.sin_family = AF_INET,
                              .sin_port = group.sin_port};
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    int one = 1, ttl = 255;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
        bind(fd, (struct sockaddr *)&any, sizeof any) ||
        setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &membership,
                   sizeof membership) ||
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &address, sizeof address) ||
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl) ||
        setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl)) {
        int err = errno;
        close(fd);
        errno = err;
        return -1;
    }
    reply(fd, &group, NULL, 30);
    return fd;
}

void fleet_mdns_answer(int fd)
{
    unsigned char q[1500];
    struct sockaddr_in from;
    socklen_t len = sizeof from;
    ssize_t size =
        recvfrom(fd, q, sizeof q, MSG_TRUNC, (struct sockaddr *)&from, &len);
    if (size < (ssize_t)(16 + host_len) || size > (ssize_t)sizeof q ||
        (q[2] & 0xf8) || q[4] || !q[5])
        return;
    /* First question is an uncompressed label.local. Check length bytes
       and terminator separately so embedded NUL cannot shorten a match. */
    const unsigned char *p = q + 12;
    if (p[0] != host[0] || p[host_len - 1] ||
        strncasecmp((const char *)p, (const char *)host, host_len - 1))
        return;
    p += host_len;
    if (p[0] || (p[1] != 1 && p[1] != 255) || (p[2] & 127) || p[3] != 1)
        return;
    if (from.sin_port != group.sin_port) {
        if (q[5] == 1)
            reply(fd, &from, q, 30);
    } else
        reply(fd, (p[2] & 128) ? &from : &group, NULL, 30);
}

void fleet_mdns_close(int fd)
{
    if (fd < 0)
        return;
    reply(fd, &group, NULL, 0);
    close(fd);
}
