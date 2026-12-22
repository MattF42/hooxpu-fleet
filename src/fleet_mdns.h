#pragma once
#include <stdbool.h>

/* Owned by the LAN event loop. One single-label .local A record. */
bool fleet_mdns_valid(const char *name);
int fleet_mdns_open(const char *name, const char *ip);
void fleet_mdns_answer(int fd);
void fleet_mdns_close(int fd);
