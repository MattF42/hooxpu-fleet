#pragma once
#include "fleet_hub.h"
#include "fleet_mdns.h"

typedef struct {
    fleet_hub_cfg_t hub;
    uint16_t udp_port, gpu_count;
    bool forced;
    const char *fallback, *mdns_name;
    uint8_t id[16];
    uint64_t seed;
    void (*retarget)(const char *);
    int (*promote)(const fleet_hub_cfg_t *);
    void (*demote)(void);
    void (*dashboard)(const char *);
} fleet_lan_cfg_t;

/* Start after worker initialization (shares the reserved node sequence seed).
 */
int fleet_lan_find(const fleet_hub_cfg_t *hub, uint16_t port);
int fleet_lan_start(const fleet_lan_cfg_t *cfg);
void fleet_lan_stop(void);
void fleet_lan_status(char *out, size_t cap);

/* Worker thread: -1 refuse, 0 direct, 1 confirmed handover. A successful
 * reservation prevents promotion until exec or cancellation. */
int fleet_lan_prepare_flight(bool (*probe)(const char *, const uint8_t *));
void fleet_lan_cancel_flight(void);
