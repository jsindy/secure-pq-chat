#ifndef TC_RELAY_MAP_H
#define TC_RELAY_MAP_H
#include <stddef.h>
#include <stdint.h>
#define TC_RELAY_MAP_URL "https://tailcat.dev/derpmap.json"
#define TC_RELAY_HOST_CHARS 254
typedef struct {
    char host[TC_RELAY_HOST_CHARS];
    uint16_t port;
    uint16_t stun_port;
    char ipv4[48];
    char ipv6[64];
} tc_relay_endpoint;
/* Caller initializes libcurl once before calling. The URL is trusted local configuration, never invite content. */
int tc_relay_map_https(const char *url, const char *ca_file, uint16_t region, tc_relay_endpoint *out);
int tc_relay_map_parse(const char *json, size_t len, uint16_t region, tc_relay_endpoint *out);
#endif

