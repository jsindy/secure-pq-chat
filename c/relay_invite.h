#ifndef TC_RELAY_INVITE_H
#define TC_RELAY_INVITE_H
#include <stdint.h>
#define TC_RELAY_INVITE_CHARS 148
typedef struct {
    uint16_t region;
    uint64_t expires;
    uint8_t host_key[32], host_cert_pin[32], admission_secret[32];
} tc_relay_invite;
int tc_invite_encode(const tc_relay_invite *, uint64_t now, char out[TC_RELAY_INVITE_CHARS + 1]);
int tc_invite_parse(const char *, uint64_t now, tc_relay_invite *);
#endif

