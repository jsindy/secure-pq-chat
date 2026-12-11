#ifndef TC_RELAY_MUX_H
#define TC_RELAY_MUX_H
#include <stddef.h>
#include <stdint.h>
#include "relay_derp.h"
#include "relay_invite.h"
#include "relay_map.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct tc_relay_mux tc_relay_mux;
int tc_relay_mux_start(tc_relay_mux **out, tc_derp *connected,
                       const tc_relay_invite *invite,
                       const tc_relay_endpoint *ep, int host);
int tc_relay_mux_accept(tc_relay_mux *mux, int *fd,
                        uint8_t peer[32], int timeout_ms);
void tc_relay_mux_enable_p2p(tc_relay_mux *mux, const uint8_t peer[32]);
int tc_relay_mux_peer_status(tc_relay_mux *mux, const uint8_t peer[32],
                             char *addr_out, size_t cap);
void tc_relay_mux_stop(tc_relay_mux *mux);
#ifdef __cplusplus
}
#endif
#endif
