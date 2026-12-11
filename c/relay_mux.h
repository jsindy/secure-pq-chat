#ifndef TC_RELAY_MUX_H
#define TC_RELAY_MUX_H
#include <stddef.h>
#include <stdint.h>
#include "relay_derp.h"
#include "relay_invite.h"
#include "relay_map.h"
#include "relay_p2p.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct tc_relay_mux tc_relay_mux;
int tc_relay_mux_start(tc_relay_mux **out, tc_derp *connected,
                       const tc_relay_invite *invite,
                       const tc_relay_endpoint *ep, int host,
                       int disable_p2p, int allow_lan);
int tc_relay_mux_accept(tc_relay_mux *mux, int *fd,
                        uint8_t peer[32], int timeout_ms);
void tc_relay_mux_enable_p2p(tc_relay_mux *mux, const uint8_t peer[32], const uint8_t p2p_key[32]);
void tc_relay_mux_add_cands(tc_relay_mux *mux, const uint8_t peer[32], const uint8_t *payload, size_t len);
size_t tc_relay_mux_local_cands(tc_relay_mux *mux, uint8_t out[TC_P2P_MAX_CAND_PAYLOAD], uint32_t *gen_out);
int tc_relay_mux_peer_status(tc_relay_mux *mux, const uint8_t peer[32]);
void tc_relay_mux_stop(tc_relay_mux *mux);
#ifdef __cplusplus
}
#endif
#endif
