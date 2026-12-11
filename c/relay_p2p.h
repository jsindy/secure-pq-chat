#ifndef TC_RELAY_P2P_H
#define TC_RELAY_P2P_H

#include <stddef.h>
#include <stdint.h>
#include "relay_derp.h"
#include "relay_map.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TC_P2P_MAX_CAND_PAYLOAD (1u + 8u * 19u) /* 153 bytes */

typedef struct tc_p2p tc_p2p;
typedef void (*tc_p2p_status_fn)(void *ctx, const uint8_t peer[32], int is_p2p);

tc_p2p *tc_p2p_new(const uint8_t local_key[32], int host,
                   const tc_relay_endpoint *ep, int disable_p2p, int allow_lan,
                   uint64_t now_ms);
void tc_p2p_set_status_cb(tc_p2p *p, tc_p2p_status_fn cb, void *ctx);
void tc_p2p_fds(const tc_p2p *p, int *fd4, int *fd6);
void tc_p2p_enable_peer(tc_p2p *p, const uint8_t peer[32], const uint8_t auth_key[32], uint64_t now_ms);
void tc_p2p_remove_peer(tc_p2p *p, const uint8_t peer[32]);

/* Encode local P2P candidates for transmission inside inner TLS ('X' frame). Returns payload length (0 if none). */
size_t tc_p2p_build_cands(const tc_p2p *p, uint8_t out[TC_P2P_MAX_CAND_PAYLOAD]);
/* Ingest peer candidates received inside inner TLS ('X' frame) and start probing. */
void tc_p2p_add_peer_cands(tc_p2p *p, const uint8_t peer[32],
                           const uint8_t *payload, size_t len, uint64_t now_ms);
/* Returns monotonic generation counter that increments when STUN resolves new local candidates. */
uint32_t tc_p2p_cand_gen(const tc_p2p *p);

/* Sends a TCR3 packet over P2P UDP if active, else falls back to DERP. Returns 0 on success. */
int tc_p2p_send(tc_p2p *p, tc_derp *derp, const uint8_t peer[32],
                const uint8_t *tcr3, size_t len, uint64_t now_ms);
/* Reads one UDP packet. Returns 0 if a TCR3 packet is placed in out_tcr3, 1 if control/STUN consumed, -1 if no more packets. */
int tc_p2p_on_udp(tc_p2p *p, int is_v6, uint8_t out_peer[32],
                  uint8_t *out_tcr3, size_t cap, size_t *out_len, uint64_t now_ms);
void tc_p2p_tick(tc_p2p *p, uint64_t now_ms);
void tc_p2p_free(tc_p2p *p);

#ifdef __cplusplus
}
#endif

#endif /* TC_RELAY_P2P_H */
