#ifndef TC_RELAY_DERP_H
#define TC_RELAY_DERP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tc_derp tc_derp;

int tc_derp_open(tc_derp **out, const char *host, const char *port, const char *ca_file);
int tc_derp_open_with_key(tc_derp **out, const char *host, const char *port, const char *ca_file, const uint8_t *priv_key);
int tc_derp_key(tc_derp *c, uint8_t out[32]);
int tc_derp_send(tc_derp *c, const uint8_t peer[32], const uint8_t *packet, size_t len);
/* Borrow for polling only.  The relay object retains ownership. */
int tc_derp_pollfd(const tc_derp *c);
int tc_derp_buffered(const tc_derp *c);
/* Receive one frame after readiness: 0 packet, 1 control/discard, -1 failure. */
int tc_derp_next(tc_derp *c, uint8_t peer[32], uint8_t *packet, size_t cap, size_t *len);
int tc_derp_receive(tc_derp *c, uint8_t peer[32], uint8_t *packet, size_t cap, size_t *len);
void tc_derp_close(tc_derp *c);

#ifdef __cplusplus
}
#endif

#endif /* TC_RELAY_DERP_H */
