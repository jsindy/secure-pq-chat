#ifndef TC_SESSION_H
#define TC_SESSION_H

#include "relay_invite.h"
#include "secret.h"
#include <stddef.h>
#include <stdint.h>

#define TC_SESSION_PATH_MAX 512u
#define TC_HOST_CERT_DER_MAX 4096u

enum {
    TC_SESSION_USE    = 0,
    TC_SESSION_NEW    = 1,
    TC_SESSION_DELETE = 2
};

typedef struct {
    char nick[TC_NICK_MAX + 1u];
    char invite[TC_RELAY_INVITE_WITH_KEY_CHARS + 1u];
    char relay_map[TC_SESSION_PATH_MAX];
    char relay_ca[TC_SESSION_PATH_MAX];
    char identity_file[TC_SESSION_PATH_MAX];
    char trusted_peers[TC_SESSION_PATH_MAX];
    int relay_only;
    int p2p_lan;
} tc_saved_client_session;

typedef struct {
    uint16_t region;
    uint64_t expires;
    uint8_t admission_secret[32];
    uint8_t derp_priv[32];
    uint8_t tls_ed25519_seed[32];
    uint8_t tls_cert_der[TC_HOST_CERT_DER_MAX];
    size_t tls_cert_der_len;
    char relay_map[TC_SESSION_PATH_MAX];
    char relay_ca[TC_SESSION_PATH_MAX];
    int relay_only;
    int p2p_lan;
} tc_saved_host_state;

int tc_default_session_path(const char *filename, char *out, size_t out_cap);
void tc_delete_private_file(const char *path);
void tc_format_expiry_remaining(uint64_t expires, uint64_t now, char *out, size_t out_cap);

int tc_save_client_session(const char *path, const tc_saved_client_session *s);
int tc_load_client_session(const char *path, uint64_t now,
                           tc_saved_client_session *out,
                           tc_relay_invite *inv_out,
                           uint8_t room_key_out[TC_ROOM_KEY_BYTES],
                           int *has_room_key_out);

int tc_save_host_state(const char *path, const tc_saved_host_state *h);
int tc_load_host_state(const char *path, uint64_t now, tc_saved_host_state *out);

void tc_saved_client_session_clear(tc_saved_client_session *s);
void tc_saved_host_state_clear(tc_saved_host_state *h);

#endif /* TC_SESSION_H */
