#ifndef TC_SESSION_H
#define TC_SESSION_H

#include "relay_invite.h"
#include "secret.h"
#include <stddef.h>
#include <stdint.h>

#define TC_SESSION_PATH_MAX 512u
#define TC_HOST_CERT_DER_MAX 4096u
#define TC_MAX_SAVED_SESSIONS 32u

typedef struct {
    char nick[TC_NICK_MAX + 1u];
    char invite[TC_RELAY_INVITE_WITH_KEY_CHARS + 1u];
    char relay_map[TC_SESSION_PATH_MAX];
    char relay_ca[TC_SESSION_PATH_MAX];
    char identity_file[TC_SESSION_PATH_MAX];
    char trusted_peers[TC_SESSION_PATH_MAX];
    int relay_only;
    int p2p_lan;
    uint64_t saved_at;
} tc_saved_client_session;

typedef struct {
    uint16_t region;
    uint64_t expires; /* 0 when persistent */
    int persistent;
    uint8_t admission_secret[32];
    uint8_t derp_priv[32];
    uint8_t tls_ed25519_seed[32];
    uint8_t tls_cert_der[TC_HOST_CERT_DER_MAX];
    size_t tls_cert_der_len;
    char relay_map[TC_SESSION_PATH_MAX];
    char relay_ca[TC_SESSION_PATH_MAX];
    int relay_only;
    int p2p_lan;
    int require_password;
    uint64_t saved_at;
} tc_saved_host_state;

typedef struct {
    char path[TC_SESSION_PATH_MAX];
    tc_saved_client_session session;
    tc_relay_invite inv;
    uint8_t room_key[TC_ROOM_KEY_BYTES];
    int has_room_key;
} tc_saved_client_entry;

typedef struct {
    char path[TC_SESSION_PATH_MAX];
    tc_saved_host_state state;
    uint8_t pin[32];
} tc_saved_host_entry;

int tc_default_session_path(const char *filename, char *out, size_t out_cap);
void tc_room_tag_from_pin(const uint8_t pin[32], char out[9]);
int tc_session_file_path_in_dir(const char *dir, const uint8_t pin[32], char *out, size_t out_cap);
void tc_delete_private_file(const char *path);
void tc_format_expiry(uint64_t expires, uint64_t now, char *out, size_t out_cap);

int tc_save_client_session(const char *path, const tc_saved_client_session *s);
int tc_load_client_session(const char *path, uint64_t now,
                           tc_saved_client_session *out,
                           tc_relay_invite *inv_out,
                           uint8_t room_key_out[TC_ROOM_KEY_BYTES],
                           int *has_room_key_out);

int tc_save_host_state(const char *path, const tc_saved_host_state *h);
int tc_load_host_state(const char *path, uint64_t now, tc_saved_host_state *out);

size_t tc_list_client_sessions(const char *dir, const char *legacy_file, uint64_t now,
                               tc_saved_client_entry *out, size_t max_out);
size_t tc_list_host_states(const char *dir, const char *legacy_file, uint64_t now,
                           tc_saved_host_entry *out, size_t max_out);
void tc_format_client_session_line(const tc_saved_client_entry *e, uint64_t now, char *out, size_t out_cap);
void tc_format_host_session_line(const tc_saved_host_entry *e, uint64_t now, char *out, size_t out_cap);

void tc_saved_client_session_clear(tc_saved_client_session *s);
void tc_saved_host_state_clear(tc_saved_host_state *h);
void tc_saved_client_entry_clear(tc_saved_client_entry *e);
void tc_saved_host_entry_clear(tc_saved_host_entry *e);

#endif /* TC_SESSION_H */
