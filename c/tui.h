#ifndef TC_TUI_H
#define TC_TUI_H

#include "e2ee.h"
#include "relay_invite.h"
#include "secret.h"
#include <stddef.h>
#include <stdint.h>
#include <termios.h>

#define TC_MAX_PEERS     32u
#define TC_MAX_TABS      16u
#define TC_TAB_LINES     128u
#define TC_MAX_SEEN_NICK 128u
#define TC_HIST_MAX      32u

enum {
    TC_DM_NONE     = 0,
    TC_DM_OUTGOING = 1,
    TC_DM_INCOMING = 2,
    TC_DM_ACTIVE   = 3
};

enum {
    TC_NOTIFY_AUTO   = 0,
    TC_NOTIFY_ALWAYS = 1,
    TC_NOTIFY_OFF    = 2
};

typedef int (*tc_send_frame_fn)(void *ctx, uint8_t frame_type, const uint8_t *payload, size_t len);

typedef struct {
    int64_t stamp;
    char nick[TC_NICK_MAX + 8u];
    char text[TC_MSG_MAX + 1u];
} tc_tui_line;

typedef struct {
    int used;
    int is_dm;
    int unread;
    int need_rotate;
    char name[TC_CHAN_NAME_MAX + 8u];
    uint8_t chan_id[TC_CHAN_ID_LEN];
    int has_pw;
    uint8_t pw_key[32];
    uint8_t peer_id[TC_PEER_ID_LEN];
    tc_sender_chain my_chain;
    tc_tui_line lines[TC_TAB_LINES];
    size_t head;
    size_t count;
} tc_tui_tab;

typedef struct {
    int used;
    uint8_t chan_id[TC_CHAN_ID_LEN];
    tc_sender_chain sc;
} tc_peer_chan_key;

typedef struct {
    int used;
    uint8_t id[TC_PEER_ID_LEN];
    char short_id[8];
    tc_pair_session pair;
    char nick[TC_NICK_MAX + 1u];
    char display_nick[TC_NICK_MAX + 8u];
    int dm_state;
    int pending_dm_offer;
    int got_hello;
    int64_t last_sync_resp_ms;
    uint8_t channels[TC_MAX_TABS][TC_CHAN_ID_LEN];
    uint32_t sent_key_id[TC_MAX_TABS];
    size_t chan_count;
    tc_peer_chan_key chan_keys[TC_MAX_TABS];
} tc_room_peer;

typedef struct {
    int used;
    char nick_low[TC_NICK_MAX + 1u];
    uint8_t id_pub[32];
} tc_seen_nick;

typedef struct {
    int active;
    int use_color;
    int is_p2p;
    int disconnected;
    int rows;
    int cols;
    int esc_state;
    char esc_buf[32];
    size_t esc_len;
    int focused;
    int focus_seen;
    int notify_mode;
    unsigned int unfocused_unread;
    int64_t last_notify_ms;
    int is_apple_terminal;
    int is_kitty;
    int in_mux;
    struct termios orig_term;

    char nick[TC_NICK_MAX + 1u];
    uint8_t my_peer_id[TC_PEER_ID_LEN];
    tc_local_identity *local_id;
    const tc_trusted_peers *trusted;
    int has_room_key;
    uint8_t room_key[TC_ROOM_KEY_BYTES];
    char bare_invite[TC_RELAY_INVITE_CHARS + 1u];
    char share_invite[TC_RELAY_INVITE_WITH_KEY_CHARS + 1u];
    tc_send_frame_fn send_fn;
    void *send_ctx;

    tc_room_peer peers[TC_MAX_PEERS];
    tc_seen_nick seen_nicks[TC_MAX_SEEN_NICK];

    char input[TC_MSG_MAX + 1u];
    size_t inlen;
    size_t cursor;
    size_t view_start;
    char hist[TC_HIST_MAX][TC_MSG_MAX + 1u];
    int hist_is_dm[TC_HIST_MAX];
    uint8_t hist_peer_id[TC_HIST_MAX][TC_PEER_ID_LEN];
    size_t hist_head;
    size_t hist_count;
    int hist_pos;
    char hist_draft[TC_MSG_MAX + 1u];
    size_t hist_draft_len;
    tc_tui_tab tabs[TC_MAX_TABS];
    size_t cur_tab;
} tc_client_ui;

int tc_valid_nick(const char *s, size_t n);
int tc_valid_channel_name(const char *s, size_t n);
void tc_sanitize_text(const uint8_t *in, size_t n, char *out, size_t cap);
void tc_format_peer_short(const uint8_t id[TC_PEER_ID_LEN], char out[8]);

void tc_ui_init(tc_client_ui *ui,
                const char *nick,
                const uint8_t my_peer_id[TC_PEER_ID_LEN],
                tc_local_identity *local_id,
                const tc_trusted_peers *trusted,
                const uint8_t *room_key,
                const char *bare_invite,
                tc_send_frame_fn send_fn,
                void *send_ctx);
void tc_ui_cleanup(tc_client_ui *ui);
void tc_ui_on_disconnect(tc_client_ui *ui);
void tc_ui_on_reconnect(tc_client_ui *ui, const uint8_t new_peer_id[TC_PEER_ID_LEN],
                        tc_send_frame_fn send_fn, void *send_ctx);
void tc_ui_resize(tc_client_ui *ui);
void tc_ui_set_transport(tc_client_ui *ui, int is_p2p);
void tc_ui_print_sys_tab(tc_client_ui *ui, size_t tab_idx, const char *msg);
void tc_ui_print_sys(tc_client_ui *ui, const char *msg);

#define TC_CHAN_PW_ERROR "channel password must be 16-256 bytes, and #general cannot have one"
int tc_valid_channel_password(const char *channel, const uint8_t *pw, size_t pw_len);
/* Opens (or switches to) a channel. pw_len > 0 selects the separate password-protected channel
 * of that name. Returns -1 for an invalid name and -2 for an unusable password. */
int tc_ui_join_channel(tc_client_ui *ui, const char *name, const uint8_t *pw, size_t pw_len);
void tc_ui_on_peer_join(tc_client_ui *ui, const uint8_t *body, size_t len);
void tc_ui_on_peer_leave(tc_client_ui *ui, const uint8_t *body, size_t len);
void tc_ui_on_pair_hs(tc_client_ui *ui, const uint8_t *body, size_t len);
void tc_ui_on_pair_msg(tc_client_ui *ui, const uint8_t *body, size_t len);
void tc_ui_on_chan_join(tc_client_ui *ui, const uint8_t *body, size_t len);
void tc_ui_on_chan_part(tc_client_ui *ui, const uint8_t *body, size_t len);
void tc_ui_on_chan_msg(tc_client_ui *ui, const uint8_t *body, size_t len);

void tc_ui_submit_line(tc_client_ui *ui, const char *line, size_t len);
/* Processes raw TTY bytes. Sets *stop_out=1 on Ctrl-C, *eof_out=1 on Ctrl-D. */
void tc_ui_feed_tty(tc_client_ui *ui, const uint8_t *buf, size_t len, int *stop_out, int *eof_out);

#endif /* TC_TUI_H */
