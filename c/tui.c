#define _POSIX_C_SOURCE 200809L
#include "tui.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

static void put_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t get_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static void put_be64(uint8_t p[8], uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xffu);
        v >>= 8;
    }
}

static uint64_t get_be64(const uint8_t p[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

int tc_valid_nick(const char *s, size_t n) {
    if (!s || n == 0 || n > TC_NICK_MAX) return 0;
    if (s[0] == '#' || s[0] == '@' || s[0] == '*') return 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c < 0x21u || c > 0x7eu) return 0;
    }
    return 1;
}

int tc_valid_channel_name(const char *s, size_t n) {
    if (!s || n < 2u || n > TC_CHAN_NAME_MAX || s[0] != '#') return 0;
    for (size_t i = 1u; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return 0;
    }
    return 1;
}

int tc_valid_channel_password(const char *channel, const uint8_t *pw, size_t pw_len) {
    if (!channel || !pw || strcasecmp(channel, "#general") == 0 || pw_len < TC_CHAN_PW_MIN || pw_len > TC_CHAN_PW_MAX) return 0;
    for (size_t i = 0; i < pw_len; i++) {
        if (pw[i] == 0 || pw[i] == '\r' || pw[i] == '\n') return 0;
    }
    return 1;
}

/* Where the password begins in "/join <#channel> <password>", or n if there is none,
 * so it can be masked and kept out of input history. */
static size_t join_password_start(const char *s, size_t n) {
    size_t i = 0;
    while (i < n && s[i] != ' ') i++;
    if (i == n || !((i == 5u && memcmp(s, "/join", 5u) == 0) || (i == 2u && memcmp(s, "/j", 2u) == 0))) return n;
    while (i < n && s[i] == ' ') i++;
    while (i < n && s[i] != ' ') i++;
    while (i < n && s[i] == ' ') i++;
    return i;
}

static int64_t ui_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void tc_sanitize_text(const uint8_t *in, size_t n, char *out, size_t cap) {
    if (!out || cap == 0) return;
    size_t pos = 0;
    for (size_t i = 0; i < n && pos + 1u < cap; i++) {
        uint8_t c = in[i];
        if (c >= 0x20u && c <= 0x7eu) {
            out[pos++] = (char)c;
        } else if (c == 0xc2u && i + 1u < n && in[i + 1u] >= 0x80u && in[i + 1u] <= 0x9fu) {
            i++; /* strip UTF-8 C1 control characters */
        } else if (c >= 0xc2u && c <= 0xf4u) {
            /* Pass RFC 3629 valid multi-byte UTF-8 sequences through intact. */
            size_t seq = (c < 0xe0u) ? 2u : (c < 0xf0u) ? 3u : 4u;
            if (i + seq <= n && pos + seq < cap) {
                uint8_t b1 = in[i + 1u];
                int ok = 1;
                if (c == 0xe0u && (b1 < 0xa0u || b1 > 0xbfu)) ok = 0;
                else if (c == 0xedu && (b1 < 0x80u || b1 > 0x9fu)) ok = 0;
                else if (c == 0xf0u && (b1 < 0x90u || b1 > 0xbfu)) ok = 0;
                else if (c == 0xf4u && (b1 < 0x80u || b1 > 0x8fu)) ok = 0;
                for (size_t j = 1u; ok && j < seq; j++) {
                    if ((in[i + j] & 0xc0u) != 0x80u) ok = 0;
                }
                if (ok) {
                    memcpy(out + pos, in + i, seq);
                    pos += seq;
                    i += seq - 1u;
                }
            }
        }
    }
    out[pos] = '\0';
}

void tc_format_peer_short(const uint8_t id[TC_PEER_ID_LEN], char out[8]) {
    (void)snprintf(out, 8u, "#%02x%02x", (unsigned)id[0], (unsigned)id[1]);
}

static void tui_write_all(const char *s, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(STDOUT_FILENO, s + off, n - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd p = { .fd = STDOUT_FILENO, .events = POLLOUT };
            if (poll(&p, 1, 50) <= 0) break;
        } else break;
    }
}

static void sb_append(char *buf, size_t cap, size_t *len, const char *s, size_t n) {
    if (*len >= cap) return;
    size_t avail = cap - *len;
    if (n > avail) n = avail;
    if (n > 0) { memcpy(buf + *len, s, n); *len += n; }
}

static void sb_str(char *buf, size_t cap, size_t *len, const char *s) {
    sb_append(buf, cap, len, s, strlen(s));
}

static void sb_printf(char *buf, size_t cap, size_t *len, const char *fmt, ...) {
    if (*len >= cap) return;
    size_t avail = cap - *len;
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf + *len, avail, fmt, ap);
    va_end(ap);
    if (r > 0) {
        size_t add = (size_t)r;
        *len += (add < avail) ? add : (avail - 1u);
    }
}

static int nick_color_code(const char *nick) {
    static const int palette[7] = { 36, 32, 35, 94, 91, 96, 95 };
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)nick; *p; p++) {
        unsigned char c = *p;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        h ^= (uint32_t)c;
        h *= 16777619u;
    }
    return palette[h % 7u];
}

static tc_room_peer *find_peer_by_id(tc_client_ui *ui, const uint8_t id[TC_PEER_ID_LEN]) {
    for (size_t i = 0; i < TC_MAX_PEERS; i++) {
        if (ui->peers[i].used && memcmp(ui->peers[i].id, id, TC_PEER_ID_LEN) == 0)
            return &ui->peers[i];
    }
    return NULL;
}

static tc_room_peer *find_peer_by_ref(tc_client_ui *ui, const char *ref) {
    if (!ref || !*ref) return NULL;
    if (ref[0] == '#') {
        for (size_t i = 0; i < TC_MAX_PEERS; i++) {
            if (ui->peers[i].used && strcasecmp(ui->peers[i].short_id, ref) == 0)
                return &ui->peers[i];
        }
        return NULL;
    }
    for (size_t i = 0; i < TC_MAX_PEERS; i++) {
        if (ui->peers[i].used && tc_pair_can_channel(&ui->peers[i].pair) &&
            strcasecmp(ui->peers[i].display_nick, ref) == 0)
            return &ui->peers[i];
    }
    tc_room_peer *nick_match = NULL;
    for (size_t i = 0; i < TC_MAX_PEERS; i++) {
        if (ui->peers[i].used && tc_pair_can_channel(&ui->peers[i].pair) &&
            strcasecmp(ui->peers[i].nick, ref) == 0) {
            if (nick_match) return NULL;
            nick_match = &ui->peers[i];
        }
    }
    return nick_match;
}

static int peer_chan_index(const tc_room_peer *p, const uint8_t cid[TC_CHAN_ID_LEN]) {
    for (size_t i = 0; i < p->chan_count; i++) {
        if (memcmp(p->channels[i], cid, TC_CHAN_ID_LEN) == 0) return (int)i;
    }
    return -1;
}

static int peer_in_channel(const tc_room_peer *p, const uint8_t cid[TC_CHAN_ID_LEN]) {
    return peer_chan_index(p, cid) >= 0;
}

static void peer_add_channel(tc_room_peer *p, const uint8_t cid[TC_CHAN_ID_LEN]) {
    if (peer_in_channel(p, cid) || p->chan_count >= TC_MAX_TABS) return;
    memcpy(p->channels[p->chan_count], cid, TC_CHAN_ID_LEN);
    p->sent_key_id[p->chan_count] = 0u;
    p->chan_count++;
}

static void peer_remove_channel(tc_room_peer *p, const uint8_t cid[TC_CHAN_ID_LEN]) {
    for (size_t i = 0; i < p->chan_count; i++) {
        if (memcmp(p->channels[i], cid, TC_CHAN_ID_LEN) == 0) {
            if (i + 1u < p->chan_count) {
                memcpy(p->channels[i], p->channels[p->chan_count - 1u], TC_CHAN_ID_LEN);
                p->sent_key_id[i] = p->sent_key_id[p->chan_count - 1u];
            }
            p->sent_key_id[p->chan_count - 1u] = 0u;
            p->chan_count--;
            break;
        }
    }
    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        if (p->chan_keys[i].used && memcmp(p->chan_keys[i].chan_id, cid, TC_CHAN_ID_LEN) == 0) {
            tc_sender_chain_clear(&p->chan_keys[i].sc);
            memset(&p->chan_keys[i], 0, sizeof(p->chan_keys[i]));
            break;
        }
    }
}

static tc_sender_chain *peer_get_chan_key(tc_room_peer *p, const uint8_t cid[TC_CHAN_ID_LEN], int create) {
    tc_peer_chan_key *free_slot = NULL;
    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        if (p->chan_keys[i].used && memcmp(p->chan_keys[i].chan_id, cid, TC_CHAN_ID_LEN) == 0)
            return &p->chan_keys[i].sc;
        if (!p->chan_keys[i].used && !free_slot) free_slot = &p->chan_keys[i];
    }
    if (!create || !free_slot) return NULL;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    memcpy(free_slot->chan_id, cid, TC_CHAN_ID_LEN);
    return &free_slot->sc;
}

static int find_chan_tab(const tc_client_ui *ui, const uint8_t cid[TC_CHAN_ID_LEN]) {
    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        if (ui->tabs[i].used && !ui->tabs[i].is_dm && memcmp(ui->tabs[i].chan_id, cid, TC_CHAN_ID_LEN) == 0)
            return (int)i;
    }
    return -1;
}

static int find_chan_tab_by_name(const tc_client_ui *ui, const char *name) {
    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        if (ui->tabs[i].used && !ui->tabs[i].is_dm && strcasecmp(ui->tabs[i].name, name) == 0) return (int)i;
    }
    return -1;
}

static int open_chan_tab(tc_client_ui *ui, const char *name, const uint8_t cid[TC_CHAN_ID_LEN]) {
    int idx = find_chan_tab(ui, cid);
    if (idx >= 0) return idx;
    for (size_t i = 1u; i < TC_MAX_TABS; i++) {
        if (!ui->tabs[i].used) {
            memset(&ui->tabs[i], 0, sizeof(ui->tabs[i]));
            ui->tabs[i].used = 1;
            ui->tabs[i].is_dm = 0;
            (void)snprintf(ui->tabs[i].name, sizeof(ui->tabs[i].name), "%s", name);
            memcpy(ui->tabs[i].chan_id, cid, TC_CHAN_ID_LEN);
            (void)tc_sender_chain_rotate(&ui->tabs[i].my_chain);
            return (int)i;
        }
    }
    return -1;
}

static int find_dm_tab_by_peer(const tc_client_ui *ui, const uint8_t peer_id[TC_PEER_ID_LEN]) {
    for (size_t i = 1u; i < TC_MAX_TABS; i++) {
        if (ui->tabs[i].used && ui->tabs[i].is_dm &&
            memcmp(ui->tabs[i].peer_id, peer_id, TC_PEER_ID_LEN) == 0)
            return (int)i;
    }
    return -1;
}

static void wipe_tab(tc_client_ui *ui, size_t idx);
static void wipe_dm_input_history(tc_client_ui *ui, const uint8_t peer_id[TC_PEER_ID_LEN], int on_tab);

static int open_dm_tab(tc_client_ui *ui, const uint8_t peer_id[TC_PEER_ID_LEN], const char *name) {
    int idx = find_dm_tab_by_peer(ui, peer_id);
    if (idx >= 0) {
        (void)snprintf(ui->tabs[idx].name, sizeof(ui->tabs[idx].name), "%s", name);
        return idx;
    }
    /* Replace any orphaned offline DM tab with the same nick (e.g. after reconnect). */
    for (size_t i = 1u; i < TC_MAX_TABS; i++) {
        if (ui->tabs[i].used && ui->tabs[i].is_dm && strcasecmp(ui->tabs[i].name, name) == 0 &&
            find_peer_by_id(ui, ui->tabs[i].peer_id) == NULL) {
            uint8_t old_peer[TC_PEER_ID_LEN];
            memcpy(old_peer, ui->tabs[i].peer_id, TC_PEER_ID_LEN);
            wipe_tab(ui, i);
            wipe_dm_input_history(ui, old_peer, ui->cur_tab == i);
            ui->tabs[i].used = 1;
            ui->tabs[i].is_dm = 1;
            memcpy(ui->tabs[i].peer_id, peer_id, TC_PEER_ID_LEN);
            (void)snprintf(ui->tabs[i].name, sizeof(ui->tabs[i].name), "%s", name);
            return (int)i;
        }
    }
    for (size_t i = 1u; i < TC_MAX_TABS; i++) {
        if (!ui->tabs[i].used) {
            memset(&ui->tabs[i], 0, sizeof(ui->tabs[i]));
            ui->tabs[i].used = 1;
            ui->tabs[i].is_dm = 1;
            memcpy(ui->tabs[i].peer_id, peer_id, TC_PEER_ID_LEN);
            (void)snprintf(ui->tabs[i].name, sizeof(ui->tabs[i].name), "%s", name);
            return (int)i;
        }
    }
    return -1;
}

static void tui_query_size(tc_client_ui *t) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0) {
        t->rows = (int)ws.ws_row;
        t->cols = (int)ws.ws_col;
    } else {
        t->rows = 24;
        t->cols = 80;
    }
    if (t->rows < 5) t->rows = 5;
    if (t->cols < 20) t->cols = 20;
}

static void tui_append_status_bar(const tc_client_ui *t, char *buf, size_t cap, size_t *len) {
    sb_printf(buf, cap, len, "\033[%d;1H\033[2K", t->rows - 2);
    const char *dash = "\xe2\x94\x80";
    const char *sep  = "\xe2\x94\x82";
    size_t used = 0, maxc = (size_t)t->cols;

    if (t->use_color) sb_str(buf, cap, len, "\033[36m");
    for (int i = 0; i < 2 && used < maxc; i++) { sb_str(buf, cap, len, dash); used++; }

    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        const tc_tui_tab *tab = &t->tabs[i];
        if (!tab->used) continue;
        const char *tag = "";
        if (tab->is_dm) {
            for (size_t j = 0; j < TC_MAX_PEERS; j++) {
                if (t->peers[j].used && memcmp(t->peers[j].id, tab->peer_id, TC_PEER_ID_LEN) == 0) {
                    if (t->peers[j].dm_state == TC_DM_ACTIVE) tag = "[PQ]";
                    else if (t->peers[j].dm_state == TC_DM_INCOMING) tag = "?";
                    else if (t->peers[j].dm_state == TC_DM_OUTGOING) tag = "...";
                    break;
                }
            }
        }
        const char *um = tab->unread ? "*" : "";
        char label[TC_CHAN_NAME_MAX + 24u];
        int n;
        if (i == t->cur_tab) {
            n = tab->is_dm ? snprintf(label, sizeof(label), " [@%s%s] ", tab->name, tag)
                           : snprintf(label, sizeof(label), " [%s] ", tab->name);
        } else {
            n = tab->is_dm ? snprintf(label, sizeof(label), " @%s%s%s ", tab->name, tag, um)
                           : snprintf(label, sizeof(label), " %s%s ", tab->name, um);
        }
        if (n <= 0) continue;
        size_t llen = (size_t)n;
        size_t need = (i == 0 ? 0u : 1u) + llen;
        if (used + need > maxc) break;
        if (i > 0) {
            if (t->use_color) sb_str(buf, cap, len, "\033[0;36m");
            sb_str(buf, cap, len, sep);
            used++;
        }
        if (t->use_color) {
            if (i == t->cur_tab) sb_str(buf, cap, len, tab->is_dm ? "\033[1;32m" : "\033[1;37m");
            else if (tab->unread) sb_str(buf, cap, len, "\033[1;33m");
            else sb_str(buf, cap, len, "\033[0;90m");
        }
        sb_append(buf, cap, len, label, llen);
        used += llen;
    }

    const char *mode = t->disconnected ? " OFFLINE " : (t->is_p2p ? " P2P " : " DERP ");
    size_t mlen = strlen(mode);
    if (used + 1u + mlen <= maxc) {
        if (t->use_color) sb_str(buf, cap, len, "\033[0;36m");
        sb_str(buf, cap, len, sep);
        if (t->use_color) sb_str(buf, cap, len, t->disconnected ? "\033[1;31m" : (t->is_p2p ? "\033[1;32m" : "\033[33m"));
        sb_append(buf, cap, len, mode, mlen);
        used += 1u + mlen;
    }

    const char *pq = " E2EE-PQ ";
    size_t pqlen = strlen(pq);
    if (used + 1u + pqlen <= maxc) {
        if (t->use_color) sb_str(buf, cap, len, "\033[0;36m");
        sb_str(buf, cap, len, sep);
        if (t->use_color) sb_str(buf, cap, len, "\033[90m");
        sb_append(buf, cap, len, pq, pqlen);
        used += 1u + pqlen;
    }

    if (t->use_color) sb_str(buf, cap, len, "\033[0;36m");
    while (used < maxc) { sb_str(buf, cap, len, dash); used++; }
    if (t->use_color) sb_str(buf, cap, len, "\033[0m");
}

static void tui_append_hint_bar(const tc_client_ui *t, char *buf, size_t cap, size_t *len) {
    static const struct { const char *key; const char *desc; } hints[] = {
        { "Tab/^N/^P", " tabs" },
        { "/join #ch", "" },
        { "/users", "" },
        { "/verify", "" },
        { "/dm", "" },
        { "/accept", "" },
        { "/notify", "" },
        { "^C", " quit" }
    };
    sb_printf(buf, cap, len, "\033[%d;1H\033[2K", t->rows);
    size_t used = 0, maxc = (size_t)t->cols;
    for (size_t i = 0; i < sizeof(hints) / sizeof(hints[0]); i++) {
        size_t klen = strlen(hints[i].key), dlen = strlen(hints[i].desc);
        size_t need = (i > 0 ? 2u : 0u) + klen + dlen;
        if (used + need > maxc) break;
        if (i > 0) { sb_append(buf, cap, len, "  ", 2); used += 2u; }
        if (t->use_color) sb_str(buf, cap, len, "\033[36m");
        sb_append(buf, cap, len, hints[i].key, klen);
        if (dlen > 0) {
            if (t->use_color) sb_str(buf, cap, len, "\033[90m");
            sb_append(buf, cap, len, hints[i].desc, dlen);
        }
        used += klen + dlen;
    }
    if (t->use_color) sb_str(buf, cap, len, "\033[0m");
}

static size_t utf8_rune_count(const char *s, size_t n) {
    size_t cnt = 0;
    for (size_t i = 0; i < n; i++) {
        if (((uint8_t)s[i] & 0xc0u) != 0x80u) cnt++;
    }
    return cnt;
}

static size_t prev_utf8_pos(const char *s, size_t pos) {
    if (pos == 0) return 0;
    pos--;
    while (pos > 0 && ((uint8_t)s[pos] & 0xc0u) == 0x80u) pos--;
    return pos;
}

static size_t next_utf8_pos(const char *s, size_t len, size_t pos) {
    if (pos >= len) return len;
    pos++;
    while (pos < len && ((uint8_t)s[pos] & 0xc0u) == 0x80u) pos++;
    return pos;
}

static size_t prev_word_pos(const char *s, size_t pos) {
    while (pos > 0 && s[pos - 1u] == ' ') pos--;
    while (pos > 0 && s[pos - 1u] != ' ') pos--;
    return pos;
}

static size_t next_word_pos(const char *s, size_t len, size_t pos) {
    while (pos < len && s[pos] == ' ') pos++;
    while (pos < len && s[pos] != ' ') pos++;
    return pos;
}

static void tui_append_input_bar(tc_client_ui *t, char *buf, size_t cap, size_t *len) {
    sb_printf(buf, cap, len, "\033[%d;1H\033[2K", t->rows - 1);
    size_t maxc = (size_t)t->cols;
    const tc_tui_tab *tab = &t->tabs[t->cur_tab];
    int dm_act = 0;
    if (tab->is_dm) {
        for (size_t j = 0; j < TC_MAX_PEERS; j++) {
            if (t->peers[j].used && memcmp(t->peers[j].id, tab->peer_id, TC_PEER_ID_LEN) == 0 &&
                t->peers[j].dm_state == TC_DM_ACTIVE) { dm_act = 1; break; }
        }
    }
    char chan[TC_CHAN_NAME_MAX + 16u];
    if (tab->is_dm) (void)snprintf(chan, sizeof(chan), dm_act ? "[@%s PQ]" : "[@%s]", tab->name);
    else (void)snprintf(chan, sizeof(chan), "[%s]", tab->name);

    size_t nlen = strlen(t->nick), clen = strlen(chan), prompt_cols = 2u;
    if (nlen + 1u + clen + 6u <= maxc) {
        if (t->use_color) {
            sb_printf(buf, cap, len, "\033[1;%dm%s \033[0;%sm%s\033[0;90m> \033[0m",
                      nick_color_code(t->nick), t->nick, dm_act ? "1;32" : "36", chan);
        } else {
            sb_printf(buf, cap, len, "%s %s> ", t->nick, chan);
        }
        prompt_cols = nlen + 1u + clen + 2u;
    } else {
        sb_str(buf, cap, len, "> ");
    }
    size_t avail = (maxc > prompt_cols + 1u) ? (maxc - prompt_cols - 1u) : 1u;
    if (t->cursor > t->inlen) t->cursor = t->inlen;
    if (t->view_start > t->cursor) t->view_start = t->cursor;
    while (t->view_start < t->inlen && ((uint8_t)t->input[t->view_start] & 0xc0u) == 0x80u) {
        t->view_start++;
    }
    if (t->view_start > t->cursor) t->view_start = t->cursor;

    size_t cols_before = utf8_rune_count(t->input + t->view_start, t->cursor - t->view_start);
    while (cols_before > avail && t->view_start < t->cursor) {
        t->view_start = next_utf8_pos(t->input, t->inlen, t->view_start);
        cols_before--;
    }
    size_t end = t->view_start;
    size_t shown = 0;
    while (end < t->inlen && shown < avail) {
        end = next_utf8_pos(t->input, t->inlen, end);
        shown++;
    }
    size_t mask_from = join_password_start(t->input, t->inlen);
    size_t plain_end = end < mask_from ? end : mask_from;
    if (plain_end > t->view_start) sb_append(buf, cap, len, t->input + t->view_start, plain_end - t->view_start);
    for (size_t i = plain_end > t->view_start ? plain_end : t->view_start; i < end; i++) {
        if (((uint8_t)t->input[i] & 0xc0u) != 0x80u) sb_append(buf, cap, len, "*", 1u); /* one per password character */
    }
    size_t cur_col = prompt_cols + 1u + cols_before;
    if (cur_col > maxc) cur_col = maxc;
    sb_printf(buf, cap, len, "\033[%d;%zuH", t->rows - 1, cur_col);
}

static const char *const k_tui_banner_plain[6] = {
    ".-=:==================================================================:=-.",
    "   ____ ____ ____ __  __ ___  ____    ___  ____    ____ __ __ ___  _____",
    "  / __// __// __// / / // _ \\/ __/   / _ \\/ __ \\  / __// // // _ |/_  __/",
    " _\\ \\ / _/ / /_ / /_/ // , _/ _/ -- / ___/ /_/ /-/ /_ / _  // __ | / /",
    "/___//___/ \\__/ \\____//_/|_/___/   /_/   \\___\\_\\ \\__//_//_//_/ |_|/_/",
    "'-=[ secure-pq-chat :: X25519+ML-KEM-768 :: E2EE AES-256-GCM :: /help ]=-'"
};

static const char *const k_tui_banner_color[6] = {
    "\033[90m.-\033[1;34m=:\033[34m==================================================================\033[1;34m:=\033[90m-.\033[0m",
    "\033[1;37m   ____ ____ ____ __  __ ___  ____    ___  ____    ____ __ __ ___  _____\033[0m",
    "\033[1;36m  / __// __// __// / / // _ \\/ __/   / _ \\/ __ \\  / __// // // _ |/_  __/\033[0m",
    "\033[36m _\\ \\ / _/ / /_ / /_/ // , _/ _/ \033[1;34m--\033[36m / ___/ /_/ /\033[1;34m-\033[36m/ /_ / _  // __ | / /\033[0m",
    "\033[1;34m/___//___/ \\__/ \\____//_/|_/___/   /_/   \\___\\_\\ \\__//_//_//_/ |_|/_/\033[0m",
    "\033[90m'-\033[1;34m=[\033[0m \033[1;37msecure-pq-chat\033[0m \033[90m::\033[0m \033[36mX25519+ML-KEM-768\033[0m \033[90m::\033[0m \033[36mE2EE AES-256-GCM\033[0m \033[90m::\033[0m \033[33m/help\033[0m \033[1;34m]=\033[90m-'\033[0m"
};

static void tui_append_banner(tc_client_ui *t) {
    if (!t || !t->active) return;
    tc_tui_tab *tab = &t->tabs[0];
    for (size_t i = 0; i < 6u; i++) {
        tc_tui_line *ln = &tab->lines[tab->head];
        OPENSSL_cleanse(ln, sizeof(*ln));
        ln->stamp = (int64_t)i;
        ln->nick[0] = '*';
        ln->nick[1] = '!';
        ln->nick[2] = '\0';
        (void)snprintf(ln->text, sizeof(ln->text), "%s", k_tui_banner_plain[i]);
        tab->head = (tab->head + 1u) % TC_TAB_LINES;
        if (tab->count < TC_TAB_LINES) tab->count++;
    }
}

static void tui_append_chat_line(const tc_client_ui *t, char *buf, size_t cap, size_t *len,
                                 int64_t stamp, const char *sn, const char *st) {
    sb_printf(buf, cap, len, "\033[%d;1H\r\n", t->rows - 3);
    if (strcmp(sn, "*!") == 0) {
        if (stamp >= 0 && (size_t)stamp < 6u) {
            sb_str(buf, cap, len, t->use_color ? k_tui_banner_color[(size_t)stamp]
                                               : k_tui_banner_plain[(size_t)stamp]);
        }
        return;
    }
    time_t tt = (stamp > 0) ? (time_t)stamp : time(NULL);
    struct tm tm_msg;
    if (!localtime_r(&tt, &tm_msg)) memset(&tm_msg, 0, sizeof(tm_msg));
    char ts[16];
    (void)snprintf(ts, sizeof(ts), "%02d:%02d:%02d", tm_msg.tm_hour, tm_msg.tm_min, tm_msg.tm_sec);
    if (strcmp(sn, "*") == 0) {
        if (t->use_color) sb_printf(buf, cap, len, "\033[90m[%s]\033[0m \033[33m* %s\033[0m", ts, st);
        else sb_printf(buf, cap, len, "[%s] * %s", ts, st);
    } else {
        if (t->use_color) sb_printf(buf, cap, len, "\033[90m[%s]\033[0m \033[1;%dm%s\033[0m: %s",
                                    ts, nick_color_code(sn), sn, st);
        else sb_printf(buf, cap, len, "[%s] %s: %s", ts, sn, st);
    }
}

static void tui_redraw_input(tc_client_ui *t) {
    if (!t->active) return;
    char buf[TC_MSG_MAX + 256u];
    size_t len = 0;
    tui_append_input_bar(t, buf, sizeof(buf), &len);
    tui_write_all(buf, len);
    OPENSSL_cleanse(buf, sizeof(buf));
}

static void tui_redraw_bars(tc_client_ui *t) {
    if (!t->active) return;
    char buf[TC_MSG_MAX + 1536u];
    size_t len = 0;
    tui_append_status_bar(t, buf, sizeof(buf), &len);
    tui_append_hint_bar(t, buf, sizeof(buf), &len);
    tui_append_input_bar(t, buf, sizeof(buf), &len);
    tui_write_all(buf, len);
    OPENSSL_cleanse(buf, sizeof(buf));
}

static void tui_clear_focus_unread(tc_client_ui *t) {
    if (t->unfocused_unread == 0) return;
    t->unfocused_unread = 0;
    if (t->active) {
        const char reset_title[] = "\033]0;secure-pq-chat\033\\";
        tui_write_all(reset_title, sizeof(reset_title) - 1u);
    }
}

static void tui_note_user_input(tc_client_ui *t) {
    if (!t->focused) {
        t->focused = 1;
        tui_clear_focus_unread(t);
    }
}

static void tui_notify_incoming(tc_client_ui *t) {
    if (!t->active || t->notify_mode == TC_NOTIFY_OFF) return;
    int unfocused = !t->focused;
    int should_alert = (t->notify_mode == TC_NOTIFY_ALWAYS) || unfocused ||
                       (t->is_apple_terminal && !t->focus_seen);
    if (!should_alert) return;

    char buf[192];
    size_t len = 0;
    if (unfocused) {
        if (t->unfocused_unread < 9999u) t->unfocused_unread++;
        sb_printf(buf, sizeof(buf), &len, "\033]0;(%u) secure-pq-chat\033\\", t->unfocused_unread);
    }
    int64_t now = ui_now_ms();
    if (t->last_notify_ms == 0 || now - t->last_notify_ms >= 2000) {
        t->last_notify_ms = now;
        sb_append(buf, sizeof(buf), &len, "\a", 1u);
        /* Privacy-safe static notification: never expose E2EE plaintext or peer nicks to OS notification logs. */
        if (!t->in_mux && !t->is_apple_terminal) {
            if (t->is_kitty) {
                sb_str(buf, sizeof(buf), &len, "\033]99;i=1:d=0;New message in secure-pq-chat\033\\");
            } else {
                sb_str(buf, sizeof(buf), &len, "\033]9;New message in secure-pq-chat\033\\");
            }
        }
    }
    if (len > 0) tui_write_all(buf, len);
}

static void tui_full_redraw(tc_client_ui *t) {
    if (!t->active) return;
    tui_query_size(t);
    const tc_tui_tab *tab = &t->tabs[t->cur_tab];
    size_t show = tab->count;
    size_t max_show = (size_t)(t->rows - 3) * 2u;
    if (show > max_show) show = max_show;
    size_t cap = show * (TC_MSG_MAX + 128u) + 4096u;
    char *buf = malloc(cap);
    if (!buf) return;
    size_t len = 0;
    sb_printf(buf, cap, &len, "\033[2J\033[1;%dr", t->rows - 3);
    size_t first = (tab->head + TC_TAB_LINES - show) % TC_TAB_LINES;
    for (size_t i = 0; i < show; i++) {
        const tc_tui_line *ln = &tab->lines[(first + i) % TC_TAB_LINES];
        tui_append_chat_line(t, buf, cap, &len, ln->stamp, ln->nick, ln->text);
    }
    tui_append_status_bar(t, buf, cap, &len);
    tui_append_hint_bar(t, buf, cap, &len);
    tui_append_input_bar(t, buf, cap, &len);
    tui_write_all(buf, len);
    OPENSSL_cleanse(buf, cap);
    free(buf);
}

static void tui_switch_tab(tc_client_ui *t, size_t idx) {
    if (idx >= TC_MAX_TABS || !t->tabs[idx].used) return;
    t->cur_tab = idx;
    t->tabs[idx].unread = 0;
    if (t->active) tui_full_redraw(t);
}

static void tui_cycle_tab(tc_client_ui *t, int dir) {
    for (size_t step = 1u; step <= TC_MAX_TABS; step++) {
        size_t cand = (dir >= 0)
            ? (t->cur_tab + step) % TC_MAX_TABS
            : (t->cur_tab + TC_MAX_TABS - (step % TC_MAX_TABS)) % TC_MAX_TABS;
        if (t->tabs[cand].used) {
            if (cand != t->cur_tab) tui_switch_tab(t, cand);
            return;
        }
    }
}

static void wipe_tab(tc_client_ui *ui, size_t idx) {
    if (!ui || idx >= TC_MAX_TABS) return;
    tc_sender_chain_clear(&ui->tabs[idx].my_chain);
    OPENSSL_cleanse(&ui->tabs[idx], sizeof(ui->tabs[idx]));
}

static void wipe_dm_input_history(tc_client_ui *ui, const uint8_t peer_id[TC_PEER_ID_LEN], int on_tab) {
    if (!ui || !peer_id) return;
    if (ui->hist_count > 0) {
        size_t oldest = (ui->hist_head + TC_HIST_MAX - ui->hist_count) % TC_HIST_MAX;
        size_t kept = 0;
        for (size_t i = 0; i < ui->hist_count; i++) {
            size_t src = (oldest + i) % TC_HIST_MAX;
            if (ui->hist_is_dm[src] && memcmp(ui->hist_peer_id[src], peer_id, TC_PEER_ID_LEN) == 0) {
                OPENSSL_cleanse(ui->hist[src], sizeof(ui->hist[src]));
                ui->hist_is_dm[src] = 0;
                OPENSSL_cleanse(ui->hist_peer_id[src], sizeof(ui->hist_peer_id[src]));
                continue;
            }
            size_t dst = (oldest + kept) % TC_HIST_MAX;
            if (dst != src) {
                OPENSSL_cleanse(ui->hist[dst], sizeof(ui->hist[dst]));
                memcpy(ui->hist[dst], ui->hist[src], sizeof(ui->hist[dst]));
                ui->hist_is_dm[dst] = ui->hist_is_dm[src];
                memcpy(ui->hist_peer_id[dst], ui->hist_peer_id[src], TC_PEER_ID_LEN);
                OPENSSL_cleanse(ui->hist[src], sizeof(ui->hist[src]));
                ui->hist_is_dm[src] = 0;
                OPENSSL_cleanse(ui->hist_peer_id[src], sizeof(ui->hist_peer_id[src]));
            }
            kept++;
        }
        ui->hist_count = kept;
        ui->hist_head = (oldest + kept) % TC_HIST_MAX;
    }
    if (on_tab) {
        OPENSSL_cleanse(ui->input, sizeof(ui->input));
        ui->inlen = 0;
        ui->cursor = 0;
        ui->view_start = 0;
        ui->hist_pos = -1;
        OPENSSL_cleanse(ui->hist_draft, sizeof(ui->hist_draft));
        ui->hist_draft_len = 0;
    } else if (ui->hist_pos != -1) {
        ui->hist_pos = -1;
        OPENSSL_cleanse(ui->input, sizeof(ui->input));
        size_t dlen = ui->hist_draft_len;
        if (dlen > TC_MSG_MAX) dlen = TC_MSG_MAX;
        if (dlen > 0) memcpy(ui->input, ui->hist_draft, dlen);
        ui->inlen = dlen;
        ui->input[ui->inlen] = '\0';
        ui->cursor = ui->inlen;
        ui->view_start = 0;
        OPENSSL_cleanse(ui->hist_draft, sizeof(ui->hist_draft));
        ui->hist_draft_len = 0;
    }
}

static void append_tab_msg(tc_client_ui *t, size_t tab_idx, int64_t stamp, const char *sn, const char *st) {
    if (tab_idx >= TC_MAX_TABS || !t->tabs[tab_idx].used) return;
    tc_tui_tab *tab = &t->tabs[tab_idx];
    tc_tui_line *ln = &tab->lines[tab->head];
    OPENSSL_cleanse(ln, sizeof(*ln));
    ln->stamp = stamp;
    (void)snprintf(ln->nick, sizeof(ln->nick), "%s", sn);
    (void)snprintf(ln->text, sizeof(ln->text), "%s", st);
    tab->head = (tab->head + 1u) % TC_TAB_LINES;
    if (tab->count < TC_TAB_LINES) tab->count++;

    if (!t->active) {
        if (strcmp(sn, "*") == 0) printf("[%s] * %s\n", tab->name, st);
        else if (tab->is_dm) printf("[DM @%s] %s: %s\n", tab->name, sn, st);
        else printf("[%s] %s: %s\n", tab->name, sn, st);
        fflush(stdout);
        return;
    }
    if (tab_idx == t->cur_tab) {
        char buf[TC_MSG_MAX * 2u + 512u];
        size_t len = 0;
        tui_append_chat_line(t, buf, sizeof(buf), &len, stamp, sn, st);
        tui_append_input_bar(t, buf, sizeof(buf), &len);
        tui_write_all(buf, len);
        OPENSSL_cleanse(buf, sizeof(buf));
    } else {
        tab->unread = 1;
        tui_redraw_bars(t);
    }
}

void tc_ui_print_sys_tab(tc_client_ui *ui, size_t tab_idx, const char *msg) {
    append_tab_msg(ui, tab_idx, (int64_t)time(NULL), "*", msg);
}

void tc_ui_print_sys(tc_client_ui *ui, const char *msg) {
    tc_ui_print_sys_tab(ui, ui->cur_tab, msg);
}

void tc_ui_resize(tc_client_ui *ui) {
    if (ui && ui->active) tui_full_redraw(ui);
}

void tc_ui_set_transport(tc_client_ui *ui, int is_p2p) {
    if (!ui || !ui->active) return;
    ui->is_p2p = (is_p2p != 0);
    tui_redraw_bars(ui);
    tc_ui_print_sys_tab(ui, 0, is_p2p ? "transport upgraded: direct P2P" : "transport fallback: DERP relay");
}

static const uint8_t *ui_room_key(const tc_client_ui *ui) {
    return (ui && ui->has_room_key) ? ui->room_key : NULL;
}

static void ui_compute_chan_id(const tc_client_ui *ui, const char *name, uint8_t out[TC_CHAN_ID_LEN]) {
    tc_compute_channel_id_keyed(name, ui_room_key(ui), out);
}

void tc_ui_init(tc_client_ui *ui,
                const char *nick,
                const uint8_t my_peer_id[TC_PEER_ID_LEN],
                tc_local_identity *local_id,
                const tc_trusted_peers *trusted,
                const uint8_t *room_key,
                const char *bare_invite,
                tc_send_frame_fn send_fn,
                void *send_ctx) {
    memset(ui, 0, sizeof(*ui));
    (void)snprintf(ui->nick, sizeof(ui->nick), "%s", nick);
    memcpy(ui->my_peer_id, my_peer_id, TC_PEER_ID_LEN);
    ui->local_id = local_id;
    ui->trusted = trusted;
    ui->send_fn = send_fn;
    ui->send_ctx = send_ctx;
    if (bare_invite && strlen(bare_invite) == TC_RELAY_INVITE_CHARS) {
        memcpy(ui->bare_invite, bare_invite, TC_RELAY_INVITE_CHARS);
        ui->bare_invite[TC_RELAY_INVITE_CHARS] = '\0';
    }
    if (room_key) {
        ui->has_room_key = 1;
        memcpy(ui->room_key, room_key, TC_ROOM_KEY_BYTES);
        if (ui->bare_invite[0]) {
            (void)tc_invite_format_with_room_key(ui->bare_invite, ui->room_key, ui->share_invite);
        }
    }

    ui->tabs[0].used = 1;
    ui->tabs[0].is_dm = 0;
    (void)snprintf(ui->tabs[0].name, sizeof(ui->tabs[0].name), "#general");
    ui_compute_chan_id(ui, "#general", ui->tabs[0].chan_id);
    (void)tc_sender_chain_rotate(&ui->tabs[0].my_chain);
    ui->cur_tab = 0;
    ui->hist_pos = -1;
    ui->focused = 1;
    ui->notify_mode = TC_NOTIFY_AUTO;
    const char *tp = getenv("TERM_PROGRAM");
    ui->is_apple_terminal = (tp && strcmp(tp, "Apple_Terminal") == 0);
    const char *kw = getenv("KITTY_WINDOW_ID");
    ui->is_kitty = (kw && *kw);
    const char *tm = getenv("TMUX");
    const char *st = getenv("STY");
    ui->in_mux = ((tm && *tm) || (st && *st));

    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) return;
    if (tcgetattr(STDIN_FILENO, &ui->orig_term) != 0) return;
    struct termios raw = ui->orig_term;
    raw.c_iflag &= (tcflag_t)~(IXON | ICRNL | BRKINT | INPCK | ISTRIP);
    raw.c_lflag &= (tcflag_t)~(ECHO | ICANON | ISIG | IEXTEN);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) return;
    const char *nc = getenv("NO_COLOR");
    ui->use_color = (!nc || !*nc);
    ui->active = 1;
    const char enable_focus[] = "\033[?1004h";
    tui_write_all(enable_focus, sizeof(enable_focus) - 1u);
    tui_append_banner(ui);
    tui_full_redraw(ui);
}

void tc_ui_cleanup(tc_client_ui *ui) {
    if (!ui) return;
    OPENSSL_cleanse(ui->room_key, sizeof(ui->room_key));
    ui->has_room_key = 0;
    OPENSSL_cleanse(ui->bare_invite, sizeof(ui->bare_invite));
    OPENSSL_cleanse(ui->share_invite, sizeof(ui->share_invite));
    for (size_t i = 0; i < TC_MAX_PEERS; i++) {
        tc_pair_session_clear(&ui->peers[i].pair);
        for (size_t j = 0; j < TC_MAX_TABS; j++) tc_sender_chain_clear(&ui->peers[i].chan_keys[j].sc);
    }
    for (size_t i = 0; i < TC_MAX_TABS; i++) wipe_tab(ui, i);
    OPENSSL_cleanse(ui->input, sizeof(ui->input));
    ui->inlen = 0;
    ui->cursor = 0;
    OPENSSL_cleanse(ui->hist_draft, sizeof(ui->hist_draft));
    ui->hist_draft_len = 0;
    OPENSSL_cleanse(ui->hist, sizeof(ui->hist));
    OPENSSL_cleanse(ui->hist_is_dm, sizeof(ui->hist_is_dm));
    OPENSSL_cleanse(ui->hist_peer_id, sizeof(ui->hist_peer_id));
    ui->hist_head = 0;
    ui->hist_count = 0;
    ui->hist_pos = -1;
    if (!ui->active) return;
    ui->active = 0;
    char buf[128];
    size_t len = 0;
    sb_printf(buf, sizeof(buf), &len, "\033[?1004l\033]0;\033\\\033[r\033[%d;1H\033[2K\033[%d;1H\033[2K\r\n",
              ui->rows - 1, ui->rows);
    tui_write_all(buf, len);
    (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &ui->orig_term);
}

void tc_ui_on_disconnect(tc_client_ui *ui) {
    if (!ui) return;
    ui->disconnected = 1;
    ui->is_p2p = 0;
    ui->send_fn = NULL;
    ui->send_ctx = NULL;
    for (size_t i = 0; i < TC_MAX_PEERS; i++) {
        tc_pair_session_clear(&ui->peers[i].pair);
        for (size_t j = 0; j < TC_MAX_TABS; j++) tc_sender_chain_clear(&ui->peers[i].chan_keys[j].sc);
        memset(&ui->peers[i], 0, sizeof(ui->peers[i]));
    }
    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        if (ui->tabs[i].used && !ui->tabs[i].is_dm) {
            (void)tc_sender_chain_rotate(&ui->tabs[i].my_chain);
            ui->tabs[i].need_rotate = 0;
        }
    }
    tc_ui_print_sys_tab(ui, 0, "disconnected from host — reconnecting...");
    if (ui->active) tui_redraw_bars(ui);
}

void tc_ui_on_reconnect(tc_client_ui *ui, const uint8_t new_peer_id[TC_PEER_ID_LEN],
                        tc_send_frame_fn send_fn, void *send_ctx) {
    if (!ui || !new_peer_id) return;
    memcpy(ui->my_peer_id, new_peer_id, TC_PEER_ID_LEN);
    ui->send_fn = send_fn;
    ui->send_ctx = send_ctx;
    ui->disconnected = 0;
    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        if (ui->tabs[i].used && !ui->tabs[i].is_dm) {
            if (!ui->tabs[i].my_chain.active) (void)tc_sender_chain_rotate(&ui->tabs[i].my_chain);
            if (ui->send_fn) (void)ui->send_fn(ui->send_ctx, '+', ui->tabs[i].chan_id, TC_CHAN_ID_LEN);
        }
    }
    char sh[8], msg[128];
    tc_format_peer_short(new_peer_id, sh);
    (void)snprintf(msg, sizeof(msg), "reconnected as %s (%s)", ui->nick, sh);
    tc_ui_print_sys_tab(ui, 0, msg);
    if (ui->active) tui_redraw_bars(ui);
}

static void send_pair_inner(tc_client_ui *ui, tc_room_peer *p, const uint8_t *inner, size_t inner_len) {
    /* HARD GATE: never send encrypted inner payload to an unverified peer. */
    if (!p || !tc_pair_can_channel(&p->pair) || !ui->send_fn) return;
    uint8_t pkt[TC_PEER_ID_LEN + 8u + TC_MAX_BUCKET + TC_GCM_TAG_LEN];
    uint64_t seq = 0;
    size_t ct_len = 0;
    if (tc_pair_encrypt(&p->pair, inner, inner_len, &seq,
                        pkt + TC_PEER_ID_LEN + 8u, TC_MAX_BUCKET + TC_GCM_TAG_LEN, &ct_len) != 0) {
        return;
    }
    memcpy(pkt, p->id, TC_PEER_ID_LEN);
    put_be64(pkt + TC_PEER_ID_LEN, seq);
    (void)ui->send_fn(ui->send_ctx, 'P', pkt, TC_PEER_ID_LEN + 8u + ct_len);
    OPENSSL_cleanse(pkt, TC_PEER_ID_LEN + 8u + ct_len);
}

static void send_hello(tc_client_ui *ui, tc_room_peer *p) {
    size_t nlen = strlen(ui->nick);
    uint8_t inner[2u + TC_NICK_MAX];
    inner[0] = TC_INNER_HELLO;
    inner[1] = (uint8_t)nlen;
    memcpy(inner + 2u, ui->nick, nlen);
    send_pair_inner(ui, p, inner, 2u + nlen);
    OPENSSL_cleanse(inner, sizeof(inner));
}

static void send_sync_req(tc_client_ui *ui, tc_room_peer *p) {
    uint8_t inner[1] = { TC_INNER_SYNC_REQ };
    send_pair_inner(ui, p, inner, 1u);
}

static void send_sender_key(tc_client_ui *ui, tc_room_peer *p, const tc_tui_tab *tab) {
    if (!p || !tc_pair_can_channel(&p->pair) || !tab || !tab->used || tab->is_dm || !tab->my_chain.active || tab->need_rotate) return;
    int cidx = peer_chan_index(p, tab->chan_id);
    if (!p->got_hello && cidx >= 0 && p->sent_key_id[cidx] == tab->my_chain.key_id) return;
    /* Password channels send no name: the recipient has not proven it knows the password. */
    size_t nlen = tab->has_pw ? 0u : strlen(tab->name);
    if (!tab->has_pw && (nlen < 2u || nlen > TC_CHAN_NAME_MAX)) return;
    uint8_t inner[1u + TC_CHAN_ID_LEN + 4u + 8u + 32u + 1u + TC_CHAN_NAME_MAX];
    size_t off = 0;
    inner[off++] = TC_INNER_SENDER_KEY;
    memcpy(inner + off, tab->chan_id, TC_CHAN_ID_LEN); off += TC_CHAN_ID_LEN;
    put_be32(inner + off, tab->my_chain.key_id); off += 4u;
    put_be64(inner + off, tab->my_chain.seq); off += 8u;
    memcpy(inner + off, tab->my_chain.chain, 32u); off += 32u;
    inner[off++] = (uint8_t)nlen;
    memcpy(inner + off, tab->name, nlen); off += nlen;
    send_pair_inner(ui, p, inner, off);
    OPENSSL_cleanse(inner, sizeof(inner));
    if (cidx >= 0) p->sent_key_id[cidx] = tab->my_chain.key_id;
}

static void send_peer_unlock_frames(tc_client_ui *ui, tc_room_peer *p) {
    send_hello(ui, p);
    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        if (ui->tabs[i].used && !ui->tabs[i].is_dm && peer_in_channel(p, ui->tabs[i].chan_id)) {
            send_sender_key(ui, p, &ui->tabs[i]);
        }
    }
    send_sync_req(ui, p);
}

static void mark_peer_verified(tc_client_ui *ui, tc_room_peer *p, const char *reason) {
    if (!p || p->pair.state != TC_PAIR_ST_READY) return;
    int was_unlocked = tc_pair_can_channel(&p->pair);
    p->pair.id_verified = 1;
    if (p->nick[0]) {
        char low[TC_NICK_MAX + 1u];
        size_t nlen = strlen(p->nick);
        for (size_t i = 0; i < nlen; i++) {
            char c = p->nick[i];
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            low[i] = c;
        }
        low[nlen] = '\0';
        int updated = 0;
        for (size_t i = 0; i < TC_MAX_SEEN_NICK; i++) {
            if (ui->seen_nicks[i].used && strcmp(ui->seen_nicks[i].nick_low, low) == 0) {
                memcpy(ui->seen_nicks[i].id_pub, p->pair.peer_bundle.id_pub, 32u);
                updated = 1;
                break;
            }
        }
        if (!updated) {
            for (size_t i = 0; i < TC_MAX_SEEN_NICK; i++) {
                if (!ui->seen_nicks[i].used) {
                    ui->seen_nicks[i].used = 1;
                    (void)snprintf(ui->seen_nicks[i].nick_low, sizeof(ui->seen_nicks[i].nick_low), "%s", low);
                    memcpy(ui->seen_nicks[i].id_pub, p->pair.peer_bundle.id_pub, 32u);
                    break;
                }
            }
        }
    }
    char sas[20], msg[256];
    tc_format_sas(p->pair.sas, sas);
    (void)snprintf(msg, sizeof(msg), "peer %s verified (%s) | SAS %s", p->short_id, reason, sas);
    tc_ui_print_sys_tab(ui, 0, msg);
    if (p->pending_dm_offer) {
        p->pending_dm_offer = 0;
        if (p->dm_state == TC_DM_NONE) {
            p->dm_state = TC_DM_INCOMING;
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            int idx = open_dm_tab(ui, p->id, lbl);
            (void)snprintf(msg, sizeof(msg), "%s wants a PQ E2EE DM — type /accept %s or /decline %s", lbl, lbl, lbl);
            if (idx >= 0) tc_ui_print_sys_tab(ui, (size_t)idx, msg);
            if (idx != 0) tc_ui_print_sys_tab(ui, 0, msg);
            if (ui->cur_tab > 0 && (int)ui->cur_tab != idx && !ui->tabs[ui->cur_tab].is_dm) {
                tc_ui_print_sys_tab(ui, ui->cur_tab, msg);
            }
        }
    }
    if (!was_unlocked) {
        send_peer_unlock_frames(ui, p);
    }
}

static void on_pair_ready(tc_client_ui *ui, tc_room_peer *p) {
    if (tc_is_trusted_peer(ui->trusted, p->pair.peer_bundle.id_pub)) {
        if (ui->has_room_key && p->pair.use_room_key) {
            p->pair.room_verified = 1;
        }
        mark_peer_verified(ui, p, "preverified identity");
        return;
    }
    if (ui->has_room_key && p->pair.use_room_key) {
        p->pair.room_verified = 1;
        char sas[20], msg[220];
        tc_format_sas(p->pair.sas, sas);
        (void)snprintf(msg, sizeof(msg),
                       "peer %s connected [SERVER MEMBER] | SAS %s (channels unlocked; run /verify %s <SAS> to enable /dm)",
                       p->short_id, sas, p->short_id);
        tc_ui_print_sys_tab(ui, 0, msg);
        send_peer_unlock_frames(ui, p);
        return;
    }
    char sas[20], msg[220];
    tc_format_sas(p->pair.sas, sas);
    (void)snprintf(msg, sizeof(msg),
                   "peer %s connected [UNVERIFIED] — your code: %s (compare out-of-band, then run /verify %s <peer's code>)",
                   p->short_id, sas, p->short_id);
    tc_ui_print_sys_tab(ui, 0, msg);
}

static void rotate_channel_key(tc_client_ui *ui, tc_tui_tab *tab) {
    if (!tab || !tab->used || tab->is_dm) return;
    if (tc_sender_chain_rotate(&tab->my_chain) != 0) return;
    tab->need_rotate = 0;
    for (size_t i = 0; i < TC_MAX_PEERS; i++) {
        if (ui->peers[i].used && tc_pair_can_channel(&ui->peers[i].pair) && peer_in_channel(&ui->peers[i], tab->chan_id)) {
            send_sender_key(ui, &ui->peers[i], tab);
        }
    }
}

static void format_invite(const tc_client_ui *ui, char *out, size_t cap) {
    if (ui->has_room_key && ui->share_invite[0]) (void)snprintf(out, cap, "Share server invite: %s", ui->share_invite);
    else if (ui->bare_invite[0]) (void)snprintf(out, cap, "Server invite (manual /verify mode): %s", ui->bare_invite);
    else (void)snprintf(out, cap, "no server invite available");
}

/* Explains how to invite someone to a newly opened channel. The invite carries secrets,
 * so it is shown only on a TTY, never in piped output. */
static void announce_channel(tc_client_ui *ui, size_t idx) {
    const tc_tui_tab *tab = &ui->tabs[idx];
    char msg[TC_MSG_MAX + 1u];
    if (tab->has_pw) {
        (void)snprintf(msg, sizeof(msg), "%s is password-protected: only people who join with the same password are here (a different password opens a separate, empty channel)", tab->name);
        tc_ui_print_sys_tab(ui, idx, msg);
    }
    if (!ui->active) return;
    (void)snprintf(msg, sizeof(msg), "to invite someone, send them this server invite, then have them run: /join %s%s",
                   tab->name, tab->has_pw ? " <channel password> (send the password separately)" : "");
    tc_ui_print_sys_tab(ui, idx, msg);
    format_invite(ui, msg, sizeof(msg));
    tc_ui_print_sys_tab(ui, idx, msg);
    OPENSSL_cleanse(msg, sizeof(msg));
}

int tc_ui_join_channel(tc_client_ui *ui, const char *name, const uint8_t *pw, size_t pw_len) {
    if (ui->disconnected) {
        tc_ui_print_sys(ui, "offline — waiting to reconnect (Ctrl-C to quit)");
        return 0;
    }
    char low[TC_CHAN_NAME_MAX + 1u];
    size_t n = strlen(name);
    if (n < 2u || n > TC_CHAN_NAME_MAX) return -1;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        low[i] = c;
    }
    low[n] = '\0';
    if (!tc_valid_channel_name(low, n)) return -1;

    uint8_t cid[TC_CHAN_ID_LEN], pw_key[32] = {0};
    ui_compute_chan_id(ui, low, cid);
    if (pw_len > 0 && (!tc_valid_channel_password(low, pw, pw_len) ||
                       tc_derive_channel_password(low, pw, pw_len, ui_room_key(ui), cid, pw_key) != 0)) return -2;
    int idx = find_chan_tab_by_name(ui, low);
    int opened = idx < 0;
    if (opened) {
        idx = open_chan_tab(ui, low, cid);
        if (idx >= 0) {
            ui->tabs[idx].has_pw = pw_len > 0;
            memcpy(ui->tabs[idx].pw_key, pw_key, sizeof(pw_key));
        }
    }
    OPENSSL_cleanse(pw_key, sizeof(pw_key));
    if (idx < 0) {
        tc_ui_print_sys(ui, "max tabs open (use /part or /close first)");
        return 0;
    }
    if (pw_len > 0 && memcmp(ui->tabs[idx].chan_id, cid, TC_CHAN_ID_LEN) != 0) {
        char msg[160];
        (void)snprintf(msg, sizeof(msg), "%s is already open with a different or no password (use /part %s first)", low, low);
        tc_ui_print_sys(ui, msg);
        return 0;
    }
    memcpy(cid, ui->tabs[idx].chan_id, TC_CHAN_ID_LEN);
    if (!ui->tabs[idx].my_chain.active) (void)tc_sender_chain_rotate(&ui->tabs[idx].my_chain);
    if (ui->send_fn) (void)ui->send_fn(ui->send_ctx, '+', cid, TC_CHAN_ID_LEN);
    for (size_t i = 0; i < TC_MAX_PEERS; i++) {
        if (ui->peers[i].used && tc_pair_can_channel(&ui->peers[i].pair) && peer_in_channel(&ui->peers[i], cid)) {
            send_sender_key(ui, &ui->peers[i], &ui->tabs[idx]);
        }
    }
    if ((size_t)idx != ui->cur_tab) tui_switch_tab(ui, (size_t)idx);
    if (opened) announce_channel(ui, (size_t)idx);
    return 0;
}

static void part_channel(tc_client_ui *ui, const char *name) {
    int idx = (int)ui->cur_tab;
    if (name && *name) idx = find_chan_tab_by_name(ui, name);
    if (idx <= 0 || !ui->tabs[idx].used || ui->tabs[idx].is_dm) {
        tc_ui_print_sys(ui, "cannot part #general (specify a joined #channel)");
        return;
    }
    uint8_t cid[TC_CHAN_ID_LEN];
    char cname[TC_CHAN_NAME_MAX + 8u];
    memcpy(cid, ui->tabs[idx].chan_id, TC_CHAN_ID_LEN);
    (void)snprintf(cname, sizeof(cname), "%s", ui->tabs[idx].name);
    wipe_tab(ui, (size_t)idx);
    for (size_t i = 0; i < TC_MAX_PEERS; i++) {
        if (!ui->peers[i].used) continue;
        peer_remove_channel(&ui->peers[i], cid);
    }
    if (ui->send_fn) (void)ui->send_fn(ui->send_ctx, '-', cid, TC_CHAN_ID_LEN);
    if (ui->cur_tab == (size_t)idx) tui_switch_tab(ui, 0);
    else if (ui->active) tui_redraw_bars(ui);
    char msg[96];
    (void)snprintf(msg, sizeof(msg), "left %s", cname);
    tc_ui_print_sys_tab(ui, 0, msg);
}

void tc_ui_on_peer_join(tc_client_ui *ui, const uint8_t *body, size_t len) {
    if (!body || len != TC_PEER_ID_LEN + TC_PREKEY_BUNDLE_LEN) return;
    const uint8_t *pid = body;
    if (sodium_is_zero(pid, TC_PEER_ID_LEN) || memcmp(pid, ui->my_peer_id, TC_PEER_ID_LEN) == 0) return;

    tc_peer_bundle bundle;
    if (tc_parse_verify_prekey_bundle(body + TC_PEER_ID_LEN, TC_PREKEY_BUNDLE_LEN, &bundle) != 0) return;

    if (find_peer_by_id(ui, pid) != NULL) return;
    tc_room_peer *p = NULL;
    for (size_t i = 0; i < TC_MAX_PEERS; i++) {
        if (!ui->peers[i].used) { p = &ui->peers[i]; break; }
    }
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->used = 1;
    memcpy(p->id, pid, TC_PEER_ID_LEN);
    tc_format_peer_short(pid, p->short_id);
    p->pair.peer_bundle = bundle;

    if (memcmp(ui->my_peer_id, pid, TC_PEER_ID_LEN) > 0) {
        const uint8_t *rk = ui_room_key(ui);
        uint8_t pkt[TC_PEER_ID_LEN + 1u + TC_PAIR_INIT_LEN];
        memcpy(pkt, pid, TC_PEER_ID_LEN);
        pkt[TC_PEER_ID_LEN] = rk ? TC_PAIR_SUB_INIT_RK : TC_PAIR_SUB_INIT;
        if (tc_pair_initiate(&p->pair, ui->local_id, ui->my_peer_id, pid, &bundle, rk,
                             pkt + TC_PEER_ID_LEN + 1u) == 0) {
            if (ui->send_fn) (void)ui->send_fn(ui->send_ctx, 'K', pkt, sizeof(pkt));
        }
        OPENSSL_cleanse(pkt, sizeof(pkt));
    }
}

void tc_ui_on_peer_leave(tc_client_ui *ui, const uint8_t *body, size_t len) {
    if (!body || len != TC_PEER_ID_LEN) return;
    tc_room_peer *p = find_peer_by_id(ui, body);
    if (!p) return;

    int was_verified = tc_pair_can_channel(&p->pair);
    char label[TC_NICK_MAX + 8u];
    (void)snprintf(label, sizeof(label), "%s", p->display_nick[0] ? p->display_nick : p->short_id);
    uint8_t affected[TC_MAX_TABS][TC_CHAN_ID_LEN];
    size_t aff_cnt = p->chan_count;
    for (size_t i = 0; i < aff_cnt; i++) memcpy(affected[i], p->channels[i], TC_CHAN_ID_LEN);
    uint8_t pid_copy[TC_PEER_ID_LEN];
    memcpy(pid_copy, p->id, TC_PEER_ID_LEN);

    tc_pair_session_clear(&p->pair);
    for (size_t j = 0; j < TC_MAX_TABS; j++) tc_sender_chain_clear(&p->chan_keys[j].sc);
    memset(p, 0, sizeof(*p));

    if (was_verified) {
        for (size_t i = 0; i < aff_cnt; i++) {
            int idx = find_chan_tab(ui, affected[i]);
            if (idx >= 0) ui->tabs[idx].need_rotate = 1;
        }
    }
    int dm_idx = find_dm_tab_by_peer(ui, pid_copy);
    char msg[128];
    if (dm_idx >= 0) {
        (void)snprintf(msg, sizeof(msg), "%s disconnected (DM closed)", label);
        tc_ui_print_sys_tab(ui, (size_t)dm_idx, msg);
    }
    (void)snprintf(msg, sizeof(msg), "%s left", label);
    tc_ui_print_sys_tab(ui, 0, msg);
    if (ui->active) tui_redraw_bars(ui);
}

void tc_ui_on_pair_hs(tc_client_ui *ui, const uint8_t *body, size_t len) {
    if (!body || len < TC_PEER_ID_LEN + 1u) return;
    tc_room_peer *p = find_peer_by_id(ui, body);
    if (!p) return;
    uint8_t sub = body[TC_PEER_ID_LEN];
    const uint8_t *pl = body + TC_PEER_ID_LEN + 1u;
    size_t plen = len - TC_PEER_ID_LEN - 1u;
    const uint8_t *rk = ui_room_key(ui);
    uint8_t want_init    = rk ? TC_PAIR_SUB_INIT_RK    : TC_PAIR_SUB_INIT;
    uint8_t want_ack     = rk ? TC_PAIR_SUB_ACK_RK     : TC_PAIR_SUB_ACK;
    uint8_t want_confirm = rk ? TC_PAIR_SUB_CONFIRM_RK : TC_PAIR_SUB_CONFIRM;

    /* Fail-closed no-downgrade: accept ONLY the sub-types matching our active mode. */
    if (sub == want_init && p->pair.state == TC_PAIR_ST_NONE &&
        memcmp(p->id, ui->my_peer_id, TC_PEER_ID_LEN) > 0) {
        uint8_t pkt[TC_PEER_ID_LEN + 1u + TC_PAIR_ACK_RK_LEN];
        size_t ack_len = 0;
        memcpy(pkt, p->id, TC_PEER_ID_LEN);
        pkt[TC_PEER_ID_LEN] = want_ack;
        if (tc_pair_respond(&p->pair, ui->local_id, ui->my_peer_id, p->id, &p->pair.peer_bundle,
                            pl, plen, rk, pkt + TC_PEER_ID_LEN + 1u, TC_PAIR_ACK_RK_LEN, &ack_len) == 0) {
            if (ui->send_fn) (void)ui->send_fn(ui->send_ctx, 'K', pkt, TC_PEER_ID_LEN + 1u + ack_len);
        }
        OPENSSL_cleanse(pkt, sizeof(pkt));
    } else if (sub == want_ack) {
        uint8_t pkt[TC_PEER_ID_LEN + 1u + TC_PAIR_CONFIRM_RK_LEN];
        size_t conf_len = 0;
        memcpy(pkt, p->id, TC_PEER_ID_LEN);
        pkt[TC_PEER_ID_LEN] = want_confirm;
        if (tc_pair_finish_ack(&p->pair, pl, plen, rk,
                               pkt + TC_PEER_ID_LEN + 1u, TC_PAIR_CONFIRM_RK_LEN, &conf_len) == 0) {
            if (ui->send_fn) (void)ui->send_fn(ui->send_ctx, 'K', pkt, TC_PEER_ID_LEN + 1u + conf_len);
            on_pair_ready(ui, p);
        }
        OPENSSL_cleanse(pkt, sizeof(pkt));
    } else if (sub == want_confirm) {
        if (tc_pair_finish_confirm(&p->pair, pl, plen, rk) == 0) {
            on_pair_ready(ui, p);
        }
    }
}

void tc_ui_on_pair_msg(tc_client_ui *ui, const uint8_t *body, size_t len) {
    if (!body || len <= TC_PEER_ID_LEN + 8u + TC_GCM_TAG_LEN) return;
    tc_room_peer *p = find_peer_by_id(ui, body);
    /* HARD VERIFICATION GATE: drop any PAIR_MSG from an unverified peer. */
    if (!p || !tc_pair_can_channel(&p->pair)) return;

    uint64_t seq = get_be64(body + TC_PEER_ID_LEN);
    uint8_t pt[TC_MAX_BUCKET];
    size_t pt_len = 0;
    if (tc_pair_decrypt(&p->pair, seq, body + TC_PEER_ID_LEN + 8u, len - TC_PEER_ID_LEN - 8u,
                        pt, sizeof(pt), &pt_len) != 0 || pt_len == 0) {
        return;
    }

    uint8_t kind = pt[0];
    const uint8_t *data = pt + 1u;
    size_t dlen = pt_len - 1u;
    char msg[256];

    if (kind == TC_INNER_HELLO && dlen >= 2u) {
        size_t nlen = data[0];
        if (nlen > 0 && nlen <= TC_NICK_MAX && 1u + nlen == dlen &&
            tc_valid_nick((const char *)(data + 1u), nlen)) {
            char nick[TC_NICK_MAX + 1u], low[TC_NICK_MAX + 1u];
            memcpy(nick, data + 1u, nlen);
            nick[nlen] = '\0';
            for (size_t i = 0; i < nlen; i++) {
                char c = nick[i];
                if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
                low[i] = c;
            }
            low[nlen] = '\0';

            int first = (p->nick[0] == '\0');
            int changed = first || (strcasecmp(p->nick, nick) != 0);
            if (changed) {
                int found_seen = 0;
                for (size_t i = 0; i < TC_MAX_SEEN_NICK; i++) {
                    if (ui->seen_nicks[i].used && strcmp(ui->seen_nicks[i].nick_low, low) == 0) {
                        found_seen = 1;
                        if (sodium_memcmp(ui->seen_nicks[i].id_pub, p->pair.peer_bundle.id_pub, 32u) != 0) {
                            (void)snprintf(msg, sizeof(msg),
                                           "WARNING: peer %s claims nick %s previously held by a different key",
                                           p->short_id, nick);
                            tc_ui_print_sys_tab(ui, 0, msg);
                        }
                        break;
                    }
                }
                if (!found_seen) {
                    for (size_t i = 0; i < TC_MAX_SEEN_NICK; i++) {
                        if (!ui->seen_nicks[i].used) {
                            ui->seen_nicks[i].used = 1;
                            (void)snprintf(ui->seen_nicks[i].nick_low, sizeof(ui->seen_nicks[i].nick_low), "%s", low);
                            memcpy(ui->seen_nicks[i].id_pub, p->pair.peer_bundle.id_pub, 32u);
                            break;
                        }
                    }
                }
            }

            int collision = 0;
            for (size_t i = 0; i < TC_MAX_PEERS; i++) {
                if (ui->peers[i].used && &ui->peers[i] != p && tc_pair_can_channel(&ui->peers[i].pair) &&
                    strcasecmp(ui->peers[i].nick, nick) == 0) { collision = 1; break; }
            }
            p->got_hello = 1;
            (void)snprintf(p->nick, sizeof(p->nick), "%s", nick);
            char suffix[sizeof(p->short_id)] = {0};
            if (collision) memcpy(suffix, p->short_id, sizeof(suffix) - 1u);
            char display_nick[sizeof(p->display_nick)] = {0};
            (void)snprintf(display_nick, sizeof(display_nick), "%s%s", nick, suffix);
            memcpy(p->display_nick, display_nick, sizeof(p->display_nick));

            int dm_idx = find_dm_tab_by_peer(ui, p->id);
            if (dm_idx >= 0) (void)snprintf(ui->tabs[dm_idx].name, sizeof(ui->tabs[dm_idx].name), "%s", display_nick);
            if (first) {
                if (p->pair.id_verified) {
                    (void)snprintf(msg, sizeof(msg), "peer %s is %s", p->short_id, p->display_nick);
                } else {
                    (void)snprintf(msg, sizeof(msg), "peer %s is %s [SERVER MEMBER]", p->short_id, p->display_nick);
                }
                tc_ui_print_sys_tab(ui, 0, msg);
            }
            if (ui->active) tui_redraw_bars(ui);
        }
    } else if (kind == TC_INNER_SYNC_REQ) {
        int64_t now = ui_now_ms();
        if (p->last_sync_resp_ms == 0 || now - p->last_sync_resp_ms >= 1000) {
            p->got_hello = 1;
            p->last_sync_resp_ms = now;
            send_hello(ui, p);
            for (size_t i = 0; i < TC_MAX_TABS; i++) {
                if (ui->tabs[i].used && !ui->tabs[i].is_dm && peer_in_channel(p, ui->tabs[i].chan_id)) {
                    send_sender_key(ui, p, &ui->tabs[i]);
                }
            }
        }
    } else if (kind == TC_INNER_SENDER_KEY && dlen >= TC_CHAN_ID_LEN + 4u + 8u + 32u + 1u) {
        const uint8_t *cid = data;
        uint32_t kid = get_be32(data + TC_CHAN_ID_LEN);
        uint64_t sseq = get_be64(data + TC_CHAN_ID_LEN + 4u);
        const uint8_t *ckey = data + TC_CHAN_ID_LEN + 12u;
        size_t nlen = data[TC_CHAN_ID_LEN + 44u];
        int idx = find_chan_tab(ui, cid);
        if (idx >= 0 && sseq > 0 && sseq < UINT64_MAX && nlen <= TC_CHAN_NAME_MAX &&
            TC_CHAN_ID_LEN + 45u + nlen == dlen) {
            char cname[TC_CHAN_NAME_MAX + 1u];
            memcpy(cname, data + TC_CHAN_ID_LEN + 45u, nlen);
            cname[nlen] = '\0';
            uint8_t expect_cid[TC_CHAN_ID_LEN];
            ui_compute_chan_id(ui, cname, expect_cid);
            int has_pw = ui->tabs[idx].has_pw;
            if ((has_pw && nlen == 0) ||
                (!has_pw && tc_valid_channel_name(cname, nlen) && memcmp(expect_cid, cid, TC_CHAN_ID_LEN) == 0)) {
                tc_sender_chain *sc = peer_get_chan_key(p, cid, 1);
                if (sc) {
                    tc_sender_chain_clear(sc);
                    sc->active = 1;
                    sc->key_id = kid;
                    sc->seq = sseq;
                    memcpy(sc->chain, ckey, 32u);
                }
            }
        }
    } else if (kind == TC_INNER_DM_OFFER) {
        /* STRICT DM GATE: require full identity verification (id_verified), NOT merely [SERVER MEMBER].
         * If a [SERVER MEMBER] peer requests a DM before we verified them, notify once and remember
         * the pending offer so /verify immediately promotes it to /accept. */
        if (!tc_pair_can_dm(&p->pair)) {
            if (p->pair.room_verified && !p->pending_dm_offer) {
                p->pending_dm_offer = 1;
                const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
                char sas[20];
                tc_format_sas(p->pair.sas, sas);
                (void)snprintf(msg, sizeof(msg),
                               "%s (%s) wants a PQ E2EE DM — compare SAS %s out-of-band, then run /verify %s <SAS> and /accept %s",
                               lbl, p->short_id, sas, p->short_id, lbl);
                tc_ui_print_sys_tab(ui, 0, msg);
                if (ui->cur_tab > 0 && !ui->tabs[ui->cur_tab].is_dm) {
                    tc_ui_print_sys_tab(ui, ui->cur_tab, msg);
                }
                tui_notify_incoming(ui);
                if (ui->active) tui_redraw_bars(ui);
            }
        } else if (p->dm_state == TC_DM_OUTGOING) {
            /* Simultaneous /dm: both verified peers already explicitly consented. */
            p->dm_state = TC_DM_ACTIVE;
            uint8_t inner[1] = { TC_INNER_DM_ACCEPT };
            send_pair_inner(ui, p, inner, 1u);
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            char sas[20];
            tc_format_sas(p->pair.sas, sas);
            int idx = open_dm_tab(ui, p->id, lbl);
            (void)snprintf(msg, sizeof(msg), "PQ E2EE DM active with %s | SAS %s", lbl, sas);
            if (idx >= 0) tc_ui_print_sys_tab(ui, (size_t)idx, msg);
            if (ui->active) tui_redraw_bars(ui);
        } else if (p->dm_state != TC_DM_ACTIVE) {
            p->dm_state = TC_DM_INCOMING;
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            int idx = open_dm_tab(ui, p->id, lbl);
            (void)snprintf(msg, sizeof(msg), "%s wants a PQ E2EE DM — type /accept %s or /decline %s", lbl, lbl, lbl);
            if (idx >= 0) tc_ui_print_sys_tab(ui, (size_t)idx, msg);
            if (idx != 0) tc_ui_print_sys_tab(ui, 0, msg);
            if (ui->cur_tab > 0 && (int)ui->cur_tab != idx && !ui->tabs[ui->cur_tab].is_dm) {
                tc_ui_print_sys_tab(ui, ui->cur_tab, msg);
            }
            tui_notify_incoming(ui);
            if (ui->active) tui_redraw_bars(ui);
        }
    } else if (kind == TC_INNER_DM_ACCEPT) {
        if (tc_pair_can_dm(&p->pair) && p->dm_state == TC_DM_OUTGOING) {
            p->dm_state = TC_DM_ACTIVE;
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            char sas[20];
            tc_format_sas(p->pair.sas, sas);
            int idx = open_dm_tab(ui, p->id, lbl);
            (void)snprintf(msg, sizeof(msg), "PQ E2EE DM active with %s | SAS %s", lbl, sas);
            if (idx >= 0) tc_ui_print_sys_tab(ui, (size_t)idx, msg);
            if (ui->active) tui_redraw_bars(ui);
        }
    } else if (kind == TC_INNER_DM_DECLINE) {
        if (tc_pair_can_dm(&p->pair) && p->dm_state == TC_DM_OUTGOING) {
            p->dm_state = TC_DM_NONE;
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            int idx = find_dm_tab_by_peer(ui, p->id);
            (void)snprintf(msg, sizeof(msg), "%s declined your DM request", lbl);
            tc_ui_print_sys_tab(ui, idx >= 0 ? (size_t)idx : 0u, msg);
            if (ui->active) tui_redraw_bars(ui);
        }
    } else if (kind == TC_INNER_DM_TEXT) {
        /* HARD SEPARATE CONSENT + FULL IDENTITY VERIFICATION GATE */
        if (tc_pair_can_dm(&p->pair) && p->dm_state == TC_DM_ACTIVE && dlen > 0) {
            char clean[TC_MSG_MAX + 1u];
            tc_sanitize_text(data, dlen, clean, sizeof(clean));
            if (clean[0]) {
                const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
                int idx = open_dm_tab(ui, p->id, lbl);
                if (idx >= 0) {
                    append_tab_msg(ui, (size_t)idx, (int64_t)time(NULL), lbl, clean);
                    tui_notify_incoming(ui);
                }
            }
            OPENSSL_cleanse(clean, sizeof(clean));
        }
    } else if (kind == TC_INNER_DM_CLOSE) {
        if (!tc_pair_can_dm(&p->pair)) {
            p->pending_dm_offer = 0;
        } else {
            int had_dm = (p->dm_state != TC_DM_NONE);
            p->dm_state = TC_DM_NONE;
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            int idx = find_dm_tab_by_peer(ui, p->id);
            int was_cur = (idx >= 0 && ui->cur_tab == (size_t)idx);
            if (idx >= 0) {
                had_dm = 1;
                wipe_tab(ui, (size_t)idx);
            }
            wipe_dm_input_history(ui, p->id, was_cur);
            if (was_cur) tui_switch_tab(ui, 0);
            else if (ui->active) tui_redraw_bars(ui);
            if (had_dm) {
                (void)snprintf(msg, sizeof(msg), "%s closed the DM (history wiped)", lbl);
                tc_ui_print_sys_tab(ui, 0, msg);
            }
        }
    }

    OPENSSL_cleanse(pt, sizeof(pt));
}

void tc_ui_on_chan_join(tc_client_ui *ui, const uint8_t *body, size_t len) {
    if (!body || len != TC_CHAN_ID_LEN + TC_PEER_ID_LEN) return;
    const uint8_t *cid = body;
    tc_room_peer *p = find_peer_by_id(ui, body + TC_CHAN_ID_LEN);
    if (!p) return;
    peer_add_channel(p, cid);
    int idx = find_chan_tab(ui, cid);
    if (idx >= 0 && tc_pair_can_channel(&p->pair)) {
        send_sender_key(ui, p, &ui->tabs[idx]);
    }
}

void tc_ui_on_chan_part(tc_client_ui *ui, const uint8_t *body, size_t len) {
    if (!body || len != TC_CHAN_ID_LEN + TC_PEER_ID_LEN) return;
    const uint8_t *cid = body;
    tc_room_peer *p = find_peer_by_id(ui, body + TC_CHAN_ID_LEN);
    if (!p) return;
    int was_in = peer_in_channel(p, cid);
    peer_remove_channel(p, cid);
    if (was_in && tc_pair_can_channel(&p->pair)) {
        int idx = find_chan_tab(ui, cid);
        if (idx >= 0) ui->tabs[idx].need_rotate = 1;
    }
}

void tc_ui_on_chan_msg(tc_client_ui *ui, const uint8_t *body, size_t len) {
    if (!body || len <= TC_CHAN_ID_LEN + TC_PEER_ID_LEN + 4u + 8u + TC_GCM_TAG_LEN) return;
    const uint8_t *cid = body;
    const uint8_t *src = body + TC_CHAN_ID_LEN;
    uint32_t kid = get_be32(body + TC_CHAN_ID_LEN + TC_PEER_ID_LEN);
    uint64_t seq = get_be64(body + TC_CHAN_ID_LEN + TC_PEER_ID_LEN + 4u);
    const uint8_t *ct = body + TC_CHAN_ID_LEN + TC_PEER_ID_LEN + 12u;
    size_t ct_len = len - (TC_CHAN_ID_LEN + TC_PEER_ID_LEN + 12u);

    tc_room_peer *p = find_peer_by_id(ui, src);
    /* HARD VERIFICATION GATE: drop channel messages from unverified peers. */
    if (!p || !tc_pair_can_channel(&p->pair)) return;
    int idx = find_chan_tab(ui, cid);
    if (idx < 0) return;
    tc_sender_chain *sc = peer_get_chan_key(p, cid, 0);
    if (!sc) return;

    char raw_nick[TC_NICK_MAX + 1u], raw_text[TC_MSG_MAX + 1u], clean[TC_MSG_MAX + 1u];
    size_t nlen = 0, tlen = 0;
    if (tc_sender_chain_decrypt(sc, cid, src, kid, seq, ct, ct_len,
                                raw_nick, &nlen, raw_text, sizeof(raw_text), &tlen,
                                ui->tabs[idx].has_pw ? ui->tabs[idx].pw_key : NULL) != 0) {
        return;
    }
    tc_sanitize_text((const uint8_t *)raw_text, tlen, clean, sizeof(clean));
    if (clean[0]) {
        const char *disp = p->display_nick[0] ? p->display_nick : raw_nick;
        append_tab_msg(ui, (size_t)idx, (int64_t)time(NULL), disp, clean);
        tui_notify_incoming(ui);
    }
    OPENSSL_cleanse(clean, sizeof(clean));
    OPENSSL_cleanse(raw_text, sizeof(raw_text));
}

void tc_ui_submit_line(tc_client_ui *ui, const char *line, size_t len) {
    if (!ui || !line || len == 0) return;
    char buf[TC_MSG_MAX + 1u];
    if (len > TC_MSG_MAX) len = TC_MSG_MAX;
    memcpy(buf, line, len);
    buf[len] = '\0';

    if (buf[0] == '/') {
        const char *arg = NULL;
        size_t cmd_len = 0;
        while (cmd_len < len && buf[cmd_len] != ' ') cmd_len++;
        if (cmd_len < len) {
            arg = buf + cmd_len;
            while (*arg == ' ') arg++;
            if (!*arg) arg = NULL;
        }
        char msg[TC_MSG_MAX + 1u];

        if ((cmd_len == 5 && strncmp(buf, "/join", 5) == 0) ||
            (cmd_len == 2 && strncmp(buf, "/j", 2) == 0)) {
            if (!arg) { tc_ui_print_sys(ui, "usage: /join <#channel> [password]"); return; }
            char ch[TC_CHAN_NAME_MAX + 2u];
            if (arg[0] == '#') (void)snprintf(ch, sizeof(ch), "%s", arg);
            else (void)snprintf(ch, sizeof(ch), "#%s", arg);
            char *sp = strchr(ch, ' ');
            if (sp) *sp = '\0';
            size_t pw_at = join_password_start(buf, len), pw_end = len;
            while (pw_end > pw_at && buf[pw_end - 1u] == ' ') pw_end--;
            int jrc = tc_ui_join_channel(ui, ch, (const uint8_t *)buf + pw_at, pw_end - pw_at);
            OPENSSL_cleanse(ch, sizeof(ch)); /* may hold part of the password */
            OPENSSL_cleanse(buf, sizeof(buf));
            if (jrc == -2) tc_ui_print_sys(ui, TC_CHAN_PW_ERROR);
            else if (jrc != 0) tc_ui_print_sys(ui, "invalid channel name (use #name, 2-32 chars [a-z0-9._-])");
            return;
        }
        if (cmd_len == 5 && strncmp(buf, "/part", 5) == 0) {
            char ch[TC_CHAN_NAME_MAX + 2u] = {0};
            if (arg) {
                if (arg[0] == '#') (void)snprintf(ch, sizeof(ch), "%s", arg);
                else (void)snprintf(ch, sizeof(ch), "#%s", arg);
                char *sp = strchr(ch, ' ');
                if (sp) *sp = '\0';
            }
            part_channel(ui, ch[0] ? ch : NULL);
            return;
        }
        if (cmd_len == 9 && strncmp(buf, "/channels", 9) == 0) {
            size_t pos = 0;
            sb_str(msg, sizeof(msg), &pos, "channels: ");
            int first = 1;
            for (size_t i = 0; i < TC_MAX_TABS; i++) {
                if (ui->tabs[i].used && !ui->tabs[i].is_dm) {
                    if (!first) sb_str(msg, sizeof(msg), &pos, ", ");
                    sb_str(msg, sizeof(msg), &pos, ui->tabs[i].name);
                    if (ui->tabs[i].has_pw) sb_str(msg, sizeof(msg), &pos, " (password)");
                    first = 0;
                }
            }
            msg[pos < sizeof(msg) ? pos : sizeof(msg) - 1u] = '\0';
            tc_ui_print_sys(ui, msg);
            OPENSSL_cleanse(msg, sizeof(msg));
            return;
        }
        if ((cmd_len == 6 && strncmp(buf, "/users", 6) == 0) ||
            (cmd_len == 4 && strncmp(buf, "/who", 4) == 0)) {
            char my_short[8];
            tc_format_peer_short(ui->my_peer_id, my_short);
            size_t cnt = 1u;
            for (size_t i = 0; i < TC_MAX_PEERS; i++) if (ui->peers[i].used) cnt++;
            size_t pos = 0;
            sb_printf(msg, sizeof(msg), &pos, "peers (%zu): %s (%s, you)", cnt, ui->nick, my_short);
            for (size_t i = 0; i < TC_MAX_PEERS; i++) {
                const tc_room_peer *p = &ui->peers[i];
                if (!p->used) continue;
                char item[128];
                if (p->pair.id_verified) {
                    const char *nm = p->display_nick[0] ? p->display_nick : "(syncing nick)";
                    (void)snprintf(item, sizeof(item), "%s (%s) [VERIFIED]", nm, p->short_id);
                } else if (p->pair.room_verified) {
                    const char *nm = p->display_nick[0] ? p->display_nick : "(syncing nick)";
                    char sas[20];
                    tc_format_sas(p->pair.sas, sas);
                    (void)snprintf(item, sizeof(item), "%s (%s) [SERVER MEMBER | SAS %s]", nm, p->short_id, sas);
                } else if (p->pair.state == TC_PAIR_ST_READY) {
                    char sas[20];
                    tc_format_sas(p->pair.sas, sas);
                    (void)snprintf(item, sizeof(item), "%s [UNVERIFIED: SAS %s]", p->short_id, sas);
                } else {
                    (void)snprintf(item, sizeof(item), "%s [UNVERIFIED: (handshaking)]", p->short_id);
                }
                size_t ilen = strlen(item);
                if (pos > 16u && pos + 3u + ilen > 900u) {
                    msg[pos < sizeof(msg) ? pos : sizeof(msg) - 1u] = '\0';
                    tc_ui_print_sys(ui, msg);
                    pos = 0;
                    sb_printf(msg, sizeof(msg), &pos, "peers (cont): %s", item);
                } else {
                    sb_printf(msg, sizeof(msg), &pos, " | %s", item);
                }
            }
            msg[pos < sizeof(msg) ? pos : sizeof(msg) - 1u] = '\0';
            tc_ui_print_sys(ui, msg);
            OPENSSL_cleanse(msg, sizeof(msg));
            return;
        }
        if (cmd_len == 4 && strncmp(buf, "/sas", 4) == 0) {
            if (!arg) { tc_ui_print_sys(ui, "usage: /sas <nick|#peer_id>"); return; }
            char ref[32];
            (void)snprintf(ref, sizeof(ref), "%s", arg);
            char *sp = strchr(ref, ' ');
            if (sp) *sp = '\0';
            tc_room_peer *p = find_peer_by_ref(ui, ref);
            if (!p) { tc_ui_print_sys(ui, "unknown peer (use /users to list peers)"); return; }
            if (p->pair.state != TC_PAIR_ST_READY) { tc_ui_print_sys(ui, "peer handshake not yet complete"); return; }
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            const char *st = p->pair.id_verified ? "VERIFIED" : (p->pair.room_verified ? "SERVER MEMBER" : "UNVERIFIED");
            char sas[20];
            tc_format_sas(p->pair.sas, sas);
            (void)snprintf(msg, sizeof(msg), "%s (%s) [%s] | SAS %s", lbl, p->short_id, st, sas);
            tc_ui_print_sys(ui, msg);
            OPENSSL_cleanse(msg, sizeof(msg));
            return;
        }
        if (cmd_len == 7 && strncmp(buf, "/invite", 7) == 0) {
            format_invite(ui, msg, sizeof(msg));
            tc_ui_print_sys(ui, msg);
            OPENSSL_cleanse(msg, sizeof(msg));
            return;
        }
        if (cmd_len == 7 && strncmp(buf, "/verify", 7) == 0) {
            if (!arg) { tc_ui_print_sys(ui, "usage: /verify <#peer_id|nick> <XXXX-XXXX-XXXX-XXXX>"); return; }
            const char *sp = strchr(arg, ' ');
            if (!sp) { tc_ui_print_sys(ui, "usage: /verify <#peer_id|nick> <XXXX-XXXX-XXXX-XXXX>"); return; }
            char ref[32];
            size_t rlen = (size_t)(sp - arg);
            if (rlen == 0 || rlen >= sizeof(ref)) { tc_ui_print_sys(ui, "invalid peer ref"); return; }
            memcpy(ref, arg, rlen); ref[rlen] = '\0';
            const char *code = sp + 1;
            while (*code == ' ') code++;
            tc_room_peer *p = find_peer_by_ref(ui, ref);
            if (!p) { tc_ui_print_sys(ui, "unknown peer (use /users to list peers)"); return; }
            if (p->pair.state != TC_PAIR_ST_READY) { tc_ui_print_sys(ui, "peer handshake not yet complete"); return; }
            if (p->pair.id_verified) { tc_ui_print_sys(ui, "peer is already verified"); return; }
            if (!tc_verify_sas_input(p->pair.sas, code)) {
                if (p->pair.room_verified) {
                    tc_ui_print_sys(ui, "verification FAILED: code does not match transcript SAS (peer remains SERVER MEMBER)");
                } else {
                    tc_ui_print_sys(ui, "verification FAILED: code does not match transcript SAS (peer remains UNVERIFIED)");
                }
                return;
            }
            mark_peer_verified(ui, p, "out-of-band SAS");
            if (ui->active) tui_redraw_bars(ui);
            return;
        }
        if ((cmd_len == 3 && strncmp(buf, "/dm", 3) == 0) ||
            (cmd_len == 4 && strncmp(buf, "/msg", 4) == 0)) {
            if (!arg) { tc_ui_print_sys(ui, "usage: /dm <verified-nick|#peer_id>"); return; }
            char ref[32];
            (void)snprintf(ref, sizeof(ref), "%s", arg);
            char *sp = strchr(ref, ' ');
            if (sp) *sp = '\0';
            tc_room_peer *p = find_peer_by_ref(ui, ref);
            if (!p) {
                tc_ui_print_sys(ui, "blocked: peer not found or UNVERIFIED — verify first with /verify <#id> <SAS>");
                return;
            }
            if (!tc_pair_can_dm(&p->pair)) {
                const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
                if (p->pair.room_verified) {
                    (void)snprintf(msg, sizeof(msg),
                                   "blocked: peer %s (%s) is [SERVER MEMBER] — verify first with /verify %s <SAS> to enable /dm",
                                   lbl, p->short_id, p->short_id);
                    tc_ui_print_sys(ui, msg);
                } else {
                    tc_ui_print_sys(ui, "blocked: peer is UNVERIFIED — verify first with /verify <#id> <SAS>");
                }
                return;
            }
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            int idx = open_dm_tab(ui, p->id, lbl);
            if (idx < 0) { tc_ui_print_sys(ui, "max tabs open (use /close or /part first)"); return; }
            if (p->dm_state == TC_DM_ACTIVE) {
                tui_switch_tab(ui, (size_t)idx);
                (void)snprintf(msg, sizeof(msg), "PQ E2EE DM already active with %s", lbl);
                tc_ui_print_sys(ui, msg);
                return;
            }
            p->dm_state = TC_DM_OUTGOING;
            uint8_t inner[1] = { TC_INNER_DM_OFFER };
            send_pair_inner(ui, p, inner, 1u);
            tui_switch_tab(ui, (size_t)idx);
            (void)snprintf(msg, sizeof(msg), "sent DM consent request to %s (waiting for /accept...)", lbl);
            tc_ui_print_sys(ui, msg);
            OPENSSL_cleanse(msg, sizeof(msg));
            return;
        }
        if (cmd_len == 7 && strncmp(buf, "/accept", 7) == 0) {
            tc_room_peer *p = NULL;
            if (arg) {
                char ref[32];
                (void)snprintf(ref, sizeof(ref), "%s", arg);
                char *sp = strchr(ref, ' ');
                if (sp) *sp = '\0';
                p = find_peer_by_ref(ui, ref);
            } else {
                for (size_t i = 0; i < TC_MAX_PEERS; i++) {
                    if (ui->peers[i].used && tc_pair_can_dm(&ui->peers[i].pair) && ui->peers[i].dm_state == TC_DM_INCOMING) {
                        p = &ui->peers[i]; break;
                    }
                }
            }
            if (!p || !tc_pair_can_dm(&p->pair) || p->dm_state != TC_DM_INCOMING) {
                tc_ui_print_sys(ui, "no pending DM consent request from a verified peer");
                return;
            }
            p->dm_state = TC_DM_ACTIVE;
            uint8_t inner[1] = { TC_INNER_DM_ACCEPT };
            send_pair_inner(ui, p, inner, 1u);
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            char sas[20];
            tc_format_sas(p->pair.sas, sas);
            int idx = open_dm_tab(ui, p->id, lbl);
            if (idx >= 0) {
                tui_switch_tab(ui, (size_t)idx);
                (void)snprintf(msg, sizeof(msg), "PQ E2EE DM active with %s | SAS %s", lbl, sas);
                tc_ui_print_sys(ui, msg);
            }
            return;
        }
        if (cmd_len == 8 && strncmp(buf, "/decline", 8) == 0) {
            tc_room_peer *p = NULL;
            if (arg) {
                char ref[32];
                (void)snprintf(ref, sizeof(ref), "%s", arg);
                char *sp = strchr(ref, ' ');
                if (sp) *sp = '\0';
                p = find_peer_by_ref(ui, ref);
            } else {
                for (size_t i = 0; i < TC_MAX_PEERS; i++) {
                    if (ui->peers[i].used && tc_pair_can_dm(&ui->peers[i].pair) && ui->peers[i].dm_state == TC_DM_INCOMING) {
                        p = &ui->peers[i]; break;
                    }
                }
            }
            if (!p || !tc_pair_can_dm(&p->pair) || p->dm_state != TC_DM_INCOMING) {
                tc_ui_print_sys(ui, "no pending DM request to decline");
                return;
            }
            p->dm_state = TC_DM_NONE;
            uint8_t inner[1] = { TC_INNER_DM_DECLINE };
            send_pair_inner(ui, p, inner, 1u);
            const char *lbl = p->display_nick[0] ? p->display_nick : p->short_id;
            int idx = find_dm_tab_by_peer(ui, p->id);
            if (idx >= 0) {
                int was_cur = (ui->cur_tab == (size_t)idx);
                wipe_tab(ui, (size_t)idx);
                wipe_dm_input_history(ui, p->id, was_cur);
                if (was_cur) tui_switch_tab(ui, 0);
                else if (ui->active) tui_redraw_bars(ui);
            }
            (void)snprintf(msg, sizeof(msg), "declined DM request from %s", lbl);
            tc_ui_print_sys_tab(ui, 0, msg);
            return;
        }
        if (cmd_len == 6 && strncmp(buf, "/close", 6) == 0) {
            if (ui->cur_tab == 0) { tc_ui_print_sys(ui, "cannot close #general (use Ctrl-C to exit)"); return; }
            tc_tui_tab *tab = &ui->tabs[ui->cur_tab];
            if (!tab->is_dm) { part_channel(ui, tab->name); return; }
            uint8_t peer_id[TC_PEER_ID_LEN];
            memcpy(peer_id, tab->peer_id, TC_PEER_ID_LEN);
            char name[TC_CHAN_NAME_MAX + 8u];
            (void)snprintf(name, sizeof(name), "%s", tab->name);
            if (!ui->disconnected) {
                tc_room_peer *p = find_peer_by_id(ui, peer_id);
                if (p && tc_pair_can_dm(&p->pair) && p->dm_state != TC_DM_NONE) {
                    p->dm_state = TC_DM_NONE;
                    uint8_t inner[1] = { TC_INNER_DM_CLOSE };
                    send_pair_inner(ui, p, inner, 1u);
                }
            }
            wipe_tab(ui, ui->cur_tab);
            wipe_dm_input_history(ui, peer_id, 1);
            tui_switch_tab(ui, 0);
            (void)snprintf(msg, sizeof(msg), "closed DM with %s (history wiped)", name);
            tc_ui_print_sys_tab(ui, 0, msg);
            return;
        }
        if ((cmd_len == 8 && strncmp(buf, "/general", 8) == 0) ||
            (cmd_len == 2 && strncmp(buf, "/g", 2) == 0)) {
            tui_switch_tab(ui, 0);
            return;
        }
        if (cmd_len == 7 && strncmp(buf, "/switch", 7) == 0) {
            if (!arg) { tc_ui_print_sys(ui, "usage: /switch <#channel|nick>"); return; }
            int match = -1;
            for (size_t i = 0; i < TC_MAX_TABS; i++) {
                if (ui->tabs[i].used && strcasecmp(ui->tabs[i].name, arg) == 0) {
                    if (!ui->tabs[i].is_dm || find_peer_by_id(ui, ui->tabs[i].peer_id) != NULL) {
                        match = (int)i;
                        break;
                    }
                    if (match < 0) match = (int)i;
                }
            }
            if (match >= 0) {
                tui_switch_tab(ui, (size_t)match);
                return;
            }
            tc_ui_print_sys(ui, "no open tab with that name");
            return;
        }
        if (cmd_len == 7 && strncmp(buf, "/notify", 7) == 0) {
            if (!arg) {
                const char *mode_str = "auto (unfocused)";
                if (ui->notify_mode == TC_NOTIFY_ALWAYS) mode_str = "always";
                else if (ui->notify_mode == TC_NOTIFY_OFF) mode_str = "off";
                (void)snprintf(msg, sizeof(msg), "notify: %s — usage: /notify [auto|always|off]", mode_str);
                tc_ui_print_sys(ui, msg);
                return;
            }
            size_t mlen = 0;
            while (arg[mlen] && arg[mlen] != ' ') mlen++;
            if ((mlen == 4u && strncasecmp(arg, "auto", 4u) == 0) ||
                (mlen == 2u && strncasecmp(arg, "on", 2u) == 0)) {
                ui->notify_mode = TC_NOTIFY_AUTO;
                tc_ui_print_sys(ui, "notify set to auto (when unfocused)");
            } else if (mlen == 6u && strncasecmp(arg, "always", 6u) == 0) {
                ui->notify_mode = TC_NOTIFY_ALWAYS;
                tc_ui_print_sys(ui, "notify set to always");
            } else if (mlen == 3u && strncasecmp(arg, "off", 3u) == 0) {
                ui->notify_mode = TC_NOTIFY_OFF;
                tui_clear_focus_unread(ui);
                tc_ui_print_sys(ui, "notify set to off");
            } else {
                tc_ui_print_sys(ui, "usage: /notify [auto|always|off]");
            }
            return;
        }
        if (cmd_len == 5 && strncmp(buf, "/help", 5) == 0) {
            tc_ui_print_sys(ui, "commands: /join <#chan> [password], /part [#chan], /channels, /users, /sas <peer>, /invite, /verify <#id> <SAS>, /dm <nick>, /accept [nick], /decline [nick], /close, /switch <tab>, /notify [auto|always|off] | tabs: Tab, Shift-Tab, ^N, ^P | edit: <-/->, Opt/Ctrl+<-/->, Home/End/^A/^E, Del, ^K, ^U, ^W, Up/Down");
            return;
        }
        tc_ui_print_sys(ui, "unknown command (try /help)");
        return;
    }

    char clean[TC_MSG_MAX + 1u];
    tc_sanitize_text((const uint8_t *)buf, len, clean, sizeof(clean));
    size_t clen = strlen(clean);
    if (clen == 0) { OPENSSL_cleanse(buf, sizeof(buf)); return; }

    if (ui->disconnected) {
        tc_ui_print_sys(ui, "offline — waiting to reconnect (Ctrl-C to quit)");
        OPENSSL_cleanse(clean, sizeof(clean));
        OPENSSL_cleanse(buf, sizeof(buf));
        return;
    }

    tc_tui_tab *tab = &ui->tabs[ui->cur_tab];
    if (!tab->is_dm) {
        if (tab->need_rotate) rotate_channel_key(ui, tab);
        uint8_t pkt[TC_CHAN_ID_LEN + 4u + 8u + TC_MAX_BUCKET + TC_GCM_TAG_LEN];
        uint32_t kid = 0;
        uint64_t seq = 0;
        size_t ct_len = 0;
        if (tc_sender_chain_encrypt(&tab->my_chain, tab->chan_id, ui->my_peer_id,
                                    ui->nick, strlen(ui->nick), clean, clen,
                                    &kid, &seq,
                                    pkt + TC_CHAN_ID_LEN + 12u, TC_MAX_BUCKET + TC_GCM_TAG_LEN, &ct_len,
                                    tab->has_pw ? tab->pw_key : NULL) != 0) {
            tc_ui_print_sys(ui, "failed to encrypt channel message");
            OPENSSL_cleanse(clean, sizeof(clean));
            OPENSSL_cleanse(buf, sizeof(buf));
            return;
        }
        memcpy(pkt, tab->chan_id, TC_CHAN_ID_LEN);
        put_be32(pkt + TC_CHAN_ID_LEN, kid);
        put_be64(pkt + TC_CHAN_ID_LEN + 4u, seq);
        if (ui->send_fn) (void)ui->send_fn(ui->send_ctx, 'C', pkt, TC_CHAN_ID_LEN + 12u + ct_len);
        OPENSSL_cleanse(pkt, TC_CHAN_ID_LEN + 12u + ct_len);
        append_tab_msg(ui, ui->cur_tab, (int64_t)time(NULL), ui->nick, clean);
        OPENSSL_cleanse(clean, sizeof(clean));
        OPENSSL_cleanse(buf, sizeof(buf));
        return;
    }

    tc_room_peer *p = find_peer_by_id(ui, tab->peer_id);
    if (!p) { tc_ui_print_sys(ui, "peer is offline (use /close)"); goto done_send; }
    /* HARD GATE: require BOTH independent identity verification AND explicit DM consent. */
    if (!tc_pair_can_dm(&p->pair)) {
        tc_ui_print_sys(ui, "blocked: peer is not identity-verified — verify first with /verify");
        goto done_send;
    }
    if (p->dm_state == TC_DM_OUTGOING) {
        tc_ui_print_sys(ui, "waiting for peer to /accept DM consent...");
        goto done_send;
    }
    if (p->dm_state == TC_DM_INCOMING) {
        tc_ui_print_sys(ui, "type /accept to consent or /decline to reject this DM");
        goto done_send;
    }
    if (p->dm_state != TC_DM_ACTIVE) {
        tc_ui_print_sys(ui, "DM not active — use /dm <nick> to request consent or /close");
        goto done_send;
    }
    uint8_t inner[1u + TC_MSG_MAX];
    inner[0] = TC_INNER_DM_TEXT;
    memcpy(inner + 1u, clean, clen);
    send_pair_inner(ui, p, inner, 1u + clen);
    OPENSSL_cleanse(inner, 1u + clen);
    append_tab_msg(ui, ui->cur_tab, (int64_t)time(NULL), ui->nick, clean);
done_send:
    OPENSSL_cleanse(clean, sizeof(clean));
    OPENSSL_cleanse(buf, sizeof(buf));
}

static void tui_delete_range(tc_client_ui *ui, size_t start, size_t end) {
    if (end > ui->inlen) end = ui->inlen;
    if (start >= end) return;
    size_t rem = ui->inlen - end;
    if (rem > 0) memmove(ui->input + start, ui->input + end, rem);
    size_t new_len = ui->inlen - (end - start);
    OPENSSL_cleanse(ui->input + new_len, ui->inlen - new_len);
    ui->inlen = new_len;
    ui->input[ui->inlen] = '\0';
    ui->cursor = start;
}

static int tui_insert_byte(tc_client_ui *ui, uint8_t b) {
    if (ui->inlen >= TC_MSG_MAX) return 0;
    if (ui->cursor > ui->inlen) ui->cursor = ui->inlen;
    if (ui->cursor < ui->inlen) {
        memmove(ui->input + ui->cursor + 1u, ui->input + ui->cursor, ui->inlen - ui->cursor);
    }
    ui->input[ui->cursor++] = (char)b;
    ui->inlen++;
    ui->input[ui->inlen] = '\0';
    return 1;
}

static void tui_push_history(tc_client_ui *ui, const char *line, size_t len) {
    if (len == 0) return;
    if (len > TC_MSG_MAX) len = TC_MSG_MAX;
    int is_dm = (ui->tabs[ui->cur_tab].used && ui->tabs[ui->cur_tab].is_dm) ? 1 : 0;
    uint8_t peer_id[TC_PEER_ID_LEN] = {0};
    if (is_dm) memcpy(peer_id, ui->tabs[ui->cur_tab].peer_id, TC_PEER_ID_LEN);
    if (ui->hist_count > 0) {
        size_t last = (ui->hist_head + TC_HIST_MAX - 1u) % TC_HIST_MAX;
        if (strlen(ui->hist[last]) == len && memcmp(ui->hist[last], line, len) == 0 &&
            ui->hist_is_dm[last] == is_dm &&
            (!is_dm || memcmp(ui->hist_peer_id[last], peer_id, TC_PEER_ID_LEN) == 0)) {
            return;
        }
    }
    OPENSSL_cleanse(ui->hist[ui->hist_head], sizeof(ui->hist[ui->hist_head]));
    memcpy(ui->hist[ui->hist_head], line, len);
    ui->hist[ui->hist_head][len] = '\0';
    ui->hist_is_dm[ui->hist_head] = is_dm;
    memcpy(ui->hist_peer_id[ui->hist_head], peer_id, TC_PEER_ID_LEN);
    ui->hist_head = (ui->hist_head + 1u) % TC_HIST_MAX;
    if (ui->hist_count < TC_HIST_MAX) ui->hist_count++;
}

static void tui_set_input(tc_client_ui *ui, const char *src, size_t len) {
    OPENSSL_cleanse(ui->input, sizeof(ui->input));
    if (len > TC_MSG_MAX) len = TC_MSG_MAX;
    if (len > 0) memcpy(ui->input, src, len);
    ui->inlen = len;
    ui->input[ui->inlen] = '\0';
    ui->cursor = ui->inlen;
    ui->view_start = 0;
}

static int tui_history_nav(tc_client_ui *ui, int dir) {
    if (ui->hist_count == 0) return 0;
    if (dir < 0) {
        if (ui->hist_pos == -1) {
            OPENSSL_cleanse(ui->hist_draft, sizeof(ui->hist_draft));
            if (ui->inlen > 0) memcpy(ui->hist_draft, ui->input, ui->inlen);
            ui->hist_draft_len = ui->inlen;
            ui->hist_draft[ui->hist_draft_len] = '\0';
            ui->hist_pos = 0;
        } else if ((size_t)(ui->hist_pos + 1) < ui->hist_count) {
            ui->hist_pos++;
        } else {
            return 0;
        }
        size_t idx = (ui->hist_head + TC_HIST_MAX - 1u - (size_t)ui->hist_pos) % TC_HIST_MAX;
        tui_set_input(ui, ui->hist[idx], strlen(ui->hist[idx]));
        return 1;
    }
    if (ui->hist_pos == -1) return 0;
    if (ui->hist_pos == 0) {
        ui->hist_pos = -1;
        tui_set_input(ui, ui->hist_draft, ui->hist_draft_len);
        OPENSSL_cleanse(ui->hist_draft, sizeof(ui->hist_draft));
        ui->hist_draft_len = 0;
        return 1;
    }
    ui->hist_pos--;
    size_t idx = (ui->hist_head + TC_HIST_MAX - 1u - (size_t)ui->hist_pos) % TC_HIST_MAX;
    tui_set_input(ui, ui->hist[idx], strlen(ui->hist[idx]));
    return 1;
}

static void tui_dispatch_csi(tc_client_ui *ui, uint8_t final, int *dirty) {
    if (ui->esc_len > sizeof(ui->esc_buf) - 1u) return;
    ui->esc_buf[ui->esc_len] = '\0';
    if (ui->esc_len == 0) {
        if (final == 'I') {
            ui->focused = 1;
            ui->focus_seen = 1;
            tui_clear_focus_unread(ui);
            return;
        }
        if (final == 'O') {
            ui->focused = 0;
            ui->focus_seen = 1;
            return;
        }
    }
    tui_note_user_input(ui);
    if (ui->esc_len == 0) {
        if (final == 'D') {
            size_t next = prev_utf8_pos(ui->input, ui->cursor);
            if (next != ui->cursor) { ui->cursor = next; *dirty = 1; }
        } else if (final == 'C') {
            size_t next = next_utf8_pos(ui->input, ui->inlen, ui->cursor);
            if (next != ui->cursor) { ui->cursor = next; *dirty = 1; }
        } else if (final == 'A') {
            if (tui_history_nav(ui, -1)) *dirty = 1;
        } else if (final == 'B') {
            if (tui_history_nav(ui, +1)) *dirty = 1;
        } else if (final == 'H') {
            if (ui->cursor != 0) { ui->cursor = 0; *dirty = 1; }
        } else if (final == 'F') {
            if (ui->cursor != ui->inlen) { ui->cursor = ui->inlen; *dirty = 1; }
        } else if (final == 'Z') {
            tui_cycle_tab(ui, -1);
            *dirty = 0;
        }
        return;
    }

    const char *p = ui->esc_buf;
    if (final == '~') {
        if (strcmp(p, "1") == 0 || strcmp(p, "7") == 0) {
            if (ui->cursor != 0) { ui->cursor = 0; *dirty = 1; }
        } else if (strcmp(p, "4") == 0 || strcmp(p, "8") == 0) {
            if (ui->cursor != ui->inlen) { ui->cursor = ui->inlen; *dirty = 1; }
        } else if (strcmp(p, "3") == 0) {
            if (ui->cursor < ui->inlen) {
                tui_delete_range(ui, ui->cursor, next_utf8_pos(ui->input, ui->inlen, ui->cursor));
                *dirty = 1;
            }
        } else if (strcmp(p, "3;3") == 0 || strcmp(p, "3;5") == 0) {
            if (ui->cursor < ui->inlen) {
                tui_delete_range(ui, ui->cursor, next_word_pos(ui->input, ui->inlen, ui->cursor));
                *dirty = 1;
            }
        }
    } else if (final == 'D') {
        if (strcmp(p, "1;3") == 0 || strcmp(p, "1;5") == 0 || strcmp(p, "3") == 0 || strcmp(p, "5") == 0) {
            size_t next = prev_word_pos(ui->input, ui->cursor);
            if (next != ui->cursor) { ui->cursor = next; *dirty = 1; }
        } else if (strcmp(p, "1;9") == 0) {
            if (ui->cursor != 0) { ui->cursor = 0; *dirty = 1; }
        }
    } else if (final == 'C') {
        if (strcmp(p, "1;3") == 0 || strcmp(p, "1;5") == 0 || strcmp(p, "3") == 0 || strcmp(p, "5") == 0) {
            size_t next = next_word_pos(ui->input, ui->inlen, ui->cursor);
            if (next != ui->cursor) { ui->cursor = next; *dirty = 1; }
        } else if (strcmp(p, "1;9") == 0) {
            if (ui->cursor != ui->inlen) { ui->cursor = ui->inlen; *dirty = 1; }
        }
    } else if (final == 'H') {
        if (ui->cursor != 0) { ui->cursor = 0; *dirty = 1; }
    } else if (final == 'F') {
        if (ui->cursor != ui->inlen) { ui->cursor = ui->inlen; *dirty = 1; }
    }
}

void tc_ui_feed_tty(tc_client_ui *ui, const uint8_t *buf, size_t len, int *stop_out, int *eof_out) {
    int dirty = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = buf[i];
        if (ui->esc_state == 1) {
            if (b == '[') {
                ui->esc_state = 2;
                ui->esc_len = 0;
            } else if (b == 'O') {
                ui->esc_state = 3;
            } else if (b == 'b' || b == 'B') {
                ui->esc_state = 0;
                tui_note_user_input(ui);
                size_t next = prev_word_pos(ui->input, ui->cursor);
                if (next != ui->cursor) { ui->cursor = next; dirty = 1; }
            } else if (b == 'f' || b == 'F') {
                ui->esc_state = 0;
                tui_note_user_input(ui);
                size_t next = next_word_pos(ui->input, ui->inlen, ui->cursor);
                if (next != ui->cursor) { ui->cursor = next; dirty = 1; }
            } else if (b == 'd' || b == 'D') {
                ui->esc_state = 0;
                tui_note_user_input(ui);
                if (ui->cursor < ui->inlen) {
                    tui_delete_range(ui, ui->cursor, next_word_pos(ui->input, ui->inlen, ui->cursor));
                    dirty = 1;
                }
            } else if (b == 0x7fu || b == 0x08u) {
                ui->esc_state = 0;
                tui_note_user_input(ui);
                size_t start = prev_word_pos(ui->input, ui->cursor);
                if (start < ui->cursor) { tui_delete_range(ui, start, ui->cursor); dirty = 1; }
            } else {
                ui->esc_state = 0;
            }
            continue;
        }
        if (ui->esc_state == 2) {
            if (b >= 0x40u && b <= 0x7eu) {
                ui->esc_state = 0;
                tui_dispatch_csi(ui, b, &dirty);
                ui->esc_len = 0;
            } else if (b >= 0x20u && b <= 0x3fu) {
                if (ui->esc_len < sizeof(ui->esc_buf) - 1u) {
                    ui->esc_buf[ui->esc_len++] = (char)b;
                } else {
                    ui->esc_len = sizeof(ui->esc_buf);
                }
            } else {
                ui->esc_state = 0;
                ui->esc_len = 0;
            }
            continue;
        }
        if (ui->esc_state == 3) {
            ui->esc_state = 0;
            tui_note_user_input(ui);
            if (b == 'D') {
                size_t next = prev_utf8_pos(ui->input, ui->cursor);
                if (next != ui->cursor) { ui->cursor = next; dirty = 1; }
            } else if (b == 'C') {
                size_t next = next_utf8_pos(ui->input, ui->inlen, ui->cursor);
                if (next != ui->cursor) { ui->cursor = next; dirty = 1; }
            } else if (b == 'A') {
                if (tui_history_nav(ui, -1)) dirty = 1;
            } else if (b == 'B') {
                if (tui_history_nav(ui, +1)) dirty = 1;
            } else if (b == 'H') {
                if (ui->cursor != 0) { ui->cursor = 0; dirty = 1; }
            } else if (b == 'F') {
                if (ui->cursor != ui->inlen) { ui->cursor = ui->inlen; dirty = 1; }
            }
            continue;
        }

        if (b == 0x1bu) {
            ui->esc_state = 1;
            continue;
        }
        tui_note_user_input(ui);

        if (b == 0x01u) {
            if (ui->cursor != 0) { ui->cursor = 0; dirty = 1; }
        } else if (b == 0x02u) {
            size_t next = prev_utf8_pos(ui->input, ui->cursor);
            if (next != ui->cursor) { ui->cursor = next; dirty = 1; }
        } else if (b == 0x03u) {
            if (stop_out) *stop_out = 1;
            dirty = 0;
            break;
        } else if (b == 0x04u) {
            if (ui->inlen == 0) {
                if (eof_out) *eof_out = 1;
                dirty = 0;
                break;
            }
            if (ui->cursor < ui->inlen) {
                tui_delete_range(ui, ui->cursor, next_utf8_pos(ui->input, ui->inlen, ui->cursor));
                dirty = 1;
            }
        } else if (b == 0x05u) {
            if (ui->cursor != ui->inlen) { ui->cursor = ui->inlen; dirty = 1; }
        } else if (b == 0x06u) {
            size_t next = next_utf8_pos(ui->input, ui->inlen, ui->cursor);
            if (next != ui->cursor) { ui->cursor = next; dirty = 1; }
        } else if (b == 0x09u || b == 0x0eu) {
            tui_cycle_tab(ui, +1);
            dirty = 0;
        } else if (b == 0x0bu) {
            if (ui->cursor < ui->inlen) {
                tui_delete_range(ui, ui->cursor, ui->inlen);
                dirty = 1;
            }
        } else if (b == 0x10u) {
            tui_cycle_tab(ui, -1);
            dirty = 0;
        } else if (b == '\r' || b == '\n') {
            if (ui->inlen > 0) {
                char copy[TC_MSG_MAX + 1u];
                size_t l = ui->inlen;
                memcpy(copy, ui->input, l);
                copy[l] = '\0';
                if (join_password_start(copy, l) == l) tui_push_history(ui, copy, l); /* never keep channel passwords */
                OPENSSL_cleanse(ui->input, sizeof(ui->input));
                ui->inlen = 0;
                ui->cursor = 0;
                ui->view_start = 0;
                ui->hist_pos = -1;
                OPENSSL_cleanse(ui->hist_draft, sizeof(ui->hist_draft));
                ui->hist_draft_len = 0;
                int was_dm = (ui->tabs[ui->cur_tab].used && ui->tabs[ui->cur_tab].is_dm);
                tc_ui_submit_line(ui, copy, l);
                OPENSSL_cleanse(copy, sizeof(copy));
                dirty = 1;
                if (was_dm && !(ui->tabs[ui->cur_tab].used && ui->tabs[ui->cur_tab].is_dm)) {
                    /* Stop processing remaining bytes in a multi-line paste if DM just closed. */
                    break;
                }
            }
        } else if (b == 0x7fu || b == 0x08u) {
            if (ui->cursor > 0) {
                tui_delete_range(ui, prev_utf8_pos(ui->input, ui->cursor), ui->cursor);
                dirty = 1;
            }
        } else if (b == 0x15u) {
            if (ui->cursor > 0) {
                tui_delete_range(ui, 0, ui->cursor);
                dirty = 1;
            }
        } else if (b == 0x17u) {
            size_t start = prev_word_pos(ui->input, ui->cursor);
            if (start < ui->cursor) {
                tui_delete_range(ui, start, ui->cursor);
                dirty = 1;
            }
        } else if (b == 0x0cu) {
            tui_full_redraw(ui);
            dirty = 0;
        } else if (b >= 0x20u && b != 0x7fu) {
            if (tui_insert_byte(ui, b)) dirty = 1;
        }
    }
    if (dirty && ui->active) tui_redraw_input(ui);
}
