#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include "e2ee.h"
#include "relay_map.h"
#include "relay_mux.h"
#include "relay_tls.h"
#include "secret.h"
#include "session.h"
#include "tui.h"

#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define TC_SECRET_MAX        256u
#define TC_MAX_CLIENTS       32u
#define TC_MAX_CHANNELS      16u
#define TC_MAX_PAYLOAD       2048u
#define TC_RBUF_CAP          4096u
#define TC_SRV_WBUF_CAP      524288u
#define TC_CLI_WBUF_CAP      524288u
#define TC_HS_TIMEOUT_MS     20000
#define TC_IO_TIMEOUT_MS     10000
#define TC_RATE_LIMIT_PER_S  512u
#define TC_AUTH_PEER_LIMIT   5u
#define TC_AUTH_TRACK_MAX    128u

enum { ST_FREE = 0, ST_HS = 1, ST_AUTH = 2, ST_ACTIVE = 3 };

typedef struct {
    int fd, state;
    SSL *ssl;
    short r_ev, w_ev;
    int64_t deadline, w_deadline, msg_window;
    unsigned msg_count;
    uint8_t rbuf[TC_RBUF_CAP];
    size_t rlen;
    uint8_t *wbuf;
    size_t wcap, wlen, woff, wretry;
    uint8_t peer_id[TC_PEER_ID_LEN];
    char short_id[8];
    uint8_t bundle[TC_PREKEY_BUNDLE_LEN];
    uint8_t channels[TC_MAX_CHANNELS][TC_CHAN_ID_LEN];
    size_t chan_count;
    uint8_t peer_pub[32];
    int has_peer_pub;
    int is_p2p;
    uint32_t sent_cand_gen;
} conn_t;

typedef struct {
    int used;
    uint8_t derp_pub[32];
    int64_t window;
    unsigned count;
} auth_fail_t;

typedef struct {
    int has_password;
    uint8_t auth_key[32];
    uint8_t auth_tag[32];
    auth_fail_t auth_peers[TC_AUTH_TRACK_MAX];
    tc_relay_mux *mux;
    conn_t clients[TC_MAX_CLIENTS];
} server_t;

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_winch = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }
static void on_winch(int s) { (void)s; g_winch = 1; }

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int set_nonblock(int fd) {
    int f = fcntl(fd, F_GETFL, 0);
    return (f < 0 || fcntl(fd, F_SETFL, f | O_NONBLOCK) < 0) ? -1 : 0;
}

static int parse_u16(const char *s, uint16_t *out) {
    if (!s || !*s || s[0] == '-' || s[0] == '+') return -1;
    char *e = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &e, 10);
    if (errno || !e || *e || v < 1ul || v > 65535ul) return -1;
    *out = (uint16_t)v;
    return 0;
}

static int hmac_tag(const uint8_t key[32], const uint8_t *in, size_t len, uint8_t out[32]) {
    unsigned int olen = 0;
    return (HMAC(EVP_sha256(), key, 32, in, len, out, &olen) != NULL && olen == 32u) ? 0 : -1;
}

static int verify_room_pw(const server_t *srv, const uint8_t *pw, size_t len) {
    if (!srv->has_password) return len == 0;
    uint8_t sum[32];
    if (hmac_tag(srv->auth_key, pw, len, sum) != 0) return 0;
    int ok = (CRYPTO_memcmp(sum, srv->auth_tag, 32u) == 0);
    OPENSSL_cleanse(sum, sizeof(sum));
    return ok && len >= 16u && len <= TC_SECRET_MAX;
}

static int is_ascii_space(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static int read_password_file(const char *path, uint8_t *out, size_t *out_len) {
    uint8_t tmp[TC_SECRET_MAX + 2u];
    char err[256];
    size_t n = 0;
    if (tc_read_secret_file(path, tmp, sizeof(tmp), &n, 1, err, sizeof(err)) != 0) {
        fprintf(stderr, "secret error: %s\n", err);
        return -1;
    }
    if (n < 16u || n > TC_SECRET_MAX) {
        OPENSSL_cleanse(tmp, sizeof(tmp));
        fprintf(stderr, "secret error: password must be 16..%u bytes\n", (unsigned)TC_SECRET_MAX);
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        if (tmp[i] == 0 || tmp[i] == '\r' || tmp[i] == '\n') {
            OPENSSL_cleanse(tmp, sizeof(tmp));
            fprintf(stderr, "secret error: password contains disallowed character\n");
            return -1;
        }
    }
    memcpy(out, tmp, n);
    *out_len = n;
    OPENSSL_cleanse(tmp, sizeof(tmp));
    return 0;
}

static int queue_frame(conn_t *c, uint8_t type, const uint8_t *p, size_t len) {
    if (len > TC_MAX_PAYLOAD) return 0;
    if (c->woff > 0 && c->wlen + 3u + len > c->wcap) {
        memmove(c->wbuf, c->wbuf + c->woff, c->wlen - c->woff);
        c->wlen -= c->woff;
        c->woff = 0;
    }
    if (c->wlen + 3u + len > c->wcap) return 0;
    c->wbuf[c->wlen++] = (uint8_t)(len >> 8);
    c->wbuf[c->wlen++] = (uint8_t)(len & 0xffu);
    c->wbuf[c->wlen++] = type;
    if (len > 0) { memcpy(c->wbuf + c->wlen, p, len); c->wlen += len; }
    if (!c->w_ev) c->w_ev = POLLOUT;
    return 1;
}

static int flush_write(conn_t *c, int64_t now) {
    while (c->wlen > c->woff) {
        size_t rem = c->wlen - c->woff;
        ERR_clear_error();
        size_t requested = c->wretry ? c->wretry : (rem > 16384u ? 16384u : rem);
        int n = SSL_write(c->ssl, c->wbuf + c->woff, (int)requested);
        if (n <= 0) c->wretry = requested;
        else c->wretry = 0;
        if (n > 0) {
            c->woff += (size_t)n;
            if (c->woff == c->wlen) { c->woff = c->wlen = 0; c->w_ev = 0; c->w_deadline = 0; }
            else {
                if (c->woff >= 4096u) {
                    memmove(c->wbuf, c->wbuf + c->woff, c->wlen - c->woff);
                    c->wlen -= c->woff; c->woff = 0;
                }
                c->w_deadline = now + TC_IO_TIMEOUT_MS;
            }
            continue;
        }
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
            c->w_ev = (err == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN;
            if (!c->w_deadline) c->w_deadline = now + TC_IO_TIMEOUT_MS;
            return 1;
        }
        return 0;
    }
    c->w_ev = 0; c->w_deadline = 0;
    return 1;
}

static void conn_close(conn_t *c) {
    if (c->ssl) {
        ERR_clear_error();
        if (SSL_is_init_finished(c->ssl)) (void)SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
        ERR_clear_error();
    }
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
    if (c->wbuf) { OPENSSL_cleanse(c->wbuf, c->wcap); free(c->wbuf); c->wbuf = NULL; }
    OPENSSL_cleanse(c->rbuf, sizeof(c->rbuf));
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

static int srv_auth_allowed(server_t *srv, const uint8_t derp_pub[32], int64_t now) {
    for (size_t i = 0; i < TC_AUTH_TRACK_MAX; i++) {
        if (srv->auth_peers[i].used && sodium_memcmp(srv->auth_peers[i].derp_pub, derp_pub, 32u) == 0) {
            if (now - srv->auth_peers[i].window >= 60000) {
                srv->auth_peers[i].used = 0;
                return 1;
            }
            return srv->auth_peers[i].count < TC_AUTH_PEER_LIMIT;
        }
    }
    return 1;
}

static void srv_record_auth_fail(server_t *srv, const uint8_t derp_pub[32], int64_t now) {
    auth_fail_t *slot = NULL;
    auth_fail_t *expired = NULL;
    for (size_t i = 0; i < TC_AUTH_TRACK_MAX; i++) {
        if (srv->auth_peers[i].used && sodium_memcmp(srv->auth_peers[i].derp_pub, derp_pub, 32u) == 0) {
            slot = &srv->auth_peers[i];
            break;
        }
        if (!srv->auth_peers[i].used && !slot) slot = &srv->auth_peers[i];
        else if (srv->auth_peers[i].used && now - srv->auth_peers[i].window >= 60000 && !expired) {
            expired = &srv->auth_peers[i];
        }
    }
    if (!slot) slot = expired ? expired : &srv->auth_peers[0];
    if (!slot->used || now - slot->window >= 60000 || sodium_memcmp(slot->derp_pub, derp_pub, 32u) != 0) {
        slot->used = 1;
        memcpy(slot->derp_pub, derp_pub, 32u);
        slot->window = now;
        slot->count = 1u;
    } else {
        slot->count++;
    }
}

static void srv_clear_auth_fail(server_t *srv, const uint8_t derp_pub[32]) {
    for (size_t i = 0; i < TC_AUTH_TRACK_MAX; i++) {
        if (srv->auth_peers[i].used && sodium_memcmp(srv->auth_peers[i].derp_pub, derp_pub, 32u) == 0) {
            srv->auth_peers[i].used = 0;
            break;
        }
    }
}

static int srv_peer_in_chan(const conn_t *c, const uint8_t cid[TC_CHAN_ID_LEN]) {
    for (size_t i = 0; i < c->chan_count; i++) {
        if (memcmp(c->channels[i], cid, TC_CHAN_ID_LEN) == 0) return 1;
    }
    return 0;
}

static void srv_drop_client(server_t *srv, conn_t *c) {
    conn_t *q[TC_MAX_CLIENTS];
    size_t qh = 0, qt = 0;
    q[qt++] = c;
    while (qh < qt) {
        conn_t *cur = q[qh++];
        if (cur->state == ST_FREE) continue;
        int was_active = (cur->state == ST_ACTIVE);
        uint8_t departed_id[TC_PEER_ID_LEN];
        char short_id[8];
        if (was_active) {
            memcpy(departed_id, cur->peer_id, TC_PEER_ID_LEN);
            memcpy(short_id, cur->short_id, sizeof(short_id));
        }
        conn_close(cur);
        if (was_active) {
            fprintf(stderr, "* peer %s left\n", short_id);
            for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
                conn_t *peer = &srv->clients[i];
                if (peer->state == ST_ACTIVE && !queue_frame(peer, 'L', departed_id, TC_PEER_ID_LEN)) {
                    if (qt < TC_MAX_CLIENTS) q[qt++] = peer;
                }
            }
        }
    }
}

static conn_t *srv_find_peer_id(server_t *srv, const uint8_t pid[TC_PEER_ID_LEN]) {
    for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
        if (srv->clients[i].state == ST_ACTIVE &&
            memcmp(srv->clients[i].peer_id, pid, TC_PEER_ID_LEN) == 0)
            return &srv->clients[i];
    }
    return NULL;
}

static int srv_handle_frame(server_t *srv, conn_t *c, uint8_t type, const uint8_t *p, size_t len) {
    int64_t now = now_ms();
    if (c->state == ST_AUTH) {
        if (!srv_auth_allowed(srv, c->peer_pub, now)) {
            if (queue_frame(c, 'E', (const uint8_t *)"error", 5u)) (void)flush_write(c, now);
            return 0;
        }
        if (type != 'A' || len < 2u + TC_PREKEY_BUNDLE_LEN) {
            srv_record_auth_fail(srv, c->peer_pub, now);
            if (queue_frame(c, 'E', (const uint8_t *)"error", 5u)) (void)flush_write(c, now);
            return 0;
        }
        size_t plen = ((size_t)p[0] << 8) | p[1];
        int valid_plen = (!srv->has_password && plen == 0) ||
                         (srv->has_password && plen >= 16u && plen <= TC_SECRET_MAX);
        if (!valid_plen || 2u + plen + TC_PREKEY_BUNDLE_LEN != len) {
            srv_record_auth_fail(srv, c->peer_pub, now);
            if (queue_frame(c, 'E', (const uint8_t *)"error", 5u)) (void)flush_write(c, now);
            return 0;
        }

        const uint8_t *pw = p + 2u;
        const uint8_t *bundle_raw = p + 2u + plen;
        int pw_ok = verify_room_pw(srv, pw, plen);
        tc_peer_bundle tmp_bundle;
        int b_ok = (tc_parse_verify_prekey_bundle(bundle_raw, TC_PREKEY_BUNDLE_LEN, &tmp_bundle) == 0);
        if (!pw_ok || !b_ok) {
            srv_record_auth_fail(srv, c->peer_pub, now);
            if (queue_frame(c, 'E', (const uint8_t *)"error", 5u)) (void)flush_write(c, now);
            return 0;
        }
        srv_clear_auth_fail(srv, c->peer_pub);

        /* Assign unique random nonzero 8-byte peer_id. */
        int id_ok = 0;
        for (int tries = 0; tries < 16; tries++) {
            randombytes_buf(c->peer_id, TC_PEER_ID_LEN);
            if (!sodium_is_zero(c->peer_id, TC_PEER_ID_LEN) && !srv_find_peer_id(srv, c->peer_id)) {
                id_ok = 1;
                break;
            }
        }
        if (!id_ok) return 0;
        tc_format_peer_short(c->peer_id, c->short_id);
        memcpy(c->bundle, bundle_raw, TC_PREKEY_BUNDLE_LEN);
        c->state = ST_ACTIVE;
        c->deadline = 0;

        if (!queue_frame(c, 'O', c->peer_id, TC_PEER_ID_LEN)) return 0;

        uint8_t jframe[TC_PEER_ID_LEN + TC_PREKEY_BUNDLE_LEN];
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            conn_t *other = &srv->clients[i];
            if (other == c || other->state != ST_ACTIVE) continue;
            memcpy(jframe, other->peer_id, TC_PEER_ID_LEN);
            memcpy(jframe + TC_PEER_ID_LEN, other->bundle, TC_PREKEY_BUNDLE_LEN);
            if (!queue_frame(c, 'J', jframe, sizeof(jframe))) return 0;
        }
        memcpy(jframe, c->peer_id, TC_PEER_ID_LEN);
        memcpy(jframe + TC_PEER_ID_LEN, c->bundle, TC_PREKEY_BUNDLE_LEN);
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            conn_t *other = &srv->clients[i];
            if (other == c || other->state != ST_ACTIVE) continue;
            if (!queue_frame(other, 'J', jframe, sizeof(jframe))) srv_drop_client(srv, other);
        }

        fprintf(stderr, "* peer %s admitted (blind router)\n", c->short_id);

        if (srv->mux && c->has_peer_pub) {
            uint8_t p2p_key[32];
            if (tc_relay_tls_export_p2p_key(c->ssl, p2p_key) == 0) {
                tc_relay_mux_enable_p2p(srv->mux, c->peer_pub, p2p_key);
                OPENSSL_cleanse(p2p_key, sizeof(p2p_key));
                uint8_t cands[TC_P2P_MAX_CAND_PAYLOAD];
                uint32_t gen = 0;
                size_t clen = tc_relay_mux_local_cands(srv->mux, cands, &gen);
                if (clen > 0) {
                    (void)queue_frame(c, 'X', cands, clen);
                    c->sent_cand_gen = gen;
                }
            }
        }
        return 1;
    }

    if (c->state != ST_ACTIVE) return 0;
    if (now - c->msg_window >= 1000) { c->msg_window = now; c->msg_count = 0; }
    if (++c->msg_count > TC_RATE_LIMIT_PER_S) return 0;

    if (type == 'X') {
        if (srv->mux && c->has_peer_pub && len > 0 && len <= TC_P2P_MAX_CAND_PAYLOAD) {
            tc_relay_mux_add_cands(srv->mux, c->peer_pub, p, len);
        }
        return 1;
    }
    if (type == 'K' || type == 'P') {
        if (len <= TC_PEER_ID_LEN) return 0;
        if (memcmp(p, c->peer_id, TC_PEER_ID_LEN) == 0) return 1;
        conn_t *target = srv_find_peer_id(srv, p);
        if (!target) return 1;
        uint8_t fwd[TC_MAX_PAYLOAD];
        memcpy(fwd, c->peer_id, TC_PEER_ID_LEN);
        memcpy(fwd + TC_PEER_ID_LEN, p + TC_PEER_ID_LEN, len - TC_PEER_ID_LEN);
        (void)queue_frame(target, type, fwd, len);
        OPENSSL_cleanse(fwd, len);
        return 1;
    }
    if (type == '+') {
        if (len != TC_CHAN_ID_LEN) return 0;
        if (srv_peer_in_chan(c, p)) return 1;
        if (c->chan_count >= TC_MAX_CHANNELS) return 1;
        memcpy(c->channels[c->chan_count++], p, TC_CHAN_ID_LEN);
        uint8_t note_j[TC_CHAN_ID_LEN + TC_PEER_ID_LEN], note_o[TC_CHAN_ID_LEN + TC_PEER_ID_LEN];
        memcpy(note_j, p, TC_CHAN_ID_LEN);
        memcpy(note_o, p, TC_CHAN_ID_LEN);
        memcpy(note_o + TC_CHAN_ID_LEN, c->peer_id, TC_PEER_ID_LEN);
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            conn_t *other = &srv->clients[i];
            if (other == c || other->state != ST_ACTIVE || !srv_peer_in_chan(other, p)) continue;
            memcpy(note_j + TC_CHAN_ID_LEN, other->peer_id, TC_PEER_ID_LEN);
            if (!queue_frame(c, '+', note_j, sizeof(note_j))) return 0;
            if (!queue_frame(other, '+', note_o, sizeof(note_o))) srv_drop_client(srv, other);
        }
        return 1;
    }
    if (type == '-') {
        if (len != TC_CHAN_ID_LEN) return 0;
        int found = 0;
        for (size_t i = 0; i < c->chan_count; i++) {
            if (memcmp(c->channels[i], p, TC_CHAN_ID_LEN) == 0) {
                if (i + 1u < c->chan_count)
                    memcpy(c->channels[i], c->channels[c->chan_count - 1u], TC_CHAN_ID_LEN);
                c->chan_count--;
                found = 1;
                break;
            }
        }
        if (!found) return 1;
        uint8_t note[TC_CHAN_ID_LEN + TC_PEER_ID_LEN];
        memcpy(note, p, TC_CHAN_ID_LEN);
        memcpy(note + TC_CHAN_ID_LEN, c->peer_id, TC_PEER_ID_LEN);
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            conn_t *other = &srv->clients[i];
            if (other->state == ST_ACTIVE && srv_peer_in_chan(other, p)) {
                if (!queue_frame(other, '-', note, sizeof(note))) srv_drop_client(srv, other);
            }
        }
        return 1;
    }
    if (type == 'C') {
        if (len <= TC_CHAN_ID_LEN + 4u + 8u + TC_GCM_TAG_LEN || len + TC_PEER_ID_LEN > TC_MAX_PAYLOAD) return 0;
        if (!srv_peer_in_chan(c, p)) return 1;
        uint8_t fwd[TC_MAX_PAYLOAD];
        memcpy(fwd, p, TC_CHAN_ID_LEN);
        memcpy(fwd + TC_CHAN_ID_LEN, c->peer_id, TC_PEER_ID_LEN);
        memcpy(fwd + TC_CHAN_ID_LEN + TC_PEER_ID_LEN, p + TC_CHAN_ID_LEN, len - TC_CHAN_ID_LEN);
        size_t flen = len + TC_PEER_ID_LEN;
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            conn_t *other = &srv->clients[i];
            if (other == c || other->state != ST_ACTIVE || !srv_peer_in_chan(other, p)) continue;
            (void)queue_frame(other, 'C', fwd, flen);
        }
        OPENSSL_cleanse(fwd, flen);
        return 1;
    }
    return 0;
}

static void srv_read(server_t *srv, conn_t *c) {
    for (unsigned reads = 0; reads < 4u; reads++) {
        if (c->rlen == sizeof(c->rbuf)) { srv_drop_client(srv, c); return; }
        ERR_clear_error();
        int n = SSL_read(c->ssl, c->rbuf + c->rlen, (int)(sizeof(c->rbuf) - c->rlen));
        if (n > 0) {
            c->rlen += (size_t)n;
            while (c->rlen >= 3u) {
                size_t flen = ((size_t)c->rbuf[0] << 8) | c->rbuf[1];
                if (flen > TC_MAX_PAYLOAD) { srv_drop_client(srv, c); return; }
                if (c->rlen < 3u + flen) break;
                uint8_t type = c->rbuf[2];
                int ok = srv_handle_frame(srv, c, type, c->rbuf + 3, flen);
                if (!ok || c->state == ST_FREE || c->rlen < 3u + flen) { srv_drop_client(srv, c); return; }
                if (type == 'A') OPENSSL_cleanse(c->rbuf + 3, flen);
                size_t rem = c->rlen - (3u + flen);
                if (rem) memmove(c->rbuf, c->rbuf + 3u + flen, rem);
                c->rlen = rem;
            }
            continue;
        }
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_READ) { c->r_ev = POLLIN; return; }
        if (err == SSL_ERROR_WANT_WRITE) { c->r_ev = POLLOUT; return; }
        srv_drop_client(srv, c);
        return;
    }
}

static int run_server_loop(server_t *srv, SSL_CTX *ctx, tc_relay_mux *mux) {
    int status = 0;
    srv->mux = mux;
    while (!g_stop) {
        struct pollfd pfds[TC_MAX_CLIENTS];
        size_t map[TC_MAX_CLIENTS], nfds = 0;
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            if (srv->clients[i].state != ST_FREE) {
                pfds[nfds].fd = srv->clients[i].fd;
                pfds[nfds].events = srv->clients[i].r_ev | srv->clients[i].w_ev;
                pfds[nfds].revents = 0;
                map[nfds++] = i;
            }
        }
        int pr = (nfds > 0) ? poll(pfds, (nfds_t)nfds, 40) : poll(NULL, 0, 40);
        if (pr < 0 && errno != EINTR) break;
        int64_t now = now_ms();

        for (size_t acc = 0; acc < TC_MAX_CLIENTS; acc++) {
            int cfd = -1;
            uint8_t peer_pub[32];
            int ar = tc_relay_mux_accept(mux, &cfd, peer_pub, 0);
            if (ar < 0) { status = 1; break; }
            if (ar != 0 || cfd < 0) break;
            size_t slot = TC_MAX_CLIENTS;
            for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
                if (srv->clients[i].state == ST_FREE) { slot = i; break; }
            }
            uint8_t *wb = (slot < TC_MAX_CLIENTS) ? malloc(TC_SRV_WBUF_CAP) : NULL;
            SSL *ssl = wb ? SSL_new(ctx) : NULL;
            if (!ssl || set_nonblock(cfd) != 0 || SSL_set_fd(ssl, cfd) != 1) {
                if (ssl) SSL_free(ssl);
                free(wb); close(cfd);
            } else {
                conn_t *c = &srv->clients[slot];
                c->fd = cfd; c->ssl = ssl; c->wbuf = wb; c->wcap = TC_SRV_WBUF_CAP;
                c->state = ST_HS; c->r_ev = POLLIN; c->deadline = now + TC_HS_TIMEOUT_MS;
                c->has_peer_pub = 1;
                memcpy(c->peer_pub, peer_pub, 32u);
            }
        }
        if (status != 0) break;

        for (size_t k = 0; k < nfds; k++) {
            conn_t *c = &srv->clients[map[k]];
            if (c->state == ST_FREE) continue;
            short re = (pr > 0) ? pfds[k].revents : 0;
            if ((re & (POLLERR | POLLHUP | POLLNVAL)) && !(re & (POLLIN | POLLOUT))) {
                srv_drop_client(srv, c); continue;
            }
            if (c->state == ST_HS && (re & c->r_ev)) {
                ERR_clear_error();
                int r = SSL_accept(c->ssl);
                if (r == 1) {
                    if (!tc_relay_tls_is_hybrid(c->ssl)) { conn_close(c); continue; }
                    c->state = ST_AUTH; c->r_ev = POLLIN; c->deadline = now + TC_HS_TIMEOUT_MS;
                } else {
                    int e = SSL_get_error(c->ssl, r);
                    if (e == SSL_ERROR_WANT_READ) c->r_ev = POLLIN;
                    else if (e == SSL_ERROR_WANT_WRITE) c->r_ev = POLLOUT;
                    else { conn_close(c); continue; }
                }
            } else if (c->state >= ST_AUTH && ((re & c->r_ev) || SSL_pending(c->ssl) > 0)) {
                srv_read(srv, c);
            }
            if (c->state != ST_FREE && ((c->deadline && now > c->deadline) ||
                                        (c->w_deadline && now > c->w_deadline)))
                srv_drop_client(srv, c);
        }

        uint8_t local_cands[TC_P2P_MAX_CAND_PAYLOAD];
        uint32_t cand_gen = 0;
        size_t local_clen = tc_relay_mux_local_cands(mux, local_cands, &cand_gen);

        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            conn_t *c = &srv->clients[i];
            if (c->state == ST_ACTIVE && c->has_peer_pub) {
                int p2p = tc_relay_mux_peer_status(mux, c->peer_pub);
                if (p2p != c->is_p2p) {
                    c->is_p2p = p2p;
                    fprintf(stderr, "peer %s: %s\n", c->short_id, p2p ? "P2P" : "DERP (fallback)");
                }
                if (local_clen > 0 && cand_gen != c->sent_cand_gen) {
                    (void)queue_frame(c, 'X', local_cands, local_clen);
                    c->sent_cand_gen = cand_gen;
                }
            }
            if (c->state >= ST_AUTH && c->wlen > c->woff && !flush_write(c, now))
                srv_drop_client(srv, c);
        }
    }
    for (size_t i = 0; i < TC_MAX_CLIENTS; i++) conn_close(&srv->clients[i]);
    return status;
}

static int client_send_frame_cb(void *ctx, uint8_t frame_type, const uint8_t *payload, size_t len) {
    conn_t *c = (conn_t *)ctx;
    return queue_frame(c, frame_type, payload, len) ? 0 : -1;
}

typedef struct {
    const char *map;
    const char *ca;
    const tc_relay_invite *invite;
    int relay_only;
    int p2p_lan;
    const char *session_save_path;
    const char *identity_file;
    const char *trusted_peers;
    const char *start_channel;
    uint8_t *start_pw; /* wiped once used */
    size_t start_pw_len;
} client_conn_cfg;

static int client_dial_once(const client_conn_cfg *cfg, SSL_CTX *ctx,
                            const uint8_t *join_pw, size_t join_len,
                            const tc_local_identity *local_id,
                            int accept_timeout_ms,
                            conn_t *c_out, tc_relay_mux **mux_out) {
    tc_relay_endpoint ep;
    char port[6];
    tc_derp *derp = NULL;
    tc_relay_mux *mux = NULL;
    int fd = -1;

    memset(c_out, 0, sizeof(*c_out));
    c_out->fd = -1;
    *mux_out = NULL;

    if (tc_relay_map_https(cfg->map, cfg->ca, cfg->invite->region, &ep) != 0) return -1;
    (void)snprintf(port, sizeof(port), "%u", (unsigned)ep.port);
    if (tc_derp_open(&derp, ep.host, port, cfg->ca) != 0) return -1;
    if (tc_relay_mux_start(&mux, derp, cfg->invite, &ep, 0, cfg->relay_only, cfg->p2p_lan) != 0) {
        tc_derp_close(derp);
        return -1;
    }
    derp = NULL;
    int acc_rc = 1;
    int64_t acc_dl = now_ms() + accept_timeout_ms;
    while (!g_stop) {
        int64_t rem = acc_dl - now_ms();
        if (rem <= 0) break;
        int step = rem > 200 ? 200 : (int)rem;
        acc_rc = tc_relay_mux_accept(mux, &fd, NULL, step);
        if (acc_rc <= 0) break;
    }
    if (acc_rc != 0 || fd < 0) {
        tc_relay_mux_stop(mux);
        return -1;
    }
    if (set_nonblock(fd) != 0) {
        close(fd);
        tc_relay_mux_stop(mux);
        return -1;
    }

    c_out->fd = fd;
    c_out->wcap = TC_CLI_WBUF_CAP;
    c_out->wbuf = malloc(c_out->wcap);
    c_out->ssl = SSL_new(ctx);
    if (!c_out->wbuf || !c_out->ssl || SSL_set_fd(c_out->ssl, fd) != 1) {
        conn_close(c_out);
        tc_relay_mux_stop(mux);
        return -1;
    }

    int64_t dl = now_ms() + TC_HS_TIMEOUT_MS;
    int hs_ok = 0;
    while (!g_stop) {
        ERR_clear_error();
        int r = SSL_connect(c_out->ssl);
        if (r == 1) { hs_ok = 1; break; }
        int e = SSL_get_error(c_out->ssl, r);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) break;
        int64_t rem = dl - now_ms();
        if (rem <= 0) break;
        int wait = rem > 250 ? 250 : (int)rem;
        struct pollfd p = { .fd = fd, .events = (e == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT };
        int pr = poll(&p, 1, wait);
        if (pr < 0 && errno != EINTR) break;
    }
    X509 *peer = hs_ok ? SSL_get1_peer_certificate(c_out->ssl) : NULL;
    int tls_ok = hs_ok && peer && SSL_get_verify_result(c_out->ssl) == X509_V_OK && tc_relay_tls_is_hybrid(c_out->ssl);
    if (peer) X509_free(peer);
    if (!tls_ok) {
        conn_close(c_out);
        tc_relay_mux_stop(mux);
        return -1;
    }

    /* Send 'A' AUTH frame: pass_len(2) || password || prekey_bundle(1312) — NO nickname! */
    uint8_t auth[2u + TC_SECRET_MAX + TC_PREKEY_BUNDLE_LEN];
    auth[0] = (uint8_t)(join_len >> 8);
    auth[1] = (uint8_t)(join_len & 0xffu);
    if (join_len > 0) memcpy(auth + 2u, join_pw, join_len);
    tc_local_identity_encode_bundle(local_id, auth + 2u + join_len);
    (void)queue_frame(c_out, 'A', auth, 2u + join_len + TC_PREKEY_BUNDLE_LEN);
    OPENSSL_cleanse(auth, sizeof(auth));
    c_out->r_ev = POLLIN;
    *mux_out = mux;
    return 0;
}

static void save_client_session_after_auth(const client_conn_cfg *cfg,
                                           const char *nick,
                                           const uint8_t *room_key,
                                           const char *bare_invite) {
    if (!cfg || !cfg->session_save_path || !cfg->session_save_path[0] || !bare_invite || !bare_invite[0]) return;
    tc_saved_client_session cs;
    memset(&cs, 0, sizeof(cs));
    (void)snprintf(cs.nick, sizeof(cs.nick), "%s", nick);
    if (room_key) {
        if (tc_invite_format_with_room_key(bare_invite, room_key, cs.invite) != 0) return;
    } else {
        (void)snprintf(cs.invite, sizeof(cs.invite), "%s", bare_invite);
    }
    if (cfg->map) (void)snprintf(cs.relay_map, sizeof(cs.relay_map), "%s", cfg->map);
    if (cfg->ca) (void)snprintf(cs.relay_ca, sizeof(cs.relay_ca), "%s", cfg->ca);
    if (cfg->identity_file) (void)snprintf(cs.identity_file, sizeof(cs.identity_file), "%s", cfg->identity_file);
    if (cfg->trusted_peers) (void)snprintf(cs.trusted_peers, sizeof(cs.trusted_peers), "%s", cfg->trusted_peers);
    cs.relay_only = cfg->relay_only;
    cs.p2p_lan = cfg->p2p_lan;
    time_t now = time(NULL);
    if (now > 0) cs.saved_at = (uint64_t)now;
    (void)tc_save_client_session(cfg->session_save_path, &cs);
    tc_saved_client_session_clear(&cs);
}

static int run_client_session(const client_conn_cfg *cfg, SSL_CTX *ctx, const char *nick,
                              uint8_t *join_pw, size_t join_len,
                              tc_local_identity *local_id,
                              const tc_trusted_peers *trusted,
                              const uint8_t *room_key,
                              const char *bare_invite,
                              int generated_room_key) {
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    conn_t c;
    tc_relay_mux *mux = NULL;
    memset(&c, 0, sizeof(c));
    c.fd = -1;

    if (client_dial_once(cfg, ctx, join_pw, join_len, local_id, 20000, &c, &mux) != 0) {
        fprintf(stderr, "invite host was not found or TLS verification failed\n");
        SSL_CTX_free(ctx);
        return 1;
    }

    int authed = 0, ever_authed = 0, offline = 0, server_err = 0;
    int stdin_open = 1, drop_line = 0, rc = 1, cur_p2p = 0;
    uint32_t sent_cand_gen = 0;
    int64_t auth_dl = now_ms() + TC_HS_TIMEOUT_MS, eof_dl = 0;
    int64_t next_retry_ms = 0, backoff_ms = 500;
    char inbuf[TC_MSG_MAX + 1u];
    size_t inlen = 0;
    tc_client_ui *ui = calloc(1, sizeof(*ui));
    if (!ui) { conn_close(&c); if (mux) tc_relay_mux_stop(mux); SSL_CTX_free(ctx); return 1; }
    int stdin_flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    int stdin_is_tty = isatty(STDIN_FILENO);
    if (!stdin_is_tty && stdin_flags >= 0) (void)set_nonblock(STDIN_FILENO);

    while (!g_stop) {
        if (g_winch) {
            g_winch = 0;
            if (ui->active) tc_ui_resize(ui);
        }
        int64_t now = now_ms();

        if (offline) {
            if (!stdin_open) { rc = 0; break; }
            if (!(cfg->invite->flags & TC_INVITE_FLAG_PERSISTENT) && time(NULL) >= (time_t)cfg->invite->expires) {
                tc_ui_print_sys_tab(ui, 0, "invite expired — disconnecting");
                rc = 0;
                break;
            }
            if (now >= next_retry_ms) {
                conn_t nc;
                tc_relay_mux *nmux = NULL;
                if (client_dial_once(cfg, ctx, join_pw, join_len, local_id, 5000, &nc, &nmux) == 0) {
                    c = nc;
                    mux = nmux;
                    offline = 0;
                    authed = 0;
                    cur_p2p = 0;
                    sent_cand_gen = 0;
                    auth_dl = now_ms() + TC_HS_TIMEOUT_MS;
                    continue;
                }
                next_retry_ms = now_ms() + backoff_ms;
                backoff_ms *= 2;
                if (backoff_ms > 15000) backoff_ms = 15000;
            }
            struct pollfd pstdin = { .fd = STDIN_FILENO, .events = POLLIN, .revents = 0 };
            int pr = poll(&pstdin, 1, 50);
            if (pr < 0 && errno != EINTR) break;
            if (pr > 0 && (pstdin.revents & (POLLERR | POLLNVAL)) && !(pstdin.revents & POLLIN)) {
                stdin_open = 0;
            } else if (pr > 0 && (pstdin.revents & (POLLIN | POLLHUP))) {
                uint8_t tmp[512];
                ssize_t r = read(STDIN_FILENO, tmp, sizeof(tmp));
                if (ui->active) {
                    if (r == 0) stdin_open = 0;
                    else if (r > 0) {
                        int stop_req = 0, eof_req = 0;
                        tc_ui_feed_tty(ui, tmp, (size_t)r, &stop_req, &eof_req);
                        if (stop_req) g_stop = 1;
                        if (eof_req) stdin_open = 0;
                    } else if (errno != EAGAIN && errno != EINTR) stdin_open = 0;
                } else {
                    if (r == 0) stdin_open = 0;
                    else if (r > 0) {
                        for (ssize_t i = 0; i < r; i++) {
                            if (tmp[i] == '\n') {
                                while (inlen > 0 && inbuf[inlen - 1u] == '\r') inlen--;
                                if (!drop_line && inlen > 0) tc_ui_submit_line(ui, inbuf, inlen);
                                OPENSSL_cleanse(inbuf, sizeof(inbuf));
                                inlen = 0; drop_line = 0;
                            } else if (!drop_line) {
                                if (inlen < TC_MSG_MAX) inbuf[inlen++] = (char)tmp[i];
                                else drop_line = 1;
                            }
                        }
                    } else if (errno != EAGAIN && errno != EINTR) stdin_open = 0;
                }
                OPENSSL_cleanse(tmp, sizeof(tmp));
            }
            continue;
        }

        if (authed && mux) {
            int p2p = tc_relay_mux_peer_status(mux, cfg->invite->host_key);
            if (p2p != cur_p2p) {
                cur_p2p = p2p;
                if (ui->active) tc_ui_set_transport(ui, p2p);
                else fprintf(stderr, "transport: %s\n", p2p ? "P2P" : "DERP (fallback)");
            }
            uint8_t cands[TC_P2P_MAX_CAND_PAYLOAD];
            uint32_t g = 0;
            size_t clen = tc_relay_mux_local_cands(mux, cands, &g);
            if (clen > 0 && g != sent_cand_gen) {
                (void)queue_frame(&c, 'X', cands, clen);
                sent_cand_gen = g;
            }
        }
        int conn_lost = 0;
        if (!authed && now > auth_dl) {
            if (!ever_authed) { fprintf(stderr, "auth timeout\n"); break; }
            conn_lost = 1;
        }
        if (!conn_lost && c.wlen > c.woff && !flush_write(&c, now)) conn_lost = 1;
        if (!conn_lost && authed && !stdin_open && c.wlen == c.woff) {
            if (!eof_dl) eof_dl = now + 250;
            if (now >= eof_dl) { rc = 0; break; }
        }

        if (!conn_lost) {
            struct pollfd pfds[2];
            nfds_t nfds = 1;
            pfds[0].fd = c.fd; pfds[0].events = c.r_ev | c.w_ev; pfds[0].revents = 0;
            if (authed && stdin_open && (c.wcap - c.wlen) >= TC_MAX_PAYLOAD + 3u) {
                pfds[1].fd = STDIN_FILENO; pfds[1].events = POLLIN; pfds[1].revents = 0; nfds = 2;
            }
            int pr = poll(pfds, nfds, 50);
            if (pr < 0 && errno != EINTR) break;
            if (pr > 0 && (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) &&
                !(pfds[0].revents & (POLLIN | POLLOUT))) {
                conn_lost = 1;
            }

            if (!conn_lost && pr > 0 && (pfds[0].revents & c.r_ev)) {
                int ok = 1;
                for (;;) {
                    ERR_clear_error();
                    int n = SSL_read(c.ssl, c.rbuf + c.rlen, (int)(sizeof(c.rbuf) - c.rlen));
                    if (n > 0) {
                        c.rlen += (size_t)n;
                        while (c.rlen >= 3u) {
                            size_t flen = ((size_t)c.rbuf[0] << 8) | c.rbuf[1];
                            if (flen > TC_MAX_PAYLOAD) { ok = 0; break; }
                            if (c.rlen < 3u + flen) break;
                            uint8_t t = c.rbuf[2], *p = c.rbuf + 3;
                            if (t == 'O' && !authed && flen == TC_PEER_ID_LEN) {
                                authed = 1;
                                backoff_ms = 500;
                                if (c.wlen == c.woff) OPENSSL_cleanse(c.wbuf, c.wcap);
                                int first_connect = !ever_authed;
                                if (first_connect) {
                                    ever_authed = 1;
                                    save_client_session_after_auth(cfg, nick, room_key, bare_invite);
                                    tc_ui_init(ui, nick, p, local_id, trusted, room_key, bare_invite, client_send_frame_cb, &c);
                                } else {
                                    tc_ui_on_reconnect(ui, p, client_send_frame_cb, &c);
                                }
                                if (mux) {
                                    uint8_t p2p_key[32];
                                    if (tc_relay_tls_export_p2p_key(c.ssl, p2p_key) == 0) {
                                        tc_relay_mux_enable_p2p(mux, cfg->invite->host_key, p2p_key);
                                        OPENSSL_cleanse(p2p_key, sizeof(p2p_key));
                                        uint8_t cands[TC_P2P_MAX_CAND_PAYLOAD];
                                        uint32_t g = 0;
                                        size_t clen = tc_relay_mux_local_cands(mux, cands, &g);
                                        if (clen > 0) {
                                            (void)queue_frame(&c, 'X', cands, clen);
                                            sent_cand_gen = g;
                                        }
                                    }
                                }
                                if (first_connect) {
                                    (void)tc_ui_join_channel(ui, "#general", NULL, 0);
                                    if (cfg->start_channel) {
                                        int jrc = tc_ui_join_channel(ui, cfg->start_channel, cfg->start_pw, cfg->start_pw_len);
                                        if (cfg->start_pw) OPENSSL_cleanse(cfg->start_pw, TC_SECRET_MAX);
                                        /* Never fall back to #general with input meant for a private channel. */
                                        if (jrc != 0) { fprintf(stderr, "could not open --channel\n"); server_err = 1; ok = 0; break; }
                                    }
                                    if (ui->active) {
                                        char sh[8], msg[220];
                                        tc_format_peer_short(p, sh);
                                        if (room_key) {
                                            (void)snprintf(msg, sizeof(msg),
                                                           "connected as %s (%s) — blind host, hybrid PQ TLS + E2EE [server-key mode] (type /invite or /help)",
                                                           nick, sh);
                                        } else {
                                            (void)snprintf(msg, sizeof(msg),
                                                           "connected as %s (%s) — blind host, hybrid PQ TLS + E2EE ready (type /help)",
                                                           nick, sh);
                                        }
                                        tc_ui_print_sys(ui, msg);
                                    } else {
                                        fprintf(stderr, "invite host verified via DERP; hybrid TLS ready\n");
                                    }
                                    /* On a TTY, opening start_channel already showed the invite. */
                                    if ((ui->active ? !cfg->start_channel : generated_room_key) && ui->share_invite[0]) {
                                        char smsg[TC_RELAY_INVITE_WITH_KEY_CHARS + 32u];
                                        (void)snprintf(smsg, sizeof(smsg), "Share server invite: %s", ui->share_invite);
                                        tc_ui_print_sys(ui, smsg);
                                        OPENSSL_cleanse(smsg, sizeof(smsg));
                                    }
                                }
                            } else if (t == 'X' && authed && flen > 0 && flen <= TC_P2P_MAX_CAND_PAYLOAD) {
                                if (mux) tc_relay_mux_add_cands(mux, cfg->invite->host_key, p, flen);
                            } else if (t == 'J' && authed) {
                                tc_ui_on_peer_join(ui, p, flen);
                            } else if (t == 'L' && authed) {
                                tc_ui_on_peer_leave(ui, p, flen);
                            } else if (t == 'K' && authed) {
                                tc_ui_on_pair_hs(ui, p, flen);
                            } else if (t == 'P' && authed) {
                                tc_ui_on_pair_msg(ui, p, flen);
                            } else if (t == '+' && authed) {
                                tc_ui_on_chan_join(ui, p, flen);
                            } else if (t == '-' && authed) {
                                tc_ui_on_chan_part(ui, p, flen);
                            } else if (t == 'C' && authed) {
                                tc_ui_on_chan_msg(ui, p, flen);
                            } else if (t == 'E') {
                                char se[TC_MSG_MAX + 1u];
                                tc_sanitize_text(p, flen > TC_MSG_MAX ? TC_MSG_MAX : flen, se, sizeof(se));
                                server_err = 1;
                                if (ever_authed) tc_ui_print_sys_tab(ui, 0, "reconnection rejected by host (authentication failed)");
                                else fprintf(stderr, "server error: %s\n", se);
                                ok = 0; break;
                            } else { ok = 0; break; }
                            size_t rem = c.rlen - (3u + flen);
                            if (rem) memmove(c.rbuf, c.rbuf + 3u + flen, rem);
                            c.rlen = rem;
                            if (c.wlen > c.wcap / 2u && !flush_write(&c, now_ms())) { ok = 0; break; }
                        }
                        if (!ok) break;
                        continue;
                    }
                    int e = SSL_get_error(c.ssl, n);
                    if (e == SSL_ERROR_WANT_READ) { c.r_ev = POLLIN; break; }
                    if (e == SSL_ERROR_WANT_WRITE) { c.r_ev = POLLOUT; break; }
                    if (e == SSL_ERROR_ZERO_RETURN && authed && !stdin_open) rc = 0;
                    ok = 0; break;
                }
                if (!ok) conn_lost = 1;
            }

            if (!conn_lost && pr > 0 && nfds == 2 && (pfds[1].revents & (POLLERR | POLLNVAL)) &&
                !(pfds[1].revents & POLLIN)) {
                stdin_open = 0;
            } else if (!conn_lost && pr > 0 && nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP))) {
                uint8_t tmp[512];
                ssize_t r = read(STDIN_FILENO, tmp, sizeof(tmp));
                if (ui->active) {
                    if (r == 0) {
                        stdin_open = 0;
                    } else if (r > 0) {
                        int stop_req = 0, eof_req = 0;
                        tc_ui_feed_tty(ui, tmp, (size_t)r, &stop_req, &eof_req);
                        if (stop_req) g_stop = 1;
                        if (eof_req) stdin_open = 0;
                    } else if (errno != EAGAIN && errno != EINTR) {
                        stdin_open = 0;
                    }
                } else {
                    if (r == 0) {
                        stdin_open = 0;
                        if (inlen > 0 && !drop_line) tc_ui_submit_line(ui, inbuf, inlen);
                        OPENSSL_cleanse(inbuf, sizeof(inbuf));
                        inlen = 0;
                    } else if (r > 0) {
                        for (ssize_t i = 0; i < r; i++) {
                            if (tmp[i] == '\n') {
                                while (inlen > 0 && inbuf[inlen - 1u] == '\r') inlen--;
                                if (!drop_line && inlen > 0) tc_ui_submit_line(ui, inbuf, inlen);
                                OPENSSL_cleanse(inbuf, sizeof(inbuf));
                                inlen = 0; drop_line = 0;
                            } else if (!drop_line) {
                                if (inlen < TC_MSG_MAX) inbuf[inlen++] = (char)tmp[i];
                                else drop_line = 1;
                            }
                        }
                    } else if (errno != EAGAIN && errno != EINTR) stdin_open = 0;
                }
                OPENSSL_cleanse(tmp, sizeof(tmp));
            }
        }

        if (conn_lost) {
            conn_close(&c);
            if (mux) { tc_relay_mux_stop(mux); mux = NULL; }
            if (!ever_authed) {
                fprintf(stderr, "auth failed\n");
                break;
            }
            if (server_err || !stdin_open || g_stop) {
                if (!server_err && !stdin_open) rc = 0;
                break;
            }
            if (!ui->disconnected) {
                tc_ui_on_disconnect(ui);
            }
            offline = 1;
            next_retry_ms = now_ms() + backoff_ms;
            backoff_ms *= 2;
            if (backoff_ms > 15000) backoff_ms = 15000;
        }
    }

    if (g_stop && ever_authed) rc = 0;
    OPENSSL_cleanse(inbuf, sizeof(inbuf));
    tc_ui_cleanup(ui);
    OPENSSL_cleanse(ui, sizeof(*ui));
    free(ui);
    conn_close(&c);
    if (mux) tc_relay_mux_stop(mux);
    SSL_CTX_free(ctx);
    if (stdin_flags >= 0) (void)fcntl(STDIN_FILENO, F_SETFL, stdin_flags);
    return rc;
}

typedef struct {
    const char *map, *ca, *nick, *password_file, *invite_file, *identity_file, *trusted_peers;
    const char *session_file, *state_file;
    char channel[TC_CHAN_NAME_MAX + 1u];
    const char *channel_password_file;
    uint16_t region;
    int relay_only;
    int p2p_lan;
    int no_save;
    int require_password;
    int persistent;
    int set_map, set_ca, set_nick, set_identity, set_trusted, set_relay_only, set_p2p_lan;
} cli_opts;

static int read_hidden_ex(const char *prompt, uint8_t *out, size_t cap, size_t *n, int is_invite) {
    int fd = open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct termios old, raw;
    if (tcgetattr(fd, &old) != 0) { close(fd); return -1; }
    raw = old;
    raw.c_lflag &= (tcflag_t)~(ECHO | ICANON | IEXTEN);
    raw.c_iflag &= (tcflag_t)~(ICRNL | IXON);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(fd, TCSAFLUSH, &raw) != 0) { close(fd); return -1; }
    if (write(fd, prompt, strlen(prompt)) < 0) {}
    size_t used = 0;
    int ok = 0, overflow = 0;
    while (!g_stop) {
        uint8_t c = 0;
        if (read(fd, &c, 1) != 1) break;
        if (c == 0x03u) { g_stop = 1; ok = 0; break; }
        if (c == 0x7fu || c == 0x08u) { if (used > 0) used--; continue; }
        if (c == '\n' || c == '\r') {
            fd_set rfds;
            struct timeval tv;
            if (is_invite) {
                FD_ZERO(&rfds); FD_SET(fd, &rfds);
                tv.tv_sec = 0; tv.tv_usec = 60000;
                if (select(fd + 1, &rfds, NULL, NULL, &tv) > 0 && FD_ISSET(fd, &rfds)) continue;
            } else {
                for (;;) {
                    FD_ZERO(&rfds); FD_SET(fd, &rfds);
                    tv.tv_sec = 0; tv.tv_usec = 30000;
                    if (select(fd + 1, &rfds, NULL, NULL, &tv) <= 0 || !FD_ISSET(fd, &rfds)) break;
                    uint8_t extra = 0;
                    if (read(fd, &extra, 1) != 1) break;
                    if (extra != '\r' && extra != '\n') {
                        if (used < cap) out[used++] = extra;
                        else overflow = 1;
                    }
                }
            }
            ok = !overflow;
            break;
        }
        if (c == 0) continue;
        if (is_invite && is_ascii_space(c)) continue;
        if (used < cap) out[used++] = c;
        else overflow = 1;
    }
    (void)tcsetattr(fd, TCSAFLUSH, &old);
    if (write(fd, "\n", 1) < 0) {}
    close(fd);
    if (!ok) { OPENSSL_cleanse(out, cap); return -1; }
    if (!is_invite) {
        size_t start = 0;
        while (start < used && is_ascii_space(out[start])) start++;
        while (used > start && is_ascii_space(out[used - 1u])) used--;
        size_t trimmed = used - start;
        if (start > 0 && trimmed > 0) memmove(out, out + start, trimmed);
        if (trimmed < cap) OPENSSL_cleanse(out + trimmed, cap - trimmed);
        used = trimmed;
    }
    *n = used;
    return 0;
}

static int prompt_visible_nick(char out[TC_NICK_MAX + 1u]) {
    if (!isatty(STDIN_FILENO)) {
        fprintf(stderr, "--nick is required (no OS username fallback)\n");
        return -1;
    }
    char line[128];
    for (int attempt = 1; attempt <= 3 && !g_stop; attempt++) {
        fprintf(stderr, "Nickname (1-20 printable ASCII chars, no spaces): ");
        fflush(stderr);
        if (!fgets(line, sizeof(line), stdin)) break;
        size_t len = strlen(line);
        while (len > 0 && is_ascii_space((uint8_t)line[len - 1u])) line[--len] = '\0';
        size_t start = 0;
        while (start < len && is_ascii_space((uint8_t)line[start])) start++;
        size_t n = len - start;
        if (tc_valid_nick(line + start, n)) {
            memcpy(out, line + start, n);
            out[n] = '\0';
            return 0;
        }
        if (attempt < 3) fprintf(stderr, "invalid nickname - try again (%d left)\n", 3 - attempt);
    }
    return -1;
}

static int prompt_room_key(uint8_t room_key_out[TC_ROOM_KEY_BYTES], int *has_rk_out, int *generated_out) {
    *has_rk_out = 0;
    *generated_out = 0;
    OPENSSL_cleanse(room_key_out, TC_ROOM_KEY_BYTES);
    if (!isatty(STDIN_FILENO)) return 0;

    char line[128];
    for (int attempt = 1; attempt <= 3 && !g_stop; attempt++) {
        fprintf(stderr, "Server key? [Enter = generate new, 'none' = manual /verify]: ");
        fflush(stderr);
        if (!fgets(line, sizeof(line), stdin)) {
            OPENSSL_cleanse(line, sizeof(line));
            if (g_stop) return -1;
            return 0;
        }
        size_t len = strlen(line);
        int overflow = (len == sizeof(line) - 1u && line[len - 1u] != '\n');
        if (overflow) {
            int ch;
            while ((ch = fgetc(stdin)) != '\n' && ch != EOF) {}
        }
        while (len > 0 && is_ascii_space((uint8_t)line[len - 1u])) line[--len] = '\0';
        size_t start = 0;
        while (start < len && is_ascii_space((uint8_t)line[start])) start++;
        const char *trimmed = line + start;
        size_t tlen = len - start;

        if (!overflow && tlen == 0) {
            OPENSSL_cleanse(line, sizeof(line));
            randombytes_buf(room_key_out, TC_ROOM_KEY_BYTES);
            *has_rk_out = 1;
            *generated_out = 1;
            return 0;
        }
        if (!overflow && tlen == 4u &&
            (trimmed[0] == 'n' || trimmed[0] == 'N') &&
            (trimmed[1] == 'o' || trimmed[1] == 'O') &&
            (trimmed[2] == 'n' || trimmed[2] == 'N') &&
            (trimmed[3] == 'e' || trimmed[3] == 'E')) {
            OPENSSL_cleanse(line, sizeof(line));
            return 0;
        }
        if (!overflow) {
            const char *cand = (trimmed[0] == '#') ? trimmed + 1 : trimmed;
            if (tc_room_key_parse(cand, room_key_out) == 0) {
                OPENSSL_cleanse(line, sizeof(line));
                *has_rk_out = 1;
                *generated_out = 0;
                return 0;
            }
        }
        OPENSSL_cleanse(line, sizeof(line));
        if (attempt < 3) {
            fprintf(stderr, "invalid choice (press Enter for new server key, or type 'none') - try again (%d left)\n", 3 - attempt);
        }
    }
    return -1;
}

typedef void (*tc_delete_entry_fn)(void *ctx, size_t idx);

static void print_session_picker_list(int is_host, char lines[][192], size_t count) {
    if (is_host) fprintf(stderr, "%s\n", count == 1u ? "Saved host session found:" : "Saved host sessions:");
    else fprintf(stderr, "%s\n", count == 1u ? "Saved session found:" : "Saved sessions:");
    for (size_t i = 0; i < count; i++) {
        fprintf(stderr, "  [%zu] %s\n", i + 1u, lines[i]);
    }
}

/* Returns picked index >= 0, -1 for new session, -2 for abort (Ctrl-C / EOF). */
static int prompt_saved_session_picker(int is_host, char lines[][192], size_t count,
                                       tc_delete_entry_fn on_delete, void *del_ctx) {
    if (count == 0) return -1;
    print_session_picker_list(is_host, lines, count);
    char line[64];
    int invalid_attempts = 0;
    while (count > 0 && !g_stop) {
        if (count == 1u) {
            fprintf(stderr, "%s", is_host
                ? "Resume saved host session or start new? [Enter = resume #1, 'n' = new server, 'd' = delete]: "
                : "Join saved session or start new? [Enter = rejoin #1, 'n' = new, 'd' = delete]: ");
        } else {
            fprintf(stderr, is_host
                ? "Select host session [1-%zu, Enter = 1, 'n' = new server, 'd <num>' = delete, 'da' = delete all]: "
                : "Select session [1-%zu, Enter = 1, 'n' = new, 'd <num>' = delete, 'da' = delete all]: ", count);
        }
        fflush(stderr);
        if (!fgets(line, sizeof(line), stdin)) return -2;
        size_t len = strlen(line);
        while (len > 0 && is_ascii_space((uint8_t)line[len - 1u])) line[--len] = '\0';
        size_t start = 0;
        while (start < len && is_ascii_space((uint8_t)line[start])) start++;
        const char *s = line + start;
        size_t n = len - start;

        if (n == 0 || strcasecmp(s, "y") == 0 || strcasecmp(s, "yes") == 0 ||
            strcasecmp(s, "r") == 0 || strcasecmp(s, "rejoin") == 0 || strcasecmp(s, "resume") == 0) {
            return 0;
        }
        if (strcasecmp(s, "n") == 0 || strcasecmp(s, "new") == 0) return -1;
        if (strcasecmp(s, "da") == 0 || strcasecmp(s, "delete all") == 0) {
            while (count > 0) {
                count--;
                if (on_delete) on_delete(del_ctx, count);
            }
            return -1;
        }
        if (s[0] >= '0' && s[0] <= '9') {
            char *ep = NULL;
            errno = 0;
            unsigned long v = strtoul(s, &ep, 10);
            if (errno == 0 && ep && *ep == '\0' && v >= 1ul && v <= (unsigned long)count) {
                return (int)(v - 1ul);
            }
        }
        if (strcasecmp(s, "d") == 0 || strcasecmp(s, "del") == 0 || strcasecmp(s, "delete") == 0) {
            if (count == 1u) {
                if (on_delete) on_delete(del_ctx, 0u);
                return -1;
            }
        } else {
            const char *arg = NULL;
            if ((strncasecmp(s, "d ", 2u) == 0)) arg = s + 2;
            else if (strncasecmp(s, "del ", 4u) == 0) arg = s + 4;
            else if (strncasecmp(s, "delete ", 7u) == 0) arg = s + 7;
            if (arg) {
                while (*arg && is_ascii_space((uint8_t)*arg)) arg++;
                if (arg[0] >= '0' && arg[0] <= '9') {
                    char *ep = NULL;
                    errno = 0;
                    unsigned long v = strtoul(arg, &ep, 10);
                    if (errno == 0 && ep && *ep == '\0' && v >= 1ul && v <= (unsigned long)count) {
                        size_t idx = (size_t)(v - 1ul);
                        if (on_delete) on_delete(del_ctx, idx);
                        if (idx + 1u < count) {
                            memmove(lines[idx], lines[idx + 1u], (count - idx - 1u) * sizeof(lines[0]));
                        }
                        count--;
                        if (count == 0) return -1;
                        print_session_picker_list(is_host, lines, count);
                        continue;
                    }
                }
            }
        }
        invalid_attempts++;
        if (invalid_attempts >= 3) return -1;
        fprintf(stderr, "invalid choice - try again (%d left)\n", 3 - invalid_attempts);
    }
    return g_stop ? -2 : -1;
}

typedef struct {
    tc_saved_host_entry *entries;
    size_t *count;
} host_del_ctx_t;

static void delete_host_entry_cb(void *ctx, size_t idx) {
    host_del_ctx_t *dc = (host_del_ctx_t *)ctx;
    if (idx >= *dc->count) return;
    tc_delete_private_file(dc->entries[idx].path);
    tc_saved_host_entry_clear(&dc->entries[idx]);
    if (idx + 1u < *dc->count) {
        memmove(&dc->entries[idx], &dc->entries[idx + 1u], (*dc->count - idx - 1u) * sizeof(dc->entries[0]));
    }
    (*dc->count)--;
    tc_saved_host_entry_clear(&dc->entries[*dc->count]);
}

typedef struct {
    tc_saved_client_entry *entries;
    size_t *count;
} client_del_ctx_t;

static void delete_client_entry_cb(void *ctx, size_t idx) {
    client_del_ctx_t *dc = (client_del_ctx_t *)ctx;
    if (idx >= *dc->count) return;
    tc_delete_private_file(dc->entries[idx].path);
    tc_saved_client_entry_clear(&dc->entries[idx]);
    if (idx + 1u < *dc->count) {
        memmove(&dc->entries[idx], &dc->entries[idx + 1u], (*dc->count - idx - 1u) * sizeof(dc->entries[0]));
    }
    (*dc->count)--;
    tc_saved_client_entry_clear(&dc->entries[*dc->count]);
}

static int cli_opts_parse(cli_opts *o, int argc, char **argv, int host) {
    memset(o, 0, sizeof(*o));
    o->map = TC_RELAY_MAP_URL;
    o->region = 301;
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--relay-only") == 0) { o->relay_only = 1; o->set_relay_only = 1; continue; }
        if (strcmp(a, "--p2p-lan") == 0) { o->p2p_lan = 1; o->set_p2p_lan = 1; continue; }
        if (strcmp(a, "--no-save") == 0) { o->no_save = 1; continue; }
        if (host && strcmp(a, "--require-password") == 0) { o->require_password = 1; continue; }
        if (host && strcmp(a, "--persistent") == 0) { o->persistent = 1; continue; }
        if (i + 1 >= argc) return -1;
        const char *v = argv[++i];
        if (strcmp(a, "--relay-map") == 0) { o->map = v; o->set_map = 1; }
        else if (strcmp(a, "--relay-ca-file") == 0) { o->ca = v; o->set_ca = 1; }
        else if (strcmp(a, "--password-file") == 0) o->password_file = v;
        else if (host && strcmp(a, "--region") == 0) { if (parse_u16(v, &o->region) != 0) return -1; }
        else if (host && strcmp(a, "--state-file") == 0) o->state_file = v;
        else if (!host && strcmp(a, "--nick") == 0) { o->nick = v; o->set_nick = 1; }
        else if (!host && strcmp(a, "--invite-file") == 0) o->invite_file = v;
        else if (!host && strcmp(a, "--identity-file") == 0) { o->identity_file = v; o->set_identity = 1; }
        else if (!host && strcmp(a, "--trusted-peers") == 0) { o->trusted_peers = v; o->set_trusted = 1; }
        else if (!host && strcmp(a, "--session-file") == 0) o->session_file = v;
        else if (!host && strcmp(a, "--channel-password-file") == 0) o->channel_password_file = v;
        else if (!host && strcmp(a, "--channel") == 0) {
            int n = snprintf(o->channel, sizeof(o->channel), "#%s", v[0] == '#' ? v + 1 : v);
            if (n < 0 || (size_t)n >= sizeof(o->channel) || !tc_valid_channel_name(o->channel, (size_t)n)) {
                fprintf(stderr, "invalid --channel (use #name, 2-32 chars [a-z0-9._-])\n");
                return -1;
            }
        }
        else return -1;
    }
    if (!host && o->nick && !tc_valid_nick(o->nick, strlen(o->nick))) return -1;
    return 0;
}

static int cli_read_password(const char *file, const char *prompt, uint8_t *secret, size_t *n) {
    if (file) return read_password_file(file, secret, n);
    for (int attempt = 1; attempt <= 3 && !g_stop; attempt++) {
        size_t len = 0;
        if (read_hidden_ex(prompt, secret, TC_SECRET_MAX, &len, 0) == 0 && len >= 16u) {
            *n = len;
            return 0;
        }
        OPENSSL_cleanse(secret, TC_SECRET_MAX);
        if (g_stop) break;
        if (attempt < 3) {
            fprintf(stderr, "invalid password (must be 16..%u characters) - try again (%d left)\n",
                    (unsigned)TC_SECRET_MAX, 3 - attempt);
        }
    }
    return -1;
}

static void sleep_interruptible_ms(int64_t ms) {
    int64_t end = now_ms() + ms;
    while (!g_stop) {
        int64_t rem = end - now_ms();
        if (rem <= 0) break;
        int wait = rem > 100 ? 100 : (int)rem;
        (void)poll(NULL, 0, wait);
    }
}

static int run_relay_cli(int argc, char **argv, int host) {
    cli_opts o;
    if (cli_opts_parse(&o, argc, argv, host) != 0) {
        fprintf(stderr, "invalid options\n");
        return 2;
    }
    if (o.persistent && (!o.state_file || !*o.state_file || o.no_save)) {
        fprintf(stderr, "--persistent requires --state-file and cannot be combined with --no-save\n");
        return 2;
    }

    int is_tty = isatty(STDIN_FILENO);
    time_t now = time(NULL);
    if (now <= 0) return 1;
    uint8_t channel_pw[TC_SECRET_MAX] = {0};
    size_t channel_pw_len = 0;
    if (o.channel_password_file) {
        if (!o.channel[0]) {
            fprintf(stderr, "--channel-password-file requires --channel\n");
            return 2;
        }
        if (read_password_file(o.channel_password_file, channel_pw, &channel_pw_len) != 0) return 1;
        if (!tc_valid_channel_password(o.channel, channel_pw, channel_pw_len)) {
            OPENSSL_cleanse(channel_pw, sizeof(channel_pw));
            fprintf(stderr, "%s\n", TC_CHAN_PW_ERROR);
            return 2;
        }
    }

    char nick_buf[TC_NICK_MAX + 1u] = {0};
    char map_buf[TC_SESSION_PATH_MAX] = {0};
    char ca_buf[TC_SESSION_PATH_MAX] = {0};
    char id_buf[TC_SESSION_PATH_MAX] = {0};
    char tp_buf[TC_SESSION_PATH_MAX] = {0};
    char session_path[TC_SESSION_PATH_MAX] = {0};
    char sessions_dir[TC_SESSION_PATH_MAX] = {0};
    char state_path[TC_SESSION_PATH_MAX] = {0};
    char host_sessions_dir[TC_SESSION_PATH_MAX] = {0};
    int host_require_password = 0;

    (void)snprintf(map_buf, sizeof(map_buf), "%s", o.map);
    if (o.ca) (void)snprintf(ca_buf, sizeof(ca_buf), "%s", o.ca);
    if (o.identity_file) (void)snprintf(id_buf, sizeof(id_buf), "%s", o.identity_file);
    if (o.trusted_peers) (void)snprintf(tp_buf, sizeof(tp_buf), "%s", o.trusted_peers);

    tc_local_identity local_id;
    memset(&local_id, 0, sizeof(local_id));
    int has_local_id = 0;
    tc_trusted_peers trusted;
    memset(&trusted, 0, sizeof(trusted));
    char err[256];

    tc_relay_invite invite = {0};
    tc_saved_host_state *pending_host_state = NULL;
    uint8_t derp_priv[32] = {0};
    tc_derp *derp = NULL;
    tc_relay_mux *mux = NULL;
    SSL_CTX *ctx = NULL;
    server_t srv = {0};
    tc_relay_endpoint ep;
    uint8_t join_pw[TC_SECRET_MAX] = {0};
    size_t join_len = 0;
    uint8_t room_key[TC_ROOM_KEY_BYTES] = {0};
    int has_room_key = 0, generated_room_key = 0;
    char bare_invite[TC_RELAY_INVITE_CHARS + 1] = {0};
    char token[TC_RELAY_INVITE_INPUT_MAX + 2] = {0}, port[6];
    int rc = 1;
    int curl_inited = 0;

    if (host) {
        if (!o.no_save) {
            if (o.state_file) (void)snprintf(state_path, sizeof(state_path), "%s", o.state_file);
            else if (is_tty) (void)tc_default_session_path("host-sessions", host_sessions_dir, sizeof(host_sessions_dir));
        }
        int resumed = 0;
        if (state_path[0] || host_sessions_dir[0]) {
            tc_saved_host_entry *entries = calloc(TC_MAX_SAVED_SESSIONS, sizeof(*entries));
            size_t ecount = 0;
            if (entries) {
                if (state_path[0]) {
                    if (tc_load_host_state(state_path, (uint64_t)now, &entries[0].state) == 0) {
                        SHA256(entries[0].state.tls_cert_der, entries[0].state.tls_cert_der_len, entries[0].pin);
                        (void)snprintf(entries[0].path, sizeof(entries[0].path), "%s", state_path);
                        ecount = 1u;
                    }
                } else {
                    char legacy[TC_SESSION_PATH_MAX] = {0};
                    (void)tc_default_session_path("host-session", legacy, sizeof(legacy));
                    ecount = tc_list_host_states(host_sessions_dir, legacy[0] ? legacy : NULL, (uint64_t)now,
                                                 entries, TC_MAX_SAVED_SESSIONS);
                }
            }
            if (o.persistent && (ecount == 0 || !entries[0].state.persistent)) {
                /* Never replace an unusable persistent identity with a new invite. */
                struct stat st;
                if (!entries || ecount > 0 || lstat(state_path, &st) == 0 || errno != ENOENT) {
                    fprintf(stderr, ecount > 0 ? "--state-file holds an expiring server; use a new path for --persistent\n"
                                               : "cannot resume persistent server from existing --state-file\n");
                    if (ecount > 0) tc_saved_host_entry_clear(&entries[0]);
                    free(entries);
                    goto finish;
                }
            }
            if (entries && ecount > 0) {
                int picked = 0;
                if (is_tty && !o.persistent) {
                    char (*lines)[192] = calloc(ecount, sizeof(*lines));
                    if (lines) {
                        for (size_t i = 0; i < ecount; i++)
                            tc_format_host_session_line(&entries[i], (uint64_t)now, lines[i], sizeof(lines[i]));
                        host_del_ctx_t dctx = { entries, &ecount };
                        picked = prompt_saved_session_picker(1, lines, ecount, delete_host_entry_cb, &dctx);
                        free(lines);
                    }
                }
                if (g_stop || picked == -2) {
                    for (size_t i = 0; i < TC_MAX_SAVED_SESSIONS; i++) tc_saved_host_entry_clear(&entries[i]);
                    free(entries);
                    rc = g_stop ? 0 : 1;
                    goto finish;
                }
                if (picked >= 0 && (size_t)picked < ecount) {
                    tc_saved_host_entry *chosen = &entries[picked];
                    tc_saved_host_state *saved = &chosen->state;
                    if (!saved->require_password && (o.require_password || o.password_file)) {
                        fprintf(stderr, "cannot add a server password to a passwordless saved host session (start a new server instead)\n");
                        for (size_t i = 0; i < TC_MAX_SAVED_SESSIONS; i++) tc_saved_host_entry_clear(&entries[i]);
                        free(entries);
                        goto finish;
                    }
                    SSL_CTX *lctx = tc_relay_tls_host_load(saved->tls_ed25519_seed, saved->tls_cert_der,
                                                           saved->tls_cert_der_len, invite.host_cert_pin);
                    if (!lctx && o.persistent) {
                        fprintf(stderr, "cannot resume persistent server: invalid saved host TLS state\n");
                        for (size_t i = 0; i < TC_MAX_SAVED_SESSIONS; i++) tc_saved_host_entry_clear(&entries[i]);
                        free(entries);
                        goto finish;
                    } else if (!lctx) {
                        fprintf(stderr, "warning: could not resume saved host TLS state; starting new server\n");
                    } else {
                        invite.region = saved->region;
                        invite.expires = saved->expires;
                        memcpy(invite.admission_secret, saved->admission_secret, 32u);
                        memcpy(derp_priv, saved->derp_priv, 32u);
                        if (saved->require_password) {
                            invite.flags |= TC_INVITE_FLAG_PASSWORD;
                            host_require_password = 1;
                        }
                        if (saved->persistent) invite.flags |= TC_INVITE_FLAG_PERSISTENT;
                        ctx = lctx;
                        if (!o.set_map && saved->relay_map[0]) (void)snprintf(map_buf, sizeof(map_buf), "%s", saved->relay_map);
                        if (!o.set_ca && saved->relay_ca[0]) (void)snprintf(ca_buf, sizeof(ca_buf), "%s", saved->relay_ca);
                        if (!o.set_relay_only) o.relay_only = saved->relay_only;
                        if (!o.set_p2p_lan) o.p2p_lan = saved->p2p_lan;
                        (void)snprintf(state_path, sizeof(state_path), "%s", chosen->path);
                        saved->saved_at = (uint64_t)now;
                        (void)tc_save_host_state(state_path, saved);
                        resumed = 1;
                        char tag[9], exp_str[32];
                        tc_room_tag_from_pin(invite.host_cert_pin, tag);
                        tc_format_expiry(invite.expires, (uint64_t)now, exp_str, sizeof(exp_str));
                        fprintf(stderr, "resuming saved host session (server %s, region %u, %s)\n",
                                tag, (unsigned)invite.region, exp_str);
                    }
                }
            }
            if (entries) {
                for (size_t i = 0; i < TC_MAX_SAVED_SESSIONS; i++) tc_saved_host_entry_clear(&entries[i]);
                free(entries);
            }
        }
        if (!resumed) {
            host_require_password = (o.require_password || o.password_file != NULL) ? 1 : 0;
            invite.region = o.region;
            invite.expires = o.persistent ? 0u : (uint64_t)now + 7u * 24u * 60u * 60u;
            invite.flags = host_require_password ? TC_INVITE_FLAG_PASSWORD : 0u;
            if (o.persistent) invite.flags |= TC_INVITE_FLAG_PERSISTENT;
            randombytes_buf(invite.admission_secret, sizeof(invite.admission_secret));
            randombytes_buf(derp_priv, sizeof(derp_priv));
            tc_saved_host_state *hs = calloc(1, sizeof(*hs));
            if (!hs) goto finish;
            ctx = tc_relay_tls_host_ex(o.persistent, invite.host_cert_pin, hs->tls_ed25519_seed,
                                       hs->tls_cert_der, sizeof(hs->tls_cert_der), &hs->tls_cert_der_len);
            if (!state_path[0] && host_sessions_dir[0]) {
                (void)tc_session_file_path_in_dir(host_sessions_dir, invite.host_cert_pin, state_path, sizeof(state_path));
            }
            if (ctx && state_path[0]) {
                hs->region = invite.region;
                hs->expires = invite.expires;
                hs->persistent = o.persistent;
                memcpy(hs->admission_secret, invite.admission_secret, 32u);
                memcpy(hs->derp_priv, derp_priv, 32u);
                (void)snprintf(hs->relay_map, sizeof(hs->relay_map), "%s", map_buf);
                (void)snprintf(hs->relay_ca, sizeof(hs->relay_ca), "%s", ca_buf);
                hs->relay_only = o.relay_only;
                hs->p2p_lan = o.p2p_lan;
                hs->require_password = host_require_password;
                hs->saved_at = (uint64_t)now;
                pending_host_state = hs;
            } else {
                tc_saved_host_state_clear(hs);
                free(hs);
            }
        }
        if ((invite.flags & TC_INVITE_FLAG_PERSISTENT) && !host_require_password)
            fprintf(stderr, "warning: persistent server without a password - anyone who obtains this invite can join until you replace the server\n");
    } else {
        if (!o.no_save) {
            if (o.session_file) (void)snprintf(session_path, sizeof(session_path), "%s", o.session_file);
            else if (is_tty) (void)tc_default_session_path("sessions", sessions_dir, sizeof(sessions_dir));
        }
        int resumed_client = 0;
        if (!o.invite_file && (session_path[0] || sessions_dir[0])) {
            tc_saved_client_entry *entries = calloc(TC_MAX_SAVED_SESSIONS, sizeof(*entries));
            size_t ecount = 0;
            if (entries) {
                if (session_path[0]) {
                    if (tc_load_client_session(session_path, (uint64_t)now, &entries[0].session,
                                               &entries[0].inv, entries[0].room_key, &entries[0].has_room_key) == 0) {
                        (void)snprintf(entries[0].path, sizeof(entries[0].path), "%s", session_path);
                        ecount = 1u;
                    }
                } else {
                    char legacy[TC_SESSION_PATH_MAX] = {0};
                    (void)tc_default_session_path("client-session", legacy, sizeof(legacy));
                    ecount = tc_list_client_sessions(sessions_dir, legacy[0] ? legacy : NULL, (uint64_t)now,
                                                     entries, TC_MAX_SAVED_SESSIONS);
                }
            }
            if (entries && ecount > 0) {
                int picked = 0;
                if (is_tty) {
                    char (*lines)[192] = calloc(ecount, sizeof(*lines));
                    if (lines) {
                        for (size_t i = 0; i < ecount; i++)
                            tc_format_client_session_line(&entries[i], (uint64_t)now, lines[i], sizeof(lines[i]));
                        client_del_ctx_t dctx = { entries, &ecount };
                        picked = prompt_saved_session_picker(0, lines, ecount, delete_client_entry_cb, &dctx);
                        free(lines);
                    }
                }
                if (g_stop || picked == -2) {
                    for (size_t i = 0; i < TC_MAX_SAVED_SESSIONS; i++) tc_saved_client_entry_clear(&entries[i]);
                    free(entries);
                    rc = g_stop ? 0 : 1;
                    goto finish;
                }
                if (picked >= 0 && (size_t)picked < ecount) {
                    tc_saved_client_entry *chosen = &entries[picked];
                    invite = chosen->inv;
                    memcpy(room_key, chosen->room_key, TC_ROOM_KEY_BYTES);
                    has_room_key = chosen->has_room_key;
                    memcpy(bare_invite, chosen->session.invite, TC_RELAY_INVITE_CHARS);
                    bare_invite[TC_RELAY_INVITE_CHARS] = '\0';
                    if (!o.set_nick) (void)snprintf(nick_buf, sizeof(nick_buf), "%s", chosen->session.nick);
                    if (!o.set_map && chosen->session.relay_map[0]) (void)snprintf(map_buf, sizeof(map_buf), "%s", chosen->session.relay_map);
                    if (!o.set_ca && chosen->session.relay_ca[0]) (void)snprintf(ca_buf, sizeof(ca_buf), "%s", chosen->session.relay_ca);
                    if (!o.set_identity && chosen->session.identity_file[0]) (void)snprintf(id_buf, sizeof(id_buf), "%s", chosen->session.identity_file);
                    if (!o.set_trusted && chosen->session.trusted_peers[0]) (void)snprintf(tp_buf, sizeof(tp_buf), "%s", chosen->session.trusted_peers);
                    if (!o.set_relay_only) o.relay_only = chosen->session.relay_only;
                    if (!o.set_p2p_lan) o.p2p_lan = chosen->session.p2p_lan;
                    resumed_client = 1;
                }
            }
            if (entries) {
                for (size_t i = 0; i < TC_MAX_SAVED_SESSIONS; i++) tc_saved_client_entry_clear(&entries[i]);
                free(entries);
            }
        }

        if (o.nick) {
            (void)snprintf(nick_buf, sizeof(nick_buf), "%s", o.nick);
        } else if (!nick_buf[0] && prompt_visible_nick(nick_buf) != 0) {
            rc = 2;
            goto finish;
        }
        uint8_t seed[32];
        int use_seed = 0;
        if (id_buf[0]) {
            if (tc_load_identity_seed(id_buf, seed, err, sizeof(err)) != 0) {
                fprintf(stderr, "identity error: %s\n", err);
                goto finish;
            }
            use_seed = 1;
        }
        int id_rc = tc_local_identity_init(&local_id, use_seed ? seed : NULL);
        OPENSSL_cleanse(seed, sizeof(seed));
        if (id_rc != 0) {
            fprintf(stderr, "failed to initialize PQ identity\n");
            goto finish;
        }
        has_local_id = 1;
        if (tp_buf[0]) {
            if (tc_load_trusted_peers(tp_buf, &trusted, err, sizeof(err)) != 0) {
                fprintf(stderr, "trusted peers error: %s\n", err);
                goto finish;
            }
        }

        if (!resumed_client) {
            if (o.invite_file) {
                uint8_t raw[512];
                size_t rlen = 0, len = 0;
                if (tc_read_secret_file(o.invite_file, raw, sizeof(raw), &rlen, 0, err, sizeof(err)) != 0) {
                    fprintf(stderr, "could not read invite file: %s\n", err);
                    goto finish;
                }
                for (size_t i = 0; i < rlen; i++) {
                    if (is_ascii_space(raw[i])) continue;
                    if (len >= TC_RELAY_INVITE_INPUT_MAX) { len = TC_RELAY_INVITE_INPUT_MAX + 1u; break; }
                    token[len++] = (char)raw[i];
                }
                OPENSSL_cleanse(raw, sizeof(raw));
                token[len <= TC_RELAY_INVITE_INPUT_MAX ? len : TC_RELAY_INVITE_INPUT_MAX] = '\0';
                if (len > TC_RELAY_INVITE_INPUT_MAX ||
                    tc_invite_parse_with_room_key(token, (uint64_t)now, &invite, room_key, &has_room_key) != 0) {
                    fprintf(stderr, "invalid or expired relay invite\n");
                    goto finish;
                }
                memcpy(bare_invite, token, TC_RELAY_INVITE_CHARS);
                bare_invite[TC_RELAY_INVITE_CHARS] = '\0';
            } else {
                int parsed = 0;
                for (int attempt = 1; attempt <= 3 && !g_stop; attempt++) {
                    size_t len = 0;
                    memset(token, 0, sizeof(token));
                    if (read_hidden_ex("Private relay invite (hidden): ", (uint8_t *)token, TC_RELAY_INVITE_INPUT_MAX, &len, 1) == 0) {
                        token[len] = '\0';
                        if (tc_invite_parse_with_room_key(token, (uint64_t)time(NULL), &invite, room_key, &has_room_key) == 0) {
                            memcpy(bare_invite, token, TC_RELAY_INVITE_CHARS);
                            bare_invite[TC_RELAY_INVITE_CHARS] = '\0';
                            parsed = 1;
                            break;
                        }
                    }
                    OPENSSL_cleanse(token, sizeof(token));
                    if (g_stop) break;
                    if (attempt < 3) {
                        fprintf(stderr, "invalid or expired invite (expected tc4. token or tc4.<invite>#<server_key>) - try again (%d left)\n", 3 - attempt);
                    }
                }
                if (!parsed) { fprintf(stderr, "invalid or expired relay invite\n"); goto finish; }
            }
            OPENSSL_cleanse(token, sizeof(token));
            if (!has_room_key && prompt_room_key(room_key, &has_room_key, &generated_room_key) != 0) {
                fprintf(stderr, "invalid server key selection\n");
                goto finish;
            }
        }
        ctx = tc_relay_tls_join(invite.host_cert_pin);
    }

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) goto finish;
    curl_inited = 1;

    if (!ctx) goto finish;
    int need_password = (host && host_require_password) || (!host && (invite.flags & TC_INVITE_FLAG_PASSWORD) != 0);
    if (need_password) {
        if (cli_read_password(o.password_file, "Server password (hidden): ", join_pw, &join_len) != 0) {
            fprintf(stderr, "password must be at least 16 characters and supplied in a protected file or terminal\n");
            goto finish;
        }
    } else if (!host && o.password_file) {
        fprintf(stderr, "note: server does not require a password; ignoring --password-file\n");
    }

    const char *ca_arg = ca_buf[0] ? ca_buf : NULL;

    if (host) {
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) srv.clients[i].fd = -1;
        srv.has_password = host_require_password;
        if (srv.has_password) {
            randombytes_buf(srv.auth_key, sizeof(srv.auth_key));
            if (hmac_tag(srv.auth_key, join_pw, join_len, srv.auth_tag) != 0) goto finish;
            OPENSSL_cleanse(join_pw, sizeof(join_pw));
        }

        int printed_invite = 0;
        int64_t backoff_ms = 500;
        while (!g_stop) {
            if (!(invite.flags & TC_INVITE_FLAG_PERSISTENT) && time(NULL) >= (time_t)invite.expires) {
                fprintf(stderr, "host invite expired; shutting down\n");
                rc = 0;
                break;
            }
            if (tc_relay_map_https(map_buf, ca_arg, invite.region, &ep) == 0) {
                (void)snprintf(port, sizeof(port), "%u", (unsigned)ep.port);
                if (tc_derp_open_with_key(&derp, ep.host, port, ca_arg, derp_priv) == 0) {
                    if (tc_derp_key(derp, invite.host_key) == 0 &&
                        tc_relay_mux_start(&mux, derp, &invite, &ep, 1, o.relay_only, o.p2p_lan) == 0) {
                        derp = NULL;
                        backoff_ms = 500;
                        if (!printed_invite) {
                            fprintf(stderr, "DERP relay region %u at %s\n", (unsigned)invite.region, ep.host);
                            if (tc_invite_encode(&invite, (uint64_t)time(NULL), token) != 0) goto finish;
                            if (pending_host_state && state_path[0]) {
                                int save_rc = tc_save_host_state(state_path, pending_host_state);
                                tc_saved_host_state_clear(pending_host_state);
                                free(pending_host_state);
                                pending_host_state = NULL;
                                if (save_rc != 0 && o.persistent) {
                                    fprintf(stderr, "could not save persistent --state-file\n");
                                    goto finish;
                                }
                            }
                            puts(token); fflush(stdout);
                            OPENSSL_cleanse(token, sizeof(token));
                            printed_invite = 1;
                        } else {
                            fprintf(stderr, "DERP reconnected region %u at %s (same tc4. invite active)\n",
                                    (unsigned)invite.region, ep.host);
                        }
                        int s_rc = run_server_loop(&srv, ctx, mux);
                        tc_relay_mux_stop(mux);
                        mux = NULL;
                        if (g_stop || s_rc == 0) { rc = 0; break; }
                    } else {
                        if (derp) { tc_derp_close(derp); derp = NULL; }
                    }
                }
            }
            if (!printed_invite) {
                fprintf(stderr, "could not connect to verified DERP relay\n");
                goto finish;
            }
            if (g_stop) { rc = 0; break; }
            fprintf(stderr, "DERP connection lost — reconnecting in %lldms...\n", (long long)backoff_ms);
            sleep_interruptible_ms(backoff_ms);
            backoff_ms *= 2;
            if (backoff_ms > 15000) backoff_ms = 15000;
        }
    } else {
        fprintf(stderr, "local identity key: ");
        for (size_t i = 0; i < 32u; i++) fprintf(stderr, "%02x", (unsigned)local_id.id_pub[i]);
        fprintf(stderr, "\n");
        client_conn_cfg ccfg;
        memset(&ccfg, 0, sizeof(ccfg));
        ccfg.map = map_buf;
        ccfg.ca = ca_arg;
        ccfg.invite = &invite;
        ccfg.relay_only = o.relay_only;
        ccfg.p2p_lan = o.p2p_lan;
        if (!o.no_save && !session_path[0] && sessions_dir[0]) {
            (void)tc_session_file_path_in_dir(sessions_dir, invite.host_cert_pin, session_path, sizeof(session_path));
        }
        ccfg.session_save_path = (!o.no_save && session_path[0]) ? session_path : NULL;
        ccfg.identity_file = id_buf[0] ? id_buf : NULL;
        ccfg.trusted_peers = tp_buf[0] ? tp_buf : NULL;
        ccfg.start_channel = o.channel[0] ? o.channel : NULL;
        ccfg.start_pw = channel_pw_len > 0 ? channel_pw : NULL;
        ccfg.start_pw_len = channel_pw_len;
        rc = run_client_session(&ccfg, ctx, nick_buf, join_pw, join_len, &local_id, &trusted,
                                has_room_key ? room_key : NULL, bare_invite, generated_room_key);
        ctx = NULL;
    }

finish:
    if (pending_host_state) {
        tc_saved_host_state_clear(pending_host_state);
        free(pending_host_state);
    }
    if (mux) tc_relay_mux_stop(mux);
    if (derp) tc_derp_close(derp);
    if (ctx) SSL_CTX_free(ctx);
    if (has_local_id) tc_local_identity_clear(&local_id);
    OPENSSL_cleanse(srv.auth_key, sizeof(srv.auth_key));
    OPENSSL_cleanse(srv.auth_tag, sizeof(srv.auth_tag));
    OPENSSL_cleanse(derp_priv, sizeof(derp_priv));
    OPENSSL_cleanse(join_pw, sizeof(join_pw));
    OPENSSL_cleanse(channel_pw, sizeof(channel_pw));
    OPENSSL_cleanse(room_key, sizeof(room_key));
    OPENSSL_cleanse(bare_invite, sizeof(bare_invite));
    OPENSSL_cleanse(token, sizeof(token));
    OPENSSL_cleanse(&invite, sizeof(invite));
    if (curl_inited) curl_global_cleanup();
    return rc;
}

int main(int argc, char **argv) {
    struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) != 0 || sodium_init() < 0 ||
        unsetenv("SSLKEYLOGFILE") != 0) return 1;
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = on_winch;
    sigaction(SIGWINCH, &sa, NULL);

    if (argc == 3 && strcmp(argv[1], "keygen-id") == 0) {
        uint8_t pub[32];
        char err[256];
        if (tc_generate_identity_file(argv[2], pub, err, sizeof(err)) != 0) {
            fprintf(stderr, "keygen-id error: %s\n", err);
            return 1;
        }
        for (size_t i = 0; i < 32u; i++) printf("%02x", (unsigned)pub[i]);
        printf("\n");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "host") == 0) return run_relay_cli(argc, argv, 1);
    if (argc >= 2 && strcmp(argv[1], "join") == 0) return run_relay_cli(argc, argv, 0);

    fprintf(stderr, "Usage:\n"
                    "  secure-pq-chat-c host [--require-password] [--password-file path] [--region id] [--state-file path] [--persistent] [--no-save] [--relay-only] [--p2p-lan]\n"
                    "  secure-pq-chat-c join --nick <name> [--channel name] [--channel-password-file path] [--invite-file path] [--password-file path] [--session-file path] [--no-save] [--identity-file path] [--trusted-peers path] [--relay-only] [--p2p-lan]\n"
                    "  secure-pq-chat-c keygen-id <path>\n");
    return 2;
}
