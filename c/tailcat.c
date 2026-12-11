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
#include "tui.h"

#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define TC_SECRET_MAX        256u
#define TC_MAX_CLIENTS       16u
#define TC_MAX_CHANNELS      16u
#define TC_MAX_PAYLOAD       2048u
#define TC_RBUF_CAP          4096u
#define TC_SRV_WBUF_CAP      262144u
#define TC_CLI_WBUF_CAP      262144u
#define TC_HS_TIMEOUT_MS     20000
#define TC_IO_TIMEOUT_MS     10000
#define TC_RATE_LIMIT_PER_S  256u
#define TC_AUTH_PEER_LIMIT   5u
#define TC_AUTH_TRACK_MAX    64u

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
        if (!srv_auth_allowed(srv, c->peer_pub, now)) return 0;
        if (type != 'A' || len < 2u + TC_PREKEY_BUNDLE_LEN) {
            srv_record_auth_fail(srv, c->peer_pub, now);
            return 0;
        }
        size_t plen = ((size_t)p[0] << 8) | p[1];
        if (plen < 16u || plen > TC_SECRET_MAX || 2u + plen + TC_PREKEY_BUNDLE_LEN != len) {
            srv_record_auth_fail(srv, c->peer_pub, now);
            return 0;
        }

        const uint8_t *pw = p + 2u;
        const uint8_t *bundle_raw = p + 2u + plen;
        int pw_ok = verify_room_pw(srv, pw, plen);
        tc_peer_bundle tmp_bundle;
        int b_ok = (tc_parse_verify_prekey_bundle(bundle_raw, TC_PREKEY_BUNDLE_LEN, &tmp_bundle) == 0);
        if (!pw_ok || !b_ok) {
            srv_record_auth_fail(srv, c->peer_pub, now);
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

        int cfd = -1;
        uint8_t peer_pub[32];
        int ar = tc_relay_mux_accept(mux, &cfd, peer_pub, 0);
        if (ar < 0) { status = 1; break; }
        if (ar == 0 && cfd >= 0) {
            size_t slot = TC_MAX_CLIENTS, pending = 0;
            for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
                if (srv->clients[i].state == ST_FREE && slot == TC_MAX_CLIENTS) slot = i;
                if (srv->clients[i].state == ST_HS || srv->clients[i].state == ST_AUTH) pending++;
            }
            if (pending >= 4u) slot = TC_MAX_CLIENTS;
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

static int run_client_fd(int fd, SSL_CTX *ctx, const char *nick,
                         uint8_t *join_pw, size_t join_len,
                         tc_local_identity *local_id,
                         const tc_trusted_peers *trusted,
                         tc_relay_mux *mux, const uint8_t host_key[32]) {
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    conn_t c;
    memset(&c, 0, sizeof(c));
    c.fd = fd; c.wcap = TC_CLI_WBUF_CAP; c.wbuf = malloc(c.wcap); c.ssl = SSL_new(ctx);
    if (!c.wbuf || !c.ssl || SSL_set_fd(c.ssl, fd) != 1) {
        OPENSSL_cleanse(join_pw, TC_SECRET_MAX); conn_close(&c); SSL_CTX_free(ctx); return 1;
    }

    int64_t dl = now_ms() + TC_HS_TIMEOUT_MS;
    int hs_ok = 0;
    while (!g_stop) {
        ERR_clear_error();
        int r = SSL_connect(c.ssl);
        if (r == 1) { hs_ok = 1; break; }
        int e = SSL_get_error(c.ssl, r);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) break;
        int64_t rem = dl - now_ms();
        if (rem <= 0) break;
        struct pollfd p = { .fd = fd, .events = (e == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT };
        if (poll(&p, 1, (int)rem) <= 0) break;
    }
    X509 *peer = hs_ok ? SSL_get1_peer_certificate(c.ssl) : NULL;
    int tls_ok = hs_ok && peer && SSL_get_verify_result(c.ssl) == X509_V_OK && tc_relay_tls_is_hybrid(c.ssl);
    if (peer) X509_free(peer);
    if (!tls_ok) {
        fprintf(stderr, "TLS verification failed\n");
        OPENSSL_cleanse(join_pw, TC_SECRET_MAX); conn_close(&c); SSL_CTX_free(ctx); return 1;
    }

    /* Send 'A' AUTH frame: pass_len(2) || password || prekey_bundle(1312) — NO nickname! */
    uint8_t auth[2u + TC_SECRET_MAX + TC_PREKEY_BUNDLE_LEN];
    auth[0] = (uint8_t)(join_len >> 8);
    auth[1] = (uint8_t)(join_len & 0xffu);
    memcpy(auth + 2u, join_pw, join_len);
    tc_local_identity_encode_bundle(local_id, auth + 2u + join_len);
    queue_frame(&c, 'A', auth, 2u + join_len + TC_PREKEY_BUNDLE_LEN);
    OPENSSL_cleanse(auth, sizeof(auth));
    OPENSSL_cleanse(join_pw, TC_SECRET_MAX);

    c.r_ev = POLLIN;
    int authed = 0, stdin_open = 1, drop_line = 0, rc = 1, cur_p2p = 0;
    uint32_t sent_cand_gen = 0;
    int64_t auth_dl = now_ms() + TC_HS_TIMEOUT_MS, eof_dl = 0;
    char inbuf[TC_MSG_MAX + 1u];
    size_t inlen = 0;
    tc_client_ui *ui = calloc(1, sizeof(*ui));
    if (!ui) { conn_close(&c); SSL_CTX_free(ctx); return 1; }
    int stdin_flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    int stdin_is_tty = isatty(STDIN_FILENO);
    if (!stdin_is_tty && stdin_flags >= 0) (void)set_nonblock(STDIN_FILENO);

    while (!g_stop) {
        if (g_winch) {
            g_winch = 0;
            if (ui->active) tc_ui_resize(ui);
        }
        if (authed && mux && host_key) {
            int p2p = tc_relay_mux_peer_status(mux, host_key);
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
        int64_t now = now_ms();
        if (!authed && now > auth_dl) { fprintf(stderr, "auth timeout\n"); break; }
        if (c.wlen > c.woff && !flush_write(&c, now)) break;
        if (authed && !stdin_open && c.wlen == c.woff) {
            if (!eof_dl) eof_dl = now + 250;
            if (now >= eof_dl) { rc = 0; break; }
        }
        struct pollfd pfds[2];
        nfds_t nfds = 1;
        pfds[0].fd = fd; pfds[0].events = c.r_ev | c.w_ev; pfds[0].revents = 0;
        if (authed && stdin_open && (c.wcap - c.wlen) >= TC_MAX_PAYLOAD + 3u) {
            pfds[1].fd = STDIN_FILENO; pfds[1].events = POLLIN; pfds[1].revents = 0; nfds = 2;
        }
        int pr = poll(pfds, nfds, 50);
        if (pr < 0 && errno != EINTR) break;
        if (pr > 0 && (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) &&
            !(pfds[0].revents & (POLLIN | POLLOUT))) break;

        if (pr > 0 && (pfds[0].revents & c.r_ev)) {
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
                            if (c.wlen == c.woff) OPENSSL_cleanse(c.wbuf, c.wcap);
                            tc_ui_init(ui, nick, p, local_id, trusted, client_send_frame_cb, &c);
                            if (mux && host_key) {
                                uint8_t p2p_key[32];
                                if (tc_relay_tls_export_p2p_key(c.ssl, p2p_key) == 0) {
                                    tc_relay_mux_enable_p2p(mux, host_key, p2p_key);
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
                            (void)tc_ui_join_channel(ui, "#general");
                            if (ui->active) {
                                char sh[8], msg[160];
                                tc_format_peer_short(p, sh);
                                (void)snprintf(msg, sizeof(msg),
                                               "connected as %s (%s) — blind host, hybrid PQ TLS + E2EE ready (type /help)",
                                               nick, sh);
                                tc_ui_print_sys_tab(ui, 0, msg);
                            } else {
                                fprintf(stderr, "invite host verified via DERP; hybrid TLS ready\n");
                            }
                        } else if (t == 'X' && authed && flen > 0 && flen <= TC_P2P_MAX_CAND_PAYLOAD) {
                            if (mux && host_key) tc_relay_mux_add_cands(mux, host_key, p, flen);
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
                            tc_ui_cleanup(ui);
                            fprintf(stderr, "server error: %s\n", se);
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
                if (e == SSL_ERROR_ZERO_RETURN && authed) rc = 0;
                ok = 0; break;
            }
            if (!ok) { if (!authed) fprintf(stderr, "auth failed\n"); break; }
        }

        if (pr > 0 && nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP))) {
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
                    inlen = 0;
                } else if (r > 0) {
                    for (ssize_t i = 0; i < r; i++) {
                        if (tmp[i] == '\n') {
                            while (inlen > 0 && inbuf[inlen - 1u] == '\r') inlen--;
                            if (!drop_line && inlen > 0) tc_ui_submit_line(ui, inbuf, inlen);
                            inlen = 0; drop_line = 0;
                        } else if (!drop_line) {
                            if (inlen < TC_MSG_MAX) inbuf[inlen++] = (char)tmp[i];
                            else drop_line = 1;
                        }
                    }
                } else if (errno != EAGAIN && errno != EINTR) stdin_open = 0;
            }
        }
    }

    if (g_stop && authed) rc = 0;
    tc_ui_cleanup(ui);
    OPENSSL_cleanse(ui, sizeof(*ui));
    free(ui);
    conn_close(&c);
    SSL_CTX_free(ctx);
    if (stdin_flags >= 0) (void)fcntl(STDIN_FILENO, F_SETFL, stdin_flags);
    return rc;
}

typedef struct {
    const char *map, *ca, *nick, *password_file, *invite_file, *identity_file, *trusted_peers;
    uint16_t region;
    int relay_only;
    int p2p_lan;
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
    (void)write(fd, prompt, strlen(prompt));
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
    (void)write(fd, "\n", 1);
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

static int cli_opts_parse(cli_opts *o, int argc, char **argv, int host) {
    memset(o, 0, sizeof(*o));
    o->map = TC_RELAY_MAP_URL;
    o->region = 301;
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--relay-only") == 0) { o->relay_only = 1; continue; }
        if (strcmp(a, "--p2p-lan") == 0) { o->p2p_lan = 1; continue; }
        if (i + 1 >= argc) return -1;
        const char *v = argv[++i];
        if (strcmp(a, "--relay-map") == 0) o->map = v;
        else if (strcmp(a, "--relay-ca-file") == 0) o->ca = v;
        else if (strcmp(a, "--password-file") == 0) o->password_file = v;
        else if (host && strcmp(a, "--region") == 0) { if (parse_u16(v, &o->region) != 0) return -1; }
        else if (!host && strcmp(a, "--nick") == 0) o->nick = v;
        else if (!host && strcmp(a, "--invite-file") == 0) o->invite_file = v;
        else if (!host && strcmp(a, "--identity-file") == 0) o->identity_file = v;
        else if (!host && strcmp(a, "--trusted-peers") == 0) o->trusted_peers = v;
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

static int run_relay_cli(int argc, char **argv, int host) {
    cli_opts o;
    if (cli_opts_parse(&o, argc, argv, host) != 0) {
        fprintf(stderr, "invalid options\n");
        return 2;
    }

    char nick_buf[TC_NICK_MAX + 1u] = {0};
    tc_local_identity local_id;
    memset(&local_id, 0, sizeof(local_id));
    int has_local_id = 0;
    tc_trusted_peers trusted;
    memset(&trusted, 0, sizeof(trusted));
    char err[256];

    if (!host) {
        if (o.nick) {
            (void)snprintf(nick_buf, sizeof(nick_buf), "%s", o.nick);
        } else if (prompt_visible_nick(nick_buf) != 0) {
            return 2;
        }
        uint8_t seed[32];
        int use_seed = 0;
        if (o.identity_file) {
            if (tc_load_identity_seed(o.identity_file, seed, err, sizeof(err)) != 0) {
                fprintf(stderr, "identity error: %s\n", err);
                return 1;
            }
            use_seed = 1;
        }
        int id_rc = tc_local_identity_init(&local_id, use_seed ? seed : NULL);
        OPENSSL_cleanse(seed, sizeof(seed));
        if (id_rc != 0) {
            fprintf(stderr, "failed to initialize PQ identity\n");
            return 1;
        }
        has_local_id = 1;
        if (o.trusted_peers) {
            if (tc_load_trusted_peers(o.trusted_peers, &trusted, err, sizeof(err)) != 0) {
                fprintf(stderr, "trusted peers error: %s\n", err);
                tc_local_identity_clear(&local_id);
                return 1;
            }
        }
    }

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        if (has_local_id) tc_local_identity_clear(&local_id);
        return 1;
    }

    tc_relay_invite invite = {0};
    tc_derp *derp = NULL;
    tc_relay_mux *mux = NULL;
    SSL_CTX *ctx = NULL;
    server_t srv = {0};
    tc_relay_endpoint ep;
    uint8_t join_pw[TC_SECRET_MAX] = {0};
    size_t join_len = 0;
    char token[TC_RELAY_INVITE_CHARS + 3] = {0}, port[6];
    int rc = 1;
    time_t now = time(NULL);
    if (now <= 0) goto finish;

    if (host) {
        invite.region = o.region;
        invite.expires = (uint64_t)now + 7u * 24u * 60u * 60u;
        randombytes_buf(invite.admission_secret, sizeof(invite.admission_secret));
        ctx = tc_relay_tls_host(invite.host_cert_pin);
    } else {
        if (o.invite_file) {
            uint8_t raw[512];
            size_t rlen = 0, len = 0;
            if (tc_read_secret_file(o.invite_file, raw, sizeof(raw), &rlen, 0, err, sizeof(err)) != 0) {
                fprintf(stderr, "could not read invite file: %s\n", err);
                goto finish;
            }
            for (size_t i = 0; i < rlen; i++) {
                if (is_ascii_space(raw[i])) continue;
                if (len >= TC_RELAY_INVITE_CHARS) { len = TC_RELAY_INVITE_CHARS + 1u; break; }
                token[len++] = (char)raw[i];
            }
            OPENSSL_cleanse(raw, sizeof(raw));
            token[len <= TC_RELAY_INVITE_CHARS ? len : TC_RELAY_INVITE_CHARS] = '\0';
            if (len != TC_RELAY_INVITE_CHARS || tc_invite_parse(token, (uint64_t)now, &invite) != 0) {
                fprintf(stderr, "invalid or expired relay invite\n");
                goto finish;
            }
        } else {
            int parsed = 0;
            for (int attempt = 1; attempt <= 3 && !g_stop; attempt++) {
                size_t len = 0;
                memset(token, 0, sizeof(token));
                if (read_hidden_ex("Private relay invite (hidden): ", (uint8_t *)token, TC_RELAY_INVITE_CHARS, &len, 1) == 0) {
                    token[len] = '\0';
                    if (tc_invite_parse(token, (uint64_t)time(NULL), &invite) == 0) { parsed = 1; break; }
                }
                OPENSSL_cleanse(token, sizeof(token));
                if (g_stop) break;
                if (attempt < 3) {
                    fprintf(stderr, "invalid or expired invite (expected tc4. token) - try again (%d left)\n", 3 - attempt);
                }
            }
            if (!parsed) { fprintf(stderr, "invalid or expired relay invite\n"); goto finish; }
        }
        OPENSSL_cleanse(token, sizeof(token));
        ctx = tc_relay_tls_join(invite.host_cert_pin);
    }

    if (!ctx || cli_read_password(o.password_file, "Room join password (hidden): ", join_pw, &join_len) != 0) {
        fprintf(stderr, "password must be at least 16 characters and supplied in a protected file or terminal\n");
        goto finish;
    }

    if (host) {
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) srv.clients[i].fd = -1;
        randombytes_buf(srv.auth_key, sizeof(srv.auth_key));
        if (hmac_tag(srv.auth_key, join_pw, join_len, srv.auth_tag) != 0) goto finish;
        OPENSSL_cleanse(join_pw, sizeof(join_pw));
    }

    if (tc_relay_map_https(o.map, o.ca, invite.region, &ep) != 0) {
        fprintf(stderr, "could not resolve relay region in trusted map\n");
        goto finish;
    }
    (void)snprintf(port, sizeof(port), "%u", (unsigned)ep.port);
    if (tc_derp_open(&derp, ep.host, port, o.ca) != 0) {
        fprintf(stderr, "could not connect to verified DERP relay\n");
        goto finish;
    }
    if (host && tc_derp_key(derp, invite.host_key) != 0) goto finish;
    if (tc_relay_mux_start(&mux, derp, &invite, &ep, host, o.relay_only, o.p2p_lan) != 0) goto finish;
    derp = NULL;
    fprintf(stderr, "DERP relay region %u at %s\n", (unsigned)invite.region, ep.host);

    if (host) {
        if (tc_invite_encode(&invite, (uint64_t)now, token) != 0) goto finish;
        puts(token); fflush(stdout);
        OPENSSL_cleanse(token, sizeof(token));
        rc = run_server_loop(&srv, ctx, mux);
    } else {
        fprintf(stderr, "local identity key: ");
        for (size_t i = 0; i < 32u; i++) fprintf(stderr, "%02x", (unsigned)local_id.id_pub[i]);
        fprintf(stderr, "\n");
        int fd = -1;
        if (tc_relay_mux_accept(mux, &fd, NULL, 20000) != 0) {
            fprintf(stderr, "invite host was not found on relay\n");
            goto finish;
        }
        if (set_nonblock(fd) != 0) { close(fd); goto finish; }
        rc = run_client_fd(fd, ctx, nick_buf, join_pw, join_len, &local_id, &trusted, mux, invite.host_key);
        ctx = NULL;
    }

finish:
    if (mux) tc_relay_mux_stop(mux);
    if (derp) tc_derp_close(derp);
    if (ctx) SSL_CTX_free(ctx);
    if (has_local_id) tc_local_identity_clear(&local_id);
    OPENSSL_cleanse(srv.auth_key, sizeof(srv.auth_key));
    OPENSSL_cleanse(srv.auth_tag, sizeof(srv.auth_tag));
    OPENSSL_cleanse(join_pw, sizeof(join_pw));
    OPENSSL_cleanse(token, sizeof(token));
    OPENSSL_cleanse(&invite, sizeof(invite));
    curl_global_cleanup();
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
                    "  secure-pq-chat-c host [--password-file path] [--region id] [--relay-only] [--p2p-lan]\n"
                    "  secure-pq-chat-c join --nick <name> [--invite-file path] [--password-file path] [--identity-file path] [--trusted-peers path] [--relay-only] [--p2p-lan]\n"
                    "  secure-pq-chat-c keygen-id <path>\n");
    return 2;
}
