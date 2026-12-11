#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#include "dm_crypto.h"
#include "history.h"
#include "relay_mux.h"
#include "relay_map.h"
#include "relay_tls.h"
#include <curl/curl.h>
#include <termios.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sodium.h>
#include <stdarg.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define TC_GROUP "X25519MLKEM768"
#define TC_SECRET_MAX 256u
#define TC_MAX_CLIENTS 16u
#define TC_MAX_PAYLOAD 1536u
#define TC_RBUF_CAP 2048u
#define TC_SRV_WBUF_CAP 163840u
#define TC_CLI_WBUF_CAP 32768u
#define TC_HS_TIMEOUT_MS 5000
#define TC_IO_TIMEOUT_MS 10000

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
    char nick[TC_NICK_MAX + 1u];
    size_t nick_len;
    uint8_t peer_pub[32];
    int has_peer_pub;
    int is_p2p;
} conn_t;

typedef struct {
    char room[TC_SERVER_NAME_MAX + 1u];
    size_t room_len;
    uint8_t join_hash[32];
    int64_t auth_window;
    unsigned auth_failures;
    tc_history_store *store;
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

static int parse_port(const char *s, uint16_t *out) {
    if (!s || !*s || s[0] == '-' || s[0] == '+') return -1;
    char *e = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &e, 10);
    if (errno || !e || *e || v < 1ul || v > 65535ul) return -1;
    *out = (uint16_t)v;
    return 0;
}

static void put_u64(uint8_t *p, int64_t v) {
    uint64_t u = (uint64_t)v;
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)(u & 0xffu); u >>= 8; }
}

static int64_t get_i64(const uint8_t *p) {
    uint64_t u = 0;
    for (int i = 0; i < 8; i++) u = (u << 8) | p[i];
    return (int64_t)u;
}

static int valid_room(const char *s, size_t n) {
    if (n == 0 || n > TC_SERVER_NAME_MAX || s[0] == ' ' || s[n - 1] == ' ') return 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c < 0x20u || c > 0x7eu) return 0;
    }
    return 1;
}

static int valid_nick(const char *s, size_t n) {
    if (n == 0 || n > TC_NICK_MAX) return 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c < 0x21u || c > 0x7eu) return 0;
    }
    return 1;
}

static void sanitize(const uint8_t *in, size_t n, char *out) {
    for (size_t i = 0; i < n; i++)
        out[i] = (in[i] >= 0x20u && in[i] <= 0x7eu) ? (char)in[i] : '?';
    out[n] = '\0';
}

static int sha256_bytes(const uint8_t *in, size_t len, uint8_t out[32]) {
    unsigned int olen = 0;
    return EVP_Digest(in, len, out, &olen, EVP_sha256(), NULL) == 1 && olen == 32u ? 0 : -1;
}

static int ct_hash_eq(const uint8_t *in, size_t len, const uint8_t target[32]) {
    uint8_t h[32];
    if (len == 0 || sha256_bytes(in, len, h) != 0) return 0;
    int ok = CRYPTO_memcmp(h, target, 32) == 0;
    OPENSSL_cleanse(h, sizeof(h));
    return ok;
}

static int same_file(const char *a, const char *b) {
    struct stat sa, sb;
    if (stat(a, &sa) != 0 || stat(b, &sb) != 0) return 1;
    return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

static int existing_same_file(const char *a, const char *b) {
    struct stat sa, sb;
    return strcmp(a, b) == 0 ||
           (stat(a, &sa) == 0 && stat(b, &sb) == 0 &&
            sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino);
}

static char *canonical_parent(const char *path) {
    char *dir = strdup(path);
    if (!dir) return NULL;
    char *slash = strrchr(dir, '/');
    if (!slash) { free(dir); return realpath(".", NULL); }
    if (slash == dir) slash[1] = '\0';
    else *slash = '\0';
    char *resolved = realpath(dir, NULL);
    free(dir);
    return resolved;
}

static int separate_dirs(const char *a, const char *b) {
    char *ad = canonical_parent(a), *bd = canonical_parent(b);
    int ok = ad && bd && strcmp(ad, bd) != 0;
    free(ad);
    free(bd);
    return ok;
}

static int no_pem_prompt(char *buf, int size, int writing, void *data) {
    (void)buf; (void)size; (void)writing; (void)data;
    return 0;
}

static int load_private_key(SSL_CTX *ctx, const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_mode & 0077) != 0 || st.st_uid != geteuid()) { close(fd); return 0; }
    BIO *bio = BIO_new_fd(fd, BIO_CLOSE);
    if (!bio) { close(fd); return 0; }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, no_pem_prompt, NULL);
    BIO_free(bio);
    if (!key) return 0;
    int ok = SSL_CTX_use_PrivateKey(ctx, key);
    EVP_PKEY_free(key);
    return ok;
}

static int read_secret(const char *path, uint8_t *out, size_t *out_len) {
    uint8_t tmp[TC_SECRET_MAX + 2u];
    char err[256];
    size_t n = 0;
    if (tc_read_secret_file(path, tmp, sizeof(tmp), &n, 0, err, sizeof(err)) != 0) {
        fprintf(stderr, "secret error: %s\n", err);
        return -1;
    }
    while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r')) n--;
    if (n < 16 || n > TC_SECRET_MAX) {
        OPENSSL_cleanse(tmp, sizeof(tmp));
        fprintf(stderr, "secret error: invalid length\n");
        return -1;
    }
    memcpy(out, tmp, n);
    *out_len = n;
    OPENSSL_cleanse(tmp, sizeof(tmp));
    return 0;
}

static int verify_tls13_pq(SSL *ssl) {
    if (SSL_version(ssl) != TLS1_3_VERSION) return 0;
    long gid = SSL_get_negotiated_group(ssl);
    if (gid <= 0 || gid > INT_MAX) return 0;
    const char *g = SSL_group_to_name(ssl, (int)gid);
    return g != NULL && strcmp(g, TC_GROUP) == 0;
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

static int queue_chat(conn_t *c, uint8_t type, int64_t ts,
                      const char *nick, size_t nlen, const char *text, size_t tlen) {
    uint8_t p[11u + TC_NICK_MAX + TC_MSG_MAX];
    if (nlen == 0 || nlen > TC_NICK_MAX || tlen == 0 || tlen > TC_MSG_MAX) return 0;
    put_u64(p, ts);
    p[8] = (uint8_t)nlen;
    p[9] = (uint8_t)(tlen >> 8);
    p[10] = (uint8_t)(tlen & 0xffu);
    memcpy(p + 11, nick, nlen);
    memcpy(p + 11 + nlen, text, tlen);
    return queue_frame(c, type, p, 11u + nlen + tlen);
}

static int flush_write(conn_t *c, int64_t now) {
    while (c->wlen > c->woff) {
        size_t rem = c->wlen - c->woff;
        ERR_clear_error();
        /* A WANT result must be retried with exactly the same byte count.
         * Appended frames may change rem and compaction may move the buffer. */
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

static void srv_broadcast_notice(server_t *srv, conn_t *exclude, const char *text) {
    size_t len = strlen(text);
    if (len == 0 || len > TC_MSG_MAX) return;
    int64_t ts = (int64_t)time(NULL);
    for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
        conn_t *peer = &srv->clients[i];
        if (peer != exclude && peer->state == ST_ACTIVE &&
            !queue_chat(peer, 'C', ts, "*", 1u, text, len)) {
            conn_close(peer);
        }
    }
}

static void srv_drop_client(server_t *srv, conn_t *c) {
    int was_active = (c->state == ST_ACTIVE && c->nick_len > 0);
    char departed[TC_NICK_MAX + 1u];
    if (was_active) {
        memcpy(departed, c->nick, c->nick_len);
        departed[c->nick_len] = '\0';
    }
    conn_close(c);
    if (was_active) {
        char notice[TC_NICK_MAX + 16u];
        int n = snprintf(notice, sizeof(notice), "%s left", departed);
        if (n > 0 && (size_t)n < sizeof(notice)) {
            fprintf(stderr, "* %s\n", notice);
            srv_broadcast_notice(srv, NULL, notice);
        }
    }
}

static int srv_handle_frame(server_t *srv, conn_t *c, uint8_t type, const uint8_t *p, size_t len) {
    if (c->state == ST_AUTH) {
        if (type != 'A' || len < 4u) return 0;
        size_t rlen = p[0], nlen = p[1], plen = ((size_t)p[2] << 8) | p[3];
        if (4u + rlen + nlen + plen != len) return 0;
        const char *rm = (const char *)(p + 4), *nk = rm + rlen;
        const uint8_t *pw = p + 4 + rlen + nlen;
        int64_t now = now_ms();
        if (now - srv->auth_window >= 60000) { srv->auth_window = now; srv->auth_failures = 0; }
        int pass_ok = ct_hash_eq(pw, plen, srv->join_hash);
        int ok = valid_room(rm, rlen) && valid_nick(nk, nlen) &&
                 rlen == srv->room_len && CRYPTO_memcmp(rm, srv->room, rlen) == 0 &&
                 pass_ok;
        if (srv->auth_failures >= 64u) return 0;
        if (!ok) { srv->auth_failures++; return 0; }
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            const conn_t *peer = &srv->clients[i];
            if (peer->state == ST_ACTIVE && peer->nick_len == nlen &&
                strncasecmp(peer->nick, nk, nlen) == 0) return 0;
        }
        memcpy(c->nick, nk, nlen);
        c->nick[nlen] = '\0';
        c->nick_len = nlen;
        c->state = ST_ACTIVE;
        c->deadline = 0;
        if (!queue_frame(c, 'O', NULL, 0)) return 0;
        tc_history_prune(srv->store, (int64_t)time(NULL));
        size_t cnt = tc_history_count(srv->store);
        for (size_t i = 0; i < cnt; i++) {
            tc_history_record rec;
            if (tc_history_get(srv->store, i, &rec) == 0) {
                if (!queue_chat(c, 'H', rec.timestamp, rec.nick, rec.nick_len, rec.text, rec.text_len))
                    return 0;
            }
        }
        if (!queue_frame(c, 'D', NULL, 0)) return 0;
        if (srv->mux && c->has_peer_pub) {
            fprintf(stderr, "peer %s: connected via DERP\n", c->nick);
            tc_relay_mux_enable_p2p(srv->mux, c->peer_pub);
        }
        {
            char notice[TC_NICK_MAX + 16u];
            int n = snprintf(notice, sizeof(notice), "%s joined", c->nick);
            if (n > 0 && (size_t)n < sizeof(notice)) {
                fprintf(stderr, "* %s\n", notice);
                srv_broadcast_notice(srv, c, notice);
            }
        }
        return 1;
    }
    if (c->state == ST_ACTIVE && type == 'U' && len == 0) {
        int64_t received = now_ms();
        if (received - c->msg_window >= 1000) { c->msg_window = received; c->msg_count = 0; }
        if (++c->msg_count > 12u) return 0;
        const char *nicks[TC_MAX_CLIENTS];
        size_t cnt = 0;
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            if (srv->clients[i].state == ST_ACTIVE && srv->clients[i].nick_len > 0) {
                nicks[cnt++] = srv->clients[i].nick;
            }
        }
        /* Insertion sort alphabetically (case-insensitive) for clean display. */
        for (size_t i = 1u; i < cnt; i++) {
            const char *k = nicks[i];
            size_t j = i;
            while (j > 0 && strcasecmp(nicks[j - 1u], k) > 0) {
                nicks[j] = nicks[j - 1u];
                j--;
            }
            nicks[j] = k;
        }
        char list[TC_MSG_MAX + 1u];
        size_t pos = 0;
        int hdr = snprintf(list, sizeof(list), "online (%zu): ", cnt);
        if (hdr > 0 && (size_t)hdr < sizeof(list)) pos = (size_t)hdr;
        for (size_t i = 0; i < cnt; i++) {
            if (i > 0 && pos + 2u < sizeof(list)) { list[pos++] = ','; list[pos++] = ' '; }
            size_t nl = strlen(nicks[i]);
            if (pos + nl >= sizeof(list)) break;
            memcpy(list + pos, nicks[i], nl);
            pos += nl;
        }
        list[pos] = '\0';
        return queue_frame(c, 'U', (const uint8_t *)list, pos);
    }
    if (c->state == ST_ACTIVE && type == 'P' && len >= 2u && len <= TC_MAX_PAYLOAD) {
        int64_t received = now_ms();
        if (received - c->msg_window >= 1000) { c->msg_window = received; c->msg_count = 0; }
        if (++c->msg_count > 12u) return 0;
        size_t tnlen = p[0];
        if (tnlen == 0 || tnlen > TC_NICK_MAX || 1u + tnlen >= len) return 1;
        const char *tn = (const char *)(p + 1);
        if (!valid_nick(tn, tnlen)) return 1;
        if (tnlen == c->nick_len && strncasecmp(tn, c->nick, tnlen) == 0) return 1;
        const uint8_t *body = p + 1u + tnlen;
        size_t body_len = len - 1u - tnlen;
        conn_t *target = NULL;
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            conn_t *peer = &srv->clients[i];
            if (peer->state == ST_ACTIVE && peer->nick_len == tnlen &&
                strncasecmp(peer->nick, tn, tnlen) == 0) {
                target = peer;
                break;
            }
        }
        if (!target) {
            uint8_t off_buf[2u + TC_NICK_MAX];
            off_buf[0] = (uint8_t)tnlen;
            memcpy(off_buf + 1u, tn, tnlen);
            off_buf[1u + tnlen] = 0x06u; /* DM_OFFLINE */
            return queue_frame(c, 'P', off_buf, 2u + tnlen);
        }
        if (1u + c->nick_len + body_len > TC_MAX_PAYLOAD) return 1;
        uint8_t fwd[TC_MAX_PAYLOAD];
        fwd[0] = (uint8_t)c->nick_len;
        memcpy(fwd + 1u, c->nick, c->nick_len);
        memcpy(fwd + 1u + c->nick_len, body, body_len);
        if (!queue_frame(target, 'P', fwd, 1u + c->nick_len + body_len)) {
            conn_close(target);
        }
        OPENSSL_cleanse(fwd, 1u + c->nick_len + body_len);
        return 1;
    }
    if (c->state != ST_ACTIVE || type != 'M' || len == 0 || len > TC_MSG_MAX) return 0;
    int64_t received = now_ms();
    if (received - c->msg_window >= 1000) { c->msg_window = received; c->msg_count = 0; }
    if (++c->msg_count > 12u) return 0;
    char clean[TC_MSG_MAX + 1u], err[256];
    sanitize(p, len, clean);
    int64_t ts = (int64_t)time(NULL);
    if (tc_history_append(srv->store, ts, c->nick, c->nick_len, clean, len, err, sizeof(err)) != 0) {
        fprintf(stderr, "history append failed: %s\n", err);
        return queue_frame(c, 'E', (const uint8_t *)"history error", 13);
    }
    int keep_sender = 1;
    for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
        conn_t *peer = &srv->clients[i];
        if (peer->state == ST_ACTIVE &&
            !queue_chat(peer, 'C', ts, c->nick, c->nick_len, clean, len)) {
            /* The caller still owns the sender and its input buffer. */
            if (peer == c) keep_sender = 0;
            else conn_close(peer);
        }
    }
    return keep_sender;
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

static int run_server_loop(server_t *srv, SSL_CTX *ctx, int lfd, tc_relay_mux *mux) {
    int status=0;
    srv->mux = mux;
    while (!g_stop) {
        struct pollfd pfds[1u + TC_MAX_CLIENTS];
        size_t map[TC_MAX_CLIENTS], nfds = 1u;
        pfds[0].fd = lfd; pfds[0].events = POLLIN; pfds[0].revents = 0;
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            if (srv->clients[i].state != ST_FREE) {
                pfds[nfds].fd = srv->clients[i].fd;
                pfds[nfds].events = srv->clients[i].r_ev | srv->clients[i].w_ev;
                pfds[nfds].revents = 0;
                map[nfds - 1u] = i;
                nfds++;
            }
        }
        int pr = poll(pfds, (nfds_t)nfds, mux ? 40 : 200);
        if (pr < 0 && errno != EINTR) break;
        int64_t now = now_ms();
        int cfd = -1;
        uint8_t peer_pub[32];
        int got_peer_pub = 0;
        if (mux) {
            int ar = tc_relay_mux_accept(mux, &cfd, peer_pub, 0);
            if (ar < 0) { status=1; break; }
            if (ar == 0) got_peer_pub = 1;
        } else if (pr > 0 && (pfds[0].revents & POLLIN)) {
            cfd = accept(lfd, NULL, NULL);
        }
        {
            if (cfd >= 0) {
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
                    c->state = ST_HS; c->r_ev = POLLIN; c->deadline = now + (mux ? 20000 : TC_HS_TIMEOUT_MS);
                    c->has_peer_pub = got_peer_pub;
                    c->is_p2p = 0;
                    if (got_peer_pub) memcpy(c->peer_pub, peer_pub, 32);
                }
            }
        }
        for (size_t k = 1u; k < nfds; k++) {
            conn_t *c = &srv->clients[map[k - 1u]];
            if (c->state == ST_FREE) continue;
            short re = (pr > 0) ? pfds[k].revents : 0;
            if ((re & (POLLERR | POLLHUP | POLLNVAL)) && !(re & (POLLIN | POLLOUT))) {
                srv_drop_client(srv, c); continue;
            }
            if (c->state == ST_HS && (re & c->r_ev)) {
                ERR_clear_error();
                int r = SSL_accept(c->ssl);
                if (r == 1) {
                    if (!verify_tls13_pq(c->ssl)) { conn_close(c); continue; }
                    c->state = ST_AUTH; c->r_ev = POLLIN; c->deadline = now + (mux ? 20000 : TC_HS_TIMEOUT_MS);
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
        for (size_t i = 0; i < TC_MAX_CLIENTS; i++) {
            conn_t *c = &srv->clients[i];
            if (c->state == ST_ACTIVE && mux && c->has_peer_pub) {
                char addr[80];
                int p2p = tc_relay_mux_peer_status(mux, c->peer_pub, addr, sizeof(addr));
                if (p2p != c->is_p2p) {
                    c->is_p2p = p2p;
                    if (p2p) fprintf(stderr, "peer %s: P2P (%s)\n", c->nick, addr);
                    else fprintf(stderr, "peer %s: DERP (fallback)\n", c->nick);
                }
            }
            if (c->state >= ST_AUTH && c->wlen > c->woff && !flush_write(c, now))
                srv_drop_client(srv, c);
        }
    }
    for (size_t i=0;i<TC_MAX_CLIENTS;i++) conn_close(&srv->clients[i]);
    return status;
}

static int run_host(int argc, char **argv) {
    uint16_t port = 0;
    const char *room = argv[3], *join_path = argv[4], *cert_path = argv[5], *key_path = argv[6];
    if (parse_port(argv[2], &port) != 0 || !valid_room(room, strlen(room))) {
        fprintf(stderr, "invalid port or room\n"); return 1;
    }
    uint8_t join_pw[TC_SECRET_MAX], unlock_pw[TC_SECRET_MAX];
    size_t join_len = 0, unlock_len = 0;
    if (read_secret(join_path, join_pw, &join_len) != 0) return 1;
    server_t srv;
    memset(&srv, 0, sizeof(srv));
    for (size_t i = 0; i < TC_MAX_CLIENTS; i++) srv.clients[i].fd = -1;
    srv.room_len = strlen(room);
    memcpy(srv.room, room, srv.room_len + 1u);
    if (sha256_bytes(join_pw, join_len, srv.join_hash) != 0) {
        OPENSSL_cleanse(join_pw, sizeof(join_pw)); return 1;
    }
    char err[256];
    if (argc == 10) {
        const char *arch = argv[7], *okey = argv[8], *upath = argv[9];
        if (!separate_dirs(arch, okey) || !separate_dirs(arch, upath) ||
            existing_same_file(arch, join_path) || existing_same_file(arch, okey) ||
            existing_same_file(arch, upath) || existing_same_file(arch, cert_path) ||
            existing_same_file(arch, key_path) || same_file(join_path, upath) ||
            same_file(join_path, okey) || same_file(upath, okey) ||
            read_secret(upath, unlock_pw, &unlock_len) != 0 ||
            ct_hash_eq(unlock_pw, unlock_len, srv.join_hash)) {
            OPENSSL_cleanse(join_pw, sizeof(join_pw));
            OPENSSL_cleanse(unlock_pw, sizeof(unlock_pw));
            fprintf(stderr, "secret/key validation or reuse error\n");
            return 1;
        }
        srv.store = tc_history_open_file(arch, okey, unlock_pw, unlock_len, room,
                                         TC_HISTORY_DEFAULT_MAX, err, sizeof(err));
        OPENSSL_cleanse(unlock_pw, sizeof(unlock_pw));
    } else {
        srv.store = tc_history_open_mem(TC_HISTORY_DEFAULT_MAX, err, sizeof(err));
    }
    OPENSSL_cleanse(join_pw, sizeof(join_pw));
    if (!srv.store) { fprintf(stderr, "history error: %s\n", err); return 1; }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx ||
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ctx, TC_GROUP) != 1 ||
        SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1 ||
        load_private_key(ctx, key_path) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        fprintf(stderr, "TLS server init failed\n");
        if (ctx) SSL_CTX_free(ctx);
        tc_history_close(srv.store);
        return 1;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    (void)SSL_CTX_set_num_tickets(ctx, 0);
    const char *bind_ip = getenv("TAILCAT_BIND_IP");
    if (!bind_ip || !*bind_ip) bind_ip = "127.0.0.1";
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    int lfd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    if (lfd < 0 || inet_pton(AF_INET, bind_ip, &sa.sin_addr) != 1 ||
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        listen(lfd, 16) != 0 || set_nonblock(lfd) != 0) {
        fprintf(stderr, "bind/listen failed on %s:%u\n", bind_ip, port);
        if (lfd >= 0) close(lfd);
        SSL_CTX_free(ctx); tc_history_close(srv.store);
        return 1;
    }
    fprintf(stderr, "listening %s:%u room=%s\n", bind_ip, port, srv.room);
    fflush(stderr);

    int status=run_server_loop(&srv,ctx,lfd,NULL);
    close(lfd); SSL_CTX_free(ctx); tc_history_close(srv.store);
    OPENSSL_cleanse(srv.join_hash, sizeof(srv.join_hash));
    return status;
}

/* Multi-channel client state + interactive IRC-style terminal UI (TTY-only). */
#define TC_MAX_TABS  8u
#define TC_TAB_LINES 128u

typedef struct {
    int64_t stamp;
    char nick[TC_NICK_MAX + 1u];
    char text[TC_MSG_MAX + 1u];
} tui_line;

typedef struct {
    int used;
    int is_dm;
    int unread;
    char name[TC_NICK_MAX + 1u]; /* "#general" for tab 0, peer nick for DM tabs */
    tc_dm_session dm;
    tui_line lines[TC_TAB_LINES];
    size_t head;
    size_t count;
} tui_tab;

typedef struct {
    int active;
    int use_color;
    int is_p2p;
    int rows;
    int cols;
    int esc_state;
    struct termios orig_term;
    char nick[TC_NICK_MAX + 1u];
    char input[TC_MSG_MAX + 1u];
    size_t inlen;
    tui_tab tabs[TC_MAX_TABS];
    size_t cur_tab;
} tui_t;

static void tui_write_all(const char *s, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(STDOUT_FILENO, s + off, n - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
}

static void sb_append(char *buf, size_t cap, size_t *len, const char *s, size_t n) {
    if (*len >= cap) return;
    size_t avail = cap - *len;
    if (n > avail) n = avail;
    if (n > 0) {
        memcpy(buf + *len, s, n);
        *len += n;
    }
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

static void tui_query_size(tui_t *t) {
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

static void tui_append_status_bar(const tui_t *t, char *buf, size_t cap, size_t *len) {
    sb_printf(buf, cap, len, "\033[%d;1H\033[2K", t->rows - 2);
    const char *dash = "\xe2\x94\x80"; /* ─ */
    const char *sep = "\xe2\x94\x82";  /* │ */
    size_t used = 0;
    size_t maxc = (size_t)t->cols;

    if (t->use_color) sb_str(buf, cap, len, "\033[36m");
    for (int i = 0; i < 2 && used < maxc; i++) { sb_str(buf, cap, len, dash); used++; }

    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        const tui_tab *tab = &t->tabs[i];
        if (!tab->used) continue;
        char label[TC_NICK_MAX + 16u];
        const char *tag = "";
        if (tab->is_dm) {
            if (tab->dm.state == TC_DM_ST_ACTIVE) tag = "[PQ]";
            else if (tab->dm.state == TC_DM_ST_INCOMING) tag = "?";
            else if (tab->dm.state == TC_DM_ST_OUTGOING) tag = "...";
        }
        const char *um = tab->unread ? "*" : "";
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
            else if (tab->unread || (tab->is_dm && tab->dm.state == TC_DM_ST_INCOMING)) sb_str(buf, cap, len, "\033[1;33m");
            else sb_str(buf, cap, len, "\033[0;90m");
        }
        sb_append(buf, cap, len, label, llen);
        used += llen;
    }

    const char *mode = t->is_p2p ? " P2P " : " DERP ";
    size_t mlen = strlen(mode);
    if (used + 1u + mlen <= maxc) {
        if (t->use_color) sb_str(buf, cap, len, "\033[0;36m");
        sb_str(buf, cap, len, sep);
        if (t->use_color) sb_str(buf, cap, len, t->is_p2p ? "\033[1;32m" : "\033[33m");
        sb_append(buf, cap, len, mode, mlen);
        used += 1u + mlen;
    }

    const char *pq = " X25519MLKEM768 ";
    size_t pqlen = strlen(pq);
    if (used + 1u + pqlen <= maxc) {
        if (t->use_color) sb_str(buf, cap, len, "\033[0;36m");
        sb_str(buf, cap, len, sep);
        if (t->use_color) sb_str(buf, cap, len, "\033[90m");
        sb_append(buf, cap, len, pq, pqlen);
        used += 1u + pqlen;
    }

    if (t->use_color) sb_str(buf, cap, len, "\033[0;36m");
    while (used < maxc) {
        sb_str(buf, cap, len, dash);
        used++;
    }
    if (t->use_color) sb_str(buf, cap, len, "\033[0m");
}

static void tui_append_hint_bar(const tui_t *t, char *buf, size_t cap, size_t *len) {
    static const struct { const char *key; const char *desc; } hints[] = {
        { "Tab/^N/^P", " tabs" },
        { "/users", "" },
        { "/dm <nick>", "" },
        { "/accept", "" },
        { "/decline", "" },
        { "/close", "" },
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

static void tui_append_input_bar(const tui_t *t, char *buf, size_t cap, size_t *len) {
    sb_printf(buf, cap, len, "\033[%d;1H\033[2K", t->rows - 1);
    size_t maxc = (size_t)t->cols;
    const tui_tab *tab = &t->tabs[t->cur_tab];
    char chan[TC_NICK_MAX + 12u];
    if (tab->is_dm) {
        if (tab->dm.state == TC_DM_ST_ACTIVE)
            (void)snprintf(chan, sizeof(chan), "[@%s PQ]", tab->name);
        else
            (void)snprintf(chan, sizeof(chan), "[@%s]", tab->name);
    } else {
        (void)snprintf(chan, sizeof(chan), "[%s]", tab->name);
    }
    size_t nlen = strlen(t->nick), clen = strlen(chan);
    size_t prompt_cols = 2u;
    if (nlen + 1u + clen + 6u <= maxc) {
        if (t->use_color) {
            sb_printf(buf, cap, len, "\033[1;%dm%s \033[0;%sm%s\033[0;90m> \033[0m",
                      nick_color_code(t->nick), t->nick,
                      (tab->is_dm && tab->dm.state == TC_DM_ST_ACTIVE) ? "1;32" : "36", chan);
        } else {
            sb_append(buf, cap, len, t->nick, nlen);
            sb_append(buf, cap, len, " ", 1);
            sb_append(buf, cap, len, chan, clen);
            sb_append(buf, cap, len, "> ", 2);
        }
        prompt_cols = nlen + 1u + clen + 2u;
    } else if (clen + 6u <= maxc) {
        if (t->use_color) sb_printf(buf, cap, len, "\033[36m%s\033[0;90m> \033[0m", chan);
        else { sb_append(buf, cap, len, chan, clen); sb_append(buf, cap, len, "> ", 2); }
        prompt_cols = clen + 2u;
    } else {
        if (t->use_color) sb_str(buf, cap, len, "\033[90m> \033[0m");
        else sb_append(buf, cap, len, "> ", 2);
    }
    size_t avail = (maxc > prompt_cols + 1u) ? (maxc - prompt_cols - 1u) : 1u;
    size_t start = (t->inlen > avail) ? (t->inlen - avail) : 0u;
    while (start < t->inlen && ((uint8_t)t->input[start] & 0xc0u) == 0x80u) start++;
    if (t->inlen > start) sb_append(buf, cap, len, t->input + start, t->inlen - start);
}

static void tui_format_time(int64_t stamp, char *out, size_t cap) {
    time_t tt = (stamp > 0) ? (time_t)stamp : time(NULL);
    time_t now_t = time(NULL);
    struct tm tm_msg, tm_now;
    if (!localtime_r(&tt, &tm_msg)) memset(&tm_msg, 0, sizeof(tm_msg));
    if (!localtime_r(&now_t, &tm_now)) memset(&tm_now, 0, sizeof(tm_now));
    if (tm_msg.tm_year == tm_now.tm_year && tm_msg.tm_yday == tm_now.tm_yday) {
        (void)snprintf(out, cap, "%02d:%02d:%02d", tm_msg.tm_hour, tm_msg.tm_min, tm_msg.tm_sec);
    } else {
        (void)snprintf(out, cap, "%02d-%02d %02d:%02d",
                       tm_msg.tm_mon + 1, tm_msg.tm_mday, tm_msg.tm_hour, tm_msg.tm_min);
    }
}

static void tui_append_chat_line(const tui_t *t, char *buf, size_t cap, size_t *len,
                                 int64_t stamp, const char *sn, const char *st) {
    char ts[32];
    tui_format_time(stamp, ts, sizeof(ts));
    sb_printf(buf, cap, len, "\033[%d;1H\r\n", t->rows - 3);
    if (strcmp(sn, "*") == 0) {
        if (t->use_color) sb_printf(buf, cap, len, "\033[90m[%s]\033[0m \033[33m* %s\033[0m", ts, st);
        else sb_printf(buf, cap, len, "[%s] * %s", ts, st);
    } else {
        if (t->use_color) {
            sb_printf(buf, cap, len, "\033[90m[%s]\033[0m \033[1;%dm%s\033[0m: %s",
                      ts, nick_color_code(sn), sn, st);
        } else {
            sb_printf(buf, cap, len, "[%s] %s: %s", ts, sn, st);
        }
    }
}

static void tui_redraw_input(const tui_t *t) {
    if (!t->active) return;
    char buf[TC_MSG_MAX + 256u];
    size_t len = 0;
    tui_append_input_bar(t, buf, sizeof(buf), &len);
    tui_write_all(buf, len);
}

static void tui_redraw_bars(const tui_t *t) {
    if (!t->active) return;
    char buf[TC_MSG_MAX + 1536u];
    size_t len = 0;
    tui_append_status_bar(t, buf, sizeof(buf), &len);
    tui_append_hint_bar(t, buf, sizeof(buf), &len);
    tui_append_input_bar(t, buf, sizeof(buf), &len);
    tui_write_all(buf, len);
}

static void tui_full_redraw(tui_t *t) {
    if (!t->active) return;
    tui_query_size(t);
    size_t cap = 65536u;
    char *buf = malloc(cap);
    if (!buf) return;
    size_t len = 0;
    sb_printf(buf, cap, &len, "\033[2J\033[1;%dr", t->rows - 3);
    const tui_tab *tab = &t->tabs[t->cur_tab];
    size_t show = tab->count;
    size_t max_show = (size_t)(t->rows - 3) * 2u;
    if (show > max_show) show = max_show;
    size_t first = (tab->head + TC_TAB_LINES - show) % TC_TAB_LINES;
    for (size_t i = 0; i < show; i++) {
        const tui_line *ln = &tab->lines[(first + i) % TC_TAB_LINES];
        tui_append_chat_line(t, buf, cap, &len, ln->stamp, ln->nick, ln->text);
    }
    tui_append_status_bar(t, buf, cap, &len);
    tui_append_hint_bar(t, buf, cap, &len);
    tui_append_input_bar(t, buf, cap, &len);
    tui_write_all(buf, len);
    free(buf);
}

static void tui_resize(tui_t *t) {
    if (!t->active) return;
    tui_full_redraw(t);
}

static void tui_init(tui_t *t, const char *nick) {
    memset(t, 0, sizeof(*t));
    size_t nlen = strlen(nick);
    if (nlen > TC_NICK_MAX) nlen = TC_NICK_MAX;
    memcpy(t->nick, nick, nlen);
    t->nick[nlen] = '\0';
    t->tabs[0].used = 1;
    t->tabs[0].is_dm = 0;
    memcpy(t->tabs[0].name, "#general", 9);
    t->cur_tab = 0;

    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) return;
    if (tcgetattr(STDIN_FILENO, &t->orig_term) != 0) return;
    struct termios raw = t->orig_term;
    raw.c_iflag &= (tcflag_t)~(IXON | ICRNL | BRKINT | INPCK | ISTRIP);
    raw.c_lflag &= (tcflag_t)~(ECHO | ICANON | ISIG | IEXTEN);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) return;
    const char *nc = getenv("NO_COLOR");
    t->use_color = (!nc || !*nc);
    t->active = 1;
    tui_full_redraw(t);
}

static void tui_cleanup(tui_t *t) {
    if (!t) return;
    for (size_t i = 0; i < TC_MAX_TABS; i++) {
        tc_dm_session_clear(&t->tabs[i].dm);
    }
    if (!t->active) return;
    t->active = 0;
    char buf[96];
    size_t len = 0;
    sb_printf(buf, sizeof(buf), &len, "\033[r\033[%d;1H\033[2K\033[%d;1H\033[2K\r\n",
              t->rows - 1, t->rows);
    tui_write_all(buf, len);
    (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &t->orig_term);
}

static int tui_find_dm_tab(const tui_t *t, const char *peer) {
    for (size_t i = 1u; i < TC_MAX_TABS; i++) {
        if (t->tabs[i].used && strcasecmp(t->tabs[i].name, peer) == 0) return (int)i;
    }
    return -1;
}

static int tui_open_dm_tab(tui_t *t, const char *peer) {
    int idx = tui_find_dm_tab(t, peer);
    if (idx >= 0) return idx;
    for (size_t i = 1u; i < TC_MAX_TABS; i++) {
        if (!t->tabs[i].used) {
            memset(&t->tabs[i], 0, sizeof(t->tabs[i]));
            t->tabs[i].used = 1;
            t->tabs[i].is_dm = 1;
            size_t n = strlen(peer);
            if (n > TC_NICK_MAX) n = TC_NICK_MAX;
            memcpy(t->tabs[i].name, peer, n);
            t->tabs[i].name[n] = '\0';
            return (int)i;
        }
    }
    return -1;
}

static void tui_switch_tab(tui_t *t, size_t idx) {
    if (idx >= TC_MAX_TABS || !t->tabs[idx].used) return;
    t->cur_tab = idx;
    t->tabs[idx].unread = 0;
    if (t->active) tui_full_redraw(t);
}

static void tui_cycle_tab(tui_t *t, int dir) {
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

static void tui_append_tab_msg(tui_t *t, size_t tab_idx, int64_t stamp, const char *sn, const char *st) {
    if (tab_idx >= TC_MAX_TABS || !t->tabs[tab_idx].used) return;
    tui_tab *tab = &t->tabs[tab_idx];
    tui_line *ln = &tab->lines[tab->head];
    ln->stamp = stamp;
    (void)snprintf(ln->nick, sizeof(ln->nick), "%s", sn);
    (void)snprintf(ln->text, sizeof(ln->text), "%s", st);
    tab->head = (tab->head + 1u) % TC_TAB_LINES;
    if (tab->count < TC_TAB_LINES) tab->count++;

    if (!t->active) {
        if (!tab->is_dm) {
            time_t tt = (time_t)(stamp > 0 ? stamp : 0);
            struct tm tm;
            if (!gmtime_r(&tt, &tm)) memset(&tm, 0, sizeof(tm));
            printf("[%04d-%02d-%02d %02d:%02d:%02dZ] %s: %s\n",
                   tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                   tm.tm_hour, tm.tm_min, tm.tm_sec, sn, st);
        } else if (strcmp(sn, "*") == 0) {
            printf("[DM @%s] * %s\n", tab->name, st);
        } else {
            printf("[DM @%s] %s: %s\n", tab->name, sn, st);
        }
        fflush(stdout);
        return;
    }

    if (tab_idx == t->cur_tab) {
        char buf[TC_MSG_MAX * 2u + 512u];
        size_t len = 0;
        tui_append_chat_line(t, buf, sizeof(buf), &len, stamp, sn, st);
        tui_append_input_bar(t, buf, sizeof(buf), &len);
        tui_write_all(buf, len);
    } else {
        tab->unread = 1;
        tui_redraw_bars(t);
    }
}

static void tui_print_sys_tab(tui_t *t, size_t tab_idx, const char *msg) {
    tui_append_tab_msg(t, tab_idx, (int64_t)time(NULL), "*", msg);
}

static void tui_print_sys(tui_t *t, const char *msg) {
    tui_print_sys_tab(t, t->cur_tab, msg);
}

static void tui_set_transport(tui_t *t, int is_p2p, const char *addr) {
    if (!t->active) return;
    t->is_p2p = (is_p2p != 0);
    tui_redraw_bars(t);
    char msg[128];
    if (is_p2p && addr && *addr) {
        (void)snprintf(msg, sizeof(msg), "transport upgraded: direct P2P (%s)", addr);
    } else if (is_p2p) {
        (void)snprintf(msg, sizeof(msg), "transport upgraded: direct P2P");
    } else {
        (void)snprintf(msg, sizeof(msg), "transport fallback: DERP relay");
    }
    tui_print_sys_tab(t, 0, msg);
}

static int queue_dm_envelope(conn_t *c, const char *target, const uint8_t *body, size_t body_len) {
    size_t tlen = strlen(target);
    if (tlen == 0 || tlen > TC_NICK_MAX || body_len == 0 || 1u + tlen + body_len > TC_MAX_PAYLOAD) return 0;
    uint8_t env[TC_MAX_PAYLOAD];
    env[0] = (uint8_t)tlen;
    memcpy(env + 1u, target, tlen);
    memcpy(env + 1u + tlen, body, body_len);
    int ok = queue_frame(c, 'P', env, 1u + tlen + body_len);
    OPENSSL_cleanse(env, 1u + tlen + body_len);
    return ok;
}

static void client_handle_dm(conn_t *c, tui_t *tui, const uint8_t *p, size_t flen) {
    (void)c;
    if (flen < 2u) return;
    size_t fnlen = p[0];
    if (fnlen == 0 || fnlen > TC_NICK_MAX || 1u + fnlen >= flen) return;
    char from[TC_NICK_MAX + 1u];
    sanitize(p + 1u, fnlen, from);
    if (!valid_nick(from, fnlen)) return;
    const uint8_t *body = p + 1u + fnlen;
    size_t blen = flen - 1u - fnlen;
    uint8_t sub = body[0];
    char msg[256];

    if (sub == TC_DM_SUB_OFFLINE) {
        int idx = tui_find_dm_tab(tui, from);
        if (idx >= 0 && tui->tabs[idx].dm.state == TC_DM_ST_OUTGOING) {
            tc_dm_session_clear(&tui->tabs[idx].dm);
        }
        (void)snprintf(msg, sizeof(msg), "%s is not online", from);
        tui_print_sys_tab(tui, idx >= 0 ? (size_t)idx : 0u, msg);
        if (tui->active) tui_redraw_bars(tui);
        return;
    }
    if (sub == TC_DM_SUB_OFFER && blen == TC_DM_OFFER_LEN) {
        int idx = tui_open_dm_tab(tui, from);
        if (idx < 0) {
            (void)snprintf(msg, sizeof(msg), "DM offer from %s ignored (max tabs open; /close one first)", from);
            tui_print_sys_tab(tui, 0, msg);
            return;
        }
        if (tc_dm_store_offer(&tui->tabs[idx].dm, body, blen) != 0) return;
        (void)snprintf(msg, sizeof(msg),
                       "%s wants a PQ E2EE DM - type /accept %s or /decline %s", from, from, from);
        tui_print_sys_tab(tui, (size_t)idx, msg);
        if (tui->cur_tab != (size_t)idx) {
            tui_print_sys_tab(tui, 0, msg);
        }
        if (tui->active) tui_redraw_bars(tui);
        return;
    }
    if (sub == TC_DM_SUB_ACCEPT && blen == TC_DM_ACCEPT_LEN) {
        int idx = tui_find_dm_tab(tui, from);
        if (idx < 0) return;
        if (tc_dm_finish_accept(&tui->tabs[idx].dm, tui->nick, from, body, blen) != 0) {
            tui_print_sys_tab(tui, (size_t)idx, "PQ DM handshake verification failed");
            return;
        }
        (void)snprintf(msg, sizeof(msg),
                       "PQ E2EE DM active with %s (X25519+ML-KEM-768) | Safety code: %s",
                       from, tui->tabs[idx].dm.sas);
        tui_print_sys_tab(tui, (size_t)idx, msg);
        if (tui->cur_tab != (size_t)idx && tui->active) tui_redraw_bars(tui);
        return;
    }
    if (sub == TC_DM_SUB_DECLINE && blen == TC_DM_CTRL_LEN) {
        int idx = tui_find_dm_tab(tui, from);
        if (idx < 0 || tui->tabs[idx].dm.state == TC_DM_ST_NONE) return;
        if (sodium_memcmp(body + 1u, tui->tabs[idx].dm.sid, TC_DM_SID_LEN) != 0) return;
        tc_dm_session_clear(&tui->tabs[idx].dm);
        (void)snprintf(msg, sizeof(msg), "%s declined your DM request", from);
        tui_print_sys_tab(tui, (size_t)idx, msg);
        if (tui->active) tui_redraw_bars(tui);
        return;
    }
    if (sub == TC_DM_SUB_CLOSE && blen == TC_DM_CTRL_LEN) {
        int idx = tui_find_dm_tab(tui, from);
        if (idx < 0 || tui->tabs[idx].dm.state == TC_DM_ST_NONE) return;
        if (sodium_memcmp(body + 1u, tui->tabs[idx].dm.sid, TC_DM_SID_LEN) != 0) return;
        tc_dm_session_clear(&tui->tabs[idx].dm);
        (void)snprintf(msg, sizeof(msg), "%s closed the PQ DM session", from);
        tui_print_sys_tab(tui, (size_t)idx, msg);
        if (tui->active) tui_redraw_bars(tui);
        return;
    }
    if (sub == TC_DM_SUB_MSG && blen > TC_DM_MSG_OVERHEAD) {
        int idx = tui_find_dm_tab(tui, from);
        if (idx < 0 || tui->tabs[idx].dm.state != TC_DM_ST_ACTIVE) return;
        uint8_t pt[TC_MSG_MAX + 1u];
        size_t pt_len = 0;
        if (tc_dm_decrypt(&tui->tabs[idx].dm, body, blen, pt, TC_MSG_MAX, &pt_len) != 0) return;
        char clean[TC_MSG_MAX + 1u];
        sanitize(pt, pt_len, clean);
        OPENSSL_cleanse(pt, sizeof(pt));
        tui_append_tab_msg(tui, (size_t)idx, (int64_t)time(NULL), from, clean);
        return;
    }
}

static void client_submit_line(conn_t *c, tui_t *tui, const char *line, size_t len, int *pending_echo) {
    if (len == 0) return;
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
        char msg[256];
        if ((cmd_len == 3 && strncmp(buf, "/dm", 3) == 0) ||
            (cmd_len == 4 && strncmp(buf, "/msg", 4) == 0)) {
            if (!arg || !valid_nick(arg, strlen(arg))) {
                tui_print_sys(tui, "usage: /dm <nick>");
                return;
            }
            if (strcasecmp(arg, tui->nick) == 0) {
                tui_print_sys(tui, "cannot start a DM with yourself");
                return;
            }
            int idx = tui_open_dm_tab(tui, arg);
            if (idx < 0) {
                tui_print_sys(tui, "max DM tabs open (use /close on an existing DM)");
                return;
            }
            if (tui->tabs[idx].dm.state == TC_DM_ST_ACTIVE) {
                tui_switch_tab(tui, (size_t)idx);
                (void)snprintf(msg, sizeof(msg), "already in PQ E2EE DM with %s | Safety code: %s",
                               tui->tabs[idx].name, tui->tabs[idx].dm.sas);
                tui_print_sys(tui, msg);
                return;
            }
            uint8_t offer[TC_DM_OFFER_LEN];
            if (tc_dm_create_offer(&tui->tabs[idx].dm, offer) != 0) {
                tui_print_sys(tui, "failed to generate PQ DM keys");
                return;
            }
            (void)queue_dm_envelope(c, tui->tabs[idx].name, offer, sizeof(offer));
            OPENSSL_cleanse(offer, sizeof(offer));
            tui_switch_tab(tui, (size_t)idx);
            (void)snprintf(msg, sizeof(msg), "sent PQ DM request to %s (waiting for /accept...)", tui->tabs[idx].name);
            tui_print_sys(tui, msg);
            return;
        }
        if (cmd_len == 7 && strncmp(buf, "/accept", 7) == 0) {
            int idx = -1;
            if (arg) {
                idx = tui_find_dm_tab(tui, arg);
            } else {
                for (size_t i = TC_MAX_TABS; i > 1u; i--) {
                    if (tui->tabs[i - 1u].used && tui->tabs[i - 1u].dm.state == TC_DM_ST_INCOMING) {
                        idx = (int)(i - 1u);
                        break;
                    }
                }
            }
            if (idx < 0 || tui->tabs[idx].dm.state != TC_DM_ST_INCOMING) {
                tui_print_sys(tui, "no pending DM request to accept");
                return;
            }
            uint8_t acc[TC_DM_ACCEPT_LEN];
            if (tc_dm_accept_offer(&tui->tabs[idx].dm, tui->tabs[idx].name, tui->nick, acc) != 0) {
                tui_print_sys(tui, "failed to accept PQ DM handshake");
                return;
            }
            (void)queue_dm_envelope(c, tui->tabs[idx].name, acc, sizeof(acc));
            OPENSSL_cleanse(acc, sizeof(acc));
            tui_switch_tab(tui, (size_t)idx);
            (void)snprintf(msg, sizeof(msg),
                           "PQ E2EE DM active with %s (X25519+ML-KEM-768) | Safety code: %s",
                           tui->tabs[idx].name, tui->tabs[idx].dm.sas);
            tui_print_sys(tui, msg);
            return;
        }
        if (cmd_len == 8 && strncmp(buf, "/decline", 8) == 0) {
            int idx = -1;
            if (arg) {
                idx = tui_find_dm_tab(tui, arg);
            } else {
                for (size_t i = TC_MAX_TABS; i > 1u; i--) {
                    if (tui->tabs[i - 1u].used && tui->tabs[i - 1u].dm.state == TC_DM_ST_INCOMING) {
                        idx = (int)(i - 1u);
                        break;
                    }
                }
            }
            if (idx < 0 || tui->tabs[idx].dm.state != TC_DM_ST_INCOMING) {
                tui_print_sys(tui, "no pending DM request to decline");
                return;
            }
            uint8_t ctrl[TC_DM_CTRL_LEN];
            ctrl[0] = TC_DM_SUB_DECLINE;
            memcpy(ctrl + 1u, tui->tabs[idx].dm.sid, TC_DM_SID_LEN);
            (void)queue_dm_envelope(c, tui->tabs[idx].name, ctrl, sizeof(ctrl));
            char peer_name[TC_NICK_MAX + 1u];
            (void)snprintf(peer_name, sizeof(peer_name), "%s", tui->tabs[idx].name);
            tc_dm_session_clear(&tui->tabs[idx].dm);
            memset(&tui->tabs[idx], 0, sizeof(tui->tabs[idx]));
            if (tui->cur_tab == (size_t)idx) tui_switch_tab(tui, 0);
            else if (tui->active) tui_redraw_bars(tui);
            (void)snprintf(msg, sizeof(msg), "declined DM request from %s", peer_name);
            tui_print_sys_tab(tui, 0, msg);
            return;
        }
        if (cmd_len == 6 && strncmp(buf, "/close", 6) == 0) {
            if (tui->cur_tab == 0) {
                tui_print_sys(tui, "already in #general (use Ctrl-C or Ctrl-D to exit)");
                return;
            }
            tui_tab *tab = &tui->tabs[tui->cur_tab];
            char peer_name[TC_NICK_MAX + 1u];
            (void)snprintf(peer_name, sizeof(peer_name), "%s", tab->name);
            if (tab->dm.state != TC_DM_ST_NONE) {
                uint8_t ctrl[TC_DM_CTRL_LEN];
                ctrl[0] = TC_DM_SUB_CLOSE;
                memcpy(ctrl + 1u, tab->dm.sid, TC_DM_SID_LEN);
                (void)queue_dm_envelope(c, tab->name, ctrl, sizeof(ctrl));
            }
            tc_dm_session_clear(&tab->dm);
            memset(tab, 0, sizeof(*tab));
            tui_switch_tab(tui, 0);
            (void)snprintf(msg, sizeof(msg), "closed DM with %s", peer_name);
            tui_print_sys_tab(tui, 0, msg);
            return;
        }
        if ((cmd_len == 8 && strncmp(buf, "/general", 8) == 0) ||
            (cmd_len == 2 && strncmp(buf, "/g", 2) == 0)) {
            tui_switch_tab(tui, 0);
            return;
        }
        if (cmd_len == 7 && strncmp(buf, "/switch", 7) == 0) {
            if (!arg) { tui_print_sys(tui, "usage: /switch <nick>"); return; }
            if (strcasecmp(arg, "general") == 0 || strcasecmp(arg, "#general") == 0) {
                tui_switch_tab(tui, 0);
                return;
            }
            int idx = tui_find_dm_tab(tui, arg);
            if (idx < 0) { tui_print_sys(tui, "no DM tab open for that nick"); return; }
            tui_switch_tab(tui, (size_t)idx);
            return;
        }
        if ((cmd_len == 6 && strncmp(buf, "/users", 6) == 0) ||
            (cmd_len == 4 && strncmp(buf, "/who", 4) == 0)) {
            (void)queue_frame(c, 'U', NULL, 0);
            return;
        }
        if (cmd_len == 5 && strncmp(buf, "/help", 5) == 0) {
            tui_print_sys(tui, "commands: /users, /dm <nick>, /accept [nick], /decline [nick], /close, /general | tabs: Tab, Ctrl-N, Ctrl-P");
            return;
        }
        tui_print_sys(tui, "unknown command (try /help)");
        return;
    }

    if (tui->cur_tab == 0) {
        if (queue_frame(c, 'M', (const uint8_t *)buf, len)) (*pending_echo)++;
        return;
    }

    tui_tab *tab = &tui->tabs[tui->cur_tab];
    if (tab->dm.state == TC_DM_ST_OUTGOING) {
        tui_print_sys(tui, "waiting for peer to /accept PQ DM...");
        return;
    }
    if (tab->dm.state == TC_DM_ST_INCOMING) {
        tui_print_sys(tui, "type /accept to accept or /decline to reject this DM");
        return;
    }
    if (tab->dm.state != TC_DM_ST_ACTIVE) {
        tui_print_sys(tui, "DM closed - run /dm <nick> to renegotiate or /close");
        return;
    }
    uint8_t enc[TC_DM_MSG_OVERHEAD + TC_MSG_MAX];
    size_t enc_len = 0;
    if (tc_dm_encrypt(&tab->dm, (const uint8_t *)buf, len, enc, sizeof(enc), &enc_len) != 0) {
        tui_print_sys(tui, "failed to encrypt DM");
        return;
    }
    (void)queue_dm_envelope(c, tab->name, enc, enc_len);
    OPENSSL_cleanse(enc, sizeof(enc));
    char clean[TC_MSG_MAX + 1u];
    sanitize((const uint8_t *)buf, len, clean);
    tui_append_tab_msg(tui, tui->cur_tab, (int64_t)time(NULL), tui->nick, clean);
}

static int run_client_fd(int fd,SSL_CTX *ctx,const char *cname,const char *room,
                         const char *nick,uint8_t *join_pw,size_t join_len,
                         tc_relay_mux *mux,const uint8_t host_key[32]) {
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    conn_t c;
    memset(&c, 0, sizeof(c));
    c.fd = fd; c.wcap = TC_CLI_WBUF_CAP; c.wbuf = malloc(c.wcap); c.ssl = SSL_new(ctx);
    if (!c.wbuf || !c.ssl || SSL_set_fd(c.ssl, fd) != 1) {
        OPENSSL_cleanse(join_pw, TC_SECRET_MAX); conn_close(&c); SSL_CTX_free(ctx); return 1;
    }
    int san_ok=1;
    if (cname) {
    X509_VERIFY_PARAM *vp = SSL_get0_param(c.ssl);
    X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS |
                                        X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    struct in_addr ia4; struct in6_addr ia6;
    san_ok = (inet_pton(AF_INET, cname, &ia4) == 1 || inet_pton(AF_INET6, cname, &ia6) == 1)
                 ? (X509_VERIFY_PARAM_set1_ip_asc(vp, cname) == 1)
                 : (X509_VERIFY_PARAM_set1_host(vp, cname, 0) == 1 &&
                    SSL_set_tlsext_host_name(c.ssl, cname) == 1);
    }
    int64_t dl = now_ms() + (cname ? TC_HS_TIMEOUT_MS : 20000);
    int hs_ok = 0;
    while (san_ok && !g_stop) {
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
    int tls_ok = hs_ok && peer && SSL_get_verify_result(c.ssl) == X509_V_OK && verify_tls13_pq(c.ssl);
    if (peer) X509_free(peer);
    if (!tls_ok) {
        fprintf(stderr, "TLS verification failed\n");
        OPENSSL_cleanse(join_pw, TC_SECRET_MAX); conn_close(&c); SSL_CTX_free(ctx); return 1;
    }

    uint8_t auth[4u + TC_SERVER_NAME_MAX + TC_NICK_MAX + TC_SECRET_MAX];
    size_t rlen = strlen(room), nlen = strlen(nick);
    auth[0] = (uint8_t)rlen; auth[1] = (uint8_t)nlen;
    auth[2] = (uint8_t)(join_len >> 8); auth[3] = (uint8_t)(join_len & 0xffu);
    memcpy(auth + 4, room, rlen);
    memcpy(auth + 4 + rlen, nick, nlen);
    memcpy(auth + 4 + rlen + nlen, join_pw, join_len);
    queue_frame(&c, 'A', auth, 4u + rlen + nlen + join_len);
    OPENSSL_cleanse(auth, sizeof(auth));
    OPENSSL_cleanse(join_pw, TC_SECRET_MAX);
    c.r_ev = POLLIN;
    int authed = 0, hist_done = 0, stdin_open = 1, drop_line = 0, pending_echo = 0, rc = 1, cur_p2p = 0;
    int64_t auth_dl = now_ms() + (cname ? TC_HS_TIMEOUT_MS : 20000), eof_dl = 0;
    char inbuf[TC_MSG_MAX + 1u];
    size_t inlen = 0;
    tui_t *tui = calloc(1, sizeof(*tui));
    if (!tui) { conn_close(&c); SSL_CTX_free(ctx); return 1; }
    int stdin_flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (stdin_flags >= 0) (void)set_nonblock(STDIN_FILENO);

    while (!g_stop) {
        if (g_winch) {
            g_winch = 0;
            if (tui->active) tui_resize(tui);
        }
        if (authed && mux && host_key) {
            char addr[80];
            int p2p = tc_relay_mux_peer_status(mux, host_key, addr, sizeof(addr));
            if (p2p != cur_p2p) {
                cur_p2p = p2p;
                if (tui->active) tui_set_transport(tui, p2p, addr);
                else if (p2p) fprintf(stderr, "transport: P2P (%s)\n", addr);
                else fprintf(stderr, "transport: DERP (fallback)\n");
            }
        }
        int64_t now = now_ms();
        if (!authed && now > auth_dl) { fprintf(stderr, "auth timeout\n"); break; }
        if (c.wlen > c.woff && !flush_write(&c, now)) break;
        if (authed && hist_done && !stdin_open && c.wlen == c.woff) {
            if (pending_echo <= 0) { rc = 0; break; }
            if (!eof_dl) eof_dl = now + (cname ? 300 : 8000);
            if (now >= eof_dl) break;
        }
        struct pollfd pfds[2];
        nfds_t nfds = 1;
        pfds[0].fd = fd; pfds[0].events = c.r_ev | c.w_ev; pfds[0].revents = 0;
        if (authed && stdin_open && (c.wcap - c.wlen) >= TC_MAX_PAYLOAD + 3u) {
            pfds[1].fd = STDIN_FILENO; pfds[1].events = POLLIN; pfds[1].revents = 0; nfds = 2;
        }
        int pr = poll(pfds, nfds, 100);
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
                        if (t == 'O' && !authed && flen == 0) {
                            authed = 1;
                            if (c.wlen == c.woff) OPENSSL_cleanse(c.wbuf, c.wcap);
                            tui_init(tui, nick);
                            if (mux && host_key) tc_relay_mux_enable_p2p(mux, host_key);
                        } else if (t == 'D' && authed && flen == 0) {
                            hist_done = 1;
                            if (tui->active) {
                                tui_print_sys_tab(tui, 0, "connected via DERP - hybrid TLS (X25519MLKEM768) ready (type /help for DM & tab shortcuts)");
                            } else if (!cname) {
                                fprintf(stderr, "invite authenticated via DERP; hybrid TLS ready\n");
                            }
                        } else if ((t == 'H' || t == 'C') && authed && flen >= 11u) {
                            size_t nl = p[8], tl = ((size_t)p[9] << 8) | p[10];
                            if (11u + nl + tl != flen || !nl || nl > TC_NICK_MAX || !tl || tl > TC_MSG_MAX) {
                                ok = 0; break;
                            }
                            char sn[TC_NICK_MAX + 1u], st[TC_MSG_MAX + 1u];
                            sanitize(p + 11, nl, sn); sanitize(p + 11 + nl, tl, st);
                            int64_t stamp = get_i64(p);
                            if (stamp < 0 || stamp > INT64_C(253402300799)) stamp = 0;
                            tui_append_tab_msg(tui, 0, stamp, sn, st);
                            if (t == 'C' && strcasecmp(sn, nick) == 0 && pending_echo > 0) pending_echo--;
                        } else if (t == 'P' && authed && flen >= 2u) {
                            client_handle_dm(&c, tui, p, flen);
                        } else if (t == 'U' && authed && flen > 0 && flen <= TC_MSG_MAX) {
                            char su[TC_MSG_MAX + 1u];
                            sanitize(p, flen, su);
                            tui_print_sys(tui, su);
                        } else if (t == 'E') {
                            char se[TC_MSG_MAX + 1u];
                            size_t el = flen > TC_MSG_MAX ? TC_MSG_MAX : flen;
                            sanitize(p, el, se);
                            tui_cleanup(tui);
                            fprintf(stderr, "server error: %s\n", se);
                            ok = 0; break;
                        } else { ok = 0; break; }
                        size_t rem = c.rlen - (3u + flen);
                        if (rem) memmove(c.rbuf, c.rbuf + 3u + flen, rem);
                        c.rlen = rem;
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
            if (tui->active) {
                if (r == 0) {
                    stdin_open = 0;
                } else if (r > 0) {
                    int dirty = 0;
                    for (ssize_t i = 0; i < r; i++) {
                        uint8_t b = tmp[i];
                        if (tui->esc_state == 1) {
                            if (b == '[') tui->esc_state = 2;
                            else if (b == 'O') tui->esc_state = 3;
                            else tui->esc_state = 0;
                            continue;
                        }
                        if (tui->esc_state == 2) {
                            if (b >= 0x40u && b <= 0x7eu) tui->esc_state = 0;
                            continue;
                        }
                        if (tui->esc_state == 3) {
                            tui->esc_state = 0;
                            continue;
                        }
                        if (b == 0x1bu) {
                            tui->esc_state = 1;
                        } else if (b == 0x03u) {
                            g_stop = 1;
                            dirty = 0;
                            break;
                        } else if (b == 0x04u) {
                            if (tui->inlen == 0) {
                                stdin_open = 0;
                                dirty = 0;
                                break;
                            }
                        } else if (b == 0x09u || b == 0x0eu) {
                            tui_cycle_tab(tui, +1);
                            dirty = 0;
                        } else if (b == 0x10u) {
                            tui_cycle_tab(tui, -1);
                            dirty = 0;
                        } else if (b == '\r' || b == '\n') {
                            if (tui->inlen > 0) {
                                char line_copy[TC_MSG_MAX + 1u];
                                size_t line_len = tui->inlen;
                                memcpy(line_copy, tui->input, line_len);
                                line_copy[line_len] = '\0';
                                tui->inlen = 0;
                                tui->input[0] = '\0';
                                client_submit_line(&c, tui, line_copy, line_len, &pending_echo);
                                OPENSSL_cleanse(line_copy, sizeof(line_copy));
                                dirty = 1;
                            }
                        } else if (b == 0x7fu || b == 0x08u) {
                            while (tui->inlen > 0 && ((uint8_t)tui->input[tui->inlen - 1] & 0xc0u) == 0x80u) {
                                tui->inlen--;
                            }
                            if (tui->inlen > 0) tui->inlen--;
                            tui->input[tui->inlen] = '\0';
                            dirty = 1;
                        } else if (b == 0x15u) {
                            tui->inlen = 0;
                            tui->input[0] = '\0';
                            dirty = 1;
                        } else if (b == 0x17u) {
                            while (tui->inlen > 0 && tui->input[tui->inlen - 1] == ' ') tui->inlen--;
                            while (tui->inlen > 0 && tui->input[tui->inlen - 1] != ' ') tui->inlen--;
                            tui->input[tui->inlen] = '\0';
                            dirty = 1;
                        } else if (b == 0x0cu) {
                            tui_full_redraw(tui);
                            dirty = 0;
                        } else if (b >= 0x20u && b != 0x7fu) {
                            if (tui->inlen < TC_MSG_MAX) {
                                tui->input[tui->inlen++] = (char)b;
                                tui->input[tui->inlen] = '\0';
                                dirty = 1;
                            } else {
                                tui_print_sys(tui, "message too long (max 1024)");
                                dirty = 0;
                            }
                        }
                    }
                    if (dirty && tui->active) tui_redraw_input(tui);
                } else if (errno != EAGAIN && errno != EINTR) {
                    stdin_open = 0;
                }
            } else {
                if (r == 0) {
                    stdin_open = 0;
                    if (inlen > 0 && !drop_line) {
                        client_submit_line(&c, tui, inbuf, inlen, &pending_echo);
                    }
                    inlen = 0;
                } else if (r > 0) {
                    for (ssize_t i = 0; i < r; i++) {
                        if (tmp[i] == '\n') {
                            while (inlen > 0 && inbuf[inlen - 1] == '\r') inlen--;
                            if (!drop_line && inlen > 0) {
                                client_submit_line(&c, tui, inbuf, inlen, &pending_echo);
                            } else if (drop_line) fprintf(stderr, "message too long (max 1024)\n");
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
    tui_cleanup(tui);
    OPENSSL_cleanse(tui, sizeof(*tui));
    free(tui);
    conn_close(&c); SSL_CTX_free(ctx);
    if (stdin_flags >= 0) (void)fcntl(STDIN_FILENO, F_SETFL, stdin_flags);
    return rc;
}

static int run_join(char **argv) {
    const char *host = argv[2], *cname = argv[4], *room = argv[5], *nick = argv[6];
    const char *join_path = argv[7], *ca_path = argv[8];
    uint16_t port = 0;
    if (parse_port(argv[3], &port) != 0 || !*cname ||
        !valid_room(room, strlen(room)) || !valid_nick(nick, strlen(nick))) {
        fprintf(stderr, "invalid join arguments\n"); return 1;
    }
    if (strcmp(host, "localhost") == 0) host = "127.0.0.1";
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        fprintf(stderr, "invalid IPv4 host\n"); return 1;
    }
    uint8_t join_pw[TC_SECRET_MAX];
    size_t join_len = 0;
    if (read_secret(join_path, join_pw, &join_len) != 0) return 1;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx ||
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ctx, TC_GROUP) != 1 ||
        SSL_CTX_load_verify_locations(ctx, ca_path, NULL) != 1) {
        fprintf(stderr, "TLS client init failed\n");
        OPENSSL_cleanse(join_pw, sizeof(join_pw));
        if (ctx) SSL_CTX_free(ctx);
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    int fd = socket(AF_INET, SOCK_STREAM, 0), soerr = 0;
    socklen_t slen = sizeof(soerr);
    struct pollfd cpfd = { .fd = fd, .events = POLLOUT };
    if (fd < 0 || set_nonblock(fd) != 0 ||
        (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 && errno != EINPROGRESS) ||
        poll(&cpfd, 1, TC_HS_TIMEOUT_MS) <= 0 ||
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
        fprintf(stderr, "connect failed\n");
        OPENSSL_cleanse(join_pw, sizeof(join_pw));
        if (fd >= 0) close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    return run_client_fd(fd,ctx,cname,room,nick,join_pw,join_len,NULL,NULL);
}

// Relay-v3 CLI shares the existing native C room implementation over private
// socketpairs rather than listening on a public IP address.
#define TC_RELAY_ROOM "relay-v3"
typedef struct {
    const char *map, *ca, *nick, *password_file, *invite_file, *archive, *key, *unlock;
    uint16_t region;
    int64_t retention_secs;
} relay_options;

static int is_ascii_space(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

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
        ssize_t r = read(fd, &c, 1);
        if (r != 1) break;
        if (c == 0x03u) { g_stop = 1; ok = 0; break; }
        if (c == 0x7fu || c == 0x08u) {
            if (used > 0) used--;
            continue;
        }
        if (c == '\n' || c == '\r') {
            /* Use select() (not poll(), which returns POLLNVAL on macOS /dev/tty)
             * to absorb multi-line clipboard pastes without spilling into next prompt. */
            fd_set rfds;
            struct timeval tv;
            if (is_invite) {
                FD_ZERO(&rfds);
                FD_SET(fd, &rfds);
                tv.tv_sec = 0; tv.tv_usec = 60000;
                if (select(fd + 1, &rfds, NULL, NULL, &tv) > 0 && FD_ISSET(fd, &rfds)) {
                    continue;
                }
            } else {
                for (;;) {
                    FD_ZERO(&rfds);
                    FD_SET(fd, &rfds);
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

static int relay_options_parse(relay_options *o,int argc, char **argv,int host){
    memset(o,0,sizeof *o);
    o->map=TC_RELAY_MAP_URL;o->nick="guest";o->region=301;
    o->retention_secs=TC_HISTORY_DEFAULT_RETENTION_SECS;
    for(int i=2;i<argc;i+=2){
        if(i+1>=argc)return -1;
        const char *a=argv[i],*v=argv[i+1];
        if(strcmp(a,"--relay-map")==0)o->map=v;
        else if(strcmp(a,"--relay-ca-file")==0)o->ca=v;
        else if(strcmp(a,"--password-file")==0)o->password_file=v;
        else if(!host&&strcmp(a,"--nick")==0)o->nick=v;
        else if(!host&&strcmp(a,"--invite-file")==0)o->invite_file=v;
        else if(host&&strcmp(a,"--region")==0){if(parse_port(v,&o->region)!=0)return -1;}
        else if(host&&strcmp(a,"--retention")==0){if(tc_parse_retention(v,&o->retention_secs)!=0)return -1;}
        else if(host&&strcmp(a,"--history-file")==0)o->archive=v;
        else if(host&&strcmp(a,"--history-key-file")==0)o->key=v;
        else if(host&&strcmp(a,"--history-passphrase-file")==0)o->unlock=v;
        else return -1;
    }
    if((o->archive&&!o->key)||(!o->archive&&(o->key||o->unlock)))return -1;
    return valid_nick(o->nick,strlen(o->nick))?0:-1;
}

static int relay_cli_password(const char *file, const char *prompt, uint8_t *secret, size_t *n) {
    if (file) return read_secret(file, secret, n);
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

static int run_relay_cli(int argc, char **argv,int host){
    relay_options o;
    if(relay_options_parse(&o,argc,argv,host)!=0){fprintf(stderr,"invalid relay options\n");return 2;}
    if(curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK)return 1;
    tc_relay_invite invite={0};
    tc_derp *derp=NULL; tc_relay_mux *mux=NULL; SSL_CTX *ctx=NULL;
    server_t srv={0}; tc_relay_endpoint ep;
    uint8_t join_pw[TC_SECRET_MAX]={0},unlock_pw[TC_SECRET_MAX]={0};
    size_t join_len=0,unlock_len=0;
    char token[TC_RELAY_INVITE_CHARS+3]={0}, port[6],err[256];
    int rc=1;
    time_t now=time(NULL);
    if(now<=0)goto finish;
    if(host){
        invite.region=o.region;invite.expires=(uint64_t)now+7u*24u*60u*60u;
        randombytes_buf(invite.admission_secret,sizeof invite.admission_secret);
        ctx=tc_relay_tls_host(invite.host_cert_pin);
    }else{
        if(o.invite_file){
            uint8_t raw[512];
            size_t rlen=0, len=0;
            if(tc_read_secret_file(o.invite_file,raw,sizeof raw,&rlen,0,err,sizeof err)!=0){
                fprintf(stderr,"could not read invite file: %s\n",err);goto finish;
            }
            for(size_t i=0;i<rlen;i++){
                if(is_ascii_space(raw[i]))continue;
                if(len>=TC_RELAY_INVITE_CHARS){len=TC_RELAY_INVITE_CHARS+1u;break;}
                token[len++]=(char)raw[i];
            }
            OPENSSL_cleanse(raw,sizeof raw);
            token[len<=TC_RELAY_INVITE_CHARS?len:TC_RELAY_INVITE_CHARS]='\0';
            if(len!=TC_RELAY_INVITE_CHARS||tc_invite_parse(token,(uint64_t)now,&invite)!=0){
                fprintf(stderr,"invalid or expired relay invite\n");goto finish;
            }
        }else{
            int parsed=0;
            for(int attempt=1;attempt<=3&&!g_stop;attempt++){
                size_t len=0;
                memset(token,0,sizeof token);
                if(read_hidden_ex("Private relay invite (hidden): ",(uint8_t *)token,TC_RELAY_INVITE_CHARS,&len,1)==0){
                    token[len]='\0';
                    if(tc_invite_parse(token,(uint64_t)time(NULL),&invite)==0){parsed=1;break;}
                }
                OPENSSL_cleanse(token,sizeof token);
                if(g_stop)break;
                if(attempt<3){
                    fprintf(stderr,"invalid or expired invite (expected tc3. token) - try again (%d left)\n",3-attempt);
                }
            }
            if(!parsed){fprintf(stderr,"invalid or expired relay invite\n");goto finish;}
        }
        OPENSSL_cleanse(token,sizeof token);
        ctx=tc_relay_tls_join(invite.host_cert_pin);
    }
    if(!ctx || relay_cli_password(o.password_file,"Room join password (hidden): ",join_pw,&join_len)!=0){
        fprintf(stderr,"password must be at least 16 characters and supplied in a protected file or terminal\n");goto finish;
    }
    if(host){
        for(size_t i=0;i<TC_MAX_CLIENTS;i++)srv.clients[i].fd=-1;
        memcpy(srv.room,TC_RELAY_ROOM,sizeof TC_RELAY_ROOM);srv.room_len=sizeof TC_RELAY_ROOM-1;
        if(sha256_bytes(join_pw,join_len,srv.join_hash)!=0)goto finish;
        if(o.archive){
            if((o.password_file&&existing_same_file(o.archive,o.password_file))||!separate_dirs(o.archive,o.key)||(o.unlock&&!separate_dirs(o.archive,o.unlock))||
               (o.unlock&&same_file(o.unlock,o.key))||
               (o.password_file&&(same_file(o.password_file,o.key)||(o.unlock&&same_file(o.password_file,o.unlock))))||
               relay_cli_password(o.unlock,"History unlock passphrase (hidden): ",unlock_pw,&unlock_len)!=0||
               ct_hash_eq(unlock_pw,unlock_len,srv.join_hash)){
                fprintf(stderr,"history requires a separate owner key and unlock passphrase\n");goto finish;
            }
            srv.store=tc_history_open_file(o.archive,o.key,unlock_pw,unlock_len,TC_RELAY_ROOM,TC_HISTORY_DEFAULT_MAX,err,sizeof err);
        }else srv.store=tc_history_open_mem(TC_HISTORY_DEFAULT_MAX,err,sizeof err);
        OPENSSL_cleanse(unlock_pw,sizeof unlock_pw);
        OPENSSL_cleanse(join_pw,sizeof join_pw);
        if(!srv.store){fprintf(stderr,"history could not be opened\n");goto finish;}
        if(tc_history_set_retention(srv.store,o.retention_secs,err,sizeof err)!=0){
            fprintf(stderr,"history retention error: %s\n",err);goto finish;
        }
        if(o.retention_secs==0)fprintf(stderr,"history retention: disabled\n");
        else if(o.retention_secs%86400==0)fprintf(stderr,"history retention: %lldd\n",(long long)(o.retention_secs/86400));
        else fprintf(stderr,"history retention: %llds\n",(long long)o.retention_secs);
    }
    if(tc_relay_map_https(o.map,o.ca,invite.region,&ep)!=0){
        fprintf(stderr,"could not resolve relay region in trusted map\n");goto finish;
    }
    (void)snprintf(port,sizeof port,"%u",(unsigned)ep.port);
    if(tc_derp_open(&derp,ep.host,port,o.ca)!=0){
        fprintf(stderr,"could not connect to verified DERP relay\n");goto finish;
    }
    if(host&&tc_derp_key(derp,invite.host_key)!=0)goto finish;
    if(tc_relay_mux_start(&mux,derp,&invite,&ep,host)!=0)goto finish;
    derp=NULL; // ownership transferred
    fprintf(stderr,"DERP relay region %u at %s\n",(unsigned)invite.region,ep.host);
    if(host){
        if(tc_invite_encode(&invite,(uint64_t)now,token)!=0)goto finish;
        puts(token);fflush(stdout);OPENSSL_cleanse(token,sizeof token);
        rc=run_server_loop(&srv,ctx,-1,mux);
    }else{
        int fd=-1;
        if(tc_relay_mux_accept(mux,&fd,NULL,20000)!=0){fprintf(stderr,"invite host was not found on relay\n");goto finish;}
        if(set_nonblock(fd)!=0){close(fd);goto finish;}
        rc=run_client_fd(fd,ctx,NULL,TC_RELAY_ROOM,o.nick,join_pw,join_len,mux,invite.host_key);
        ctx=NULL; // run_client_fd frees the client TLS context
    }
finish:
    if(mux)tc_relay_mux_stop(mux);
    if(derp)tc_derp_close(derp);
    if(ctx)SSL_CTX_free(ctx);
    tc_history_close(srv.store);
    OPENSSL_cleanse(srv.join_hash,sizeof srv.join_hash);
    OPENSSL_cleanse(join_pw,sizeof join_pw);OPENSSL_cleanse(unlock_pw,sizeof unlock_pw);
    OPENSSL_cleanse(token,sizeof token);OPENSSL_cleanse(&invite,sizeof invite);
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
    if (argc == 3 && strcmp(argv[1], "keygen") == 0) {
        char err[256];
        if (tc_generate_owner_key_file(argv[2], err, sizeof(err)) != 0) {
            fprintf(stderr, "keygen error: %s\n", err); return 1;
        }
        return 0;
    }
    if ((argc == 7 || argc == 10) && strcmp(argv[1], "direct-host") == 0) return run_host(argc, argv);
    if (argc == 9 && strcmp(argv[1], "direct-join") == 0) return run_join(argv);
    if (argc>=2 && strcmp(argv[1],"host")==0) return run_relay_cli(argc,argv,1);
    if (argc>=2 && strcmp(argv[1],"join")==0) return run_relay_cli(argc,argv,0);
    fprintf(stderr, "usage:\n"
                    "  secure-pq-chat-c host [--retention 7d] [--history-file path --history-key-file path]\n"
                    "  secure-pq-chat-c join [--nick nick]\n"
                    "  secure-pq-chat-c keygen OWNER_KEY\n");
    return 2;
}
/* END TAILCAT C */
