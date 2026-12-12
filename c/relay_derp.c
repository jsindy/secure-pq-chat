#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef __APPLE__
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#endif

#include "relay_derp.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sodium.h>

enum {
    TC_DERP_FRAME_SERVER_KEY   = 0x01,
    TC_DERP_FRAME_CLIENT_INFO  = 0x02,
    TC_DERP_FRAME_SERVER_INFO  = 0x03,
    TC_DERP_FRAME_SEND_PACKET  = 0x04,
    TC_DERP_FRAME_RECV_PACKET  = 0x05,
    TC_DERP_FRAME_KEEP_ALIVE   = 0x06,
    TC_DERP_FRAME_PEER_GONE    = 0x08,
    TC_DERP_FRAME_PEER_PRESENT = 0x09,
    TC_DERP_FRAME_PING         = 0x12,
    TC_DERP_FRAME_PONG         = 0x13,
    TC_DERP_FRAME_HEALTH       = 0x14,
    TC_DERP_FRAME_RESTARTING   = 0x15
};

enum {
    TC_DERP_KEY_LEN         = 32,
    TC_DERP_NONCE_LEN       = 24,
    TC_DERP_MAX_PACKET      = 65536,
    TC_DERP_MAX_HTTP_HDR    = 8192,
    TC_DERP_OPEN_TIMEOUT_MS = 10000,
    TC_DERP_IO_TIMEOUT_MS   = 10000
};

static const uint8_t TC_DERP_MAGIC[8] = {
    0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91
};

static const char TC_DERP_CLIENT_INFO_JSON[] =
    "{\"version\":2,\"CanAckPings\":true,\"AppName\":\"tailcat-pq-chat\"}";

struct tc_derp {
    int fd;
    SSL_CTX *ctx;
    SSL *ssl;
    uint8_t pub[TC_DERP_KEY_LEN];
    int failed;
};

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static int poll_fd(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t rem = deadline - now_ms();
        if (rem <= 0) {
            return -1;
        }
        int timeout = (rem > INT_MAX) ? INT_MAX : (int)rem;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int r = poll(&pfd, 1, timeout);
        if (r > 0) {
            if (pfd.revents & POLLNVAL) {
                return -1;
            }
            return 0;
        }
        if (r == 0) {
            return -1;
        }
        if (errno != EINTR) {
            return -1;
        }
    }
}

static int validate_host(const char *host, int *is_ip, int *is_ipv6) {
    if (!host || host[0] == '\0') {
        return -1;
    }
    size_t len = strlen(host);
    if (len > 255) {
        return -1;
    }
    int has_colon = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)host[i];
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') || ch == '.' || ch == '-') {
            continue;
        }
        if (ch == ':') {
            has_colon = 1;
            continue;
        }
        return -1;
    }
    struct in_addr v4;
    if (!has_colon && inet_pton(AF_INET, host, &v4) == 1) {
        *is_ip = 1;
        *is_ipv6 = 0;
        return 0;
    }
    struct in6_addr v6;
    if (has_colon && inet_pton(AF_INET6, host, &v6) == 1) {
        *is_ip = 1;
        *is_ipv6 = 1;
        return 0;
    }
    if (has_colon || host[0] == '.' || host[len - 1] == '.' ||
        host[0] == '-' || host[len - 1] == '-') {
        return -1;
    }
    for (size_t i = 1; i < len; i++) {
        if (host[i] == '.' && host[i - 1] == '.') {
            return -1;
        }
    }
    *is_ip = 0;
    *is_ipv6 = 0;
    return 0;
}

static int validate_port(const char *port) {
    if (!port || port[0] == '\0' || port[0] == '0') {
        return -1;
    }
    size_t len = strlen(port);
    if (len > 5) {
        return -1;
    }
    unsigned int val = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)port[i];
        if (ch < '0' || ch > '9') {
            return -1;
        }
        val = val * 10u + (unsigned int)(ch - '0');
    }
    return (val >= 1u && val <= 65535u) ? 0 : -1;
}

static int tcp_connect_deadline(const char *host, const char *port, int64_t deadline) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        if (deadline - now_ms() <= 0) {
            break;
        }
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) {
            continue;
        }
        int fl = fcntl(s, F_GETFL, 0);
        int fdfl = fcntl(s, F_GETFD, 0);
        if (fl < 0 || fcntl(s, F_SETFL, fl | O_NONBLOCK) < 0 ||
            (fdfl >= 0 && fcntl(s, F_SETFD, fdfl | FD_CLOEXEC) < 0)) {
            close(s);
            continue;
        }
        int one = 1;
        (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        (void)setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
        (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        int rc = connect(s, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            fd = s;
            break;
        }
        if (errno == EINPROGRESS || errno == EINTR) {
            if (poll_fd(s, POLLOUT, deadline) == 0) {
                int so_err = 0;
                socklen_t so_len = sizeof(so_err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0 && so_err == 0) {
                    fd = s;
                    break;
                }
            }
        }
        close(s);
    }

    freeaddrinfo(res);
    return fd;
}

static int ssl_connect_deadline(SSL *ssl, int fd, int64_t deadline) {
    for (;;) {
        ERR_clear_error();
        int r = SSL_connect(ssl);
        if (r == 1) {
            return 0;
        }
        int err = SSL_get_error(ssl, r);
        if (err == SSL_ERROR_WANT_READ) {
            if (poll_fd(fd, POLLIN, deadline) != 0) {
                return -1;
            }
        } else if (err == SSL_ERROR_WANT_WRITE) {
            if (poll_fd(fd, POLLOUT, deadline) != 0) {
                return -1;
            }
        } else if (err == SSL_ERROR_SYSCALL && r < 0 && errno == EINTR) {
            if (deadline - now_ms() <= 0) {
                return -1;
            }
        } else {
            return -1;
        }
    }
}

static int ssl_write_all(SSL *ssl, int fd, const uint8_t *buf, size_t len, int64_t deadline) {
    size_t off = 0;
    while (off < len) {
        int chunk = (len - off > 16384u) ? 16384 : (int)(len - off);
        for (;;) {
            ERR_clear_error();
            int r = SSL_write(ssl, buf + off, chunk);
            if (r > 0) {
                off += (size_t)r;
                break;
            }
            int err = SSL_get_error(ssl, r);
            if (err == SSL_ERROR_WANT_READ) {
                if (poll_fd(fd, POLLIN, deadline) != 0) {
                    return -1;
                }
            } else if (err == SSL_ERROR_WANT_WRITE) {
                if (poll_fd(fd, POLLOUT, deadline) != 0) {
                    return -1;
                }
            } else if (err == SSL_ERROR_SYSCALL && r < 0 && errno == EINTR) {
                if (deadline - now_ms() <= 0) {
                    return -1;
                }
            } else {
                return -1;
            }
        }
    }
    return 0;
}

static int ssl_read_exact(SSL *ssl, int fd, uint8_t *buf, size_t len, int64_t deadline) {
    size_t off = 0;
    while (off < len) {
        int chunk = (len - off > 16384u) ? 16384 : (int)(len - off);
        ERR_clear_error();
        int r = SSL_read(ssl, buf + off, chunk);
        if (r > 0) {
            off += (size_t)r;
            continue;
        }
        int err = SSL_get_error(ssl, r);
        if (err == SSL_ERROR_WANT_READ) {
            if (poll_fd(fd, POLLIN, deadline) != 0) {
                return -1;
            }
        } else if (err == SSL_ERROR_WANT_WRITE) {
            if (poll_fd(fd, POLLOUT, deadline) != 0) {
                return -1;
            }
        } else if (err == SSL_ERROR_SYSCALL && r < 0 && errno == EINTR) {
            if (deadline - now_ms() <= 0) {
                return -1;
            }
        } else {
            return -1;
        }
    }
    return 0;
}

static int drain_exact(SSL *ssl, int fd, size_t len, int64_t deadline) {
    uint8_t sink[256];
    while (len > 0) {
        size_t chunk = (len > sizeof(sink)) ? sizeof(sink) : len;
        if (ssl_read_exact(ssl, fd, sink, chunk, deadline) != 0) {
            return -1;
        }
        len -= chunk;
    }
    return 0;
}

static int eq_ci(const char *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) {
        return 0;
    }
    for (size_t i = 0; i < alen; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return 0;
        }
    }
    return 1;
}

static int has_token_ci(const char *s, size_t len, const char *tok) {
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && s[i] != ',') {
            i++;
        }
        size_t end = i;
        while (start < end && (s[start] == ' ' || s[start] == '\t')) {
            start++;
        }
        while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t')) {
            end--;
        }
        if (eq_ci(s + start, end - start, tok)) {
            return 1;
        }
        if (i < len && s[i] == ',') {
            i++;
        }
    }
    return 0;
}

static int http_upgrade_derp(SSL *ssl, int fd, const char *host, const char *port,
                             int is_ipv6, int64_t deadline) {
    char req[512];
    int n = snprintf(
        req, sizeof(req),
        is_ipv6
            ? "GET /derp HTTP/1.1\r\nHost: [%s]:%s\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"
            : "GET /derp HTTP/1.1\r\nHost: %s:%s\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
        host, port);
    if (n <= 0 || (size_t)n >= sizeof(req)) {
        return -1;
    }
    if (ssl_write_all(ssl, fd, (const uint8_t *)req, (size_t)n, deadline) != 0) {
        return -1;
    }

    char hdr[TC_DERP_MAX_HTTP_HDR + 1];
    size_t hlen = 0;
    int done = 0;
    while (hlen < TC_DERP_MAX_HTTP_HDR) {
        uint8_t ch = 0;
        if (ssl_read_exact(ssl, fd, &ch, 1, deadline) != 0 || ch == 0) {
            return -1;
        }
        hdr[hlen++] = (char)ch;
        if (hlen >= 4 && memcmp(hdr + hlen - 4, "\r\n\r\n", 4) == 0) {
            done = 1;
            break;
        }
    }
    if (!done) {
        return -1;
    }
    hdr[hlen] = '\0';

    const char *eol = strstr(hdr, "\r\n");
    if (!eol) {
        return -1;
    }
    size_t slen = (size_t)(eol - hdr);
    if (slen < 12 || memcmp(hdr, "HTTP/1.1 101", 12) != 0 ||
        (slen > 12 && hdr[12] != ' ')) {
        return -1;
    }

    int saw_upgrade = 0;
    const char *line = eol + 2;
    while (!(line[0] == '\r' && line[1] == '\n')) {
        const char *next = strstr(line, "\r\n");
        if (!next) {
            return -1;
        }
        const char *colon = (const char *)memchr(line, ':', (size_t)(next - line));
        if (!colon) {
            return -1;
        }
        size_t name_len = (size_t)(colon - line);
        const char *val = colon + 1;
        size_t val_len = (size_t)(next - val);
        if (eq_ci(line, name_len, "upgrade") && has_token_ci(val, val_len, "derp")) {
            saw_upgrade = 1;
        }
        line = next + 2;
    }
    return saw_upgrade ? 0 : -1;
}

static int read_frame_hdr(SSL *ssl, int fd, uint8_t *ftype, uint32_t *flen, int64_t deadline) {
    uint8_t h[5];
    if (ssl_read_exact(ssl, fd, h, sizeof(h), deadline) != 0) {
        return -1;
    }
    *ftype = h[0];
    *flen = ((uint32_t)h[1] << 24) | ((uint32_t)h[2] << 16) |
            ((uint32_t)h[3] << 8) | (uint32_t)h[4];
    return 0;
}

static int write_frame(SSL *ssl, int fd, uint8_t ftype,
                       const uint8_t *p1, size_t n1,
                       const uint8_t *p2, size_t n2,
                       int64_t deadline) {
    if (n1 > UINT32_MAX || n2 > UINT32_MAX - n1) {
        return -1;
    }
    uint32_t total = (uint32_t)(n1 + n2);
    uint8_t h[5 + 64];
    h[0] = ftype;
    h[1] = (uint8_t)(total >> 24);
    h[2] = (uint8_t)(total >> 16);
    h[3] = (uint8_t)(total >> 8);
    h[4] = (uint8_t)(total & 0xffu);

    if (n1 <= 64u) {
        if (n1 > 0) {
            memcpy(h + 5, p1, n1);
        }
        if (ssl_write_all(ssl, fd, h, 5u + n1, deadline) != 0) {
            return -1;
        }
    } else {
        if (ssl_write_all(ssl, fd, h, 5u, deadline) != 0 ||
            ssl_write_all(ssl, fd, p1, n1, deadline) != 0) {
            return -1;
        }
    }
    if (n2 > 0 && ssl_write_all(ssl, fd, p2, n2, deadline) != 0) {
        return -1;
    }
    return 0;
}

static int derp_handshake(tc_derp *c, const uint8_t *priv_key, int64_t deadline) {
    uint8_t ftype = 0;
    uint32_t flen = 0;
    if (read_frame_hdr(c->ssl, c->fd, &ftype, &flen, deadline) != 0 ||
        ftype != TC_DERP_FRAME_SERVER_KEY || flen < 40u || flen > 4096u) {
        return -1;
    }

    uint8_t sk_buf[40];
    if (ssl_read_exact(c->ssl, c->fd, sk_buf, sizeof(sk_buf), deadline) != 0) {
        return -1;
    }
    if (memcmp(sk_buf, TC_DERP_MAGIC, sizeof(TC_DERP_MAGIC)) != 0) {
        return -1;
    }
    if (flen > 40u && drain_exact(c->ssl, c->fd, flen - 40u, deadline) != 0) {
        return -1;
    }

    uint8_t server_pub[TC_DERP_KEY_LEN];
    memcpy(server_pub, sk_buf + 8, TC_DERP_KEY_LEN);

    uint8_t priv[TC_DERP_KEY_LEN];
    uint8_t nonce[TC_DERP_NONCE_LEN];
    if (priv_key) {
        memcpy(priv, priv_key, TC_DERP_KEY_LEN);
        if (crypto_scalarmult_base(c->pub, priv) != 0) {
            sodium_memzero(priv, sizeof(priv));
            return -1;
        }
    } else if (crypto_box_keypair(c->pub, priv) != 0) {
        sodium_memzero(priv, sizeof(priv));
        return -1;
    }
    randombytes_buf(nonce, sizeof(nonce));

    const size_t jlen = sizeof(TC_DERP_CLIENT_INFO_JSON) - 1u;
    uint8_t cinfo[TC_DERP_KEY_LEN + TC_DERP_NONCE_LEN +
                  (sizeof(TC_DERP_CLIENT_INFO_JSON) - 1u) + crypto_box_MACBYTES];
    memcpy(cinfo, c->pub, TC_DERP_KEY_LEN);
    memcpy(cinfo + TC_DERP_KEY_LEN, nonce, TC_DERP_NONCE_LEN);

    int ok = crypto_box_easy(
        cinfo + TC_DERP_KEY_LEN + TC_DERP_NONCE_LEN,
        (const unsigned char *)TC_DERP_CLIENT_INFO_JSON,
        (unsigned long long)jlen,
        nonce, server_pub, priv);
    if (ok != 0 ||
        write_frame(c->ssl, c->fd, TC_DERP_FRAME_CLIENT_INFO,
                    cinfo, sizeof(cinfo), NULL, 0, deadline) != 0) {
        sodium_memzero(priv, sizeof(priv));
        sodium_memzero(cinfo, sizeof(cinfo));
        return -1;
    }
    sodium_memzero(cinfo, sizeof(cinfo));

    if (read_frame_hdr(c->ssl, c->fd, &ftype, &flen, deadline) != 0 ||
        ftype != TC_DERP_FRAME_SERVER_INFO ||
        flen < TC_DERP_NONCE_LEN + crypto_box_MACBYTES || flen > 16384u) {
        sodium_memzero(priv, sizeof(priv));
        return -1;
    }

    uint8_t *ct = (uint8_t *)malloc(flen);
    size_t pt_cap = (size_t)(flen - TC_DERP_NONCE_LEN - crypto_box_MACBYTES) + 1u;
    uint8_t *pt = (uint8_t *)malloc(pt_cap);
    if (!ct || !pt) {
        free(ct);
        free(pt);
        sodium_memzero(priv, sizeof(priv));
        return -1;
    }

    int res = -1;
    if (ssl_read_exact(c->ssl, c->fd, ct, flen, deadline) == 0 &&
        crypto_box_open_easy(pt, ct + TC_DERP_NONCE_LEN,
                             (unsigned long long)(flen - TC_DERP_NONCE_LEN),
                             ct, server_pub, priv) == 0) {
        res = 0;
    }

    sodium_memzero(pt, pt_cap);
    sodium_memzero(ct, flen);
    sodium_memzero(priv, sizeof(priv));
    free(pt);
    free(ct);
    return res;
}

int tc_derp_open(tc_derp **out, const char *host, const char *port, const char *ca_file) {
    return tc_derp_open_with_key(out, host, port, ca_file, NULL);
}

int tc_derp_open_with_key(tc_derp **out, const char *host, const char *port, const char *ca_file, const uint8_t *priv_key) {
    if (!out) {
        return -1;
    }
    *out = NULL;

    int is_ip = 0;
    int is_ipv6 = 0;
    if (validate_host(host, &is_ip, &is_ipv6) != 0 || validate_port(port) != 0) {
        return -1;
    }
    if (ca_file && ca_file[0] == '\0') {
        return -1;
    }
    if (sodium_init() < 0) {
        return -1;
    }

    int64_t deadline = now_ms() + TC_DERP_OPEN_TIMEOUT_MS;

    tc_derp *c = (tc_derp *)calloc(1, sizeof(*c));
    if (!c) {
        return -1;
    }
    c->fd = -1;

    c->fd = tcp_connect_deadline(host, port, deadline);
    if (c->fd < 0) {
        tc_derp_close(c);
        return -1;
    }

    c->ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ctx ||
        SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION) != 1) {
        tc_derp_close(c);
        return -1;
    }
    SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
    if (ca_file) {
        if (SSL_CTX_load_verify_locations(c->ctx, ca_file, NULL) != 1) {
            tc_derp_close(c);
            return -1;
        }
    } else {
        if (SSL_CTX_set_default_verify_paths(c->ctx) != 1) {
            tc_derp_close(c);
            return -1;
        }
    }

    c->ssl = SSL_new(c->ctx);
    if (!c->ssl || SSL_set_fd(c->ssl, c->fd) != 1) {
        tc_derp_close(c);
        return -1;
    }

    X509_VERIFY_PARAM *param = SSL_get0_param(c->ssl);
    if (!param) {
        tc_derp_close(c);
        return -1;
    }
    if (is_ip) {
        if (X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1) {
            tc_derp_close(c);
            return -1;
        }
    } else {
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (SSL_set_tlsext_host_name(c->ssl, host) != 1 ||
            X509_VERIFY_PARAM_set1_host(param, host, 0) != 1) {
            tc_derp_close(c);
            return -1;
        }
    }

    if (ssl_connect_deadline(c->ssl, c->fd, deadline) != 0) {
        tc_derp_close(c);
        return -1;
    }
    if (SSL_version(c->ssl) < TLS1_2_VERSION ||
        SSL_get_verify_result(c->ssl) != X509_V_OK) {
        tc_derp_close(c);
        return -1;
    }
    X509 *peer_cert = SSL_get1_peer_certificate(c->ssl);
    if (!peer_cert) {
        tc_derp_close(c);
        return -1;
    }
    X509_free(peer_cert);

    if (http_upgrade_derp(c->ssl, c->fd, host, port, is_ipv6, deadline) != 0 ||
        derp_handshake(c, priv_key, deadline) != 0) {
        tc_derp_close(c);
        return -1;
    }

    *out = c;
    return 0;
}

int tc_derp_key(tc_derp *c, uint8_t out[32]) {
    if (!c || !out) {
        return -1;
    }
    memcpy(out, c->pub, TC_DERP_KEY_LEN);
    return 0;
}

int tc_derp_send(tc_derp *c, const uint8_t peer[32], const uint8_t *packet, size_t len) {
    if (!c || c->failed || !peer || (len > 0 && !packet) || len > TC_DERP_MAX_PACKET) {
        return -1;
    }
    int64_t deadline = now_ms() + TC_DERP_IO_TIMEOUT_MS;
    if (write_frame(c->ssl, c->fd, TC_DERP_FRAME_SEND_PACKET,
                    peer, TC_DERP_KEY_LEN, packet, len, deadline) != 0) {
        c->failed = 1;
        return -1;
    }
    return 0;
}

static int derp_next_deadline(tc_derp *c, uint8_t peer[32], uint8_t *packet, size_t cap, size_t *len, int64_t deadline) {
    if (!c || c->failed || !peer || !len || (cap > 0 && !packet)) {
        return -1;
    }
    *len = 0;
    memset(peer,0,32);
    {
        uint8_t ftype = 0;
        uint32_t flen = 0;
        if (read_frame_hdr(c->ssl, c->fd, &ftype, &flen, deadline) != 0) {
            c->failed = 1;
            return -1;
        }

        switch (ftype) {
        case TC_DERP_FRAME_RECV_PACKET: {
            if (flen < TC_DERP_KEY_LEN || flen > TC_DERP_KEY_LEN + TC_DERP_MAX_PACKET) {
                c->failed = 1;
                return -1;
            }
            size_t plen = (size_t)(flen - TC_DERP_KEY_LEN);
            if (plen > cap) {
                if (drain_exact(c->ssl, c->fd, flen, deadline) != 0) { c->failed = 1; return -1; }
                return 1;
            }
            if (ssl_read_exact(c->ssl, c->fd, peer, TC_DERP_KEY_LEN, deadline) != 0) {
                c->failed = 1;
                return -1;
            }
            if (plen > 0 && ssl_read_exact(c->ssl, c->fd, packet, plen, deadline) != 0) {
                c->failed = 1;
                return -1;
            }
            *len = plen;
            return 0;
        }
        case TC_DERP_FRAME_KEEP_ALIVE:
            if (flen != 0u) {
                c->failed = 1;
                return -1;
            }
            break;
        case TC_DERP_FRAME_PEER_GONE:
            if (flen < TC_DERP_KEY_LEN || flen > 64u ||
                drain_exact(c->ssl, c->fd, flen, deadline) != 0) {
                c->failed = 1;
                return -1;
            }
            break;
        case TC_DERP_FRAME_PEER_PRESENT:
            if (flen < TC_DERP_KEY_LEN || flen > 512u ||
                drain_exact(c->ssl, c->fd, flen, deadline) != 0) {
                c->failed = 1;
                return -1;
            }
            break;
        case TC_DERP_FRAME_PING: {
            if (flen != 8u) {
                c->failed = 1;
                return -1;
            }
            uint8_t ping[8];
            if (ssl_read_exact(c->ssl, c->fd, ping, sizeof(ping), deadline) != 0 ||
                write_frame(c->ssl, c->fd, TC_DERP_FRAME_PONG,
                            ping, sizeof(ping), NULL, 0, deadline) != 0) {
                c->failed = 1;
                return -1;
            }
            break;
        }
        case TC_DERP_FRAME_PONG:
            if (flen != 8u || drain_exact(c->ssl, c->fd, flen, deadline) != 0) {
                c->failed = 1;
                return -1;
            }
            break;
        case TC_DERP_FRAME_HEALTH:
            if (flen > 4096u || drain_exact(c->ssl, c->fd, flen, deadline) != 0) {
                c->failed = 1;
                return -1;
            }
            break;
        case TC_DERP_FRAME_RESTARTING:
            if (flen > 64u || drain_exact(c->ssl, c->fd, flen, deadline) != 0) {
                c->failed = 1;
                return -1;
            }
            break;
        default:
            if (flen > 4096u || drain_exact(c->ssl, c->fd, flen, deadline) != 0) {
                c->failed = 1;
                return -1;
            }
            break;
        }
    }
    return 1;
}

int tc_derp_pollfd(const tc_derp *c) {
    return c && !c->failed ? c->fd : -1;
}

int tc_derp_buffered(const tc_derp *c) {
    return c && !c->failed && SSL_pending(c->ssl) > 0;
}

int tc_derp_next(tc_derp *c, uint8_t peer[32], uint8_t *packet, size_t cap, size_t *len) {
    if (!c || c->failed) return -1;
    int64_t deadline = now_ms() + 3000;
    /* Readiness can be a TLS post-handshake record, not a DERP byte.
     * Keep an idle connection alive when processing TLS yields no data. */
    for (;;) {
        uint8_t first;
        ERR_clear_error();
        int n = SSL_peek(c->ssl, &first, 1);
        if (n > 0) break;
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_READ) return 1;
        if (err == SSL_ERROR_WANT_WRITE && poll_fd(c->fd, POLLOUT, deadline) == 0) continue;
        if (err == SSL_ERROR_SYSCALL && n < 0 && errno == EINTR && now_ms() < deadline) continue;
        c->failed = 1;
        return -1;
    }
    return derp_next_deadline(c,peer,packet,cap,len,deadline);
}

int tc_derp_receive(tc_derp *c, uint8_t peer[32], uint8_t *packet, size_t cap, size_t *len) {
    int rc;
    int64_t deadline=now_ms()+TC_DERP_IO_TIMEOUT_MS;
    do { rc=derp_next_deadline(c,peer,packet,cap,len,deadline); } while(rc==1);
    return rc;
}

void tc_derp_close(tc_derp *c) {
    if (!c) {
        return;
    }
    if (c->ssl) {
        (void)SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
    }
    if (c->ctx) {
        SSL_CTX_free(c->ctx);
    }
    if (c->fd >= 0) {
        close(c->fd);
    }
    sodium_memzero(c, sizeof(*c));
    free(c);
}
