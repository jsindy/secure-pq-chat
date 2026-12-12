/* glibc hides IFF_UP in strict POSIX mode. */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "relay_p2p.h"
#include "relay_stream.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define P2P_MAX_PEERS     32
#define P2P_MAX_ADV_CANDS 8
#define P2P_MAX_CANDS     16
#define P2P_PROBE_LEN     88u
#define P2P_DATA_HDR_LEN  37u
#define P2P_DATA_TAG_LEN  16u
#define P2P_CAND_ENTRY    19u
#define P2P_PROBE_INT_MS  300ULL
#define P2P_PROBE_WIN_MS  5000ULL
#define P2P_KEEPALIVE_MS  10000ULL
#define P2P_DEAD_MS       25000ULL
#define P2P_STUN_RETRY_MS 500ULL

enum {
    P2P_KIND_PROBE = 0x02,
    P2P_KIND_DATA  = 0x03,
    P2P_KIND_PONG  = 0x04
};

static const uint8_t P2P_MAGIC[4]   = { 'T', 'C', 'P', '2' };
static const uint8_t P2P_DOMAIN[14] = {
    't','a','i','l','c','a','t','-','v','4','-','p','2','p'
};
static const uint8_t P2P_DATA_DOMAIN[19] = {
    't','a','i','l','c','a','t','-','v','4','-','u','d','p','-','d','a','t','a'
};
static const uint8_t STUN_COOKIE[4] = { 0x21, 0x12, 0xA4, 0x42 };

typedef struct {
    uint8_t family; /* 4 or 6 */
    uint8_t ip[16];
    uint16_t port;
} p2p_addr;

typedef struct {
    int used;
    int enabled;
    int p2p_active;
    uint8_t pub[32];
    uint8_t auth_key[32]; /* Per-peer TLS 1.3 exporter key */
    p2p_addr cands[P2P_MAX_CANDS];
    size_t cand_count;
    p2p_addr active_addr;
    uint8_t probe_nonce[8];
    uint64_t probe_until_ms;
    uint64_t last_probe_ms;
    uint64_t last_pong_ms;
    uint8_t last_tx_kind;
    uint32_t last_tx_seq;
    unsigned same_tx_count;
} p2p_peer;

struct tc_p2p {
    int fd4, fd6;
    uint16_t port4, port6;
    uint8_t local_key[32];
    int host;
    int allow_lan;
    int allow_loopback;
    int has_stun4, has_stun6;
    p2p_addr stun_srv4, stun_srv6;
    uint8_t stun_tx4[12], stun_tx6[12];
    int stun_got4, stun_got6;
    p2p_addr stun_addr4, stun_addr6;
    uint32_t cand_gen;
    uint64_t stun_sent_ms;
    int stun_retried;
    tc_p2p_status_fn on_status;
    void *status_ctx;
    p2p_peer peers[P2P_MAX_PEERS];
};

static uint16_t rd_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static void wr_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static int addr_eq(const p2p_addr *a, const p2p_addr *b) {
    return a->family == b->family && a->port == b->port &&
           memcmp(a->ip, b->ip, (a->family == 4) ? 4u : 16u) == 0;
}

static int addr_valid(const p2p_addr *a) {
    if (a->port == 0) return 0;
    if (a->family == 4) {
        for (int i = 4; i < 16; i++) if (a->ip[i] != 0) return 0;
        if (a->ip[0] == 0 && a->ip[1] == 0 && a->ip[2] == 0 && a->ip[3] == 0) return 0;
        if ((a->ip[0] & 0xf0u) == 0xe0u) return 0;
        if (a->ip[0] == 255 && a->ip[1] == 255 && a->ip[2] == 255 && a->ip[3] == 255) return 0;
        return 1;
    }
    if (a->family == 6) {
        int all_zero = 1;
        for (int i = 0; i < 16; i++) if (a->ip[i] != 0) { all_zero = 0; break; }
        if (all_zero || a->ip[0] == 0xffu) return 0;
        if (a->ip[0] == 0xfeu && (a->ip[1] & 0xc0u) == 0x80u) return 0;
        int v4_mapped = 1;
        for (int i = 0; i < 10; i++) if (a->ip[i] != 0) { v4_mapped = 0; break; }
        if (v4_mapped && a->ip[10] == 0xffu && a->ip[11] == 0xffu) return 0;
        return 1;
    }
    return 0;
}

static int is_loopback(const p2p_addr *a) {
    if (a->family == 4) return a->ip[0] == 127u;
    if (a->family == 6) {
        for (int i = 0; i < 15; i++) if (a->ip[i] != 0) return 0;
        return a->ip[15] == 1u;
    }
    return 0;
}

static int is_private_or_local(const p2p_addr *a) {
    if (a->family == 4) {
        if (a->ip[0] == 10u) return 1;
        if (a->ip[0] == 172u && (a->ip[1] & 0xf0u) == 16u) return 1;
        if (a->ip[0] == 192u && a->ip[1] == 168u) return 1;
        if (a->ip[0] == 169u && a->ip[1] == 254u) return 1;
        if (a->ip[0] == 100u && (a->ip[1] & 0xc0u) == 64u) return 1;
        return 0;
    }
    if (a->family == 6) {
        return (a->ip[0] & 0xfeu) == 0xfcu;
    }
    return 0;
}

static int accept_remote_cand(const tc_p2p *p, const p2p_addr *a) {
    if (!addr_valid(a)) return 0;
    if (is_loopback(a)) return p->allow_loopback;
    if (is_private_or_local(a)) return p->allow_lan;
    return 1;
}

static int has_cand(const p2p_peer *peer, const p2p_addr *a) {
    for (size_t i = 0; i < peer->cand_count; i++) {
        if (addr_eq(&peer->cands[i], a)) return 1;
    }
    return 0;
}

static int is_global_v6(const p2p_addr *a) {
    return a->family == 6 && (a->ip[0] & 0xe0u) == 0x20u;
}

static int is_loopback_host(const char *host) {
    if (!host || !*host) return 0;
    if (strcmp(host, "localhost") == 0 || strcmp(host, "::1") == 0) return 1;
    struct in_addr ia;
    if (inet_pton(AF_INET, host, &ia) == 1) {
        return (ntohl(ia.s_addr) >> 24) == 127u;
    }
    return 0;
}

static int cfg_udp_fd(int fd) {
    int fl = fcntl(fd, F_GETFD);
    if (fl < 0 || fcntl(fd, F_SETFD, fl | FD_CLOEXEC) < 0) return -1;
    fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
    return 0;
}

static int open_udp4(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = 0;
    socklen_t sl = sizeof(sa);
    if (cfg_udp_fd(fd) != 0 || bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) {
        close(fd);
        return -1;
    }
    *out_port = ntohs(sa.sin_port);
    return fd;
}

static int open_udp6(uint16_t *out_port) {
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_addr = in6addr_any;
    sa.sin6_port = 0;
    socklen_t sl = sizeof(sa);
    if (cfg_udp_fd(fd) != 0 || bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) {
        close(fd);
        return -1;
    }
    *out_port = ntohs(sa.sin6_port);
    return fd;
}

static int udp_sendto(const tc_p2p *p, const p2p_addr *dst, const uint8_t *buf, size_t len) {
    if (dst->family == 4) {
        if (p->fd4 < 0) return -1;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        memcpy(&sa.sin_addr, dst->ip, 4);
        sa.sin_port = htons(dst->port);
        ssize_t n;
        do { n = sendto(p->fd4, buf, len, 0, (struct sockaddr *)&sa, sizeof(sa)); }
        while (n < 0 && errno == EINTR);
        return (n == (ssize_t)len) ? 0 : -1;
    }
    if (dst->family == 6) {
        if (p->fd6 < 0) return -1;
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin6_family = AF_INET6;
        memcpy(&sa.sin6_addr, dst->ip, 16);
        sa.sin6_port = htons(dst->port);
        ssize_t n;
        do { n = sendto(p->fd6, buf, len, 0, (struct sockaddr *)&sa, sizeof(sa)); }
        while (n < 0 && errno == EINTR);
        return (n == (ssize_t)len) ? 0 : -1;
    }
    return -1;
}

static void p2p_compute_mac(const uint8_t auth_key[32], const uint8_t sender[32],
                            const uint8_t receiver[32], const uint8_t *body,
                            size_t body_len, uint8_t tag[32]) {
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, auth_key, 32);
    crypto_auth_hmacsha256_update(&st, P2P_DOMAIN, sizeof(P2P_DOMAIN));
    crypto_auth_hmacsha256_update(&st, sender, 32);
    crypto_auth_hmacsha256_update(&st, receiver, 32);
    crypto_auth_hmacsha256_update(&st, body, body_len);
    crypto_auth_hmacsha256_final(&st, tag);
    sodium_memzero(&st, sizeof(st));
}

static void p2p_compute_data_tag(const uint8_t auth_key[32], const uint8_t sender[32],
                                 const uint8_t receiver[32], const uint8_t *tcr3,
                                 size_t tcr3_len, uint8_t tag[P2P_DATA_TAG_LEN]) {
    uint8_t full[32];
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, auth_key, 32);
    crypto_auth_hmacsha256_update(&st, P2P_DATA_DOMAIN, sizeof(P2P_DATA_DOMAIN));
    crypto_auth_hmacsha256_update(&st, sender, 32);
    crypto_auth_hmacsha256_update(&st, receiver, 32);
    crypto_auth_hmacsha256_update(&st, tcr3, tcr3_len);
    crypto_auth_hmacsha256_final(&st, full);
    memcpy(tag, full, P2P_DATA_TAG_LEN);
    sodium_memzero(&st, sizeof(st));
    sodium_memzero(full, sizeof(full));
}

static void send_stun_req(tc_p2p *p) {
    uint8_t req[20];
    if (p->has_stun4 && p->fd4 >= 0 && !p->stun_got4) {
        memset(req, 0, sizeof(req));
        req[0] = 0x00; req[1] = 0x01;
        memcpy(req + 4, STUN_COOKIE, 4);
        memcpy(req + 8, p->stun_tx4, 12);
        (void)udp_sendto(p, &p->stun_srv4, req, sizeof(req));
    }
    if (p->has_stun6 && p->fd6 >= 0 && !p->stun_got6) {
        memset(req, 0, sizeof(req));
        req[0] = 0x00; req[1] = 0x01;
        memcpy(req + 4, STUN_COOKIE, 4);
        memcpy(req + 8, p->stun_tx6, 12);
        (void)udp_sendto(p, &p->stun_srv6, req, sizeof(req));
    }
}

static int parse_stun_resp(const uint8_t *buf, size_t len, const uint8_t txid[12], p2p_addr *out) {
    if (len < 20u || buf[0] != 0x01u || buf[1] != 0x01u) return 0;
    if (memcmp(buf + 4, STUN_COOKIE, 4) != 0 || memcmp(buf + 8, txid, 12) != 0) return 0;
    size_t msg_len = rd_be16(buf + 2);
    if (20u + msg_len > len) return 0;
    size_t off = 20u;
    int got_mapped = 0;
    p2p_addr mapped;
    memset(&mapped, 0, sizeof(mapped));
    while (off + 4u <= 20u + msg_len) {
        uint16_t atype = rd_be16(buf + off);
        uint16_t alen  = rd_be16(buf + off + 2);
        off += 4u;
        if (off + alen > 20u + msg_len) break;
        if ((atype == 0x0020u || atype == 0x0001u) && alen >= 8u) {
            uint8_t fam = buf[off + 1];
            uint16_t port = rd_be16(buf + off + 2);
            int is_xor = (atype == 0x0020u);
            if (is_xor) port ^= 0x2112u;
            p2p_addr cand;
            memset(&cand, 0, sizeof(cand));
            cand.port = port;
            if (fam == 0x01u && alen >= 8u) {
                cand.family = 4;
                for (size_t i = 0; i < 4u; i++) {
                    cand.ip[i] = is_xor ? (uint8_t)(buf[off + 4u + i] ^ STUN_COOKIE[i]) : buf[off + 4u + i];
                }
            } else if (fam == 0x02u && alen >= 20u) {
                cand.family = 6;
                uint8_t xmask[16];
                memcpy(xmask, STUN_COOKIE, 4);
                memcpy(xmask + 4, txid, 12);
                for (size_t i = 0; i < 16u; i++) {
                    cand.ip[i] = is_xor ? (uint8_t)(buf[off + 4u + i] ^ xmask[i]) : buf[off + 4u + i];
                }
            }
            if (addr_valid(&cand)) {
                if (is_xor) { *out = cand; return 1; }
                mapped = cand; got_mapped = 1;
            }
        }
        off += (size_t)((alen + 3u) & ~3u);
    }
    if (got_mapped) { *out = mapped; return 1; }
    return 0;
}

static void add_unique_cand(p2p_addr *list, size_t *count, size_t cap, const p2p_addr *a) {
    if (*count >= cap || !addr_valid(a)) return;
    for (size_t i = 0; i < *count; i++) {
        if (addr_eq(&list[i], a)) return;
    }
    list[(*count)++] = *a;
}

static size_t gather_local_cands(const tc_p2p *p, p2p_addr out[P2P_MAX_ADV_CANDS]) {
    size_t n = 0;
    if (p->stun_got6) add_unique_cand(out, &n, P2P_MAX_ADV_CANDS, &p->stun_addr6);
    if (p->stun_got4) add_unique_cand(out, &n, P2P_MAX_ADV_CANDS, &p->stun_addr4);

    if (p->allow_loopback) {
        if (p->fd4 >= 0 && p->port4 > 0) {
            p2p_addr a;
            memset(&a, 0, sizeof(a));
            a.family = 4; a.ip[0] = 127; a.ip[3] = 1; a.port = p->port4;
            add_unique_cand(out, &n, P2P_MAX_ADV_CANDS, &a);
        }
        if (p->fd6 >= 0 && p->port6 > 0) {
            p2p_addr a;
            memset(&a, 0, sizeof(a));
            a.family = 6; a.ip[15] = 1; a.port = p->port6;
            add_unique_cand(out, &n, P2P_MAX_ADV_CANDS, &a);
        }
    }
    if (!p->allow_lan) return n;

    p2p_addr globals[16], locals[16];
    size_t ng = 0, nl = 0;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *cur = ifa; cur; cur = cur->ifa_next) {
            if (!cur->ifa_addr || !(cur->ifa_flags & IFF_UP)) continue;
            p2p_addr a;
            memset(&a, 0, sizeof(a));
            if (cur->ifa_addr->sa_family == AF_INET && p->fd4 >= 0) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *)cur->ifa_addr;
                a.family = 4; memcpy(a.ip, &sin->sin_addr, 4); a.port = p->port4;
            } else if (cur->ifa_addr->sa_family == AF_INET6 && p->fd6 >= 0) {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)cur->ifa_addr;
                a.family = 6; memcpy(a.ip, &sin6->sin6_addr, 16); a.port = p->port6;
            } else {
                continue;
            }
            if (!addr_valid(&a) || is_loopback(&a)) continue;
            if (is_global_v6(&a)) add_unique_cand(globals, &ng, 16, &a);
            else add_unique_cand(locals, &nl, 16, &a);
        }
        freeifaddrs(ifa);
    }
    for (size_t i = 0; i < ng; i++) add_unique_cand(out, &n, P2P_MAX_ADV_CANDS, &globals[i]);
    for (size_t i = 0; i < nl; i++) add_unique_cand(out, &n, P2P_MAX_ADV_CANDS, &locals[i]);
    return n;
}

size_t tc_p2p_build_cands(const tc_p2p *p, uint8_t out[TC_P2P_MAX_CAND_PAYLOAD]) {
    if (!p || !out) return 0;
    p2p_addr cands[P2P_MAX_ADV_CANDS];
    size_t count = gather_local_cands(p, cands);
    if (count == 0) return 0;
    out[0] = (uint8_t)count;
    size_t off = 1u;
    for (size_t i = 0; i < count; i++) {
        out[off] = cands[i].family;
        memcpy(out + off + 1u, cands[i].ip, 16u);
        wr_be16(out + off + 17u, cands[i].port);
        off += P2P_CAND_ENTRY;
    }
    return off;
}

uint32_t tc_p2p_cand_gen(const tc_p2p *p) {
    return p ? p->cand_gen : 0u;
}

static p2p_peer *find_peer(tc_p2p *p, const uint8_t pub[32], int create) {
    p2p_peer *free_slot = NULL;
    for (int i = 0; i < P2P_MAX_PEERS; i++) {
        if (p->peers[i].used && sodium_memcmp(p->peers[i].pub, pub, 32) == 0) return &p->peers[i];
        if (!p->peers[i].used && !free_slot) free_slot = &p->peers[i];
    }
    if (!create || !free_slot) return NULL;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    memcpy(free_slot->pub, pub, 32);
    randombytes_buf(free_slot->probe_nonce, sizeof(free_slot->probe_nonce));
    return free_slot;
}

static void send_probe_or_pong(const tc_p2p *p, const p2p_peer *peer,
                               const p2p_addr *dst, uint8_t kind, const uint8_t nonce[8]) {
    uint8_t pkt[P2P_PROBE_LEN];
    memset(pkt, 0, sizeof(pkt));
    memcpy(pkt, P2P_MAGIC, 4);
    pkt[4] = kind;
    memcpy(pkt + 8, p->local_key, 32);
    memcpy(pkt + 40, nonce, 8);
    p2p_compute_mac(peer->auth_key, p->local_key, peer->pub, pkt, 56u, pkt + 56u);
    (void)udp_sendto(p, dst, pkt, sizeof(pkt));
}

static void probe_peer_cands(tc_p2p *p, p2p_peer *peer, uint64_t now_ms) {
    if (!peer->enabled || peer->cand_count == 0) return;
    for (size_t i = 0; i < peer->cand_count; i++) {
        send_probe_or_pong(p, peer, &peer->cands[i], P2P_KIND_PROBE, peer->probe_nonce);
    }
    peer->last_probe_ms = now_ms;
}

static void set_peer_p2p_state(tc_p2p *p, p2p_peer *peer, int active, const p2p_addr *addr) {
    if (active && peer->p2p_active) return;
    int changed = (peer->p2p_active != active);
    if (active && addr) {
        peer->active_addr = *addr;
        changed = 1;
    }
    peer->p2p_active = active;
    if (!active) {
        peer->same_tx_count = 0;
        peer->last_tx_kind = 0;
        peer->last_tx_seq = 0;
        peer->probe_until_ms = 0;
        randombytes_buf(peer->probe_nonce, sizeof(peer->probe_nonce));
    }
    if (changed && p->on_status) {
        p->on_status(p->status_ctx, peer->pub, active);
    }
}

static void resolve_stun_targets(tc_p2p *p, const tc_relay_endpoint *ep) {
    if (!ep || ep->stun_port == 0 || p->allow_loopback) return;
    if (ep->ipv4[0]) {
        struct in_addr ia;
        if (inet_pton(AF_INET, ep->ipv4, &ia) == 1) {
            p->stun_srv4.family = 4;
            memcpy(p->stun_srv4.ip, &ia, 4);
            p->stun_srv4.port = ep->stun_port;
            p->has_stun4 = 1;
        }
    }
    if (ep->ipv6[0]) {
        struct in6_addr ia6;
        if (inet_pton(AF_INET6, ep->ipv6, &ia6) == 1) {
            p->stun_srv6.family = 6;
            memcpy(p->stun_srv6.ip, &ia6, 16);
            p->stun_srv6.port = ep->stun_port;
            p->has_stun6 = 1;
        }
    }
    if ((!p->has_stun4 || !p->has_stun6) && ep->host[0]) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_socktype = SOCK_DGRAM;
        hints.ai_family = AF_UNSPEC;
        char port_str[8];
        (void)snprintf(port_str, sizeof(port_str), "%u", (unsigned)ep->stun_port);
        if (getaddrinfo(ep->host, port_str, &hints, &res) == 0 && res) {
            for (struct addrinfo *r = res; r; r = r->ai_next) {
                if (r->ai_family == AF_INET && !p->has_stun4) {
                    const struct sockaddr_in *sin = (const struct sockaddr_in *)r->ai_addr;
                    p->stun_srv4.family = 4;
                    memcpy(p->stun_srv4.ip, &sin->sin_addr, 4);
                    p->stun_srv4.port = ep->stun_port;
                    p->has_stun4 = 1;
                } else if (r->ai_family == AF_INET6 && !p->has_stun6) {
                    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)r->ai_addr;
                    p->stun_srv6.family = 6;
                    memcpy(p->stun_srv6.ip, &sin6->sin6_addr, 16);
                    p->stun_srv6.port = ep->stun_port;
                    p->has_stun6 = 1;
                }
            }
            freeaddrinfo(res);
        }
    }
}

tc_p2p *tc_p2p_new(const uint8_t local_key[32], int host,
                   const tc_relay_endpoint *ep, int disable_p2p, int allow_lan,
                   uint64_t now_ms) {
    if (disable_p2p) return NULL;
    const char *dis = getenv("TAILCAT_DISABLE_P2P");
    if (dis && strcmp(dis, "1") == 0) return NULL;
    tc_p2p *p = (tc_p2p *)calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->fd4 = open_udp4(&p->port4);
    p->fd6 = open_udp6(&p->port6);
    if (p->fd4 < 0 && p->fd6 < 0) {
        free(p);
        return NULL;
    }
    memcpy(p->local_key, local_key, 32);
    p->host = (host != 0);
    p->allow_lan = (allow_lan != 0);
    p->allow_loopback = ep ? is_loopback_host(ep->host) : 0;
    p->cand_gen = 1u;
    randombytes_buf(p->stun_tx4, sizeof(p->stun_tx4));
    randombytes_buf(p->stun_tx6, sizeof(p->stun_tx6));
    resolve_stun_targets(p, ep);
    send_stun_req(p);
    p->stun_sent_ms = now_ms;
    return p;
}

void tc_p2p_set_status_cb(tc_p2p *p, tc_p2p_status_fn cb, void *ctx) {
    if (!p) return;
    p->on_status = cb;
    p->status_ctx = ctx;
}

void tc_p2p_fds(const tc_p2p *p, int *fd4, int *fd6) {
    if (fd4) *fd4 = p ? p->fd4 : -1;
    if (fd6) *fd6 = p ? p->fd6 : -1;
}

void tc_p2p_enable_peer(tc_p2p *p, const uint8_t peer_pub[32], const uint8_t auth_key[32], uint64_t now_ms) {
    if (!p || !peer_pub || !auth_key) return;
    p2p_peer *peer = find_peer(p, peer_pub, 1);
    if (!peer) return;
    memcpy(peer->auth_key, auth_key, 32u);
    peer->enabled = 1;
    peer->probe_until_ms = now_ms + P2P_PROBE_WIN_MS;
    if (peer->cand_count > 0 && !peer->p2p_active) {
        probe_peer_cands(p, peer, now_ms);
    }
}

void tc_p2p_add_peer_cands(tc_p2p *p, const uint8_t peer_pub[32],
                           const uint8_t *payload, size_t len, uint64_t now_ms) {
    if (!p || !peer_pub || !payload || len < 1u + P2P_CAND_ENTRY) return;
    uint8_t count = payload[0];
    if (count < 1u || count > P2P_MAX_ADV_CANDS || len != 1u + (size_t)count * P2P_CAND_ENTRY) return;
    p2p_peer *peer = find_peer(p, peer_pub, 0);
    if (!peer || !peer->enabled) return;
    size_t prev_count = peer->cand_count;
    size_t off = 1u;
    for (uint8_t i = 0; i < count; i++) {
        p2p_addr a;
        memset(&a, 0, sizeof(a));
        a.family = payload[off];
        memcpy(a.ip, payload + off + 1u, 16u);
        a.port = rd_be16(payload + off + 17u);
        off += P2P_CAND_ENTRY;
        if (!accept_remote_cand(p, &a)) continue;
        add_unique_cand(peer->cands, &peer->cand_count, P2P_MAX_CANDS, &a);
    }
    if (peer->cand_count > prev_count && !peer->p2p_active) {
        randombytes_buf(peer->probe_nonce, sizeof(peer->probe_nonce));
        peer->probe_until_ms = now_ms + P2P_PROBE_WIN_MS;
        probe_peer_cands(p, peer, now_ms);
    }
}

void tc_p2p_remove_peer(tc_p2p *p, const uint8_t peer_pub[32]) {
    if (!p) return;
    p2p_peer *peer = find_peer(p, peer_pub, 0);
    if (peer) sodium_memzero(peer, sizeof(*peer));
}

int tc_p2p_send(tc_p2p *p, tc_derp *derp, const uint8_t peer_pub[32],
                const uint8_t *tcr3, size_t len, uint64_t now_ms) {
    (void)now_ms;
    if (p && len >= TC_RELAY_STREAM_MIN_PACKET && len <= TC_RELAY_STREAM_MAX_PACKET) {
        p2p_peer *peer = find_peer(p, peer_pub, 0);
        if (peer && peer->enabled && peer->p2p_active) {
            uint8_t kind = tcr3[4];
            uint32_t seq = rd_be32(tcr3 + 16);
            if (kind == TC_RELAY_PKT_DATA || kind == TC_RELAY_PKT_PING) {
                if (kind == peer->last_tx_kind && seq == peer->last_tx_seq) {
                    peer->same_tx_count++;
                    if (peer->same_tx_count >= 2u) {
                        set_peer_p2p_state(p, peer, 0, NULL);
                        return tc_derp_send(derp, peer_pub, tcr3, len);
                    }
                } else {
                    peer->last_tx_kind = kind;
                    peer->last_tx_seq = seq;
                    peer->same_tx_count = 0;
                }
            }
            uint8_t udp_buf[P2P_DATA_HDR_LEN + TC_RELAY_STREAM_MAX_PACKET + P2P_DATA_TAG_LEN];
            memcpy(udp_buf, P2P_MAGIC, 4);
            udp_buf[4] = P2P_KIND_DATA;
            memcpy(udp_buf + 5, p->local_key, 32);
            memcpy(udp_buf + P2P_DATA_HDR_LEN, tcr3, len);
            p2p_compute_data_tag(peer->auth_key, p->local_key, peer->pub, tcr3, len,
                                 udp_buf + P2P_DATA_HDR_LEN + len);
            size_t total = P2P_DATA_HDR_LEN + len + P2P_DATA_TAG_LEN;
            if (udp_sendto(p, &peer->active_addr, udp_buf, total) == 0) {
                sodium_memzero(udp_buf, total);
                return 0;
            }
            sodium_memzero(udp_buf, total);
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                set_peer_p2p_state(p, peer, 0, NULL);
            }
        }
    }
    return tc_derp_send(derp, peer_pub, tcr3, len);
}

int tc_p2p_on_udp(tc_p2p *p, int is_v6, uint8_t out_peer[32],
                  uint8_t *out_tcr3, size_t cap, size_t *out_len, uint64_t now_ms) {
    if (!p) return -1;
    int fd = is_v6 ? p->fd6 : p->fd4;
    if (fd < 0) return -1;

    uint8_t buf[P2P_DATA_HDR_LEN + TC_RELAY_STREAM_MAX_PACKET + P2P_DATA_TAG_LEN + 32u];
    struct sockaddr_storage ss;
    socklen_t sslen = sizeof(ss);
    ssize_t n;
    do { n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&ss, &sslen); }
    while (n < 0 && errno == EINTR);
    if (n < 0) return -1;

    size_t len = (size_t)n;
    p2p_addr src;
    memset(&src, 0, sizeof(src));
    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
        src.family = 4; memcpy(src.ip, &sin->sin_addr, 4); src.port = ntohs(sin->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&ss;
        src.family = 6; memcpy(src.ip, &sin6->sin6_addr, 16); src.port = ntohs(sin6->sin6_port);
    } else {
        return 1;
    }

    if (len >= 20u && buf[0] == 0x01u && buf[1] == 0x01u && memcmp(buf + 4, STUN_COOKIE, 4) == 0) {
        p2p_addr reflexive;
        if (!is_v6 && !p->stun_got4 && parse_stun_resp(buf, len, p->stun_tx4, &reflexive)) {
            p->stun_addr4 = reflexive; p->stun_got4 = 1; p->cand_gen++;
        } else if (is_v6 && !p->stun_got6 && parse_stun_resp(buf, len, p->stun_tx6, &reflexive)) {
            p->stun_addr6 = reflexive; p->stun_got6 = 1; p->cand_gen++;
        }
        return 1;
    }

    if (len < 5u || memcmp(buf, P2P_MAGIC, 4) != 0) return 1;
    uint8_t kind = buf[4];

    if ((kind == P2P_KIND_PROBE || kind == P2P_KIND_PONG) && len == P2P_PROBE_LEN) {
        const uint8_t *sender = buf + 8;
        p2p_peer *peer = find_peer(p, sender, 0);
        if (!peer || !peer->enabled) return 1;
        uint8_t expected[32];
        p2p_compute_mac(peer->auth_key, sender, p->local_key, buf, 56u, expected);
        int ok = (sodium_memcmp(expected, buf + 56u, 32) == 0);
        sodium_memzero(expected, sizeof(expected));
        if (!ok) return 1;

        if (kind == P2P_KIND_PROBE) {
            if (!accept_remote_cand(p, &src) || !has_cand(peer, &src)) return 1;
            send_probe_or_pong(p, peer, &src, P2P_KIND_PONG, buf + 40);
            if (!peer->p2p_active) {
                send_probe_or_pong(p, peer, &src, P2P_KIND_PROBE, peer->probe_nonce);
            }
        } else if (sodium_memcmp(buf + 40, peer->probe_nonce, 8) == 0) {
            if (!peer->p2p_active) {
                if (accept_remote_cand(p, &src) && has_cand(peer, &src)) {
                    peer->last_pong_ms = now_ms;
                    peer->same_tx_count = 0;
                    set_peer_p2p_state(p, peer, 1, &src);
                }
            } else if (addr_eq(&peer->active_addr, &src)) {
                peer->last_pong_ms = now_ms;
                peer->same_tx_count = 0;
            }
        }
        return 1;
    }

    if (kind == P2P_KIND_DATA && len >= P2P_DATA_HDR_LEN + TC_RELAY_STREAM_MIN_PACKET + P2P_DATA_TAG_LEN &&
        len <= P2P_DATA_HDR_LEN + TC_RELAY_STREAM_MAX_PACKET + P2P_DATA_TAG_LEN) {
        const uint8_t *sender = buf + 5;
        p2p_peer *peer = find_peer(p, sender, 0);
        if (!peer || !peer->enabled || !has_cand(peer, &src)) return 1;
        size_t tlen = len - P2P_DATA_HDR_LEN - P2P_DATA_TAG_LEN;
        if (tlen > cap || memcmp(buf + P2P_DATA_HDR_LEN, "TCR3", 4) != 0) return 1;
        uint8_t expected[P2P_DATA_TAG_LEN];
        p2p_compute_data_tag(peer->auth_key, sender, p->local_key, buf + P2P_DATA_HDR_LEN, tlen, expected);
        int ok = (sodium_memcmp(expected, buf + P2P_DATA_HDR_LEN + tlen, P2P_DATA_TAG_LEN) == 0);
        sodium_memzero(expected, sizeof(expected));
        if (!ok) return 1;
        memcpy(out_peer, sender, 32);
        memcpy(out_tcr3, buf + P2P_DATA_HDR_LEN, tlen);
        *out_len = tlen;
        sodium_memzero(buf, len);
        return 0;
    }

    return 1;
}

void tc_p2p_tick(tc_p2p *p, uint64_t now_ms) {
    if (!p) return;
    if (!p->stun_retried && now_ms >= p->stun_sent_ms + P2P_STUN_RETRY_MS) {
        p->stun_retried = 1;
        send_stun_req(p);
    }
    for (int i = 0; i < P2P_MAX_PEERS; i++) {
        p2p_peer *peer = &p->peers[i];
        if (!peer->used || !peer->enabled) continue;
        if (!peer->p2p_active) {
            if (peer->cand_count > 0 && now_ms <= peer->probe_until_ms &&
                now_ms >= peer->last_probe_ms + P2P_PROBE_INT_MS) {
                probe_peer_cands(p, peer, now_ms);
            }
        } else {
            if (now_ms >= peer->last_pong_ms + P2P_DEAD_MS) {
                set_peer_p2p_state(p, peer, 0, NULL);
            } else if (now_ms >= peer->last_probe_ms + P2P_KEEPALIVE_MS) {
                send_probe_or_pong(p, peer, &peer->active_addr, P2P_KIND_PROBE, peer->probe_nonce);
                peer->last_probe_ms = now_ms;
            }
        }
    }
}

void tc_p2p_free(tc_p2p *p) {
    if (!p) return;
    if (p->fd4 >= 0) close(p->fd4);
    if (p->fd6 >= 0) close(p->fd6);
    sodium_memzero(p, sizeof(*p));
    free(p);
}
