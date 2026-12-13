#if !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "relay_mux.h"
#include "relay_p2p.h"
#include "relay_stream.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sodium.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define MUX_SLOTS 32
#define MUX_PENDING 32
#define MUX_TOMBS 256
#define MUX_TICK_MS 25U
#define MUX_IDLE_MS 250
#define MUX_DRAIN_MS 5000U
#ifdef MSG_NOSIGNAL
#define MUX_SEND_FLAGS MSG_NOSIGNAL
#else
#define MUX_SEND_FLAGS 0
#endif
typedef struct { int fd; uint8_t peer[32]; } mux_pending;
typedef struct { uint8_t peer[32]; uint64_t cid; int used; } mux_tomb;
typedef struct { uint8_t peer[32]; int used; int is_p2p; } mux_p2p_st;
typedef struct { uint8_t peer[32]; uint8_t key[32]; } mux_p2p_en;
typedef struct { uint8_t peer[32]; uint8_t data[TC_P2P_MAX_CAND_PAYLOAD]; size_t len; } mux_p2p_cand;
typedef struct { uint8_t pkt[TC_RELAY_STREAM_MAX_PACKET]; size_t len; int ok; } synack_probe;
typedef struct {
    tc_relay_mux *mux; tc_relay_stream stream;
    int relay_fd, used, draining, need_close, release;
    uint64_t drain_deadline; size_t rx_off, rx_len;
    uint8_t rx_buf[TC_RELAY_STREAM_MAX_PAYLOAD];
} mux_slot;
struct tc_relay_mux {
    tc_derp *derp; tc_p2p *p2p; tc_relay_invite invite; tc_relay_endpoint ep; int has_ep; uint8_t local_key[32];
    int host, disable_p2p, allow_lan, wake[2], stop_req, closed, derp_err, client_done, q_head, q_count, tomb_head;
    pthread_t thread; pthread_mutex_t mu; pthread_cond_t cv;
    mux_pending q[MUX_PENDING]; mux_slot slots[MUX_SLOTS]; mux_tomb tombs[MUX_TOMBS];
    mux_p2p_st p2p_st[MUX_SLOTS];
    mux_p2p_en p2p_en_q[MUX_SLOTS]; int p2p_en_head, p2p_en_count;
    mux_p2p_cand p2p_cand_q[MUX_SLOTS]; int p2p_cand_head, p2p_cand_count;
    uint8_t local_cands[TC_P2P_MAX_CAND_PAYLOAD]; size_t local_cands_len; uint32_t local_cands_gen;
};

static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) | ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}
static uint64_t now_ms(void) {
    struct timespec ts;
    return clock_gettime(CLOCK_MONOTONIC, &ts) == 0 ? (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L) : 0;
}
static int cfg_fd(int fd, int nb) {
    int fl = fcntl(fd, F_GETFD);
    if (fl < 0 || fcntl(fd, F_SETFD, fl | FD_CLOEXEC) < 0) return -1;
    if (nb) { fl = fcntl(fd, F_GETFL); if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return -1; }
#ifdef SO_NOSIGPIPE
    { int one = 1; (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)); }
#endif
    return 0;
}
static int make_pair(int sv[2], int nb0, int nb1) {
    sv[0] = sv[1] = -1;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    if (cfg_fd(sv[0], nb0) == 0 && cfg_fd(sv[1], nb1) == 0) return 0;
    close(sv[0]); close(sv[1]); sv[0] = sv[1] = -1; return -1;
}
static int stop_req(tc_relay_mux *m) {
    int v; pthread_mutex_lock(&m->mu); v = m->stop_req; pthread_mutex_unlock(&m->mu); return v;
}
static int peer_pending_lk(const tc_relay_mux *m, const uint8_t peer[32]) {
    for (int k = 0; k < m->q_count; k++)
        if (sodium_memcmp(m->q[(m->q_head + k) % MUX_PENDING].peer, peer, 32) == 0) return 1;
    return 0;
}
static void enqueue_lk(tc_relay_mux *m, int fd, const uint8_t peer[32]) {
    int tail = (m->q_head + m->q_count) % MUX_PENDING;
    m->q[tail].fd = fd; memcpy(m->q[tail].peer, peer, 32); m->q_count++;
    pthread_cond_signal(&m->cv);
}
static int is_tomb(const tc_relay_mux *m, const uint8_t peer[32], uint64_t cid) {
    for (int i = 0; i < MUX_TOMBS; i++)
        if (m->tombs[i].used && m->tombs[i].cid == cid && sodium_memcmp(m->tombs[i].peer, peer, 32) == 0) return 1;
    return 0;
}
static void add_tomb(tc_relay_mux *m, const uint8_t peer[32], uint64_t cid) {
    if (cid == 0 || is_tomb(m, peer, cid)) return;
    mux_tomb *t = &m->tombs[m->tomb_head];
    memcpy(t->peer, peer, 32); t->cid = cid; t->used = 1;
    m->tomb_head = (m->tomb_head + 1) % MUX_TOMBS;
}
static int flush_rx(mux_slot *s) {
    while (s->rx_off < s->rx_len) {
        ssize_t n;
        do { n = send(s->relay_fd, s->rx_buf + s->rx_off, s->rx_len - s->rx_off, MUX_SEND_FLAGS); } while (n < 0 && errno == EINTR);
        if (n > 0) s->rx_off += (size_t)n;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        else { s->rx_off = s->rx_len = 0; return -1; }
    }
    s->rx_off = s->rx_len = 0; return 0;
}
static void mux_p2p_status_cb(void *ctx, const uint8_t peer[32], int is_p2p) {
    tc_relay_mux *m = (tc_relay_mux *)ctx;
    pthread_mutex_lock(&m->mu);
    int idx = -1;
    for (int i = 0; i < MUX_SLOTS; i++) {
        if (m->p2p_st[i].used && sodium_memcmp(m->p2p_st[i].peer, peer, 32) == 0) { idx = i; break; }
        if (!m->p2p_st[i].used && idx < 0) idx = i;
    }
    if (idx >= 0) {
        m->p2p_st[idx].used = 1;
        memcpy(m->p2p_st[idx].peer, peer, 32);
        m->p2p_st[idx].is_p2p = (is_p2p != 0);
    }
    pthread_mutex_unlock(&m->mu);
}
static void clear_p2p_status(tc_relay_mux *m, const uint8_t peer[32]) {
    pthread_mutex_lock(&m->mu);
    for (int i = 0; i < MUX_SLOTS; i++) {
        if (m->p2p_st[i].used && sodium_memcmp(m->p2p_st[i].peer, peer, 32) == 0) {
            sodium_memzero(&m->p2p_st[i], sizeof(m->p2p_st[i]));
            break;
        }
    }
    pthread_mutex_unlock(&m->mu);
}
static void sync_local_cands(tc_relay_mux *m) {
    if (!m->p2p) return;
    uint32_t g = tc_p2p_cand_gen(m->p2p);
    pthread_mutex_lock(&m->mu);
    int need = (g != m->local_cands_gen);
    pthread_mutex_unlock(&m->mu);
    if (!need) return;
    uint8_t buf[TC_P2P_MAX_CAND_PAYLOAD];
    size_t n = tc_p2p_build_cands(m->p2p, buf);
    pthread_mutex_lock(&m->mu);
    m->local_cands_len = n;
    if (n > 0) memcpy(m->local_cands, buf, n);
    m->local_cands_gen = g;
    pthread_mutex_unlock(&m->mu);
}
static int has_active_slot(const tc_relay_mux *m, const uint8_t peer[32]) {
    for (int i = 0; i < MUX_SLOTS; i++) {
        const mux_slot *s = &m->slots[i];
        if (s->used && !s->draining && !s->need_close && !s->release &&
            sodium_memcmp(s->stream.peer_pubkey, peer, 32) == 0) {
            return 1;
        }
    }
    return 0;
}
static void drain_p2p_queues(tc_relay_mux *m, uint64_t t) {
    for (;;) {
        mux_p2p_en it;
        int has = 0;
        pthread_mutex_lock(&m->mu);
        if (m->p2p_en_count > 0) {
            it = m->p2p_en_q[m->p2p_en_head];
            sodium_memzero(&m->p2p_en_q[m->p2p_en_head], sizeof(it));
            m->p2p_en_head = (m->p2p_en_head + 1) % MUX_SLOTS;
            m->p2p_en_count--;
            has = 1;
        }
        pthread_mutex_unlock(&m->mu);
        if (!has) break;
        if (m->p2p && has_active_slot(m, it.peer)) tc_p2p_enable_peer(m->p2p, it.peer, it.key, t);
        sodium_memzero(&it, sizeof(it));
    }
    for (;;) {
        mux_p2p_cand it;
        int has = 0;
        pthread_mutex_lock(&m->mu);
        if (m->p2p_cand_count > 0) {
            it = m->p2p_cand_q[m->p2p_cand_head];
            m->p2p_cand_head = (m->p2p_cand_head + 1) % MUX_SLOTS;
            m->p2p_cand_count--;
            has = 1;
        }
        pthread_mutex_unlock(&m->mu);
        if (!has) break;
        if (m->p2p && has_active_slot(m, it.peer)) tc_p2p_add_peer_cands(m->p2p, it.peer, it.data, it.len, t);
    }
}
static void release_slot(tc_relay_mux *m, mux_slot *s) {
    if (s->used) {
        if (m->p2p) tc_p2p_remove_peer(m->p2p, s->stream.peer_pubkey);
        clear_p2p_status(m, s->stream.peer_pubkey);
    }
    if (s->relay_fd >= 0) close(s->relay_fd);
    sodium_memzero(s, sizeof(*s)); s->relay_fd = -1;
    if (!m->host) m->client_done = 1;
}
static void close_slot(tc_relay_mux *m, mux_slot *s) {
    if (!s->used) return;
    s->draining = s->need_close = 0;
    if (s->stream.state != TC_RELAY_STATE_CLOSED) tc_relay_stream_close(&s->stream);
    release_slot(m, s);
}
static void slot_emit(void *ctx, const uint8_t *pkt, size_t len) {
    mux_slot *s = (mux_slot *)ctx; tc_relay_mux *m = s->mux;
    if (m->derp_err) return;
    int rc = m->p2p ? tc_p2p_send(m->p2p, m->derp, s->stream.peer_pubkey, pkt, len, now_ms())
                    : tc_derp_send(m->derp, s->stream.peer_pubkey, pkt, len);
    if (rc != 0) m->derp_err = 1;
}
static bool slot_deliver(void *ctx, const uint8_t *data, size_t len) {
    mux_slot *s = (mux_slot *)ctx;
    if (s->relay_fd < 0 || s->need_close || s->draining || len > sizeof(s->rx_buf) || s->rx_off < s->rx_len) return false;
    memcpy(s->rx_buf, data, len); s->rx_off = 0; s->rx_len = len;
    if (flush_rx(s) < 0) { s->need_close = 1; return false; }
    return true;
}
static void slot_on_close(void *ctx, tc_relay_stream_close_reason reason) {
    mux_slot *s = (mux_slot *)ctx; tc_relay_mux *m = s->mux;
    if (m->host && s->stream.conn_id != 0) add_tomb(m, s->stream.peer_pubkey, s->stream.conn_id);
    if (reason == TC_RELAY_CLOSE_REMOTE_FIN && s->relay_fd >= 0 && s->rx_off < s->rx_len && !m->derp_err && !stop_req(m)) {
        s->draining = 1; s->drain_deadline = now_ms() + MUX_DRAIN_MS;
    } else s->release = 1;
}
static void probe_emit(void *ctx, const uint8_t *pkt, size_t len) {
    synack_probe *p = (synack_probe *)ctx;
    if (len <= sizeof(p->pkt)) { memcpy(p->pkt, pkt, len); p->len = len; p->ok = 1; }
}
static bool probe_deliver(void *c, const uint8_t *d, size_t l) { (void)c; (void)d; (void)l; return false; }
static void init_cfg(tc_relay_stream_config *cfg, const tc_relay_mux *m, tc_relay_stream_role role,
                     uint64_t cid, const uint8_t peer[32], tc_relay_stream_emit_fn em,
                     tc_relay_stream_deliver_fn dl, tc_relay_stream_close_fn cl, void *ctx) {
    memset(cfg, 0, sizeof(*cfg)); cfg->role = role; cfg->conn_id = cid;
    memcpy(cfg->local_pubkey, m->local_key, 32); memcpy(cfg->peer_pubkey, peer, 32);
    cfg->auth_key = m->invite.admission_secret; cfg->auth_key_len = sizeof(m->invite.admission_secret);
    cfg->emit = em; cfg->deliver = dl; cfg->on_close = cl; cfg->cb_ctx = ctx;
}
static void admit_host_syn(tc_relay_mux *m, const uint8_t peer[32], uint64_t cid, const uint8_t *pkt, size_t len) {
    int idx = -1, sv[2], blocked; time_t now_s = time(NULL);
    tc_relay_stream tmp; tc_relay_stream_config cfg; synack_probe probe;
    if (len != TC_RELAY_STREAM_MIN_PACKET || pkt[4] != TC_RELAY_PKT_SYN) return;
    if (now_s < 0 || is_tomb(m, peer, cid) ||
        !tc_invite_expiry_valid(m->invite.expires, (m->invite.flags & TC_INVITE_FLAG_PERSISTENT) != 0, (uint64_t)now_s)) return;
    for (int i = 0; i < MUX_SLOTS; i++) {
        if (m->slots[i].used && sodium_memcmp(m->slots[i].stream.peer_pubkey, peer, 32) == 0) return;
        if (!m->slots[i].used && idx < 0) idx = i;
    }
    if (idx < 0) return;
    pthread_mutex_lock(&m->mu);
    blocked = m->stop_req || m->q_count >= MUX_PENDING || peer_pending_lk(m, peer);
    pthread_mutex_unlock(&m->mu);
    if (blocked) return;
    memset(&probe, 0, sizeof(probe));
    init_cfg(&cfg, m, TC_RELAY_ROLE_HOST, 0, peer, probe_emit, probe_deliver, NULL, &probe);
    if (tc_relay_stream_init(&tmp, &cfg) != TC_RELAY_OK || tc_relay_stream_receive(&tmp, peer, pkt, len) != TC_RELAY_OK ||
        tmp.state != TC_RELAY_STATE_OPEN || !probe.ok || make_pair(sv, 1, 0) != 0) {
        sodium_memzero(&tmp, sizeof(tmp)); sodium_memzero(&probe, sizeof(probe)); return;
    }
    pthread_mutex_lock(&m->mu);
    blocked = m->stop_req || m->q_count >= MUX_PENDING || peer_pending_lk(m, peer);
    if (!blocked) {
        mux_slot *s = &m->slots[idx];
        memset(s, 0, sizeof(*s)); s->mux = m; s->stream = tmp;
        s->stream.emit = slot_emit; s->stream.deliver = slot_deliver; s->stream.on_close = slot_on_close; s->stream.cb_ctx = s;
        s->relay_fd = sv[0]; s->used = 1;
        enqueue_lk(m, sv[1], peer);
    }
    pthread_mutex_unlock(&m->mu);
    sodium_memzero(&tmp, sizeof(tmp));
    if (blocked) { close(sv[0]); close(sv[1]); }
    else if (tc_derp_send(m->derp, peer, probe.pkt, probe.len) != 0) m->derp_err = 1;
    sodium_memzero(&probe, sizeof(probe));
}
static void handle_pkt(tc_relay_mux *m, const uint8_t peer[32], const uint8_t *pkt, size_t len) {
    uint64_t cid;
    if (len < TC_RELAY_STREAM_MIN_PACKET || len > TC_RELAY_STREAM_MAX_PACKET || (cid = read_be64(pkt + 8)) == 0) return;
    for (int i = 0; i < MUX_SLOTS; i++) {
        mux_slot *s = &m->slots[i];
        if (!s->used || s->draining || s->stream.state == TC_RELAY_STATE_CLOSED ||
            s->stream.conn_id != cid || sodium_memcmp(s->stream.peer_pubkey, peer, 32) != 0) continue;
        int was_hs = (s->stream.state == TC_RELAY_STATE_HANDSHAKING);
        (void)tc_relay_stream_receive(&s->stream, peer, pkt, len);
        if (was_hs && s->stream.state == TC_RELAY_STATE_OPEN && s->relay_fd < 0) {
            int sv[2], blocked;
            if (make_pair(sv, 1, 0) != 0) { close_slot(m, s); return; }
            pthread_mutex_lock(&m->mu);
            blocked = m->stop_req || m->q_count >= MUX_PENDING;
            if (!blocked) { s->relay_fd = sv[0]; enqueue_lk(m, sv[1], s->stream.peer_pubkey); }
            pthread_mutex_unlock(&m->mu);
            if (blocked) { close(sv[0]); close(sv[1]); close_slot(m, s); return; }
        }
        if (s->need_close) close_slot(m, s); else if (s->release) release_slot(m, s);
        return;
    }
    if (m->host) admit_host_syn(m, peer, cid, pkt, len);
}
static void *mux_thread(void *arg) {
    tc_relay_mux *m = (tc_relay_mux *)arg; uint64_t next_tick = now_ms() + MUX_TICK_MS;
    struct pollfd pfds[4 + MUX_SLOTS]; int pslot[4 + MUX_SLOTS];
    if (m->has_ep) {
        m->p2p = tc_p2p_new(m->local_key, m->host, &m->ep, m->disable_p2p, m->allow_lan, now_ms());
        if (m->p2p) {
            tc_p2p_set_status_cb(m->p2p, mux_p2p_status_cb, m);
            sync_local_cands(m);
        }
    }
    if (!m->host) {
        uint64_t cid = 0; mux_slot *s = &m->slots[0]; tc_relay_stream_config cfg;
        do { randombytes_buf(&cid, sizeof(cid)); } while (cid == 0);
        memset(s, 0, sizeof(*s)); s->mux = m; s->relay_fd = -1;
        init_cfg(&cfg, m, TC_RELAY_ROLE_INITIATOR, cid, m->invite.host_key, slot_emit, slot_deliver, slot_on_close, s);
        if (tc_relay_stream_init(&s->stream, &cfg) != TC_RELAY_OK) goto done;
        s->used = 1;
        if (tc_relay_stream_start(&s->stream, now_ms()) != TC_RELAY_OK || m->derp_err) { close_slot(m, s); goto done; }
    }
    while (!m->derp_err && !stop_req(m) && (m->host || !m->client_done)) {
        int dfd = tc_derp_pollfd(m->derp), ufd4 = -1, ufd6 = -1, nfds = 2, active = 0, buf_rdy, to;
        int idx_u4 = -1, idx_u6 = -1, slot_base;
        if (dfd < 0) { m->derp_err = 1; break; }
        drain_p2p_queues(m, now_ms());
        sync_local_cands(m);
        pfds[0] = (struct pollfd){ .fd = m->wake[0], .events = POLLIN };
        pfds[1] = (struct pollfd){ .fd = dfd,        .events = POLLIN };
        if (m->p2p) tc_p2p_fds(m->p2p, &ufd4, &ufd6);
        if (ufd4 >= 0) { idx_u4 = nfds; pfds[nfds++] = (struct pollfd){ .fd = ufd4, .events = POLLIN }; }
        if (ufd6 >= 0) { idx_u6 = nfds; pfds[nfds++] = (struct pollfd){ .fd = ufd6, .events = POLLIN }; }
        slot_base = nfds;
        for (int i = 0; i < MUX_SLOTS; i++) {
            mux_slot *s = &m->slots[i]; short ev = 0;
            if (!s->used) continue;
            active = 1;
            if (s->relay_fd < 0) continue;
            if (!s->draining && s->stream.state == TC_RELAY_STATE_OPEN && tc_relay_stream_can_send(&s->stream)) ev |= POLLIN;
            if (s->rx_off < s->rx_len) ev |= POLLOUT;
            if (ev) { pfds[nfds] = (struct pollfd){ .fd = s->relay_fd, .events = ev }; pslot[nfds++] = i; }
        }
        buf_rdy = tc_derp_buffered(m->derp) > 0;
        if (buf_rdy) to = 0; else if (!active) to = MUX_IDLE_MS;
        else { uint64_t t = now_ms(); to = (t >= next_tick) ? 0 : (int)(next_tick - t); if (to > (int)MUX_TICK_MS) to = (int)MUX_TICK_MS; }
        if (poll(pfds, (nfds_t)nfds, to) < 0) { if (errno == EINTR) continue; m->derp_err = 1; break; }
        if (pfds[0].revents & (POLLIN | POLLERR | POLLHUP)) {
            uint8_t wb[32]; ssize_t wn;
            do { wn = recv(m->wake[0], wb, sizeof(wb), 0); } while (wn > 0 || (wn < 0 && errno == EINTR));
            if (wn == 0 || (wn < 0 && errno != EAGAIN && errno != EWOULDBLOCK) || stop_req(m)) break;
            drain_p2p_queues(m, now_ms());
        }
        if (pfds[1].revents & POLLNVAL) { m->derp_err = 1; break; }
        if ((pfds[1].revents & (POLLIN | POLLERR | POLLHUP)) || buf_rdy) {
            uint8_t peer[32], pkt[2048];
            for (int n = 0; n < 32 && !m->derp_err && !stop_req(m); n++) {
                size_t plen = 0; int rc;
                if (n > 0 && tc_derp_buffered(m->derp) <= 0) break;
                if ((rc = tc_derp_next(m->derp, peer, pkt, sizeof(pkt), &plen)) == 0) {
                    if (plen >= 4u && memcmp(pkt, "TCP2", 4) == 0) continue;
                    handle_pkt(m, peer, pkt, plen);
                } else if (rc < 0) { m->derp_err = 1; break; }
            }
            sodium_memzero(pkt, sizeof(pkt));
        }
        if (m->p2p && idx_u4 >= 0 && (pfds[idx_u4].revents & POLLIN)) {
            uint8_t peer[32], pkt[2048];
            uint64_t t = now_ms();
            for (int n = 0; n < 32 && !m->derp_err && !stop_req(m); n++) {
                size_t plen = 0;
                int rc = tc_p2p_on_udp(m->p2p, 0, peer, pkt, sizeof(pkt), &plen, t);
                if (rc == 0) handle_pkt(m, peer, pkt, plen);
                else if (rc < 0) break;
            }
            sync_local_cands(m);
            sodium_memzero(pkt, sizeof(pkt));
        }
        if (m->p2p && idx_u6 >= 0 && (pfds[idx_u6].revents & POLLIN)) {
            uint8_t peer[32], pkt[2048];
            uint64_t t = now_ms();
            for (int n = 0; n < 32 && !m->derp_err && !stop_req(m); n++) {
                size_t plen = 0;
                int rc = tc_p2p_on_udp(m->p2p, 1, peer, pkt, sizeof(pkt), &plen, t);
                if (rc == 0) handle_pkt(m, peer, pkt, plen);
                else if (rc < 0) break;
            }
            sync_local_cands(m);
            sodium_memzero(pkt, sizeof(pkt));
        }
        for (int k = slot_base; k < nfds && !m->derp_err && !stop_req(m); k++) {
            mux_slot *s = &m->slots[pslot[k]]; short rev = pfds[k].revents;
            if (!s->used || s->relay_fd < 0 || !rev) continue;
            if (rev & POLLNVAL) { close_slot(m, s); continue; }
            if (s->rx_off < s->rx_len && (rev & (POLLOUT | POLLERR | POLLHUP))) {
                if (flush_rx(s) < 0) { close_slot(m, s); continue; }
                if (s->draining && s->rx_off == s->rx_len) { release_slot(m, s); continue; }
            }
            if (s->used && !s->draining && s->stream.state == TC_RELAY_STATE_OPEN &&
                tc_relay_stream_can_send(&s->stream) && (rev & (POLLIN | POLLERR | POLLHUP))) {
                uint8_t buf[TC_RELAY_STREAM_MAX_PAYLOAD]; ssize_t n;
                do { n = recv(s->relay_fd, buf, sizeof(buf), 0); } while (n < 0 && errno == EINTR);
                if (n > 0) {
                    tc_relay_stream_status st = tc_relay_stream_send(&s->stream, buf, (size_t)n, now_ms());
                    sodium_memzero(buf, sizeof(buf));
                    if (st != TC_RELAY_OK) close_slot(m, s);
                } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) close_slot(m, s);
            }
        }
        if (!m->derp_err && now_ms() >= next_tick) {
            uint64_t t = now_ms();
            if (m->p2p) tc_p2p_tick(m->p2p, t);
            for (int i = 0; i < MUX_SLOTS && !m->derp_err; i++) {
                mux_slot *s = &m->slots[i];
                if (!s->used) continue;
                if (s->draining) { if (t >= s->drain_deadline) release_slot(m, s); }
                else if (s->stream.state != TC_RELAY_STATE_CLOSED) {
                    tc_relay_stream_tick(&s->stream, t);
                    if (s->need_close) close_slot(m, s); else if (s->release) release_slot(m, s);
                }
            }
            next_tick = t + MUX_TICK_MS;
        }
    }
done:
    for (int i = 0; i < MUX_SLOTS; i++) if (m->slots[i].used) close_slot(m, &m->slots[i]);
    if (m->p2p) { tc_p2p_free(m->p2p); m->p2p = NULL; }
    tc_derp_close(m->derp); m->derp = NULL;
    pthread_mutex_lock(&m->mu); m->closed = 1; pthread_cond_broadcast(&m->cv); pthread_mutex_unlock(&m->mu);
    return NULL;
}
int tc_relay_mux_start(tc_relay_mux **out, tc_derp *connected, const tc_relay_invite *invite,
                       const tc_relay_endpoint *ep, int host, int disable_p2p, int allow_lan) {
    uint8_t key[32]; tc_relay_mux *m = NULL; int mu_ok = 0, cv_ok = 0;
    if (out) *out = NULL;
    if (!out || !connected || !invite || sodium_init() < 0) return -1;
    if (tc_derp_key(connected, key) != 0 || tc_derp_pollfd(connected) < 0) goto fail;
    time_t now = time(NULL);
    if (now < 0 || !invite->region ||
        !tc_invite_expiry_valid(invite->expires, (invite->flags & TC_INVITE_FLAG_PERSISTENT) != 0, (uint64_t)now) ||
        sodium_is_zero(invite->host_key, 32) || sodium_is_zero(invite->admission_secret, 32) ||
        sodium_is_zero(invite->host_cert_pin, 32)) goto fail;
    if ((sodium_memcmp(key, invite->host_key, 32) == 0) != (host != 0)) goto fail;
    if (!(m = (tc_relay_mux *)calloc(1, sizeof(*m)))) goto fail;
    m->wake[0] = m->wake[1] = -1;
    for (int i = 0; i < MUX_SLOTS; i++) m->slots[i].relay_fd = -1;
    if (make_pair(m->wake, 1, 1) != 0 || pthread_mutex_init(&m->mu, NULL) != 0) goto fail;
    mu_ok = 1;
    if (pthread_cond_init(&m->cv, NULL) != 0) goto fail;
    cv_ok = 1;
    m->derp = connected; m->invite = *invite; m->host = (host != 0);
    m->disable_p2p = (disable_p2p != 0); m->allow_lan = (allow_lan != 0);
    if (ep) { m->ep = *ep; m->has_ep = 1; }
    memcpy(m->local_key, key, 32); sodium_memzero(key, sizeof(key));
    if (pthread_create(&m->thread, NULL, mux_thread, m) != 0) { m->derp = NULL; goto fail; }
    *out = m; return 0;
fail:
    sodium_memzero(key, sizeof(key));
    if (m) {
        if (cv_ok) pthread_cond_destroy(&m->cv);
        if (mu_ok) pthread_mutex_destroy(&m->mu);
        if (m->wake[0] >= 0) close(m->wake[0]);
        if (m->wake[1] >= 0) close(m->wake[1]);
        sodium_memzero(m, sizeof(*m)); free(m);
    }
    return -1;
}
void tc_relay_mux_enable_p2p(tc_relay_mux *m, const uint8_t peer[32], const uint8_t p2p_key[32]) {
    uint8_t b = 1;
    if (!m || !peer || !p2p_key) return;
    pthread_mutex_lock(&m->mu);
    if (!m->stop_req && !m->closed && m->p2p_en_count < MUX_SLOTS) {
        int tail = (m->p2p_en_head + m->p2p_en_count) % MUX_SLOTS;
        memcpy(m->p2p_en_q[tail].peer, peer, 32);
        memcpy(m->p2p_en_q[tail].key, p2p_key, 32);
        m->p2p_en_count++;
    }
    pthread_mutex_unlock(&m->mu);
    (void)send(m->wake[1], &b, 1, MUX_SEND_FLAGS);
}
void tc_relay_mux_add_cands(tc_relay_mux *m, const uint8_t peer[32], const uint8_t *payload, size_t len) {
    uint8_t b = 1;
    if (!m || !peer || !payload || len == 0 || len > TC_P2P_MAX_CAND_PAYLOAD) return;
    pthread_mutex_lock(&m->mu);
    if (!m->stop_req && !m->closed && m->p2p_cand_count < MUX_SLOTS) {
        int tail = (m->p2p_cand_head + m->p2p_cand_count) % MUX_SLOTS;
        memcpy(m->p2p_cand_q[tail].peer, peer, 32);
        memcpy(m->p2p_cand_q[tail].data, payload, len);
        m->p2p_cand_q[tail].len = len;
        m->p2p_cand_count++;
    }
    pthread_mutex_unlock(&m->mu);
    (void)send(m->wake[1], &b, 1, MUX_SEND_FLAGS);
}
size_t tc_relay_mux_local_cands(tc_relay_mux *m, uint8_t out[TC_P2P_MAX_CAND_PAYLOAD], uint32_t *gen_out) {
    if (!m || !out) return 0;
    pthread_mutex_lock(&m->mu);
    size_t n = m->local_cands_len;
    if (n > 0) memcpy(out, m->local_cands, n);
    if (gen_out) *gen_out = m->local_cands_gen;
    pthread_mutex_unlock(&m->mu);
    return n;
}
int tc_relay_mux_peer_status(tc_relay_mux *m, const uint8_t peer[32]) {
    int is_p2p = 0;
    if (!m || !peer) return 0;
    pthread_mutex_lock(&m->mu);
    for (int i = 0; i < MUX_SLOTS; i++) {
        if (m->p2p_st[i].used && sodium_memcmp(m->p2p_st[i].peer, peer, 32) == 0) {
            is_p2p = m->p2p_st[i].is_p2p;
            break;
        }
    }
    pthread_mutex_unlock(&m->mu);
    return is_p2p;
}
int tc_relay_mux_accept(tc_relay_mux *m, int *fd, uint8_t peer[32], int timeout_ms) {
    struct timespec ts; int rc = 0;
    if (!m || !fd) return -1;
    if (timeout_ms > 0) {
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
        ts.tv_sec += (time_t)(timeout_ms / 1000); ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
    }
    pthread_mutex_lock(&m->mu);
    for (;;) {
        if (m->stop_req) { pthread_mutex_unlock(&m->mu); return -1; }
        if (m->q_count > 0) {
            mux_pending it = m->q[m->q_head]; m->q_head = (m->q_head + 1) % MUX_PENDING; m->q_count--;
            pthread_mutex_unlock(&m->mu); *fd = it.fd; if (peer) memcpy(peer, it.peer, 32); return 0;
        }
        if (m->closed) { pthread_mutex_unlock(&m->mu); return -1; }
        if (timeout_ms == 0 || rc == ETIMEDOUT) { pthread_mutex_unlock(&m->mu); return 1; }
        rc = (timeout_ms < 0) ? pthread_cond_wait(&m->cv, &m->mu) : pthread_cond_timedwait(&m->cv, &m->mu, &ts);
        if (rc != 0 && rc != ETIMEDOUT) { pthread_mutex_unlock(&m->mu); return -1; }
    }
}
void tc_relay_mux_stop(tc_relay_mux *m) {
    uint8_t b = 1;
    if (!m) return;
    pthread_mutex_lock(&m->mu); m->stop_req = 1; pthread_cond_broadcast(&m->cv); pthread_mutex_unlock(&m->mu);
    (void)send(m->wake[1], &b, 1, MUX_SEND_FLAGS);
    (void)pthread_join(m->thread, NULL);
    while (m->q_count > 0) { close(m->q[m->q_head].fd); m->q_head = (m->q_head + 1) % MUX_PENDING; m->q_count--; }
    close(m->wake[0]); close(m->wake[1]);
    pthread_cond_destroy(&m->cv); pthread_mutex_destroy(&m->mu);
    sodium_memzero(m, sizeof(*m)); free(m);
}
