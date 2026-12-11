#include "relay_stream.h"

#include <string.h>

#if defined(crypto_auth_hmacsha256_BYTES) && (crypto_auth_hmacsha256_BYTES != TC_RELAY_STREAM_TAG_LEN)
#error "Expected 32-byte HMAC-SHA256 tag length"
#endif

static const uint8_t TC_RELAY_HMAC_DOMAIN[17] = {
    't', 'a', 'i', 'l', 'c', 'a', 't', '-', 'v', '3', '-', 'p', 'a', 'c', 'k', 'e', 't'
};

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void write_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)v;
}

static bool elapsed_ge(uint64_t now_ms, uint64_t start_ms, uint64_t dur_ms) {
    return now_ms >= start_ms && (now_ms - start_ms) >= dur_ms;
}

static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    return (UINT64_MAX - a < b) ? UINT64_MAX : (a + b);
}

static uint32_t next_rto(uint32_t rto_ms) {
    if (rto_ms >= TC_RELAY_STREAM_RTO_MAX_MS / 2U) {
        return TC_RELAY_STREAM_RTO_MAX_MS;
    }
    return rto_ms * 2U;
}

static void compute_tag(const crypto_auth_hmacsha256_state *base,
                        const uint8_t sender_pk[TC_RELAY_STREAM_PUBKEY_LEN],
                        const uint8_t receiver_pk[TC_RELAY_STREAM_PUBKEY_LEN],
                        const uint8_t *header_and_body,
                        size_t len,
                        uint8_t out_tag[TC_RELAY_STREAM_TAG_LEN]) {
    crypto_auth_hmacsha256_state st = *base;
    crypto_auth_hmacsha256_update(&st, TC_RELAY_HMAC_DOMAIN, sizeof(TC_RELAY_HMAC_DOMAIN));
    crypto_auth_hmacsha256_update(&st, sender_pk, TC_RELAY_STREAM_PUBKEY_LEN);
    crypto_auth_hmacsha256_update(&st, receiver_pk, TC_RELAY_STREAM_PUBKEY_LEN);
    crypto_auth_hmacsha256_update(&st, header_and_body, (unsigned long long)len);
    crypto_auth_hmacsha256_final(&st, out_tag);
}

static void emit_packet(const tc_relay_stream *s,
                        uint8_t kind,
                        uint32_t seq,
                        const uint8_t *payload,
                        uint16_t payload_len) {
    uint8_t wire[TC_RELAY_STREAM_MAX_PACKET];
    size_t body_end = TC_RELAY_STREAM_HEADER_LEN + (size_t)payload_len;

    wire[0] = 'T';
    wire[1] = 'C';
    wire[2] = 'R';
    wire[3] = '3';
    wire[4] = kind;
    wire[5] = 0;
    wire[6] = 0;
    wire[7] = 0;
    write_be64(wire + 8, s->conn_id);
    write_be32(wire + 16, seq);
    write_be16(wire + 20, payload_len);
    wire[22] = 0;
    wire[23] = 0;
    if (payload_len > 0) {
        memcpy(wire + TC_RELAY_STREAM_HEADER_LEN, payload, payload_len);
    }
    compute_tag(&s->mac_base, s->local_pubkey, s->peer_pubkey,
                wire, body_end, wire + body_end);
    s->emit(s->cb_ctx, wire, body_end + TC_RELAY_STREAM_TAG_LEN);
}

static void close_stream(tc_relay_stream *s,
                         tc_relay_stream_close_reason reason,
                         bool send_fin) {
    bool should_fin;
    tc_relay_stream_close_fn on_close;
    void *cb_ctx;

    if (!s || s->state == TC_RELAY_STATE_CLOSED) {
        return;
    }
    should_fin = send_fin && s->conn_id != 0 &&
                 (s->state == TC_RELAY_STATE_HANDSHAKING ||
                  s->state == TC_RELAY_STATE_OPEN);
    s->state = TC_RELAY_STATE_CLOSED;
    s->inflight = false;
    s->inflight_seq = 0;
    s->inflight_len = 0;
    if (should_fin) {
        emit_packet(s, TC_RELAY_PKT_FIN, 0, NULL, 0);
    }
    on_close = s->on_close;
    cb_ctx = s->cb_ctx;
    sodium_memzero(s->inflight_payload, sizeof(s->inflight_payload));
    sodium_memzero(&s->mac_base, sizeof(s->mac_base));
    if (on_close != NULL) {
        on_close(cb_ctx, reason);
    }
}

tc_relay_stream_status tc_relay_stream_init(tc_relay_stream *s,
                                            const tc_relay_stream_config *cfg) {
    if (!s || !cfg || !cfg->auth_key || cfg->auth_key_len == 0 ||
        !cfg->emit || !cfg->deliver) {
        return TC_RELAY_ERR_INVALID;
    }
    if (cfg->role == TC_RELAY_ROLE_INITIATOR) {
        if (cfg->conn_id == 0) {
            return TC_RELAY_ERR_INVALID;
        }
    } else if (cfg->role == TC_RELAY_ROLE_HOST) {
        if (cfg->conn_id != 0) {
            return TC_RELAY_ERR_INVALID;
        }
    } else {
        return TC_RELAY_ERR_INVALID;
    }

    memset(s, 0, sizeof(*s));
    if (crypto_auth_hmacsha256_init(&s->mac_base, cfg->auth_key, cfg->auth_key_len) != 0) {
        return TC_RELAY_ERR_INVALID;
    }
    s->role = cfg->role;
    s->state = TC_RELAY_STATE_IDLE;
    s->conn_id = cfg->conn_id;
    memcpy(s->local_pubkey, cfg->local_pubkey, TC_RELAY_STREAM_PUBKEY_LEN);
    memcpy(s->peer_pubkey, cfg->peer_pubkey, TC_RELAY_STREAM_PUBKEY_LEN);
    s->emit = cfg->emit;
    s->deliver = cfg->deliver;
    s->on_close = cfg->on_close;
    s->cb_ctx = cfg->cb_ctx;
    s->next_send_seq = 1;
    s->next_recv_seq = 1;
    return TC_RELAY_OK;
}

tc_relay_stream_status tc_relay_stream_start(tc_relay_stream *s, uint64_t now_ms) {
    if (!s) {
        return TC_RELAY_ERR_INVALID;
    }
    if (s->state == TC_RELAY_STATE_CLOSED) {
        return TC_RELAY_ERR_CLOSED;
    }
    if (s->role != TC_RELAY_ROLE_INITIATOR || s->state != TC_RELAY_STATE_IDLE) {
        return TC_RELAY_ERR_STATE;
    }
    s->state = TC_RELAY_STATE_HANDSHAKING;
    s->budget_start_ms = now_ms;
    s->last_tx_ms = now_ms;
    s->rto_ms = TC_RELAY_STREAM_RTO_INIT_MS;
    emit_packet(s, TC_RELAY_PKT_SYN, 0, NULL, 0);
    return TC_RELAY_OK;
}

tc_relay_stream_status tc_relay_stream_send(tc_relay_stream *s,
                                            const uint8_t *data,
                                            size_t len,
                                            uint64_t now_ms) {
    if (!s || !data || len == 0 || len > TC_RELAY_STREAM_MAX_PAYLOAD) {
        return TC_RELAY_ERR_INVALID;
    }
    if (s->state == TC_RELAY_STATE_CLOSED) {
        return TC_RELAY_ERR_CLOSED;
    }
    if (s->state != TC_RELAY_STATE_OPEN) {
        return TC_RELAY_ERR_STATE;
    }
    if (s->inflight) {
        return TC_RELAY_ERR_BUSY;
    }
    if (s->next_send_seq == 0 || s->next_send_seq > UINT32_MAX) {
        return TC_RELAY_ERR_SEQ_EXHAUSTED;
    }

    memcpy(s->inflight_payload, data, len);
    s->inflight_len = (uint16_t)len;
    s->inflight_seq = (uint32_t)s->next_send_seq;
    s->inflight = true;
    s->budget_start_ms = now_ms;
    s->last_tx_ms = now_ms;
    s->rto_ms = TC_RELAY_STREAM_RTO_INIT_MS;
    emit_packet(s, TC_RELAY_PKT_DATA, s->inflight_seq, s->inflight_payload, s->inflight_len);
    return TC_RELAY_OK;
}

tc_relay_stream_status tc_relay_stream_receive(tc_relay_stream *s,
                                               const uint8_t peer_pubkey[TC_RELAY_STREAM_PUBKEY_LEN],
                                               const uint8_t *packet,
                                               size_t packet_len) {
    uint8_t kind;
    uint64_t conn_id;
    uint32_t seq;
    uint16_t payload_len;
    size_t body_end;
    uint8_t expected_tag[TC_RELAY_STREAM_TAG_LEN];

    if (!s || !peer_pubkey || !packet || s->state == TC_RELAY_STATE_CLOSED) {
        return TC_RELAY_ERR_INVALID;
    }
    if (sodium_memcmp(peer_pubkey, s->peer_pubkey, TC_RELAY_STREAM_PUBKEY_LEN) != 0) {
        return TC_RELAY_ERR_INVALID;
    }
    if (packet_len < TC_RELAY_STREAM_MIN_PACKET || packet_len > TC_RELAY_STREAM_MAX_PACKET) {
        return TC_RELAY_ERR_INVALID;
    }
    if (packet[0] != 'T' || packet[1] != 'C' || packet[2] != 'R' || packet[3] != '3') {
        return TC_RELAY_ERR_INVALID;
    }
    if ((packet[5] | packet[6] | packet[7] | packet[22] | packet[23]) != 0) {
        return TC_RELAY_ERR_INVALID;
    }

    kind = packet[4];
    conn_id = read_be64(packet + 8);
    seq = read_be32(packet + 16);
    payload_len = read_be16(packet + 20);
    if (conn_id == 0 || payload_len > TC_RELAY_STREAM_MAX_PAYLOAD) {
        return TC_RELAY_ERR_INVALID;
    }
    body_end = TC_RELAY_STREAM_HEADER_LEN + (size_t)payload_len;
    if (packet_len != body_end + TC_RELAY_STREAM_TAG_LEN) {
        return TC_RELAY_ERR_INVALID;
    }

    if (kind == TC_RELAY_PKT_DATA) {
        if (seq == 0 || payload_len == 0) {
            return TC_RELAY_ERR_INVALID;
        }
    } else if (kind == TC_RELAY_PKT_ACK || kind == TC_RELAY_PKT_PING || kind == TC_RELAY_PKT_PONG) {
        if (seq == 0 || payload_len != 0) {
            return TC_RELAY_ERR_INVALID;
        }
    } else if (kind == TC_RELAY_PKT_SYN || kind == TC_RELAY_PKT_SYNACK || kind == TC_RELAY_PKT_FIN) {
        if (seq != 0 || payload_len != 0) {
            return TC_RELAY_ERR_INVALID;
        }
    } else {
        return TC_RELAY_ERR_INVALID;
    }

    compute_tag(&s->mac_base, s->peer_pubkey, s->local_pubkey, packet, body_end, expected_tag);
    if (sodium_memcmp(expected_tag, packet + body_end, TC_RELAY_STREAM_TAG_LEN) != 0) {
        return TC_RELAY_ERR_INVALID;
    }

    if (s->state == TC_RELAY_STATE_IDLE) {
        if (s->role != TC_RELAY_ROLE_HOST || kind != TC_RELAY_PKT_SYN) {
            return TC_RELAY_ERR_INVALID;
        }
        s->conn_id = conn_id;
        s->state = TC_RELAY_STATE_OPEN;
        s->next_send_seq = 1;
        s->next_recv_seq = 1;
        emit_packet(s, TC_RELAY_PKT_SYNACK, 0, NULL, 0);
        return TC_RELAY_OK;
    }

    if (conn_id != s->conn_id) {
        return TC_RELAY_ERR_INVALID;
    }

    switch (kind) {
    case TC_RELAY_PKT_SYN:
        if (s->role == TC_RELAY_ROLE_HOST && s->state == TC_RELAY_STATE_OPEN) {
            emit_packet(s, TC_RELAY_PKT_SYNACK, 0, NULL, 0);
            return TC_RELAY_OK;
        }
        return TC_RELAY_ERR_INVALID;

    case TC_RELAY_PKT_SYNACK:
        if (s->role == TC_RELAY_ROLE_INITIATOR && s->state == TC_RELAY_STATE_HANDSHAKING) {
            s->state = TC_RELAY_STATE_OPEN;
            return TC_RELAY_OK;
        }
        return TC_RELAY_ERR_INVALID;

    case TC_RELAY_PKT_PING:
        if (s->state != TC_RELAY_STATE_OPEN) return TC_RELAY_ERR_STATE;
        emit_packet(s, TC_RELAY_PKT_PONG, seq, NULL, 0);
        return TC_RELAY_OK;
    case TC_RELAY_PKT_PONG:
        if (s->state != TC_RELAY_STATE_OPEN || !s->keep_pending || seq != s->keep_id)
            return TC_RELAY_ERR_INVALID;
        s->keep_pending = false;
        /* Schedule from the last outbound challenge, without requiring an
         * external clock on the receive API. */
        s->keep_next_ms = sat_add_u64(s->keep_next_ms, 15000U);
        return TC_RELAY_OK;
    case TC_RELAY_PKT_FIN:
        close_stream(s, TC_RELAY_CLOSE_REMOTE_FIN, false);
        return TC_RELAY_OK;

    case TC_RELAY_PKT_DATA:
        if (s->state != TC_RELAY_STATE_OPEN) {
            return TC_RELAY_ERR_INVALID;
        }
        if ((uint64_t)seq == s->next_recv_seq) {
            bool accepted = s->deliver(s->cb_ctx, packet + TC_RELAY_STREAM_HEADER_LEN, payload_len);
            if (!accepted) {
                return TC_RELAY_ERR_BUSY;
            }
            if (s->state == TC_RELAY_STATE_OPEN) {
                s->next_recv_seq++;
                s->keep_pending = false;
                s->keep_next_ms = 0;
                emit_packet(s, TC_RELAY_PKT_ACK, seq, NULL, 0);
            }
            return TC_RELAY_OK;
        }
        if (s->next_recv_seq > 1 && (uint64_t)seq == s->next_recv_seq - 1) {
            emit_packet(s, TC_RELAY_PKT_ACK, seq, NULL, 0);
            return TC_RELAY_OK;
        }
        return TC_RELAY_ERR_INVALID;

    case TC_RELAY_PKT_ACK:
        if (s->state != TC_RELAY_STATE_OPEN || !s->inflight || seq != s->inflight_seq) {
            return TC_RELAY_ERR_INVALID;
        }
        s->inflight = false;
        s->inflight_seq = 0;
        s->inflight_len = 0;
        s->next_send_seq++;
        s->keep_pending = false;
        s->keep_next_ms = 0;
        return TC_RELAY_OK;

    default:
        return TC_RELAY_ERR_INVALID;
    }
}

void tc_relay_stream_tick(tc_relay_stream *s, uint64_t now_ms) {
    if (!s) {
        return;
    }
    if (s->state == TC_RELAY_STATE_OPEN) {
        if (!s->keep_next_ms) s->keep_next_ms = sat_add_u64(now_ms, 20000U);
        if (s->keep_pending && elapsed_ge(now_ms, s->keep_start_ms, 45000U)) {
            close_stream(s, TC_RELAY_CLOSE_INFLIGHT_TIMEOUT, false);
            return;
        }
        if (!s->inflight && now_ms >= s->keep_next_ms) {
            if (!s->keep_pending) {
                if (s->keep_id == UINT32_MAX) { close_stream(s, TC_RELAY_CLOSE_LOCAL, true); return; }
                s->keep_id++;
                s->keep_start_ms = now_ms;
                s->keep_pending = true;
            }
            s->keep_next_ms = sat_add_u64(now_ms, 5000U);
            emit_packet(s, TC_RELAY_PKT_PING, s->keep_id, NULL, 0);
        }
    }
    if (s->state == TC_RELAY_STATE_HANDSHAKING) {
        if (elapsed_ge(now_ms, s->budget_start_ms, TC_RELAY_STREAM_BUDGET_MS)) {
            close_stream(s, TC_RELAY_CLOSE_HANDSHAKE_TIMEOUT, false);
            return;
        }
        if (elapsed_ge(now_ms, s->last_tx_ms, s->rto_ms)) {
            s->last_tx_ms = now_ms;
            s->rto_ms = next_rto(s->rto_ms);
            emit_packet(s, TC_RELAY_PKT_SYN, 0, NULL, 0);
        }
    } else if (s->state == TC_RELAY_STATE_OPEN && s->inflight &&
               s->inflight_seq != 0 && s->inflight_len > 0) {
        if (elapsed_ge(now_ms, s->budget_start_ms, TC_RELAY_STREAM_BUDGET_MS)) {
            close_stream(s, TC_RELAY_CLOSE_INFLIGHT_TIMEOUT, false);
            return;
        }
        if (elapsed_ge(now_ms, s->last_tx_ms, s->rto_ms)) {
            s->last_tx_ms = now_ms;
            s->rto_ms = next_rto(s->rto_ms);
            emit_packet(s, TC_RELAY_PKT_DATA, s->inflight_seq,
                        s->inflight_payload, s->inflight_len);
        }
    }
}

void tc_relay_stream_close(tc_relay_stream *s) {
    close_stream(s, TC_RELAY_CLOSE_LOCAL, true);
}

bool tc_relay_stream_next_deadline_ms(const tc_relay_stream *s, uint64_t *out_ms) {
    uint64_t retry_at;
    uint64_t budget_at;

    if (!s || !out_ms) {
        return false;
    }
    if (s->state == TC_RELAY_STATE_OPEN && !s->inflight) {
        *out_ms = s->keep_next_ms;
        if (s->keep_pending) {
            budget_at = sat_add_u64(s->keep_start_ms, 45000U);
            if (budget_at < *out_ms) *out_ms = budget_at;
        }
        return true;
    }
    if (s->state != TC_RELAY_STATE_HANDSHAKING &&
        !(s->state == TC_RELAY_STATE_OPEN && s->inflight)) {
        return false;
    }
    retry_at = sat_add_u64(s->last_tx_ms, s->rto_ms);
    budget_at = sat_add_u64(s->budget_start_ms, TC_RELAY_STREAM_BUDGET_MS);
    *out_ms = (retry_at < budget_at) ? retry_at : budget_at;
    return true;
}

bool tc_relay_stream_can_send(const tc_relay_stream *s) {
    return s != NULL && s->state == TC_RELAY_STATE_OPEN && !s->inflight &&
           s->next_send_seq >= 1U && s->next_send_seq <= UINT32_MAX;
}

tc_relay_stream_state tc_relay_stream_get_state(const tc_relay_stream *s) {
    return s ? s->state : TC_RELAY_STATE_CLOSED;
}
