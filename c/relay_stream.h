#ifndef TC_RELAY_STREAM_H
#define TC_RELAY_STREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sodium.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Wire format constants: 24B header + 0..1024B payload + 32B HMAC-SHA256. */
#define TC_RELAY_STREAM_HEADER_LEN   24U
#define TC_RELAY_STREAM_MAX_PAYLOAD  1024U
#define TC_RELAY_STREAM_TAG_LEN      32U
#define TC_RELAY_STREAM_MIN_PACKET   (TC_RELAY_STREAM_HEADER_LEN + TC_RELAY_STREAM_TAG_LEN)
#define TC_RELAY_STREAM_MAX_PACKET   (TC_RELAY_STREAM_HEADER_LEN + TC_RELAY_STREAM_MAX_PAYLOAD + TC_RELAY_STREAM_TAG_LEN)
#define TC_RELAY_STREAM_PUBKEY_LEN   32U

/* Timing constants (caller-supplied monotonic milliseconds). */
#define TC_RELAY_STREAM_RTO_INIT_MS  300U
#define TC_RELAY_STREAM_RTO_MAX_MS   2000U
#define TC_RELAY_STREAM_BUDGET_MS    15000U

typedef enum tc_relay_stream_kind {
    TC_RELAY_PKT_SYN    = 1,
    TC_RELAY_PKT_SYNACK = 2,
    TC_RELAY_PKT_DATA   = 3,
    TC_RELAY_PKT_ACK    = 4,
    TC_RELAY_PKT_FIN    = 5,
    TC_RELAY_PKT_PING   = 6,
    TC_RELAY_PKT_PONG   = 7
} tc_relay_stream_kind;

typedef enum tc_relay_stream_role {
    TC_RELAY_ROLE_INITIATOR = 1,
    TC_RELAY_ROLE_HOST      = 2
} tc_relay_stream_role;

typedef enum tc_relay_stream_state {
    TC_RELAY_STATE_IDLE        = 0,
    TC_RELAY_STATE_HANDSHAKING = 1,
    TC_RELAY_STATE_OPEN        = 2,
    TC_RELAY_STATE_CLOSED      = 3
} tc_relay_stream_state;

typedef enum tc_relay_stream_close_reason {
    TC_RELAY_CLOSE_LOCAL             = 1,
    TC_RELAY_CLOSE_REMOTE_FIN        = 2,
    TC_RELAY_CLOSE_HANDSHAKE_TIMEOUT = 3,
    TC_RELAY_CLOSE_INFLIGHT_TIMEOUT  = 4
} tc_relay_stream_close_reason;

typedef enum tc_relay_stream_status {
    TC_RELAY_OK                = 0,
    TC_RELAY_ERR_INVALID       = -1,
    TC_RELAY_ERR_STATE         = -2,
    TC_RELAY_ERR_BUSY          = -3,
    TC_RELAY_ERR_CLOSED        = -4,
    TC_RELAY_ERR_SEQ_EXHAUSTED = -5
} tc_relay_stream_status;

/*
 * Callbacks (caller must serialize all access to a tc_relay_stream instance;
 * this primitive is not internally thread-safe. Callbacks must not retain
 * packet/data pointers past return. Caller should call sodium_init() at startup.)
 *
 * emit:     send one DERP wire packet (56..1080 bytes), best effort.
 * deliver:  accept one inbound DATA payload (1..1024 bytes); returning false
 *           signals backpressure/busy and suppresses ACK so peer retries.
 * on_close: optional notification invoked at most once upon entering CLOSED.
 */
typedef void (*tc_relay_stream_emit_fn)(void *ctx, const uint8_t *packet, size_t packet_len);
typedef bool (*tc_relay_stream_deliver_fn)(void *ctx, const uint8_t *data, size_t len);
typedef void (*tc_relay_stream_close_fn)(void *ctx, tc_relay_stream_close_reason reason);

typedef struct tc_relay_stream_config {
    tc_relay_stream_role role;
    uint64_t conn_id; /* Nonzero random ID for INITIATOR; must be 0 for HOST. */
    uint8_t local_pubkey[TC_RELAY_STREAM_PUBKEY_LEN];
    uint8_t peer_pubkey[TC_RELAY_STREAM_PUBKEY_LEN];
    const uint8_t *auth_key;
    size_t auth_key_len;
    tc_relay_stream_emit_fn emit;
    tc_relay_stream_deliver_fn deliver;
    tc_relay_stream_close_fn on_close;
    void *cb_ctx;
} tc_relay_stream_config;

/* Caller-owned storage; no dynamic allocations are performed. */
typedef struct tc_relay_stream {
    tc_relay_stream_role role;
    tc_relay_stream_state state;
    uint64_t conn_id;
    uint8_t local_pubkey[TC_RELAY_STREAM_PUBKEY_LEN];
    uint8_t peer_pubkey[TC_RELAY_STREAM_PUBKEY_LEN];
    crypto_auth_hmacsha256_state mac_base;
    tc_relay_stream_emit_fn emit;
    tc_relay_stream_deliver_fn deliver;
    tc_relay_stream_close_fn on_close;
    void *cb_ctx;
    uint64_t next_send_seq; /* 1..UINT32_MAX; >UINT32_MAX means exhausted. */
    uint64_t next_recv_seq; /* 1..UINT32_MAX+1. */
    uint64_t budget_start_ms;
    uint64_t last_tx_ms;
    uint32_t rto_ms;
    uint32_t keep_id;
    uint64_t keep_next_ms, keep_start_ms;
    bool keep_pending;
    bool inflight;
    uint32_t inflight_seq;
    uint16_t inflight_len;
    uint8_t inflight_payload[TC_RELAY_STREAM_MAX_PAYLOAD];
} tc_relay_stream;

tc_relay_stream_status tc_relay_stream_init(tc_relay_stream *s,
                                            const tc_relay_stream_config *cfg);
tc_relay_stream_status tc_relay_stream_start(tc_relay_stream *s, uint64_t now_ms);
tc_relay_stream_status tc_relay_stream_send(tc_relay_stream *s,
                                            const uint8_t *data,
                                            size_t len,
                                            uint64_t now_ms);
tc_relay_stream_status tc_relay_stream_receive(tc_relay_stream *s,
                                               const uint8_t peer_pubkey[TC_RELAY_STREAM_PUBKEY_LEN],
                                               const uint8_t *packet,
                                               size_t packet_len);
void tc_relay_stream_tick(tc_relay_stream *s, uint64_t now_ms);
void tc_relay_stream_close(tc_relay_stream *s);

bool tc_relay_stream_next_deadline_ms(const tc_relay_stream *s, uint64_t *out_ms);
bool tc_relay_stream_can_send(const tc_relay_stream *s);
tc_relay_stream_state tc_relay_stream_get_state(const tc_relay_stream *s);

#ifdef __cplusplus
}
#endif

#endif /* TC_RELAY_STREAM_H */
