#ifndef TC_E2EE_H
#define TC_E2EE_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#define TC_PEER_ID_LEN       8u
#define TC_CHAN_ID_LEN       16u
#define TC_ED25519_PUB_LEN   32u
#define TC_ED25519_SIG_LEN   64u
#define TC_X25519_PUB_LEN    32u
#define TC_MLKEM_EK_LEN      1184u
#define TC_MLKEM_CT_LEN      1088u
#define TC_PAIR_NONCE_LEN    32u
#define TC_PREKEY_BUNDLE_LEN (TC_ED25519_PUB_LEN + TC_X25519_PUB_LEN + TC_MLKEM_EK_LEN + TC_ED25519_SIG_LEN) /* 1312 */
#define TC_PAIR_INIT_LEN       (TC_X25519_PUB_LEN + TC_MLKEM_CT_LEN + TC_PAIR_NONCE_LEN + TC_ED25519_SIG_LEN) /* 1216 */
#define TC_PAIR_ACK_LEN        (TC_PAIR_NONCE_LEN + TC_ED25519_SIG_LEN) /* 96 */
#define TC_PAIR_ACK_RK_LEN     (TC_PAIR_ACK_LEN + 32u) /* 128 */
#define TC_PAIR_CONFIRM_LEN    TC_PAIR_NONCE_LEN /* 32 */
#define TC_PAIR_CONFIRM_RK_LEN (TC_PAIR_CONFIRM_LEN + 32u) /* 64 */
#define TC_GCM_TAG_LEN         16u
#define TC_MAX_BUCKET          1536u
#define TC_MAX_RATCHET_SKIP    64u
#define TC_MAX_SEEN_TH         1024u

enum {
    TC_PAIR_SUB_INIT       = 0x01,
    TC_PAIR_SUB_ACK        = 0x02,
    TC_PAIR_SUB_CONFIRM    = 0x03,
    TC_PAIR_SUB_INIT_RK    = 0x11,
    TC_PAIR_SUB_ACK_RK     = 0x12,
    TC_PAIR_SUB_CONFIRM_RK = 0x13
};

enum {
    TC_INNER_HELLO      = 0x01,
    TC_INNER_SYNC_REQ   = 0x02,
    TC_INNER_SENDER_KEY = 0x03,
    TC_INNER_DM_OFFER   = 0x04,
    TC_INNER_DM_ACCEPT  = 0x05,
    TC_INNER_DM_DECLINE = 0x06,
    TC_INNER_DM_TEXT    = 0x07,
    TC_INNER_DM_CLOSE   = 0x08
};

enum {
    TC_PAIR_ST_NONE         = 0,
    TC_PAIR_ST_WAIT_ACK     = 1,
    TC_PAIR_ST_WAIT_CONFIRM = 2,
    TC_PAIR_ST_READY        = 3
};

typedef struct {
    uint8_t id_pub[TC_ED25519_PUB_LEN];
    uint8_t id_sk[64];
    EVP_PKEY *x25519_kp;
    EVP_PKEY *mlkem_kp;
    uint8_t x25519_pub[TC_X25519_PUB_LEN];
    uint8_t mlkem_ek[TC_MLKEM_EK_LEN];
    uint8_t prekey_sig[TC_ED25519_SIG_LEN];
    uint8_t seen_th[TC_MAX_SEEN_TH][32];
    size_t seen_th_count;
    size_t seen_th_next;
} tc_local_identity;

typedef struct {
    uint8_t id_pub[TC_ED25519_PUB_LEN];
    uint8_t x25519_pub[TC_X25519_PUB_LEN];
    uint8_t mlkem_ek[TC_MLKEM_EK_LEN];
    uint8_t prekey_sig[TC_ED25519_SIG_LEN];
} tc_peer_bundle;

typedef struct {
    int state;
    int is_initiator;
    int use_room_key;
    int room_verified; /* Unlocks channel Sender Keys & nick exchange (room-key HMAC proofs verified) */
    int id_verified;   /* Unlocks /dm (out-of-band /verify SAS or --trusted-peers) */

    uint8_t local_peer_id[TC_PEER_ID_LEN];
    uint8_t peer_id[TC_PEER_ID_LEN];
    tc_peer_bundle peer_bundle;

    uint8_t pending_th1[32];
    uint8_t pending_th2[32];
    uint8_t pending_init_nonce[TC_PAIR_NONCE_LEN];
    uint8_t pending_ss_x[32];
    uint8_t pending_ss_m[32];
    uint8_t pending_prk[32];
    uint8_t pending_commit[32];
    uint8_t pending_resp_nonce[TC_PAIR_NONCE_LEN];
    uint8_t pending_tx[32];
    uint8_t pending_rx[32];

    uint8_t tx_chain[32];
    uint8_t rx_chain[32];
    uint64_t tx_seq;
    uint64_t rx_seq;
    uint8_t sas[8];
} tc_pair_session;

typedef struct {
    int active;
    uint32_t key_id;
    uint64_t seq;
    uint8_t chain[32];
} tc_sender_chain;

void tc_compute_channel_id(const char *name, uint8_t out[TC_CHAN_ID_LEN]);
void tc_compute_channel_id_keyed(const char *name, const uint8_t *room_key, uint8_t out[TC_CHAN_ID_LEN]);
/* Maps a channel password to its own channel ID and a key mixed into every message key.
 * The host relays opaque IDs and cannot check passwords, so knowing the ID (or receiving
 * Sender Keys) must not be enough to read or post. Slow KDF limits offline guessing. */
int tc_derive_channel_password(const char *name, const uint8_t *pw, size_t pw_len, const uint8_t *room_key,
                               uint8_t cid_out[TC_CHAN_ID_LEN], uint8_t pw_key_out[32]);
void tc_format_sas(const uint8_t sas[8], char out[20]);
int tc_verify_sas_input(const uint8_t expected[8], const char *user_input);

/* If seed32 is NULL, generates a fresh ephemeral Ed25519 identity keypair in memory. */
int tc_local_identity_init(tc_local_identity *li, const uint8_t *seed32);
void tc_local_identity_clear(tc_local_identity *li);
void tc_local_identity_encode_bundle(const tc_local_identity *li, uint8_t out[TC_PREKEY_BUNDLE_LEN]);

int tc_parse_verify_prekey_bundle(const uint8_t *raw, size_t len, tc_peer_bundle *out);

int tc_pair_can_channel(const tc_pair_session *p);
int tc_pair_can_dm(const tc_pair_session *p);
void tc_pair_session_clear(tc_pair_session *p);
int tc_pair_initiate(tc_pair_session *p,
                     const tc_local_identity *local,
                     const uint8_t local_peer_id[TC_PEER_ID_LEN],
                     const uint8_t peer_id[TC_PEER_ID_LEN],
                     const tc_peer_bundle *bundle,
                     const uint8_t *room_key,
                     uint8_t out_init[TC_PAIR_INIT_LEN]);
int tc_pair_respond(tc_pair_session *p,
                    tc_local_identity *local,
                    const uint8_t local_peer_id[TC_PEER_ID_LEN],
                    const uint8_t peer_id[TC_PEER_ID_LEN],
                    const tc_peer_bundle *bundle,
                    const uint8_t *init_body, size_t init_len,
                    const uint8_t *room_key,
                    uint8_t *out_ack, size_t out_ack_cap, size_t *out_ack_len);
int tc_pair_finish_ack(tc_pair_session *p,
                       const uint8_t *ack_body, size_t ack_len,
                       const uint8_t *room_key,
                       uint8_t *out_confirm, size_t out_confirm_cap, size_t *out_confirm_len);
int tc_pair_finish_confirm(tc_pair_session *p,
                           const uint8_t *confirm_body, size_t confirm_len,
                           const uint8_t *room_key);

int tc_pair_encrypt(tc_pair_session *p,
                    const uint8_t *inner, size_t inner_len,
                    uint64_t *seq_out,
                    uint8_t *ct_out, size_t ct_cap, size_t *ct_len_out);
int tc_pair_decrypt(tc_pair_session *p,
                    uint64_t seq,
                    const uint8_t *ct, size_t ct_len,
                    uint8_t *inner_out, size_t inner_cap, size_t *inner_len_out);

/* pw_key is the channel-password key, or NULL for an open channel. */
void tc_sender_chain_clear(tc_sender_chain *sc);
int tc_sender_chain_rotate(tc_sender_chain *sc);
int tc_sender_chain_encrypt(tc_sender_chain *sc,
                            const uint8_t chan_id[TC_CHAN_ID_LEN],
                            const uint8_t src_id[TC_PEER_ID_LEN],
                            const char *nick, size_t nick_len,
                            const char *text, size_t text_len,
                            uint32_t *key_id_out, uint64_t *seq_out,
                            uint8_t *ct_out, size_t ct_cap, size_t *ct_len_out,
                            const uint8_t *pw_key);
int tc_sender_chain_decrypt(tc_sender_chain *sc,
                            const uint8_t chan_id[TC_CHAN_ID_LEN],
                            const uint8_t src_id[TC_PEER_ID_LEN],
                            uint32_t key_id, uint64_t seq,
                            const uint8_t *ct, size_t ct_len,
                            char *nick_out, size_t *nick_len_out,
                            char *text_out, size_t text_cap, size_t *text_len_out,
                            const uint8_t *pw_key);

#endif /* TC_E2EE_H */
