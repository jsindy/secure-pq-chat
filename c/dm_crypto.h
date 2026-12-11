#ifndef TC_DM_CRYPTO_H
#define TC_DM_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TC_DM_X25519_PUB_LEN 32u
#define TC_DM_MLKEM_EK_LEN   1184u
#define TC_DM_MLKEM_CT_LEN   1088u
#define TC_DM_SID_LEN        8u
#define TC_DM_GCM_TAG_LEN    16u
#define TC_DM_SAS_CHARS      10u /* "XXXX-XXXX\0" */

#define TC_DM_OFFER_LEN      (1u + TC_DM_SID_LEN + TC_DM_X25519_PUB_LEN + TC_DM_MLKEM_EK_LEN) /* 1225 */
#define TC_DM_ACCEPT_LEN     (1u + TC_DM_SID_LEN + TC_DM_X25519_PUB_LEN + TC_DM_MLKEM_CT_LEN) /* 1129 */
#define TC_DM_CTRL_LEN       (1u + TC_DM_SID_LEN)                                             /* 9 */
#define TC_DM_MSG_OVERHEAD   (1u + TC_DM_SID_LEN + 8u + TC_DM_GCM_TAG_LEN)                    /* 33 */

enum {
    TC_DM_SUB_OFFER   = 0x01,
    TC_DM_SUB_ACCEPT  = 0x02,
    TC_DM_SUB_DECLINE = 0x03,
    TC_DM_SUB_MSG     = 0x04,
    TC_DM_SUB_CLOSE   = 0x05,
    TC_DM_SUB_OFFLINE = 0x06
};

enum {
    TC_DM_ST_NONE     = 0,
    TC_DM_ST_OUTGOING = 1,
    TC_DM_ST_INCOMING = 2,
    TC_DM_ST_ACTIVE   = 3
};

typedef struct {
    int state;
    int is_initiator;
    uint8_t sid[TC_DM_SID_LEN];
    /* Pending outgoing ephemeral keys (initiator). */
    EVP_PKEY *x25519_kp;
    EVP_PKEY *mlkem_kp;
    uint8_t init_x25519_pub[TC_DM_X25519_PUB_LEN];
    uint8_t init_mlkem_ek[TC_DM_MLKEM_EK_LEN];
    /* Active AES-256-GCM directional session keys & monotonic counters. */
    uint8_t tx_key[32];
    uint8_t rx_key[32];
    uint64_t send_seq;
    uint64_t recv_seq;
    char sas[TC_DM_SAS_CHARS];
} tc_dm_session;

void tc_dm_session_clear(tc_dm_session *s);

/* Initiator: generate ephemeral X25519 + ML-KEM-768 keys and build DM_OFFER body (1225B). */
int tc_dm_create_offer(tc_dm_session *s, uint8_t out[TC_DM_OFFER_LEN]);

/* Responder: store incoming DM_OFFER body until user runs /accept or /decline. */
int tc_dm_store_offer(tc_dm_session *s, const uint8_t *body, size_t body_len);

/* Responder: accept stored offer, encapsulate ML-KEM-768 + X25519, derive keys + SAS, build DM_ACCEPT (1129B). */
int tc_dm_accept_offer(tc_dm_session *s, const char *init_nick, const char *resp_nick,
                       uint8_t out[TC_DM_ACCEPT_LEN]);

/* Initiator: finish handshake from DM_ACCEPT body, derive keys + SAS. */
int tc_dm_finish_accept(tc_dm_session *s, const char *init_nick, const char *resp_nick,
                        const uint8_t *body, size_t body_len);

/* Active session: encrypt plaintext into DM_MSG body (33 + pt_len bytes). */
int tc_dm_encrypt(tc_dm_session *s, const uint8_t *pt, size_t pt_len,
                  uint8_t *out, size_t out_cap, size_t *out_len);

/* Active session: decrypt DM_MSG body into plaintext buffer. */
int tc_dm_decrypt(tc_dm_session *s, const uint8_t *body, size_t body_len,
                  uint8_t *pt_out, size_t pt_cap, size_t *pt_len);

#ifdef __cplusplus
}
#endif

#endif /* TC_DM_CRYPTO_H */
