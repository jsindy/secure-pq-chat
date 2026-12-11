#include "dm_crypto.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>

static void put_be64(uint8_t p[8], uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xffu);
        v >>= 8;
    }
}

static uint64_t get_be64(const uint8_t p[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void lower_ascii(const char *src, uint8_t *dst, size_t *out_len, size_t cap) {
    size_t n = strlen(src);
    if (n > cap) n = cap;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)src[i];
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c - 'A' + 'a');
        dst[i] = c;
    }
    *out_len = n;
}

static int hmac_sha256_once(const uint8_t key[32], const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    unsigned int olen = 0;
    return (HMAC(EVP_sha256(), key, 32, msg, msg_len, out, &olen) != NULL && olen == 32u) ? 0 : -1;
}

static int derive_dm_keys(tc_dm_session *s, const char *init_nick, const char *resp_nick,
                          const uint8_t resp_x25519_pub[TC_DM_X25519_PUB_LEN],
                          const uint8_t mlkem_ct[TC_DM_MLKEM_CT_LEN],
                          const uint8_t ss_x25519[32], const uint8_t ss_mlkem[32]) {
    uint8_t in_low[32], re_low[32];
    size_t in_len = 0, re_len = 0;
    lower_ascii(init_nick, in_low, &in_len, sizeof(in_low));
    lower_ascii(resp_nick, re_low, &re_len, sizeof(re_low));
    uint8_t ilen_b = (uint8_t)in_len, rlen_b = (uint8_t)re_len;

    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) return -1;
    uint8_t th[32];
    unsigned int th_len = 0;
    int ok = EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(md, "tailcat-dm-v1", 13) == 1 &&
             EVP_DigestUpdate(md, s->sid, TC_DM_SID_LEN) == 1 &&
             EVP_DigestUpdate(md, &ilen_b, 1) == 1 &&
             EVP_DigestUpdate(md, in_low, in_len) == 1 &&
             EVP_DigestUpdate(md, &rlen_b, 1) == 1 &&
             EVP_DigestUpdate(md, re_low, re_len) == 1 &&
             EVP_DigestUpdate(md, s->init_x25519_pub, TC_DM_X25519_PUB_LEN) == 1 &&
             EVP_DigestUpdate(md, s->init_mlkem_ek, TC_DM_MLKEM_EK_LEN) == 1 &&
             EVP_DigestUpdate(md, resp_x25519_pub, TC_DM_X25519_PUB_LEN) == 1 &&
             EVP_DigestUpdate(md, mlkem_ct, TC_DM_MLKEM_CT_LEN) == 1 &&
             EVP_DigestFinal_ex(md, th, &th_len) == 1 && th_len == 32u;
    EVP_MD_CTX_free(md);
    if (!ok) return -1;

    uint8_t ikm[64], prk[32], k_i2r[32], k_r2i[32], sas_raw[32];
    memcpy(ikm, ss_x25519, 32);
    memcpy(ikm + 32, ss_mlkem, 32);

    int rc = -1;
    if (hmac_sha256_once(th, ikm, sizeof(ikm), prk) == 0 &&
        hmac_sha256_once(prk, (const uint8_t *)"init->resp\x01", 11, k_i2r) == 0 &&
        hmac_sha256_once(prk, (const uint8_t *)"resp->init\x01", 11, k_r2i) == 0 &&
        hmac_sha256_once(prk, (const uint8_t *)"sas-code\x01", 9, sas_raw) == 0) {
        if (s->is_initiator) {
            memcpy(s->tx_key, k_i2r, 32);
            memcpy(s->rx_key, k_r2i, 32);
        } else {
            memcpy(s->tx_key, k_r2i, 32);
            memcpy(s->rx_key, k_i2r, 32);
        }
        (void)snprintf(s->sas, sizeof(s->sas), "%02X%02X-%02X%02X",
                       (unsigned)sas_raw[0], (unsigned)sas_raw[1],
                       (unsigned)sas_raw[2], (unsigned)sas_raw[3]);
        s->send_seq = 1u;
        s->recv_seq = 0u;
        s->state = TC_DM_ST_ACTIVE;
        rc = 0;
    }

    OPENSSL_cleanse(ikm, sizeof(ikm));
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(k_i2r, sizeof(k_i2r));
    OPENSSL_cleanse(k_r2i, sizeof(k_r2i));
    OPENSSL_cleanse(sas_raw, sizeof(sas_raw));
    OPENSSL_cleanse(th, sizeof(th));
    return rc;
}

static void drop_ephemeral_keys(tc_dm_session *s) {
    if (s->x25519_kp) { EVP_PKEY_free(s->x25519_kp); s->x25519_kp = NULL; }
    if (s->mlkem_kp)  { EVP_PKEY_free(s->mlkem_kp);  s->mlkem_kp = NULL; }
}

void tc_dm_session_clear(tc_dm_session *s) {
    if (!s) return;
    drop_ephemeral_keys(s);
    OPENSSL_cleanse(s, sizeof(*s));
}

int tc_dm_create_offer(tc_dm_session *s, uint8_t out[TC_DM_OFFER_LEN]) {
    tc_dm_session_clear(s);
    s->x25519_kp = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    s->mlkem_kp  = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    if (!s->x25519_kp || !s->mlkem_kp) { tc_dm_session_clear(s); return -1; }

    size_t xlen = sizeof(s->init_x25519_pub);
    size_t mlen = sizeof(s->init_mlkem_ek);
    if (EVP_PKEY_get_raw_public_key(s->x25519_kp, s->init_x25519_pub, &xlen) != 1 ||
        xlen != TC_DM_X25519_PUB_LEN ||
        EVP_PKEY_get_octet_string_param(s->mlkem_kp, OSSL_PKEY_PARAM_PUB_KEY,
                                        s->init_mlkem_ek, sizeof(s->init_mlkem_ek), &mlen) != 1 ||
        mlen != TC_DM_MLKEM_EK_LEN) {
        tc_dm_session_clear(s);
        return -1;
    }

    randombytes_buf(s->sid, TC_DM_SID_LEN);
    s->is_initiator = 1;
    s->state = TC_DM_ST_OUTGOING;

    out[0] = TC_DM_SUB_OFFER;
    memcpy(out + 1u, s->sid, TC_DM_SID_LEN);
    memcpy(out + 1u + TC_DM_SID_LEN, s->init_x25519_pub, TC_DM_X25519_PUB_LEN);
    memcpy(out + 1u + TC_DM_SID_LEN + TC_DM_X25519_PUB_LEN, s->init_mlkem_ek, TC_DM_MLKEM_EK_LEN);
    return 0;
}

int tc_dm_store_offer(tc_dm_session *s, const uint8_t *body, size_t body_len) {
    if (!s || !body || body_len != TC_DM_OFFER_LEN || body[0] != TC_DM_SUB_OFFER) return -1;
    tc_dm_session_clear(s);
    memcpy(s->sid, body + 1u, TC_DM_SID_LEN);
    memcpy(s->init_x25519_pub, body + 1u + TC_DM_SID_LEN, TC_DM_X25519_PUB_LEN);
    memcpy(s->init_mlkem_ek, body + 1u + TC_DM_SID_LEN + TC_DM_X25519_PUB_LEN, TC_DM_MLKEM_EK_LEN);
    s->is_initiator = 0;
    s->state = TC_DM_ST_INCOMING;
    return 0;
}

int tc_dm_accept_offer(tc_dm_session *s, const char *init_nick, const char *resp_nick,
                       uint8_t out[TC_DM_ACCEPT_LEN]) {
    if (!s || s->state != TC_DM_ST_INCOMING) return -1;

    EVP_PKEY *rx_kp = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    EVP_PKEY *ix_pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                   s->init_x25519_pub, TC_DM_X25519_PUB_LEN);
    EVP_PKEY *im_pub = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL,
                                                      s->init_mlkem_ek, TC_DM_MLKEM_EK_LEN);
    EVP_PKEY_CTX *dctx = (rx_kp && ix_pub) ? EVP_PKEY_CTX_new(rx_kp, NULL) : NULL;
    EVP_PKEY_CTX *ectx = im_pub ? EVP_PKEY_CTX_new_from_pkey(NULL, im_pub, NULL) : NULL;

    uint8_t resp_xpub[TC_DM_X25519_PUB_LEN], mlkem_ct[TC_DM_MLKEM_CT_LEN];
    uint8_t ss_x[32], ss_m[32];
    size_t rx_len = sizeof(resp_xpub), ss_x_len = sizeof(ss_x);
    size_t ct_len = sizeof(mlkem_ct), ss_m_len = sizeof(ss_m);
    int rc = -1;

    if (rx_kp && ix_pub && im_pub && dctx && ectx &&
        EVP_PKEY_get_raw_public_key(rx_kp, resp_xpub, &rx_len) == 1 && rx_len == TC_DM_X25519_PUB_LEN &&
        EVP_PKEY_derive_init(dctx) == 1 &&
        EVP_PKEY_derive_set_peer(dctx, ix_pub) == 1 &&
        EVP_PKEY_derive(dctx, ss_x, &ss_x_len) == 1 && ss_x_len == 32u &&
        !sodium_is_zero(ss_x, 32u) &&
        EVP_PKEY_encapsulate_init(ectx, NULL) == 1 &&
        EVP_PKEY_encapsulate(ectx, mlkem_ct, &ct_len, ss_m, &ss_m_len) == 1 &&
        ct_len == TC_DM_MLKEM_CT_LEN && ss_m_len == 32u &&
        derive_dm_keys(s, init_nick, resp_nick, resp_xpub, mlkem_ct, ss_x, ss_m) == 0) {
        out[0] = TC_DM_SUB_ACCEPT;
        memcpy(out + 1u, s->sid, TC_DM_SID_LEN);
        memcpy(out + 1u + TC_DM_SID_LEN, resp_xpub, TC_DM_X25519_PUB_LEN);
        memcpy(out + 1u + TC_DM_SID_LEN + TC_DM_X25519_PUB_LEN, mlkem_ct, TC_DM_MLKEM_CT_LEN);
        rc = 0;
    }

    OPENSSL_cleanse(ss_x, sizeof(ss_x));
    OPENSSL_cleanse(ss_m, sizeof(ss_m));
    if (dctx) EVP_PKEY_CTX_free(dctx);
    if (ectx) EVP_PKEY_CTX_free(ectx);
    if (rx_kp) EVP_PKEY_free(rx_kp);
    if (ix_pub) EVP_PKEY_free(ix_pub);
    if (im_pub) EVP_PKEY_free(im_pub);
    return rc;
}

int tc_dm_finish_accept(tc_dm_session *s, const char *init_nick, const char *resp_nick,
                        const uint8_t *body, size_t body_len) {
    if (!s || s->state != TC_DM_ST_OUTGOING || !s->x25519_kp || !s->mlkem_kp) return -1;
    if (!body || body_len != TC_DM_ACCEPT_LEN || body[0] != TC_DM_SUB_ACCEPT) return -1;
    if (sodium_memcmp(body + 1u, s->sid, TC_DM_SID_LEN) != 0) return -1;

    const uint8_t *resp_xpub = body + 1u + TC_DM_SID_LEN;
    const uint8_t *mlkem_ct  = resp_xpub + TC_DM_X25519_PUB_LEN;

    EVP_PKEY *rx_pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                   resp_xpub, TC_DM_X25519_PUB_LEN);
    EVP_PKEY_CTX *dctx = rx_pub ? EVP_PKEY_CTX_new(s->x25519_kp, NULL) : NULL;
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_pkey(NULL, s->mlkem_kp, NULL);

    uint8_t ss_x[32], ss_m[32];
    size_t ss_x_len = sizeof(ss_x), ss_m_len = sizeof(ss_m);
    int rc = -1;

    if (rx_pub && dctx && kctx &&
        EVP_PKEY_derive_init(dctx) == 1 &&
        EVP_PKEY_derive_set_peer(dctx, rx_pub) == 1 &&
        EVP_PKEY_derive(dctx, ss_x, &ss_x_len) == 1 && ss_x_len == 32u &&
        !sodium_is_zero(ss_x, 32u) &&
        EVP_PKEY_decapsulate_init(kctx, NULL) == 1 &&
        EVP_PKEY_decapsulate(kctx, ss_m, &ss_m_len, mlkem_ct, TC_DM_MLKEM_CT_LEN) == 1 &&
        ss_m_len == 32u &&
        derive_dm_keys(s, init_nick, resp_nick, resp_xpub, mlkem_ct, ss_x, ss_m) == 0) {
        rc = 0;
    }

    drop_ephemeral_keys(s);
    OPENSSL_cleanse(ss_x, sizeof(ss_x));
    OPENSSL_cleanse(ss_m, sizeof(ss_m));
    if (dctx) EVP_PKEY_CTX_free(dctx);
    if (kctx) EVP_PKEY_CTX_free(kctx);
    if (rx_pub) EVP_PKEY_free(rx_pub);
    return rc;
}

int tc_dm_encrypt(tc_dm_session *s, const uint8_t *pt, size_t pt_len,
                  uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!s || s->state != TC_DM_ST_ACTIVE || !pt || pt_len == 0 || pt_len > 1024u) return -1;
    if (s->send_seq == 0 || s->send_seq == UINT64_MAX) return -1;
    size_t need = TC_DM_MSG_OVERHEAD + pt_len;
    if (out_cap < need) return -1;

    uint64_t seq = s->send_seq;
    out[0] = TC_DM_SUB_MSG;
    memcpy(out + 1u, s->sid, TC_DM_SID_LEN);
    put_be64(out + 9u, seq);

    uint8_t nonce[12];
    memset(nonce, 0, 4);
    put_be64(nonce + 4, seq);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len1 = 0, len2 = 0;
    int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, s->tx_key, nonce) == 1 &&
             EVP_EncryptUpdate(ctx, NULL, &len1, out, 17) == 1 &&
             EVP_EncryptUpdate(ctx, out + 17u, &len1, pt, (int)pt_len) == 1 &&
             EVP_EncryptFinal_ex(ctx, out + 17u + len1, &len2) == 1 &&
             (size_t)(len1 + len2) == pt_len &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TC_DM_GCM_TAG_LEN, out + 17u + pt_len) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return -1;

    s->send_seq++;
    *out_len = need;
    return 0;
}

int tc_dm_decrypt(tc_dm_session *s, const uint8_t *body, size_t body_len,
                  uint8_t *pt_out, size_t pt_cap, size_t *pt_len) {
    if (!s || s->state != TC_DM_ST_ACTIVE || !body || body_len <= TC_DM_MSG_OVERHEAD) return -1;
    if (body[0] != TC_DM_SUB_MSG || sodium_memcmp(body + 1u, s->sid, TC_DM_SID_LEN) != 0) return -1;
    uint64_t seq = get_be64(body + 9u);
    if (seq == 0 || seq <= s->recv_seq) return -1;

    size_t ct_len = body_len - TC_DM_MSG_OVERHEAD;
    if (ct_len == 0 || ct_len > 1024u || ct_len > pt_cap) return -1;

    uint8_t nonce[12];
    memset(nonce, 0, 4);
    put_be64(nonce + 4, seq);

    uint8_t tag[TC_DM_GCM_TAG_LEN];
    memcpy(tag, body + 17u + ct_len, TC_DM_GCM_TAG_LEN);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len1 = 0, len2 = 0;
    int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, s->rx_key, nonce) == 1 &&
             EVP_DecryptUpdate(ctx, NULL, &len1, body, 17) == 1 &&
             EVP_DecryptUpdate(ctx, pt_out, &len1, body + 17u, (int)ct_len) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TC_DM_GCM_TAG_LEN, tag) == 1 &&
             EVP_DecryptFinal_ex(ctx, pt_out + len1, &len2) == 1 &&
             (size_t)(len1 + len2) == ct_len;
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(tag, sizeof(tag));
    if (!ok) {
        OPENSSL_cleanse(pt_out, pt_cap);
        return -1;
    }

    s->recv_seq = seq;
    *pt_len = ct_len;
    return 0;
}
