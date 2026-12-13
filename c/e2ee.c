#include "e2ee.h"
#include "secret.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>

static const size_t BUCKETS[5] = { 128u, 256u, 512u, 1024u, 1536u };

static const uint8_t DOM_PREKEY[14]           = "tc4-prekey-v1";
static const uint8_t DOM_SAS_COMMIT[15]       = "tc4-sas-commit";
static const uint8_t DOM_PAIR_TH[12]          = "tc4-pair-v1";
static const uint8_t DOM_PAIR_ACK_TH[16]      = "tc4-pair-ack-v1";
static const uint8_t DOM_PAIR_RK_TH[15]       = "tc4-pair-rk-v1";
static const uint8_t DOM_PAIR_RK_ACK_TH[19]   = "tc4-pair-rk-ack-v1";
static const uint8_t DOM_ROOM_CTX[13]         = { 't','c','4','-','r','o','o','m','-','c','t','x',0x01 };
static const uint8_t DOM_RK_ACK_PROOF[11]     = { 't','c','4','-','r','k','-','a','c','k',0x01 };
static const uint8_t DOM_RK_CONFIRM_PROOF[15] = { 't','c','4','-','r','k','-','c','o','n','f','i','r','m',0x01 };
static const uint8_t DOM_PAIR_INIT_SIG[17]    = "tc4-pair-init-v1";
static const uint8_t DOM_PAIR_RESP_SIG[17]    = "tc4-pair-resp-v1";
static const uint8_t DOM_PAIR_I2R[8]          = { 't','c','4','-','i','2','r',0x01 };
static const uint8_t DOM_PAIR_R2I[8]          = { 't','c','4','-','r','2','i',0x01 };
static const uint8_t DOM_PAIR_SAS[8]          = { 't','c','4','-','s','a','s',0x01 };
static const uint8_t DOM_RATCHET_MSG[8]       = { 't','c','4','-','m','s','g',0x01 };
static const uint8_t DOM_RATCHET_CHAIN[10]    = { 't','c','4','-','c','h','a','i','n',0x01 };
static const uint8_t DOM_PAIR_MSG_AAD[13]     = "tc4-pair-msg";
static const uint8_t DOM_CHAN_MSG_AAD[13]     = "tc4-chan-msg";
static const uint8_t DOM_CHAN_ID[9]           = "tc4-chan";
static const uint8_t DOM_CHAN_KEY[13]         = { 't','c','4','-','c','h','a','n','-','k','e','y',0x01 };

static const uint8_t DOM_CHAN_PW_ID[15]       = { 't','c','4','-','c','h','a','n','-','p','w','-','i','d',0x01 };
static const uint8_t DOM_CHAN_PW_MSG[16]      = { 't','c','4','-','c','h','a','n','-','p','w','-','m','s','g',0x01 };

static void put_be16(uint8_t p[2], uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static uint16_t get_be16(const uint8_t p[2]) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xffu);
}

static void put_be64(uint8_t p[8], uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xffu);
        v >>= 8;
    }
}

static int valid_nick_bytes(const uint8_t *b, size_t n) {
    if (n == 0 || n > TC_NICK_MAX) return 0;
    if (b[0] == '#' || b[0] == '@' || b[0] == '*') return 0;
    for (size_t i = 0; i < n; i++) {
        if (b[i] < 0x21u || b[i] > 0x7eu) return 0;
    }
    return 1;
}

static int hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    unsigned int olen = 0;
    return (HMAC(EVP_sha256(), key, 32, msg, msg_len, out, &olen) != NULL && olen == 32u) ? 0 : -1;
}

static int ratchet_step(const uint8_t chain[32], uint8_t msg_key[32], uint8_t next_chain[32]) {
    if (hmac_sha256(chain, DOM_RATCHET_MSG, sizeof(DOM_RATCHET_MSG), msg_key) != 0) return -1;
    if (hmac_sha256(chain, DOM_RATCHET_CHAIN, sizeof(DOM_RATCHET_CHAIN), next_chain) != 0) {
        OPENSSL_cleanse(msg_key, 32);
        return -1;
    }
    return 0;
}

void tc_compute_channel_id_keyed(const char *name, const uint8_t *room_key, uint8_t out[TC_CHAN_ID_LEN]) {
    uint8_t low[TC_CHAN_NAME_MAX];
    size_t n = strlen(name);
    if (n > TC_CHAN_NAME_MAX) n = TC_CHAN_NAME_MAX;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)name[i];
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c - 'A' + 'a');
        low[i] = c;
    }
    uint8_t sum[32];
    memset(sum, 0, sizeof(sum));
    if (room_key) {
        uint8_t chan_key[32];
        uint8_t msg[sizeof(DOM_CHAN_ID) + TC_CHAN_NAME_MAX];
        memcpy(msg, DOM_CHAN_ID, sizeof(DOM_CHAN_ID));
        memcpy(msg + sizeof(DOM_CHAN_ID), low, n);
        if (hmac_sha256(room_key, DOM_CHAN_KEY, sizeof(DOM_CHAN_KEY), chan_key) == 0) {
            (void)hmac_sha256(chan_key, msg, sizeof(DOM_CHAN_ID) + n, sum);
        }
        OPENSSL_cleanse(chan_key, sizeof(chan_key));
        OPENSSL_cleanse(msg, sizeof(msg));
    } else {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        unsigned int slen = 0;
        if (md) {
            if (EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1 &&
                EVP_DigestUpdate(md, DOM_CHAN_ID, sizeof(DOM_CHAN_ID)) == 1 &&
                EVP_DigestUpdate(md, low, n) == 1) {
                (void)EVP_DigestFinal_ex(md, sum, &slen);
            }
            EVP_MD_CTX_free(md);
        }
    }
    memcpy(out, sum, TC_CHAN_ID_LEN);
    OPENSSL_cleanse(sum, sizeof(sum));
}

void tc_compute_channel_id(const char *name, uint8_t out[TC_CHAN_ID_LEN]) {
    tc_compute_channel_id_keyed(name, NULL, out);
}

int tc_derive_channel_password(const char *name, const uint8_t *pw, size_t pw_len, const uint8_t *room_key,
                               uint8_t cid_out[TC_CHAN_ID_LEN], uint8_t pw_key_out[32]) {
    _Static_assert(TC_CHAN_ID_LEN == crypto_pwhash_SALTBYTES, "channel ID is the Argon2id salt");
    uint8_t salt[TC_CHAN_ID_LEN], root[32], sum[32], id_msg[sizeof(DOM_CHAN_PW_ID) + 32u] = {0};
    tc_compute_channel_id_keyed(name, room_key, salt);
    /* Bind the ID to the server key so the blind host cannot test guesses against it. */
    memcpy(id_msg, DOM_CHAN_PW_ID, sizeof(DOM_CHAN_PW_ID));
    if (room_key) memcpy(id_msg + sizeof(DOM_CHAN_PW_ID), room_key, 32u);
    int rc = (crypto_pwhash(root, sizeof(root), (const char *)pw, pw_len, salt, 3u, (size_t)64u * 1024u * 1024u,
                            crypto_pwhash_ALG_ARGON2ID13) == 0 &&
              hmac_sha256(root, id_msg, sizeof(id_msg), sum) == 0 &&
              hmac_sha256(root, DOM_CHAN_PW_MSG, sizeof(DOM_CHAN_PW_MSG), pw_key_out) == 0) ? 0 : -1;
    if (rc == 0) memcpy(cid_out, sum, TC_CHAN_ID_LEN);
    OPENSSL_cleanse(root, sizeof(root));
    OPENSSL_cleanse(sum, sizeof(sum));
    OPENSSL_cleanse(id_msg, sizeof(id_msg));
    return rc;
}

/* Replaces msg_key with HMAC(pw_key, msg_key) in password channels. */
static int mix_channel_password(uint8_t msg_key[32], const uint8_t *pw_key) {
    if (!pw_key) return 0;
    uint8_t mixed[32];
    int rc = hmac_sha256(pw_key, msg_key, 32u, mixed);
    if (rc == 0) memcpy(msg_key, mixed, 32u);
    OPENSSL_cleanse(mixed, sizeof(mixed));
    return rc;
}

void tc_format_sas(const uint8_t sas[8], char out[20]) {
    (void)snprintf(out, 20u, "%02X%02X-%02X%02X-%02X%02X-%02X%02X",
                   (unsigned)sas[0], (unsigned)sas[1], (unsigned)sas[2], (unsigned)sas[3],
                   (unsigned)sas[4], (unsigned)sas[5], (unsigned)sas[6], (unsigned)sas[7]);
}

int tc_verify_sas_input(const uint8_t expected[8], const char *user_input) {
    if (!expected || !user_input) return 0;
    uint8_t clean[16];
    size_t n = 0;
    for (const char *p = user_input; *p; p++) {
        uint8_t c = (uint8_t)*p;
        if (c == '-' || c == ' ' || c == '\t') continue;
        if (n >= 16u) return 0;
        if (c >= 'a' && c <= 'f') c = (uint8_t)(c - 'a' + 'A');
        clean[n++] = c;
    }
    if (n != 16u) return 0;
    char want[17];
    (void)snprintf(want, sizeof(want), "%02X%02X%02X%02X%02X%02X%02X%02X",
                   (unsigned)expected[0], (unsigned)expected[1], (unsigned)expected[2], (unsigned)expected[3],
                   (unsigned)expected[4], (unsigned)expected[5], (unsigned)expected[6], (unsigned)expected[7]);
    return sodium_memcmp(clean, want, 16u) == 0 ? 1 : 0;
}

static int e2ee_pad(const uint8_t *pt, size_t pt_len, uint8_t *out, size_t *out_len) {
    if (!pt || pt_len == 0 || pt_len + 2u > TC_MAX_BUCKET) return -1;
    size_t bucket = 0;
    for (size_t i = 0; i < 5u; i++) {
        if (pt_len + 2u <= BUCKETS[i]) { bucket = BUCKETS[i]; break; }
    }
    if (bucket == 0) return -1;
    memset(out, 0, bucket);
    put_be16(out, (uint16_t)pt_len);
    memcpy(out + 2u, pt, pt_len);
    *out_len = bucket;
    return 0;
}

static int e2ee_unpad(const uint8_t *padded, size_t padded_len,
                      uint8_t *out, size_t out_cap, size_t *out_len) {
    int valid_b = 0;
    for (size_t i = 0; i < 5u; i++) {
        if (padded_len == BUCKETS[i]) { valid_b = 1; break; }
    }
    if (!valid_b) return -1;
    size_t pt_len = (size_t)get_be16(padded);
    if (pt_len == 0 || 2u + pt_len > padded_len || pt_len > out_cap) return -1;
    uint8_t nz = 0;
    for (size_t i = 2u + pt_len; i < padded_len; i++) nz |= padded[i];
    if (nz != 0) return -1;
    memcpy(out, padded + 2u, pt_len);
    *out_len = pt_len;
    return 0;
}

static int seal_gcm(const uint8_t key[32], uint64_t seq,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t pt_len,
                    uint8_t *ct_out, size_t ct_cap, size_t *ct_len_out) {
    uint8_t padded[TC_MAX_BUCKET];
    size_t padded_len = 0;
    if (e2ee_pad(pt, pt_len, padded, &padded_len) != 0) return -1;
    if (ct_cap < padded_len + TC_GCM_TAG_LEN) {
        OPENSSL_cleanse(padded, sizeof(padded));
        return -1;
    }
    uint8_t nonce[12];
    memset(nonce, 0, 4);
    put_be64(nonce + 4, seq);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { OPENSSL_cleanse(padded, sizeof(padded)); return -1; }
    int l1 = 0, l2 = 0;
    int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
             EVP_EncryptUpdate(ctx, NULL, &l1, aad, (int)aad_len) == 1 &&
             EVP_EncryptUpdate(ctx, ct_out, &l1, padded, (int)padded_len) == 1 &&
             EVP_EncryptFinal_ex(ctx, ct_out + l1, &l2) == 1 &&
             (size_t)(l1 + l2) == padded_len &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)TC_GCM_TAG_LEN, ct_out + padded_len) == 1;
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(padded, sizeof(padded));
    if (!ok) return -1;
    *ct_len_out = padded_len + TC_GCM_TAG_LEN;
    return 0;
}

static int open_gcm(const uint8_t key[32], uint64_t seq,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct, size_t ct_len,
                    uint8_t *pt_out, size_t pt_cap, size_t *pt_len_out) {
    if (!ct || ct_len <= TC_GCM_TAG_LEN || ct_len - TC_GCM_TAG_LEN > TC_MAX_BUCKET) return -1;
    size_t body_len = ct_len - TC_GCM_TAG_LEN;
    uint8_t padded[TC_MAX_BUCKET];
    uint8_t tag[TC_GCM_TAG_LEN];
    memcpy(tag, ct + body_len, TC_GCM_TAG_LEN);

    uint8_t nonce[12];
    memset(nonce, 0, 4);
    put_be64(nonce + 4, seq);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { OPENSSL_cleanse(tag, sizeof(tag)); return -1; }
    int l1 = 0, l2 = 0;
    int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
             EVP_DecryptUpdate(ctx, NULL, &l1, aad, (int)aad_len) == 1 &&
             EVP_DecryptUpdate(ctx, padded, &l1, ct, (int)body_len) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)TC_GCM_TAG_LEN, tag) == 1 &&
             EVP_DecryptFinal_ex(ctx, padded + l1, &l2) == 1 &&
             (size_t)(l1 + l2) == body_len;
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(tag, sizeof(tag));
    if (!ok) {
        OPENSSL_cleanse(padded, sizeof(padded));
        return -1;
    }
    int rc = e2ee_unpad(padded, body_len, pt_out, pt_cap, pt_len_out);
    OPENSSL_cleanse(padded, sizeof(padded));
    return rc;
}

static void build_prekey_sig_msg(const uint8_t id_pub[32],
                                 const uint8_t x_pub[32],
                                 const uint8_t mlkem_ek[TC_MLKEM_EK_LEN],
                                 uint8_t out[14u + 32u + 32u + TC_MLKEM_EK_LEN]) {
    size_t off = 0;
    memcpy(out + off, DOM_PREKEY, sizeof(DOM_PREKEY)); off += sizeof(DOM_PREKEY);
    memcpy(out + off, id_pub, 32u); off += 32u;
    memcpy(out + off, x_pub, 32u); off += 32u;
    memcpy(out + off, mlkem_ek, TC_MLKEM_EK_LEN);
}

int tc_local_identity_init(tc_local_identity *li, const uint8_t *seed32) {
    if (!li) return -1;
    memset(li, 0, sizeof(*li));
    if (seed32) {
        if (crypto_sign_ed25519_seed_keypair(li->id_pub, li->id_sk, seed32) != 0) return -1;
    } else {
        if (crypto_sign_ed25519_keypair(li->id_pub, li->id_sk) != 0) return -1;
    }
    li->x25519_kp = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    li->mlkem_kp  = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    if (!li->x25519_kp || !li->mlkem_kp) {
        tc_local_identity_clear(li);
        return -1;
    }
    size_t xlen = sizeof(li->x25519_pub), mlen = sizeof(li->mlkem_ek);
    if (EVP_PKEY_get_raw_public_key(li->x25519_kp, li->x25519_pub, &xlen) != 1 || xlen != TC_X25519_PUB_LEN ||
        EVP_PKEY_get_octet_string_param(li->mlkem_kp, OSSL_PKEY_PARAM_PUB_KEY,
                                        li->mlkem_ek, sizeof(li->mlkem_ek), &mlen) != 1 || mlen != TC_MLKEM_EK_LEN) {
        tc_local_identity_clear(li);
        return -1;
    }
    uint8_t msg[14u + 32u + 32u + TC_MLKEM_EK_LEN];
    build_prekey_sig_msg(li->id_pub, li->x25519_pub, li->mlkem_ek, msg);
    if (crypto_sign_ed25519_detached(li->prekey_sig, NULL, msg, sizeof(msg), li->id_sk) != 0) {
        tc_local_identity_clear(li);
        return -1;
    }
    return 0;
}

void tc_local_identity_clear(tc_local_identity *li) {
    if (!li) return;
    if (li->x25519_kp) { EVP_PKEY_free(li->x25519_kp); li->x25519_kp = NULL; }
    if (li->mlkem_kp)  { EVP_PKEY_free(li->mlkem_kp);  li->mlkem_kp = NULL; }
    OPENSSL_cleanse(li, sizeof(*li));
}

void tc_local_identity_encode_bundle(const tc_local_identity *li, uint8_t out[TC_PREKEY_BUNDLE_LEN]) {
    size_t off = 0;
    memcpy(out + off, li->id_pub, 32u); off += 32u;
    memcpy(out + off, li->x25519_pub, 32u); off += 32u;
    memcpy(out + off, li->mlkem_ek, TC_MLKEM_EK_LEN); off += TC_MLKEM_EK_LEN;
    memcpy(out + off, li->prekey_sig, 64u);
}

int tc_parse_verify_prekey_bundle(const uint8_t *raw, size_t len, tc_peer_bundle *out) {
    if (!raw || !out || len != TC_PREKEY_BUNDLE_LEN) return -1;
    memset(out, 0, sizeof(*out));
    size_t off = 0;
    memcpy(out->id_pub, raw + off, 32u); off += 32u;
    memcpy(out->x25519_pub, raw + off, 32u); off += 32u;
    memcpy(out->mlkem_ek, raw + off, TC_MLKEM_EK_LEN); off += TC_MLKEM_EK_LEN;
    memcpy(out->prekey_sig, raw + off, 64u);

    if (sodium_is_zero(out->id_pub, 32u) || sodium_is_zero(out->x25519_pub, 32u)) {
        memset(out, 0, sizeof(*out));
        return -1;
    }
    EVP_PKEY *xp = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, out->x25519_pub, TC_X25519_PUB_LEN);
    EVP_PKEY *mp = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, out->mlkem_ek, TC_MLKEM_EK_LEN);
    int keys_ok = (xp != NULL && mp != NULL);
    if (xp) EVP_PKEY_free(xp);
    if (mp) EVP_PKEY_free(mp);
    if (!keys_ok) {
        memset(out, 0, sizeof(*out));
        return -1;
    }
    uint8_t msg[14u + 32u + 32u + TC_MLKEM_EK_LEN];
    build_prekey_sig_msg(out->id_pub, out->x25519_pub, out->mlkem_ek, msg);
    if (crypto_sign_ed25519_verify_detached(out->prekey_sig, msg, sizeof(msg), out->id_pub) != 0) {
        memset(out, 0, sizeof(*out));
        return -1;
    }
    return 0;
}

static int compute_sas_commit(const uint8_t nonce[TC_PAIR_NONCE_LEN], uint8_t out[32]) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) return -1;
    unsigned int olen = 0;
    int ok = EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(md, DOM_SAS_COMMIT, sizeof(DOM_SAS_COMMIT)) == 1 &&
             EVP_DigestUpdate(md, nonce, TC_PAIR_NONCE_LEN) == 1 &&
             EVP_DigestFinal_ex(md, out, &olen) == 1 && olen == 32u;
    EVP_MD_CTX_free(md);
    return ok ? 0 : -1;
}

static int compute_pair_th(const uint8_t init_peer_id[TC_PEER_ID_LEN],
                           const uint8_t resp_peer_id[TC_PEER_ID_LEN],
                           const uint8_t init_id_pub[32],
                           const uint8_t resp_id_pub[32],
                           const uint8_t init_xpub[32],
                           const uint8_t resp_xpub[32],
                           const uint8_t resp_mlkem_ek[TC_MLKEM_EK_LEN],
                           const uint8_t mlkem_ct[TC_MLKEM_CT_LEN],
                           const uint8_t commit_init[32],
                           const uint8_t *room_key,
                           uint8_t th_out[32]) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) return -1;
    unsigned int olen = 0;
    int ok = (EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1);
    if (ok && room_key) {
        uint8_t room_ctx[32];
        ok = (hmac_sha256(room_key, DOM_ROOM_CTX, sizeof(DOM_ROOM_CTX), room_ctx) == 0) &&
             (EVP_DigestUpdate(md, DOM_PAIR_RK_TH, sizeof(DOM_PAIR_RK_TH)) == 1) &&
             (EVP_DigestUpdate(md, room_ctx, sizeof(room_ctx)) == 1);
        OPENSSL_cleanse(room_ctx, sizeof(room_ctx));
    } else if (ok) {
        ok = (EVP_DigestUpdate(md, DOM_PAIR_TH, sizeof(DOM_PAIR_TH)) == 1);
    }
    ok = ok &&
         EVP_DigestUpdate(md, init_peer_id, TC_PEER_ID_LEN) == 1 &&
         EVP_DigestUpdate(md, resp_peer_id, TC_PEER_ID_LEN) == 1 &&
         EVP_DigestUpdate(md, init_id_pub, 32u) == 1 &&
         EVP_DigestUpdate(md, resp_id_pub, 32u) == 1 &&
         EVP_DigestUpdate(md, init_xpub, 32u) == 1 &&
         EVP_DigestUpdate(md, resp_xpub, 32u) == 1 &&
         EVP_DigestUpdate(md, resp_mlkem_ek, TC_MLKEM_EK_LEN) == 1 &&
         EVP_DigestUpdate(md, mlkem_ct, TC_MLKEM_CT_LEN) == 1 &&
         EVP_DigestUpdate(md, commit_init, 32u) == 1 &&
         EVP_DigestFinal_ex(md, th_out, &olen) == 1 && olen == 32u;
    EVP_MD_CTX_free(md);
    return ok ? 0 : -1;
}

static int compute_pair_ack_th(const uint8_t th1[32],
                               const uint8_t resp_nonce[TC_PAIR_NONCE_LEN],
                               int use_room_key,
                               uint8_t th2_out[32]) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) return -1;
    unsigned int olen = 0;
    const uint8_t *dom = use_room_key ? DOM_PAIR_RK_ACK_TH : DOM_PAIR_ACK_TH;
    size_t dom_len = use_room_key ? sizeof(DOM_PAIR_RK_ACK_TH) : sizeof(DOM_PAIR_ACK_TH);
    int ok = EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(md, dom, dom_len) == 1 &&
             EVP_DigestUpdate(md, th1, 32u) == 1 &&
             EVP_DigestUpdate(md, resp_nonce, TC_PAIR_NONCE_LEN) == 1 &&
             EVP_DigestFinal_ex(md, th2_out, &olen) == 1 && olen == 32u;
    EVP_MD_CTX_free(md);
    return ok ? 0 : -1;
}

static int compute_rk_ack_proof(const uint8_t prk[32],
                                const uint8_t init_peer_id[TC_PEER_ID_LEN],
                                const uint8_t resp_peer_id[TC_PEER_ID_LEN],
                                const uint8_t th2[32],
                                uint8_t out[32]) {
    uint8_t msg[sizeof(DOM_RK_ACK_PROOF) + TC_PEER_ID_LEN + TC_PEER_ID_LEN + 32u];
    size_t off = 0;
    memcpy(msg + off, DOM_RK_ACK_PROOF, sizeof(DOM_RK_ACK_PROOF)); off += sizeof(DOM_RK_ACK_PROOF);
    memcpy(msg + off, init_peer_id, TC_PEER_ID_LEN); off += TC_PEER_ID_LEN;
    memcpy(msg + off, resp_peer_id, TC_PEER_ID_LEN); off += TC_PEER_ID_LEN;
    memcpy(msg + off, th2, 32u);
    int rc = hmac_sha256(prk, msg, sizeof(msg), out);
    OPENSSL_cleanse(msg, sizeof(msg));
    return rc;
}

static int compute_rk_confirm_proof(const uint8_t prk[32],
                                    const uint8_t init_peer_id[TC_PEER_ID_LEN],
                                    const uint8_t resp_peer_id[TC_PEER_ID_LEN],
                                    const uint8_t th2[32],
                                    const uint8_t init_nonce[TC_PAIR_NONCE_LEN],
                                    uint8_t out[32]) {
    uint8_t msg[sizeof(DOM_RK_CONFIRM_PROOF) + TC_PEER_ID_LEN + TC_PEER_ID_LEN + 32u + TC_PAIR_NONCE_LEN];
    size_t off = 0;
    memcpy(msg + off, DOM_RK_CONFIRM_PROOF, sizeof(DOM_RK_CONFIRM_PROOF)); off += sizeof(DOM_RK_CONFIRM_PROOF);
    memcpy(msg + off, init_peer_id, TC_PEER_ID_LEN); off += TC_PEER_ID_LEN;
    memcpy(msg + off, resp_peer_id, TC_PEER_ID_LEN); off += TC_PEER_ID_LEN;
    memcpy(msg + off, th2, 32u); off += 32u;
    memcpy(msg + off, init_nonce, TC_PAIR_NONCE_LEN);
    int rc = hmac_sha256(prk, msg, sizeof(msg), out);
    OPENSSL_cleanse(msg, sizeof(msg));
    return rc;
}

static int derive_pair_prk_and_chains(const uint8_t th2[32],
                                      const uint8_t ss_x[32], const uint8_t ss_m[32],
                                      const uint8_t *room_key,
                                      int is_initiator,
                                      uint8_t prk_out[32],
                                      uint8_t tx_out[32], uint8_t rx_out[32]) {
    uint8_t ikm[96], prk[32], i2r[32], r2i[32];
    memcpy(ikm, ss_x, 32u);
    memcpy(ikm + 32u, ss_m, 32u);
    size_t ikm_len = 64u;
    if (room_key) {
        memcpy(ikm + 64u, room_key, 32u);
        ikm_len = 96u;
    }
    int rc = -1;
    if (hmac_sha256(th2, ikm, ikm_len, prk) == 0 &&
        hmac_sha256(prk, DOM_PAIR_I2R, sizeof(DOM_PAIR_I2R), i2r) == 0 &&
        hmac_sha256(prk, DOM_PAIR_R2I, sizeof(DOM_PAIR_R2I), r2i) == 0) {
        memcpy(prk_out, prk, 32u);
        if (is_initiator) {
            memcpy(tx_out, i2r, 32u);
            memcpy(rx_out, r2i, 32u);
        } else {
            memcpy(tx_out, r2i, 32u);
            memcpy(rx_out, i2r, 32u);
        }
        rc = 0;
    }
    OPENSSL_cleanse(ikm, sizeof(ikm));
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(i2r, sizeof(i2r));
    OPENSSL_cleanse(r2i, sizeof(r2i));
    return rc;
}

static int derive_pair_sas(const uint8_t prk[32],
                           const uint8_t init_nonce[TC_PAIR_NONCE_LEN],
                           const uint8_t resp_nonce[TC_PAIR_NONCE_LEN],
                           uint8_t sas_out[8]) {
    uint8_t msg[sizeof(DOM_PAIR_SAS) + TC_PAIR_NONCE_LEN + TC_PAIR_NONCE_LEN];
    uint8_t full[32];
    memcpy(msg, DOM_PAIR_SAS, sizeof(DOM_PAIR_SAS));
    memcpy(msg + sizeof(DOM_PAIR_SAS), init_nonce, TC_PAIR_NONCE_LEN);
    memcpy(msg + sizeof(DOM_PAIR_SAS) + TC_PAIR_NONCE_LEN, resp_nonce, TC_PAIR_NONCE_LEN);
    int rc = hmac_sha256(prk, msg, sizeof(msg), full);
    OPENSSL_cleanse(msg, sizeof(msg));
    if (rc == 0) memcpy(sas_out, full, 8u);
    OPENSSL_cleanse(full, sizeof(full));
    return rc;
}

int tc_pair_can_channel(const tc_pair_session *p) {
    return (p && p->state == TC_PAIR_ST_READY && (p->room_verified || p->id_verified)) ? 1 : 0;
}

int tc_pair_can_dm(const tc_pair_session *p) {
    return (p && p->state == TC_PAIR_ST_READY && p->id_verified) ? 1 : 0;
}

void tc_pair_session_clear(tc_pair_session *p) {
    if (!p) return;
    OPENSSL_cleanse(p, sizeof(*p));
}

int tc_pair_initiate(tc_pair_session *p,
                     const tc_local_identity *local,
                     const uint8_t local_peer_id[TC_PEER_ID_LEN],
                     const uint8_t peer_id[TC_PEER_ID_LEN],
                     const tc_peer_bundle *bundle,
                     const uint8_t *room_key,
                     uint8_t out_init[TC_PAIR_INIT_LEN]) {
    if (!p || !local || !bundle || !out_init) return -1;
    tc_peer_bundle bcopy = *bundle;
    bundle = &bcopy;
    tc_pair_session_clear(p);

    EVP_PKEY *ix_kp = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    EVP_PKEY *rx_pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, bundle->x25519_pub, TC_X25519_PUB_LEN);
    EVP_PKEY *rm_pub = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, bundle->mlkem_ek, TC_MLKEM_EK_LEN);
    EVP_PKEY_CTX *dctx = (ix_kp && rx_pub) ? EVP_PKEY_CTX_new(ix_kp, NULL) : NULL;
    EVP_PKEY_CTX *ectx = rm_pub ? EVP_PKEY_CTX_new_from_pkey(NULL, rm_pub, NULL) : NULL;

    uint8_t init_xpub[32], mlkem_ct[TC_MLKEM_CT_LEN], ss_x[32], ss_m[32];
    uint8_t init_nonce[TC_PAIR_NONCE_LEN], commit_init[32], th1[32], sig[64];
    size_t ix_len = sizeof(init_xpub), ss_x_len = sizeof(ss_x), ct_len = sizeof(mlkem_ct), ss_m_len = sizeof(ss_m);
    int rc = -1;

    randombytes_buf(init_nonce, sizeof(init_nonce));

    if (ix_kp && rx_pub && rm_pub && dctx && ectx &&
        EVP_PKEY_get_raw_public_key(ix_kp, init_xpub, &ix_len) == 1 && ix_len == 32u &&
        EVP_PKEY_derive_init(dctx) == 1 &&
        EVP_PKEY_derive_set_peer(dctx, rx_pub) == 1 &&
        EVP_PKEY_derive(dctx, ss_x, &ss_x_len) == 1 && ss_x_len == 32u &&
        !sodium_is_zero(ss_x, 32u) &&
        EVP_PKEY_encapsulate_init(ectx, NULL) == 1 &&
        EVP_PKEY_encapsulate(ectx, mlkem_ct, &ct_len, ss_m, &ss_m_len) == 1 &&
        ct_len == TC_MLKEM_CT_LEN && ss_m_len == 32u &&
        compute_sas_commit(init_nonce, commit_init) == 0 &&
        compute_pair_th(local_peer_id, peer_id, local->id_pub, bundle->id_pub,
                        init_xpub, bundle->x25519_pub, bundle->mlkem_ek, mlkem_ct, commit_init, room_key, th1) == 0) {
        uint8_t smsg[sizeof(DOM_PAIR_INIT_SIG) + 32u];
        memcpy(smsg, DOM_PAIR_INIT_SIG, sizeof(DOM_PAIR_INIT_SIG));
        memcpy(smsg + sizeof(DOM_PAIR_INIT_SIG), th1, 32u);
        if (crypto_sign_ed25519_detached(sig, NULL, smsg, sizeof(smsg), local->id_sk) == 0) {
            memcpy(p->local_peer_id, local_peer_id, TC_PEER_ID_LEN);
            memcpy(p->peer_id, peer_id, TC_PEER_ID_LEN);
            p->peer_bundle = *bundle;
            p->is_initiator = 1;
            p->use_room_key = (room_key != NULL);
            memcpy(p->pending_th1, th1, 32u);
            memcpy(p->pending_init_nonce, init_nonce, TC_PAIR_NONCE_LEN);
            memcpy(p->pending_ss_x, ss_x, 32u);
            memcpy(p->pending_ss_m, ss_m, 32u);
            p->state = TC_PAIR_ST_WAIT_ACK;
            size_t off = 0;
            memcpy(out_init + off, init_xpub, 32u); off += 32u;
            memcpy(out_init + off, mlkem_ct, TC_MLKEM_CT_LEN); off += TC_MLKEM_CT_LEN;
            memcpy(out_init + off, commit_init, 32u); off += 32u;
            memcpy(out_init + off, sig, 64u);
            rc = 0;
        }
    }

    OPENSSL_cleanse(ss_x, sizeof(ss_x));
    OPENSSL_cleanse(ss_m, sizeof(ss_m));
    OPENSSL_cleanse(init_nonce, sizeof(init_nonce));
    OPENSSL_cleanse(th1, sizeof(th1));
    if (dctx) EVP_PKEY_CTX_free(dctx);
    if (ectx) EVP_PKEY_CTX_free(ectx);
    if (ix_kp) EVP_PKEY_free(ix_kp);
    if (rx_pub) EVP_PKEY_free(rx_pub);
    if (rm_pub) EVP_PKEY_free(rm_pub);
    if (rc != 0) tc_pair_session_clear(p);
    return rc;
}

static int record_local_th(tc_local_identity *local, const uint8_t th[32]) {
    for (size_t i = 0; i < local->seen_th_count; i++) {
        if (sodium_memcmp(local->seen_th[i], th, 32u) == 0) return -1;
    }
    memcpy(local->seen_th[local->seen_th_next], th, 32u);
    local->seen_th_next = (local->seen_th_next + 1u) % TC_MAX_SEEN_TH;
    if (local->seen_th_count < TC_MAX_SEEN_TH) local->seen_th_count++;
    return 0;
}

int tc_pair_respond(tc_pair_session *p,
                    tc_local_identity *local,
                    const uint8_t local_peer_id[TC_PEER_ID_LEN],
                    const uint8_t peer_id[TC_PEER_ID_LEN],
                    const tc_peer_bundle *bundle,
                    const uint8_t *init_body, size_t init_len,
                    const uint8_t *room_key,
                    uint8_t *out_ack, size_t out_ack_cap, size_t *out_ack_len) {
    int use_rk = (room_key != NULL);
    size_t want_out = use_rk ? TC_PAIR_ACK_RK_LEN : TC_PAIR_ACK_LEN;
    if (!p || !local || !bundle || !init_body || init_len != TC_PAIR_INIT_LEN ||
        !out_ack || out_ack_cap < want_out || !out_ack_len) return -1;
    if (p->state != TC_PAIR_ST_NONE) return -1;
    tc_peer_bundle bcopy = *bundle;
    bundle = &bcopy;

    const uint8_t *init_xpub   = init_body;
    const uint8_t *mlkem_ct    = init_body + 32u;
    const uint8_t *commit_init = init_body + 32u + TC_MLKEM_CT_LEN;
    const uint8_t *sig_init    = init_body + 32u + TC_MLKEM_CT_LEN + 32u;

    uint8_t th1[32], th2[32];
    if (compute_pair_th(peer_id, local_peer_id, bundle->id_pub, local->id_pub,
                        init_xpub, local->x25519_pub, local->mlkem_ek, mlkem_ct, commit_init, room_key, th1) != 0) {
        return -1;
    }
    uint8_t vmsg[sizeof(DOM_PAIR_INIT_SIG) + 32u];
    memcpy(vmsg, DOM_PAIR_INIT_SIG, sizeof(DOM_PAIR_INIT_SIG));
    memcpy(vmsg + sizeof(DOM_PAIR_INIT_SIG), th1, 32u);
    if (crypto_sign_ed25519_verify_detached(sig_init, vmsg, sizeof(vmsg), bundle->id_pub) != 0) {
        OPENSSL_cleanse(th1, sizeof(th1));
        return -1;
    }
    if (record_local_th(local, th1) != 0) {
        OPENSSL_cleanse(th1, sizeof(th1));
        return -1;
    }

    EVP_PKEY *ix_pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, init_xpub, TC_X25519_PUB_LEN);
    EVP_PKEY_CTX *dctx = ix_pub ? EVP_PKEY_CTX_new(local->x25519_kp, NULL) : NULL;
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_pkey(NULL, local->mlkem_kp, NULL);

    uint8_t ss_x[32], ss_m[32], prk[32], tx[32], rx[32], resp_nonce[TC_PAIR_NONCE_LEN];
    size_t ss_x_len = sizeof(ss_x), ss_m_len = sizeof(ss_m);
    int rc = -1;

    randombytes_buf(resp_nonce, sizeof(resp_nonce));

    if (ix_pub && dctx && kctx &&
        EVP_PKEY_derive_init(dctx) == 1 &&
        EVP_PKEY_derive_set_peer(dctx, ix_pub) == 1 &&
        EVP_PKEY_derive(dctx, ss_x, &ss_x_len) == 1 && ss_x_len == 32u &&
        !sodium_is_zero(ss_x, 32u) &&
        EVP_PKEY_decapsulate_init(kctx, NULL) == 1 &&
        EVP_PKEY_decapsulate(kctx, ss_m, &ss_m_len, mlkem_ct, TC_MLKEM_CT_LEN) == 1 &&
        ss_m_len == 32u &&
        compute_pair_ack_th(th1, resp_nonce, use_rk, th2) == 0 &&
        derive_pair_prk_and_chains(th2, ss_x, ss_m, room_key, 0, prk, tx, rx) == 0) {
        uint8_t smsg[sizeof(DOM_PAIR_RESP_SIG) + 32u];
        memcpy(smsg, DOM_PAIR_RESP_SIG, sizeof(DOM_PAIR_RESP_SIG));
        memcpy(smsg + sizeof(DOM_PAIR_RESP_SIG), th2, 32u);
        uint8_t sig_resp[64];
        uint8_t proof_resp[32];
        int proof_ok = !use_rk || (compute_rk_ack_proof(prk, peer_id, local_peer_id, th2, proof_resp) == 0);
        if (proof_ok && crypto_sign_ed25519_detached(sig_resp, NULL, smsg, sizeof(smsg), local->id_sk) == 0) {
            tc_pair_session_clear(p);
            memcpy(p->local_peer_id, local_peer_id, TC_PEER_ID_LEN);
            memcpy(p->peer_id, peer_id, TC_PEER_ID_LEN);
            p->peer_bundle = *bundle;
            p->is_initiator = 0;
            p->use_room_key = use_rk;
            memcpy(p->pending_th2, th2, 32u);
            memcpy(p->pending_prk, prk, 32u);
            memcpy(p->pending_commit, commit_init, 32u);
            memcpy(p->pending_resp_nonce, resp_nonce, TC_PAIR_NONCE_LEN);
            memcpy(p->pending_tx, tx, 32u);
            memcpy(p->pending_rx, rx, 32u);
            p->state = TC_PAIR_ST_WAIT_CONFIRM;
            memcpy(out_ack, resp_nonce, TC_PAIR_NONCE_LEN);
            memcpy(out_ack + TC_PAIR_NONCE_LEN, sig_resp, 64u);
            if (use_rk) {
                memcpy(out_ack + TC_PAIR_ACK_LEN, proof_resp, 32u);
            }
            *out_ack_len = want_out;
            rc = 0;
        }
        OPENSSL_cleanse(proof_resp, sizeof(proof_resp));
    }

    OPENSSL_cleanse(ss_x, sizeof(ss_x));
    OPENSSL_cleanse(ss_m, sizeof(ss_m));
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(tx, sizeof(tx));
    OPENSSL_cleanse(rx, sizeof(rx));
    OPENSSL_cleanse(resp_nonce, sizeof(resp_nonce));
    OPENSSL_cleanse(th1, sizeof(th1));
    OPENSSL_cleanse(th2, sizeof(th2));
    if (dctx) EVP_PKEY_CTX_free(dctx);
    if (kctx) EVP_PKEY_CTX_free(kctx);
    if (ix_pub) EVP_PKEY_free(ix_pub);
    return rc;
}

int tc_pair_finish_ack(tc_pair_session *p,
                       const uint8_t *ack_body, size_t ack_len,
                       const uint8_t *room_key,
                       uint8_t *out_confirm, size_t out_confirm_cap, size_t *out_confirm_len) {
    int use_rk = (room_key != NULL);
    size_t want_in = use_rk ? TC_PAIR_ACK_RK_LEN : TC_PAIR_ACK_LEN;
    size_t want_out = use_rk ? TC_PAIR_CONFIRM_RK_LEN : TC_PAIR_CONFIRM_LEN;
    if (!p || p->state != TC_PAIR_ST_WAIT_ACK || p->use_room_key != use_rk ||
        !ack_body || ack_len != want_in ||
        !out_confirm || out_confirm_cap < want_out || !out_confirm_len) return -1;
    const uint8_t *resp_nonce = ack_body;
    const uint8_t *sig_resp   = ack_body + TC_PAIR_NONCE_LEN;

    uint8_t th2[32];
    if (compute_pair_ack_th(p->pending_th1, resp_nonce, use_rk, th2) != 0) {
        tc_pair_session_clear(p);
        return -1;
    }
    uint8_t vmsg[sizeof(DOM_PAIR_RESP_SIG) + 32u];
    memcpy(vmsg, DOM_PAIR_RESP_SIG, sizeof(DOM_PAIR_RESP_SIG));
    memcpy(vmsg + sizeof(DOM_PAIR_RESP_SIG), th2, 32u);
    if (crypto_sign_ed25519_verify_detached(sig_resp, vmsg, sizeof(vmsg), p->peer_bundle.id_pub) != 0) {
        OPENSSL_cleanse(th2, sizeof(th2));
        tc_pair_session_clear(p);
        return -1;
    }

    uint8_t prk[32], tx[32], rx[32], sas[8], want_proof[32], proof_init[32];
    int ok = derive_pair_prk_and_chains(th2, p->pending_ss_x, p->pending_ss_m, room_key, 1, prk, tx, rx) == 0;
    if (ok && use_rk) {
        ok = (compute_rk_ack_proof(prk, p->local_peer_id, p->peer_id, th2, want_proof) == 0) &&
             (sodium_memcmp(want_proof, ack_body + TC_PAIR_ACK_LEN, 32u) == 0) &&
             (compute_rk_confirm_proof(prk, p->local_peer_id, p->peer_id, th2, p->pending_init_nonce, proof_init) == 0);
        OPENSSL_cleanse(want_proof, sizeof(want_proof));
    }
    if (ok) {
        ok = (derive_pair_sas(prk, p->pending_init_nonce, resp_nonce, sas) == 0);
    }
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(th2, sizeof(th2));
    if (!ok) {
        OPENSSL_cleanse(tx, sizeof(tx));
        OPENSSL_cleanse(rx, sizeof(rx));
        OPENSSL_cleanse(sas, sizeof(sas));
        OPENSSL_cleanse(proof_init, sizeof(proof_init));
        tc_pair_session_clear(p);
        return -1;
    }

    memcpy(out_confirm, p->pending_init_nonce, TC_PAIR_CONFIRM_LEN);
    if (use_rk) {
        memcpy(out_confirm + TC_PAIR_CONFIRM_LEN, proof_init, 32u);
    }
    OPENSSL_cleanse(proof_init, sizeof(proof_init));
    *out_confirm_len = want_out;

    memcpy(p->tx_chain, tx, 32u);
    memcpy(p->rx_chain, rx, 32u);
    memcpy(p->sas, sas, 8u);
    OPENSSL_cleanse(tx, sizeof(tx));
    OPENSSL_cleanse(rx, sizeof(rx));
    OPENSSL_cleanse(sas, sizeof(sas));
    p->tx_seq = 1u;
    p->rx_seq = 1u;
    p->state = TC_PAIR_ST_READY;
    OPENSSL_cleanse(p->pending_th1, sizeof(p->pending_th1));
    OPENSSL_cleanse(p->pending_th2, sizeof(p->pending_th2));
    OPENSSL_cleanse(p->pending_init_nonce, sizeof(p->pending_init_nonce));
    OPENSSL_cleanse(p->pending_ss_x, sizeof(p->pending_ss_x));
    OPENSSL_cleanse(p->pending_ss_m, sizeof(p->pending_ss_m));
    return 0;
}

int tc_pair_finish_confirm(tc_pair_session *p,
                           const uint8_t *confirm_body, size_t confirm_len,
                           const uint8_t *room_key) {
    int use_rk = (room_key != NULL);
    size_t want_in = use_rk ? TC_PAIR_CONFIRM_RK_LEN : TC_PAIR_CONFIRM_LEN;
    if (!p || p->state != TC_PAIR_ST_WAIT_CONFIRM || p->use_room_key != use_rk ||
        !confirm_body || confirm_len != want_in) return -1;
    uint8_t commit[32];
    if (compute_sas_commit(confirm_body, commit) != 0 ||
        sodium_memcmp(commit, p->pending_commit, 32u) != 0) {
        OPENSSL_cleanse(commit, sizeof(commit));
        tc_pair_session_clear(p);
        return -1;
    }
    OPENSSL_cleanse(commit, sizeof(commit));
    if (use_rk) {
        uint8_t want_proof[32];
        int proof_ok = (compute_rk_confirm_proof(p->pending_prk, p->peer_id, p->local_peer_id,
                                                 p->pending_th2, confirm_body, want_proof) == 0) &&
                       (sodium_memcmp(want_proof, confirm_body + TC_PAIR_CONFIRM_LEN, 32u) == 0);
        OPENSSL_cleanse(want_proof, sizeof(want_proof));
        if (!proof_ok) {
            tc_pair_session_clear(p);
            return -1;
        }
    }
    uint8_t sas[8];
    if (derive_pair_sas(p->pending_prk, confirm_body, p->pending_resp_nonce, sas) != 0) {
        tc_pair_session_clear(p);
        return -1;
    }
    memcpy(p->tx_chain, p->pending_tx, 32u);
    memcpy(p->rx_chain, p->pending_rx, 32u);
    memcpy(p->sas, sas, 8u);
    OPENSSL_cleanse(sas, sizeof(sas));
    p->tx_seq = 1u;
    p->rx_seq = 1u;
    p->state = TC_PAIR_ST_READY;
    OPENSSL_cleanse(p->pending_th2, sizeof(p->pending_th2));
    OPENSSL_cleanse(p->pending_prk, sizeof(p->pending_prk));
    OPENSSL_cleanse(p->pending_commit, sizeof(p->pending_commit));
    OPENSSL_cleanse(p->pending_resp_nonce, sizeof(p->pending_resp_nonce));
    OPENSSL_cleanse(p->pending_tx, sizeof(p->pending_tx));
    OPENSSL_cleanse(p->pending_rx, sizeof(p->pending_rx));
    return 0;
}

static void build_pair_aad(const uint8_t src[TC_PEER_ID_LEN], const uint8_t dst[TC_PEER_ID_LEN],
                           uint64_t seq, uint8_t out[37]) {
    memcpy(out, DOM_PAIR_MSG_AAD, 13u);
    memcpy(out + 13u, src, TC_PEER_ID_LEN);
    memcpy(out + 21u, dst, TC_PEER_ID_LEN);
    put_be64(out + 29u, seq);
}

int tc_pair_encrypt(tc_pair_session *p,
                    const uint8_t *inner, size_t inner_len,
                    uint64_t *seq_out,
                    uint8_t *ct_out, size_t ct_cap, size_t *ct_len_out) {
    if (!tc_pair_can_channel(p)) return -1;
    if (p->tx_seq == 0 || p->tx_seq == UINT64_MAX) return -1;
    uint8_t msg_key[32], next_chain[32], aad[37];
    if (ratchet_step(p->tx_chain, msg_key, next_chain) != 0) return -1;
    build_pair_aad(p->local_peer_id, p->peer_id, p->tx_seq, aad);
    int rc = seal_gcm(msg_key, p->tx_seq, aad, sizeof(aad), inner, inner_len, ct_out, ct_cap, ct_len_out);
    OPENSSL_cleanse(msg_key, sizeof(msg_key));
    if (rc != 0) {
        OPENSSL_cleanse(next_chain, sizeof(next_chain));
        return -1;
    }
    memcpy(p->tx_chain, next_chain, 32u);
    OPENSSL_cleanse(next_chain, sizeof(next_chain));
    *seq_out = p->tx_seq++;
    return 0;
}

int tc_pair_decrypt(tc_pair_session *p,
                    uint64_t seq,
                    const uint8_t *ct, size_t ct_len,
                    uint8_t *inner_out, size_t inner_cap, size_t *inner_len_out) {
    if (!tc_pair_can_channel(p)) return -1;
    if (p->rx_seq == 0 || p->rx_seq == UINT64_MAX || seq == 0 || seq == UINT64_MAX ||
        seq < p->rx_seq || seq - p->rx_seq > TC_MAX_RATCHET_SKIP) return -1;
    uint8_t chain[32], msg_key[32], next_chain[32], aad[37];
    memcpy(chain, p->rx_chain, 32u);
    for (uint64_t s = p->rx_seq; s <= seq; s++) {
        if (ratchet_step(chain, msg_key, next_chain) != 0) {
            OPENSSL_cleanse(chain, sizeof(chain));
            OPENSSL_cleanse(msg_key, sizeof(msg_key));
            return -1;
        }
        memcpy(chain, next_chain, 32u);
        OPENSSL_cleanse(next_chain, sizeof(next_chain));
        if (s != seq) OPENSSL_cleanse(msg_key, sizeof(msg_key));
    }
    build_pair_aad(p->peer_id, p->local_peer_id, seq, aad);
    int rc = open_gcm(msg_key, seq, aad, sizeof(aad), ct, ct_len, inner_out, inner_cap, inner_len_out);
    OPENSSL_cleanse(msg_key, sizeof(msg_key));
    if (rc != 0) {
        OPENSSL_cleanse(chain, sizeof(chain));
        return -1;
    }
    memcpy(p->rx_chain, chain, 32u);
    OPENSSL_cleanse(chain, sizeof(chain));
    p->rx_seq = seq + 1u;
    return 0;
}

void tc_sender_chain_clear(tc_sender_chain *sc) {
    if (!sc) return;
    OPENSSL_cleanse(sc, sizeof(*sc));
}

int tc_sender_chain_rotate(tc_sender_chain *sc) {
    if (!sc) return -1;
    randombytes_buf(sc->chain, sizeof(sc->chain));
    sc->key_id++;
    if (sc->key_id == 0) sc->key_id = 1u;
    sc->seq = 1u;
    sc->active = 1;
    return 0;
}

static void build_chan_aad(const uint8_t chan_id[TC_CHAN_ID_LEN],
                           const uint8_t src_id[TC_PEER_ID_LEN],
                           uint32_t key_id, uint64_t seq, uint8_t out[49]) {
    memcpy(out, DOM_CHAN_MSG_AAD, 13u);
    memcpy(out + 13u, chan_id, TC_CHAN_ID_LEN);
    memcpy(out + 29u, src_id, TC_PEER_ID_LEN);
    put_be32(out + 37u, key_id);
    put_be64(out + 41u, seq);
}

int tc_sender_chain_encrypt(tc_sender_chain *sc,
                            const uint8_t chan_id[TC_CHAN_ID_LEN],
                            const uint8_t src_id[TC_PEER_ID_LEN],
                            const char *nick, size_t nick_len,
                            const char *text, size_t text_len,
                            uint32_t *key_id_out, uint64_t *seq_out,
                            uint8_t *ct_out, size_t ct_cap, size_t *ct_len_out,
                            const uint8_t *pw_key) {
    if (!sc || !sc->active || sc->seq == 0 || sc->seq == UINT64_MAX) return -1;
    if (!nick || nick_len == 0 || nick_len > TC_NICK_MAX || !text || text_len == 0 || text_len > TC_MSG_MAX) return -1;

    uint8_t pt[1u + TC_NICK_MAX + TC_MSG_MAX];
    pt[0] = (uint8_t)nick_len;
    memcpy(pt + 1u, nick, nick_len);
    memcpy(pt + 1u + nick_len, text, text_len);

    uint8_t msg_key[32], next_chain[32], aad[49];
    if (ratchet_step(sc->chain, msg_key, next_chain) != 0) {
        OPENSSL_cleanse(pt, sizeof(pt));
        return -1;
    }
    build_chan_aad(chan_id, src_id, sc->key_id, sc->seq, aad);
    int rc = mix_channel_password(msg_key, pw_key);
    if (rc == 0) rc = seal_gcm(msg_key, sc->seq, aad, sizeof(aad), pt, 1u + nick_len + text_len, ct_out, ct_cap, ct_len_out);
    OPENSSL_cleanse(pt, sizeof(pt));
    OPENSSL_cleanse(msg_key, sizeof(msg_key));
    if (rc != 0) {
        OPENSSL_cleanse(next_chain, sizeof(next_chain));
        return -1;
    }
    memcpy(sc->chain, next_chain, 32u);
    OPENSSL_cleanse(next_chain, sizeof(next_chain));
    *key_id_out = sc->key_id;
    *seq_out = sc->seq++;
    return 0;
}

int tc_sender_chain_decrypt(tc_sender_chain *sc,
                            const uint8_t chan_id[TC_CHAN_ID_LEN],
                            const uint8_t src_id[TC_PEER_ID_LEN],
                            uint32_t key_id, uint64_t seq,
                            const uint8_t *ct, size_t ct_len,
                            char *nick_out, size_t *nick_len_out,
                            char *text_out, size_t text_cap, size_t *text_len_out,
                            const uint8_t *pw_key) {
    if (!sc || !sc->active || key_id != sc->key_id) return -1;
    if (sc->seq == 0 || sc->seq == UINT64_MAX || seq == 0 || seq == UINT64_MAX ||
        seq < sc->seq || seq - sc->seq > TC_MAX_RATCHET_SKIP) return -1;

    uint8_t chain[32], msg_key[32], next_chain[32], aad[49];
    memcpy(chain, sc->chain, 32u);
    for (uint64_t s = sc->seq; s <= seq; s++) {
        if (ratchet_step(chain, msg_key, next_chain) != 0) {
            OPENSSL_cleanse(chain, sizeof(chain));
            OPENSSL_cleanse(msg_key, sizeof(msg_key));
            return -1;
        }
        memcpy(chain, next_chain, 32u);
        OPENSSL_cleanse(next_chain, sizeof(next_chain));
        if (s != seq) OPENSSL_cleanse(msg_key, sizeof(msg_key));
    }
    build_chan_aad(chan_id, src_id, key_id, seq, aad);
    uint8_t pt[1u + TC_NICK_MAX + TC_MSG_MAX];
    size_t pt_len = 0;
    int rc = mix_channel_password(msg_key, pw_key);
    if (rc == 0) rc = open_gcm(msg_key, seq, aad, sizeof(aad), ct, ct_len, pt, sizeof(pt), &pt_len);
    OPENSSL_cleanse(msg_key, sizeof(msg_key));
    if (rc != 0 || pt_len < 2u) {
        OPENSSL_cleanse(chain, sizeof(chain));
        OPENSSL_cleanse(pt, sizeof(pt));
        return -1;
    }
    size_t nlen = pt[0];
    if (nlen == 0 || nlen > TC_NICK_MAX || 1u + nlen >= pt_len ||
        !valid_nick_bytes(pt + 1u, nlen)) {
        OPENSSL_cleanse(chain, sizeof(chain));
        OPENSSL_cleanse(pt, sizeof(pt));
        return -1;
    }
    size_t tlen = pt_len - 1u - nlen;
    if (tlen == 0 || tlen > TC_MSG_MAX || tlen >= text_cap) {
        OPENSSL_cleanse(chain, sizeof(chain));
        OPENSSL_cleanse(pt, sizeof(pt));
        return -1;
    }
    memcpy(nick_out, pt + 1u, nlen);
    nick_out[nlen] = '\0';
    *nick_len_out = nlen;
    memcpy(text_out, pt + 1u + nlen, tlen);
    text_out[tlen] = '\0';
    *text_len_out = tlen;
    OPENSSL_cleanse(pt, sizeof(pt));

    memcpy(sc->chain, chain, 32u);
    OPENSSL_cleanse(chain, sizeof(chain));
    sc->seq = seq + 1u;
    return 0;
}
