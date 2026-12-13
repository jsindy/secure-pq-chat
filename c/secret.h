#ifndef TC_SECRET_H
#define TC_SECRET_H

#include <stddef.h>
#include <stdint.h>

#define TC_NICK_MAX 20u
#define TC_CHAN_NAME_MAX 32u
#define TC_MSG_MAX 1024u
#define TC_CHAN_PW_MIN 16u
#define TC_CHAN_PW_MAX 256u
#define TC_TRUSTED_PEERS_MAX 256u

typedef struct {
    uint8_t keys[TC_TRUSTED_PEERS_MAX][32];
    size_t count;
} tc_trusted_peers;

/* Read a regular, non-symlink, owner-only (0600/0400) file into out.
 * Strips a single trailing CRLF/LF when strip_nl != 0. */
int tc_read_secret_file(const char *path,
                        uint8_t *out,
                        size_t out_cap,
                        size_t *out_len,
                        int strip_nl,
                        char *errbuf,
                        size_t errbuf_sz);

/* Generate a 32-byte Ed25519 identity seed file (mode 0600, O_EXCL) and write its 32-byte public key. */
int tc_generate_identity_file(const char *path, uint8_t pub_out[32], char *errbuf, size_t errbuf_sz);

/* Load a 32-byte Ed25519 seed (raw 32B or 64 hex chars) from a 0600 file. */
int tc_load_identity_seed(const char *path, uint8_t seed_out[32], char *errbuf, size_t errbuf_sz);

/* Load preverified Ed25519 public keys (64 hex chars per line) from a 0600 file. */
int tc_load_trusted_peers(const char *path, tc_trusted_peers *out, char *errbuf, size_t errbuf_sz);

/* Constant-time membership check of id_pub against trusted peers. */
int tc_is_trusted_peer(const tc_trusted_peers *tp, const uint8_t id_pub[32]);

#endif /* TC_SECRET_H */
