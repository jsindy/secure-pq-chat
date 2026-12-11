#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include "history.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define HIST_HEADER_MAGIC "TCHIST01"
#define HIST_HEADER_MAGIC_LEN 8u
#define HIST_FORMAT_VERSION 1u
#define HIST_FILE_ID_BYTES 16u
#define HIST_HEADER_BODY_BYTES 96u
#define HIST_HEADER_TOTAL_BYTES 128u

#define HIST_REC_MAGIC "TCRD"
#define HIST_REC_MAGIC_LEN 4u
#define HIST_REC_HDR_BYTES (HIST_REC_MAGIC_LEN + 8u + 4u + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
#define HIST_REC_AAD_BYTES (16u + HIST_FILE_ID_BYTES + 8u + 4u)
#define HIST_REC_PT_MIN (12u + 1u + 1u)
#define HIST_REC_PT_MAX (12u + TC_NICK_MAX + TC_MSG_MAX)
#define HIST_REC_CT_MIN (HIST_REC_PT_MIN + crypto_aead_xchacha20poly1305_ietf_ABYTES)
#define HIST_REC_CT_MAX (HIST_REC_PT_MAX + crypto_aead_xchacha20poly1305_ietf_ABYTES)

struct tc_history_store {
    tc_history_record *ring;
    size_t cap;
    size_t head;
    size_t count;
    int64_t retention_secs;

    int fd;
    int poisoned;
    char *path;
    char server_name[TC_SERVER_NAME_MAX + 1u];
    uint8_t salt[crypto_pwhash_SALTBYTES];
    uint8_t file_id[HIST_FILE_ID_BYTES];
    uint64_t opslimit;
    uint64_t memlimit;
    uint8_t master_key[32];
    uint8_t header_mac_key[32];
    uint8_t record_aead_key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    uint64_t next_seq;
    size_t file_records;
};

static void set_err(char *errbuf, size_t errbuf_sz, const char *fmt, ...) {
    va_list ap;
    if (errbuf == NULL || errbuf_sz == 0u) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(errbuf, errbuf_sz, fmt, ap);
    va_end(ap);
}

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xffu);
    p[1] = (uint8_t)(v & 0xffu);
}

static uint16_t get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static void put_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xffu);
    p[1] = (uint8_t)((v >> 48) & 0xffu);
    p[2] = (uint8_t)((v >> 40) & 0xffu);
    p[3] = (uint8_t)((v >> 32) & 0xffu);
    p[4] = (uint8_t)((v >> 24) & 0xffu);
    p[5] = (uint8_t)((v >> 16) & 0xffu);
    p[6] = (uint8_t)((v >> 8) & 0xffu);
    p[7] = (uint8_t)(v & 0xffu);
}

static uint64_t get_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) |
           (uint64_t)p[7];
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_exact_fd(int fd, uint8_t *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int fsync_parent_dir(const char *path) {
    char dir_path[PATH_MAX];
    const char *slash = strrchr(path, '/');
    int dfd;
    int rc;

    if (slash == NULL) {
        (void)snprintf(dir_path, sizeof(dir_path), ".");
    } else if (slash == path) {
        (void)snprintf(dir_path, sizeof(dir_path), "/");
    } else {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir_path)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(dir_path, path, dlen);
        dir_path[dlen] = '\0';
    }

    dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return -1;
    }
    rc = fsync(dfd);
    if (close(dfd) != 0 && rc == 0) {
        rc = -1;
    }
    return rc;
}

static int lock_fd_exclusive(int fd) {
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    while (fcntl(fd, F_SETLK, &fl) != 0) {
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
    return 0;
}

static int derive_master_key(uint8_t master_key[32],
                             const uint8_t owner_key[TC_OWNER_KEY_BYTES],
                             const uint8_t salt[crypto_pwhash_SALTBYTES],
                             const uint8_t pass_key[32]) {
    crypto_generichash_state st;
    static const uint8_t domain[] = "tailcat-c-hist-v1-master";

    if (crypto_generichash_init(&st, owner_key, TC_OWNER_KEY_BYTES, 32u) != 0) {
        return -1;
    }
    crypto_generichash_update(&st, domain, sizeof(domain) - 1u);
    crypto_generichash_update(&st, salt, crypto_pwhash_SALTBYTES);
    crypto_generichash_update(&st, pass_key, 32u);
    if (crypto_generichash_final(&st, master_key, 32u) != 0) {
        sodium_memzero(&st, sizeof(st));
        return -1;
    }
    sodium_memzero(&st, sizeof(st));
    return 0;
}

static int derive_file_subkeys(const uint8_t master_key[32],
                               const uint8_t file_id[HIST_FILE_ID_BYTES],
                               uint8_t header_mac_key[32],
                               uint8_t record_aead_key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES]) {
    crypto_generichash_state st;
    static const uint8_t hdr_domain[] = "TCHIST01-HDR-KEY";
    static const uint8_t rec_domain[] = "TCHIST01-REC-KEY";

    if (crypto_generichash_init(&st, master_key, 32u, 32u) != 0) {
        return -1;
    }
    crypto_generichash_update(&st, hdr_domain, sizeof(hdr_domain) - 1u);
    crypto_generichash_update(&st, file_id, HIST_FILE_ID_BYTES);
    if (crypto_generichash_final(&st, header_mac_key, 32u) != 0) {
        sodium_memzero(&st, sizeof(st));
        return -1;
    }
    sodium_memzero(&st, sizeof(st));

    if (crypto_generichash_init(&st, master_key, 32u, crypto_aead_xchacha20poly1305_ietf_KEYBYTES) != 0) {
        return -1;
    }
    crypto_generichash_update(&st, rec_domain, sizeof(rec_domain) - 1u);
    crypto_generichash_update(&st, file_id, HIST_FILE_ID_BYTES);
    if (crypto_generichash_final(&st, record_aead_key, crypto_aead_xchacha20poly1305_ietf_KEYBYTES) != 0) {
        sodium_memzero(&st, sizeof(st));
        return -1;
    }
    sodium_memzero(&st, sizeof(st));
    return 0;
}

static int compute_server_name_hash(const uint8_t header_mac_key[32],
                                    const char *server_name,
                                    uint8_t out_hash[32]) {
    crypto_generichash_state st;
    static const uint8_t domain[] = "TCHIST01-SRV-NAME";
    size_t len = strlen(server_name);

    if (crypto_generichash_init(&st, header_mac_key, 32u, 32u) != 0) {
        return -1;
    }
    crypto_generichash_update(&st, domain, sizeof(domain) - 1u);
    crypto_generichash_update(&st, (const uint8_t *)server_name, len);
    if (crypto_generichash_final(&st, out_hash, 32u) != 0) {
        sodium_memzero(&st, sizeof(st));
        return -1;
    }
    sodium_memzero(&st, sizeof(st));
    return 0;
}

static int compute_header_mac(const uint8_t header_mac_key[32],
                              const uint8_t header_body[HIST_HEADER_BODY_BYTES],
                              uint8_t out_mac[32]) {
    crypto_generichash_state st;
    static const uint8_t domain[] = "TCHIST01-HDR-MAC";

    if (crypto_generichash_init(&st, header_mac_key, 32u, 32u) != 0) {
        return -1;
    }
    crypto_generichash_update(&st, domain, sizeof(domain) - 1u);
    crypto_generichash_update(&st, header_body, HIST_HEADER_BODY_BYTES);
    if (crypto_generichash_final(&st, out_mac, 32u) != 0) {
        sodium_memzero(&st, sizeof(st));
        return -1;
    }
    sodium_memzero(&st, sizeof(st));
    return 0;
}

static int build_header(uint8_t out_hdr[HIST_HEADER_TOTAL_BYTES],
                        uint64_t opslimit,
                        uint64_t memlimit,
                        const uint8_t salt[crypto_pwhash_SALTBYTES],
                        const uint8_t file_id[HIST_FILE_ID_BYTES],
                        const char *server_name,
                        const uint8_t header_mac_key[32]) {
    uint8_t srv_hash[32];
    uint8_t mac[32];

    if (compute_server_name_hash(header_mac_key, server_name, srv_hash) != 0) {
        return -1;
    }

    memcpy(out_hdr, HIST_HEADER_MAGIC, HIST_HEADER_MAGIC_LEN);
    put_be32(out_hdr + 8u, HIST_FORMAT_VERSION);
    put_be32(out_hdr + 12u, (uint32_t)crypto_pwhash_ALG_ARGON2ID13);
    put_be64(out_hdr + 16u, opslimit);
    put_be64(out_hdr + 24u, memlimit);
    memcpy(out_hdr + 32u, salt, crypto_pwhash_SALTBYTES);
    memcpy(out_hdr + 48u, file_id, HIST_FILE_ID_BYTES);
    memcpy(out_hdr + 64u, srv_hash, 32u);

    if (compute_header_mac(header_mac_key, out_hdr, mac) != 0) {
        sodium_memzero(srv_hash, sizeof(srv_hash));
        return -1;
    }
    memcpy(out_hdr + 96u, mac, 32u);

    sodium_memzero(srv_hash, sizeof(srv_hash));
    sodium_memzero(mac, sizeof(mac));
    return 0;
}

static void build_record_aad(uint8_t aad[HIST_REC_AAD_BYTES],
                             const uint8_t file_id[HIST_FILE_ID_BYTES],
                             uint64_t seq,
                             uint32_t ct_len) {
    static const uint8_t domain[] = "TCHIST01-REC-AAD";
    memcpy(aad, domain, 16u);
    memcpy(aad + 16u, file_id, HIST_FILE_ID_BYTES);
    put_be64(aad + 32u, seq);
    put_be32(aad + 40u, ct_len);
}

static int encode_encrypted_record(uint8_t *out_buf,
                                   size_t out_cap,
                                   size_t *out_len,
                                   const uint8_t file_id[HIST_FILE_ID_BYTES],
                                   const uint8_t record_aead_key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES],
                                   uint64_t seq,
                                   const tc_history_record *rec) {
    uint8_t pt[HIST_REC_PT_MAX];
    uint8_t nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    uint8_t aad[HIST_REC_AAD_BYTES];
    size_t pt_len;
    uint32_t ct_len;
    unsigned long long actual_ct_len = 0;

    if (rec->nick_len == 0u || rec->nick_len > TC_NICK_MAX ||
        rec->text_len == 0u || rec->text_len > TC_MSG_MAX) {
        return -1;
    }
    pt_len = 12u + (size_t)rec->nick_len + (size_t)rec->text_len;
    ct_len = (uint32_t)(pt_len + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    if (out_cap < HIST_REC_HDR_BYTES + (size_t)ct_len) {
        return -1;
    }

    put_be64(pt, (uint64_t)rec->timestamp);
    put_be16(pt + 8u, rec->nick_len);
    put_be16(pt + 10u, rec->text_len);
    memcpy(pt + 12u, rec->nick, rec->nick_len);
    memcpy(pt + 12u + rec->nick_len, rec->text, rec->text_len);

    randombytes_buf(nonce, sizeof(nonce));
    build_record_aad(aad, file_id, seq, ct_len);

    memcpy(out_buf, HIST_REC_MAGIC, HIST_REC_MAGIC_LEN);
    put_be64(out_buf + 4u, seq);
    put_be32(out_buf + 12u, ct_len);
    memcpy(out_buf + 16u, nonce, sizeof(nonce));

    if (crypto_aead_xchacha20poly1305_ietf_encrypt(out_buf + HIST_REC_HDR_BYTES,
                                                   &actual_ct_len,
                                                   pt,
                                                   (unsigned long long)pt_len,
                                                   aad,
                                                   sizeof(aad),
                                                   NULL,
                                                   nonce,
                                                   record_aead_key) != 0 ||
        actual_ct_len != (unsigned long long)ct_len) {
        sodium_memzero(pt, sizeof(pt));
        sodium_memzero(nonce, sizeof(nonce));
        return -1;
    }

    sodium_memzero(pt, sizeof(pt));
    sodium_memzero(nonce, sizeof(nonce));
    *out_len = HIST_REC_HDR_BYTES + (size_t)ct_len;
    return 0;
}

static void ring_push(tc_history_store *store, const tc_history_record *rec) {
    size_t slot;
    if (store->cap == 0u || store->ring == NULL) {
        return;
    }
    if (store->count < store->cap) {
        slot = (store->head + store->count) % store->cap;
        store->count++;
    } else {
        slot = store->head;
        store->head = (store->head + 1u) % store->cap;
    }
    store->ring[slot] = *rec;
}

static int open_temp_sibling(const char *target_path,
                             char *tmp_path_out,
                             size_t tmp_path_cap,
                             int *fd_out) {
    const char *slash = strrchr(target_path, '/');
    size_t prefix_len = 0u;
    int attempt;

    if (slash != NULL) {
        prefix_len = (size_t)(slash - target_path) + 1u;
    }

    for (attempt = 0; attempt < 16; attempt++) {
        uint8_t rnd[8];
        char hex[17];
        int n;
        int fd;

        randombytes_buf(rnd, sizeof(rnd));
        sodium_bin2hex(hex, sizeof(hex), rnd, sizeof(rnd));

        if (prefix_len > 0u) {
            if (prefix_len >= tmp_path_cap) {
                errno = ENAMETOOLONG;
                return -1;
            }
            memcpy(tmp_path_out, target_path, prefix_len);
            n = snprintf(tmp_path_out + prefix_len,
                         tmp_path_cap - prefix_len,
                         ".tailcat-hist-%s.tmp",
                         hex);
            if (n < 0 || (size_t)n >= tmp_path_cap - prefix_len) {
                errno = ENAMETOOLONG;
                return -1;
            }
        } else {
            n = snprintf(tmp_path_out, tmp_path_cap, ".tailcat-hist-%s.tmp", hex);
            if (n < 0 || (size_t)n >= tmp_path_cap) {
                errno = ENAMETOOLONG;
                return -1;
            }
        }

        fd = open(tmp_path_out, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            if (fchmod(fd, 0600) != 0) {
                int saved = errno;
                (void)close(fd);
                (void)unlink(tmp_path_out);
                errno = saved;
                return -1;
            }
            *fd_out = fd;
            return 0;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }
    errno = EEXIST;
    return -1;
}

static int compact_history_file(tc_history_store *store,
                                const tc_history_record *pending_rec,
                                char *errbuf,
                                size_t errbuf_sz) {
    char tmp_path[PATH_MAX];
    int tmp_fd = -1;
    uint8_t new_file_id[HIST_FILE_ID_BYTES];
    uint8_t new_hdr_key[32];
    uint8_t new_rec_key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    uint8_t hdr[HIST_HEADER_TOTAL_BYTES];
    uint8_t enc_buf[HIST_REC_HDR_BYTES + HIST_REC_CT_MAX];
    size_t enc_len = 0u;
    size_t start_idx = 0u;
    size_t i;
    uint64_t seq = 0u;

    randombytes_buf(new_file_id, sizeof(new_file_id));
    if (derive_file_subkeys(store->master_key, new_file_id, new_hdr_key, new_rec_key) != 0) {
        set_err(errbuf, errbuf_sz, "failed to derive compaction subkeys");
        goto fail;
    }

    if (build_header(hdr,
                     store->opslimit,
                     store->memlimit,
                     store->salt,
                     new_file_id,
                     store->server_name,
                     new_hdr_key) != 0) {
        set_err(errbuf, errbuf_sz, "failed to build compacted history header");
        goto fail;
    }

    if (open_temp_sibling(store->path, tmp_path, sizeof(tmp_path), &tmp_fd) != 0) {
        set_err(errbuf, errbuf_sz, "failed to create temp history file: %s", strerror(errno));
        goto fail;
    }

    if (lock_fd_exclusive(tmp_fd) != 0) {
        set_err(errbuf, errbuf_sz, "failed to lock temp history file: %s", strerror(errno));
        goto fail;
    }

    if (write_all_fd(tmp_fd, hdr, sizeof(hdr)) != 0) {
        set_err(errbuf, errbuf_sz, "failed to write compacted header: %s", strerror(errno));
        goto fail;
    }

    if (pending_rec != NULL && store->count >= store->cap && store->cap > 0u) {
        start_idx = 1u;
    }

    for (i = start_idx; i < store->count; i++) {
        size_t slot = (store->head + i) % store->cap;
        if (encode_encrypted_record(enc_buf,
                                    sizeof(enc_buf),
                                    &enc_len,
                                    new_file_id,
                                    new_rec_key,
                                    seq,
                                    &store->ring[slot]) != 0 ||
            write_all_fd(tmp_fd, enc_buf, enc_len) != 0) {
            set_err(errbuf, errbuf_sz, "failed to write compacted record: %s", strerror(errno));
            goto fail;
        }
        seq++;
    }

    if (pending_rec != NULL) {
        if (encode_encrypted_record(enc_buf,
                                    sizeof(enc_buf),
                                    &enc_len,
                                    new_file_id,
                                    new_rec_key,
                                    seq,
                                    pending_rec) != 0 ||
            write_all_fd(tmp_fd, enc_buf, enc_len) != 0) {
            set_err(errbuf, errbuf_sz, "failed to write new record during compaction: %s", strerror(errno));
            goto fail;
        }
        seq++;
    }

    if (fsync(tmp_fd) != 0) {
        set_err(errbuf, errbuf_sz, "failed to fsync compacted history file: %s", strerror(errno));
        goto fail;
    }

    if (rename(tmp_path, store->path) != 0) {
        set_err(errbuf, errbuf_sz, "failed to atomically replace history file: %s", strerror(errno));
        goto fail;
    }

    if (fsync_parent_dir(store->path) != 0) {
        fprintf(stderr, "warning: fsync parent directory failed after history compaction: %s\n",
                strerror(errno));
    }

    if (store->fd >= 0) {
        (void)close(store->fd);
    }
    store->fd = tmp_fd;
    memcpy(store->file_id, new_file_id, sizeof(new_file_id));
    memcpy(store->header_mac_key, new_hdr_key, sizeof(new_hdr_key));
    memcpy(store->record_aead_key, new_rec_key, sizeof(new_rec_key));
    store->next_seq = seq;
    store->file_records = (size_t)seq;

    sodium_memzero(new_hdr_key, sizeof(new_hdr_key));
    sodium_memzero(new_rec_key, sizeof(new_rec_key));
    sodium_memzero(enc_buf, sizeof(enc_buf));
    return 0;

fail:
    if (tmp_fd >= 0) {
        (void)close(tmp_fd);
        (void)unlink(tmp_path);
    }
    sodium_memzero(new_hdr_key, sizeof(new_hdr_key));
    sodium_memzero(new_rec_key, sizeof(new_rec_key));
    sodium_memzero(enc_buf, sizeof(enc_buf));
    return -1;
}

int tc_generate_owner_key_file(const char *path, char *errbuf, size_t errbuf_sz) {
    uint8_t key[TC_OWNER_KEY_BYTES];
    int fd;

    if (path == NULL || path[0] == '\0') {
        set_err(errbuf, errbuf_sz, "owner key path is empty");
        return -1;
    }

    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        set_err(errbuf, errbuf_sz, "cannot create owner key file '%s': %s", path, strerror(errno));
        return -1;
    }

    if (fchmod(fd, 0600) != 0) {
        set_err(errbuf, errbuf_sz, "cannot chmod 0600 '%s': %s", path, strerror(errno));
        (void)close(fd);
        (void)unlink(path);
        return -1;
    }

    randombytes_buf(key, sizeof(key));
    if (write_all_fd(fd, key, sizeof(key)) != 0 || fsync(fd) != 0) {
        set_err(errbuf, errbuf_sz, "failed writing owner key file '%s': %s", path, strerror(errno));
        sodium_memzero(key, sizeof(key));
        (void)close(fd);
        (void)unlink(path);
        return -1;
    }

    sodium_memzero(key, sizeof(key));
    if (close(fd) != 0) {
        set_err(errbuf, errbuf_sz, "failed closing owner key file '%s': %s", path, strerror(errno));
        return -1;
    }
    (void)fsync_parent_dir(path);
    return 0;
}

int tc_read_secret_file(const char *path,
                        uint8_t *out,
                        size_t out_cap,
                        size_t *out_len,
                        size_t exact_len,
                        char *errbuf,
                        size_t errbuf_sz) {
    struct stat st;
    int fd;
    size_t sz;
    uint8_t extra;
    ssize_t extra_n;

    if (path == NULL || path[0] == '\0' || out == NULL || out_len == NULL) {
        set_err(errbuf, errbuf_sz, "invalid secret file arguments");
        return -1;
    }

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        set_err(errbuf, errbuf_sz, "cannot open secret file '%s': %s", path, strerror(errno));
        return -1;
    }

    if (fstat(fd, &st) != 0) {
        set_err(errbuf, errbuf_sz, "cannot stat secret file '%s': %s", path, strerror(errno));
        (void)close(fd);
        return -1;
    }

    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        set_err(errbuf, errbuf_sz, "secret file '%s' must be a regular file", path);
        (void)close(fd);
        return -1;
    }

    if ((st.st_mode & 0077) != 0) {
        set_err(errbuf,
                errbuf_sz,
                "secret file '%s' has insecure permissions (%04o); require owner-only (e.g. 0600)",
                path,
                (unsigned int)(st.st_mode & 0777));
        (void)close(fd);
        return -1;
    }

    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)out_cap) {
        set_err(errbuf, errbuf_sz, "secret file '%s' exceeds maximum allowed size", path);
        (void)close(fd);
        return -1;
    }

    sz = (size_t)st.st_size;
    if (exact_len > 0u && sz != exact_len) {
        set_err(errbuf,
                errbuf_sz,
                "secret file '%s' must be exactly %zu bytes (found %zu)",
                path,
                exact_len,
                sz);
        (void)close(fd);
        return -1;
    }

    if (sz > 0u && read_exact_fd(fd, out, sz) != 0) {
        sodium_memzero(out, out_cap);
        set_err(errbuf, errbuf_sz, "failed reading secret file '%s': %s", path, strerror(errno));
        (void)close(fd);
        return -1;
    }

    do {
        extra_n = read(fd, &extra, 1u);
    } while (extra_n < 0 && errno == EINTR);
    (void)close(fd);

    if (extra_n != 0) {
        sodium_memzero(out, out_cap);
        set_err(errbuf, errbuf_sz, "secret file '%s' changed during read", path);
        return -1;
    }

    *out_len = sz;
    return 0;
}

tc_history_store *tc_history_open_mem(size_t max_records, char *errbuf, size_t errbuf_sz) {
    tc_history_store *store;

    if (max_records > TC_HISTORY_HARD_MAX) {
        set_err(errbuf, errbuf_sz, "history limit %zu exceeds hard cap %u", max_records, TC_HISTORY_HARD_MAX);
        return NULL;
    }

    store = (tc_history_store *)calloc(1u, sizeof(*store));
    if (store == NULL) {
        set_err(errbuf, errbuf_sz, "out of memory allocating history store");
        return NULL;
    }
    store->fd = -1;
    store->cap = max_records;
    store->retention_secs = TC_HISTORY_DEFAULT_RETENTION_SECS;
    if (max_records > 0u) {
        store->ring = (tc_history_record *)calloc(max_records, sizeof(tc_history_record));
        if (store->ring == NULL) {
            free(store);
            set_err(errbuf, errbuf_sz, "out of memory allocating history ring");
            return NULL;
        }
    }
    return store;
}

tc_history_store *tc_history_open_file(const char *history_path,
                                       const char *owner_key_path,
                                       const uint8_t *history_pass,
                                       size_t history_pass_len,
                                       const char *server_name,
                                       size_t max_records,
                                       char *errbuf,
                                       size_t errbuf_sz) {
    tc_history_store *store = NULL;
    uint8_t owner_key[TC_OWNER_KEY_BYTES];
    uint8_t pass_key[32];
    uint8_t hdr[HIST_HEADER_TOTAL_BYTES];
    uint8_t expected_mac[32];
    uint8_t expected_srv_hash[32];
    size_t owner_key_len = 0u;
    size_t srv_len;
    int fd = -1;
    int created = 0;

    if (history_path == NULL || history_path[0] == '\0' ||
        owner_key_path == NULL || owner_key_path[0] == '\0' ||
        history_pass == NULL || history_pass_len == 0u ||
        server_name == NULL || server_name[0] == '\0') {
        set_err(errbuf, errbuf_sz, "missing required arguments for encrypted history");
        return NULL;
    }

    srv_len = strlen(server_name);
    if (srv_len > TC_SERVER_NAME_MAX) {
        set_err(errbuf, errbuf_sz, "server name too long for history binding");
        return NULL;
    }

    if (max_records == 0u || max_records > TC_HISTORY_HARD_MAX) {
        set_err(errbuf,
                errbuf_sz,
                "history limit must be between 1 and %u when history file is enabled",
                TC_HISTORY_HARD_MAX);
        return NULL;
    }

    if (tc_read_secret_file(owner_key_path,
                            owner_key,
                            sizeof(owner_key),
                            &owner_key_len,
                            TC_OWNER_KEY_BYTES,
                            errbuf,
                            errbuf_sz) != 0) {
        return NULL;
    }

    if (sodium_is_zero(owner_key, sizeof(owner_key)) ||
        (history_pass_len == sizeof(owner_key) &&
         sodium_memcmp(owner_key, history_pass, sizeof(owner_key)) == 0)) {
        sodium_memzero(owner_key, sizeof(owner_key));
        set_err(errbuf, errbuf_sz, "history owner key must be non-zero and independent");
        return NULL;
    }

    store = tc_history_open_mem(max_records, errbuf, errbuf_sz);
    if (store == NULL) {
        sodium_memzero(owner_key, sizeof(owner_key));
        return NULL;
    }

    store->path = (char *)malloc(strlen(history_path) + 1u);
    if (store->path == NULL) {
        set_err(errbuf, errbuf_sz, "out of memory copying history path");
        goto fail;
    }
    memcpy(store->path, history_path, strlen(history_path) + 1u);
    memcpy(store->server_name, server_name, srv_len + 1u);

    fd = open(history_path, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT) {
        fd = open(history_path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) {
            set_err(errbuf, errbuf_sz, "cannot create history file '%s': %s", history_path, strerror(errno));
            goto fail;
        }
        created = 1;
        if (fchmod(fd, 0600) != 0) {
            set_err(errbuf, errbuf_sz, "cannot chmod 0600 '%s': %s", history_path, strerror(errno));
            goto fail;
        }
    } else if (fd < 0) {
        set_err(errbuf, errbuf_sz, "cannot open history file '%s': %s", history_path, strerror(errno));
        goto fail;
    }

    if (lock_fd_exclusive(fd) != 0) {
        set_err(errbuf, errbuf_sz, "cannot acquire exclusive lock on history file '%s': %s",
                history_path, strerror(errno));
        goto fail;
    }

    struct stat current_path, opened_file;
    if (lstat(history_path, &current_path) != 0 || fstat(fd, &opened_file) != 0 ||
        current_path.st_dev != opened_file.st_dev || current_path.st_ino != opened_file.st_ino) {
        /* The archive may have been compacted before this lock was acquired. */
        created = 0;
        set_err(errbuf, errbuf_sz, "history file changed while locking; retry with one host");
        goto fail;
    }

    if (created) {
        store->opslimit = (uint64_t)crypto_pwhash_OPSLIMIT_MODERATE;
        store->memlimit = (uint64_t)crypto_pwhash_MEMLIMIT_MODERATE;
        randombytes_buf(store->salt, sizeof(store->salt));
        randombytes_buf(store->file_id, sizeof(store->file_id));

        if (crypto_pwhash(pass_key,
                          sizeof(pass_key),
                          (const char *)history_pass,
                          (unsigned long long)history_pass_len,
                          store->salt,
                          (unsigned long long)store->opslimit,
                          (size_t)store->memlimit,
                          crypto_pwhash_ALG_ARGON2ID13) != 0) {
            set_err(errbuf, errbuf_sz, "Argon2id key derivation failed (insufficient memory)");
            goto fail;
        }

        if (derive_master_key(store->master_key, owner_key, store->salt, pass_key) != 0 ||
            derive_file_subkeys(store->master_key,
                                store->file_id,
                                store->header_mac_key,
                                store->record_aead_key) != 0) {
            set_err(errbuf, errbuf_sz, "history key derivation failed");
            goto fail;
        }

        sodium_memzero(owner_key, sizeof(owner_key));
        sodium_memzero(pass_key, sizeof(pass_key));

        if (build_header(hdr,
                         store->opslimit,
                         store->memlimit,
                         store->salt,
                         store->file_id,
                         store->server_name,
                         store->header_mac_key) != 0) {
            set_err(errbuf, errbuf_sz, "failed to build history header");
            goto fail;
        }

        if (write_all_fd(fd, hdr, sizeof(hdr)) != 0 || fsync(fd) != 0) {
            set_err(errbuf, errbuf_sz, "failed initializing history file '%s': %s",
                    history_path, strerror(errno));
            goto fail;
        }
        (void)fsync_parent_dir(history_path);

        store->fd = fd;
        store->next_seq = 0u;
        store->file_records = 0u;
        return store;
    } else {
        struct stat st;
        uint32_t version;
        uint32_t kdf_alg;
        off_t file_size;
        off_t pos;
        uint64_t expected_seq = 0u;
        size_t max_allowed_records = max_records * 4u + 64u;

        if (fstat(fd, &st) != 0) {
            set_err(errbuf, errbuf_sz, "cannot stat history file '%s': %s", history_path, strerror(errno));
            goto fail;
        }
        if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
            set_err(errbuf, errbuf_sz, "history file '%s' must be a regular file", history_path);
            goto fail;
        }
        if ((st.st_mode & 0077) != 0) {
            set_err(errbuf,
                    errbuf_sz,
                    "history file '%s' has insecure permissions (%04o); require owner-only (0600)",
                    history_path,
                    (unsigned int)(st.st_mode & 0777));
            goto fail;
        }
        if (st.st_size < (off_t)HIST_HEADER_TOTAL_BYTES ||
            (uint64_t)st.st_size > (uint64_t)TC_HISTORY_MAX_FILE_BYTES) {
            set_err(errbuf, errbuf_sz, "history file '%s' size is invalid or exceeds limit", history_path);
            goto fail;
        }
        file_size = st.st_size;

        if (read_exact_fd(fd, hdr, sizeof(hdr)) != 0) {
            set_err(errbuf, errbuf_sz, "failed reading history header: %s", strerror(errno));
            goto fail;
        }

        if (memcmp(hdr, HIST_HEADER_MAGIC, HIST_HEADER_MAGIC_LEN) != 0) {
            set_err(errbuf, errbuf_sz, "invalid history file magic");
            goto fail;
        }
        version = get_be32(hdr + 8u);
        kdf_alg = get_be32(hdr + 12u);
        store->opslimit = get_be64(hdr + 16u);
        store->memlimit = get_be64(hdr + 24u);
        memcpy(store->salt, hdr + 32u, crypto_pwhash_SALTBYTES);
        memcpy(store->file_id, hdr + 48u, HIST_FILE_ID_BYTES);

        if (version != HIST_FORMAT_VERSION) {
            set_err(errbuf, errbuf_sz, "unsupported history format version %u", version);
            goto fail;
        }
        if (kdf_alg != (uint32_t)crypto_pwhash_ALG_ARGON2ID13) {
            set_err(errbuf, errbuf_sz, "unsupported history KDF algorithm");
            goto fail;
        }
        if (store->opslimit < (uint64_t)crypto_pwhash_OPSLIMIT_INTERACTIVE ||
            store->opslimit > (uint64_t)crypto_pwhash_OPSLIMIT_SENSITIVE * 2u ||
            store->memlimit < (uint64_t)crypto_pwhash_MEMLIMIT_INTERACTIVE ||
            store->memlimit > (uint64_t)crypto_pwhash_MEMLIMIT_SENSITIVE) {
            set_err(errbuf, errbuf_sz, "history KDF parameters outside safe bounds");
            goto fail;
        }

        if (crypto_pwhash(pass_key,
                          sizeof(pass_key),
                          (const char *)history_pass,
                          (unsigned long long)history_pass_len,
                          store->salt,
                          (unsigned long long)store->opslimit,
                          (size_t)store->memlimit,
                          crypto_pwhash_ALG_ARGON2ID13) != 0) {
            set_err(errbuf, errbuf_sz, "Argon2id key derivation failed");
            goto fail;
        }

        if (derive_master_key(store->master_key, owner_key, store->salt, pass_key) != 0 ||
            derive_file_subkeys(store->master_key,
                                store->file_id,
                                store->header_mac_key,
                                store->record_aead_key) != 0) {
            set_err(errbuf, errbuf_sz, "history key derivation failed");
            goto fail;
        }

        sodium_memzero(owner_key, sizeof(owner_key));
        sodium_memzero(pass_key, sizeof(pass_key));

        if (compute_header_mac(store->header_mac_key, hdr, expected_mac) != 0) {
            set_err(errbuf, errbuf_sz, "failed computing history header MAC");
            goto fail;
        }
        if (sodium_memcmp(expected_mac, hdr + 96u, 32u) != 0) {
            sodium_memzero(expected_mac, sizeof(expected_mac));
            set_err(errbuf,
                    errbuf_sz,
                    "history header authentication failed (wrong owner key, wrong history passphrase, or tampered file)");
            goto fail;
        }
        sodium_memzero(expected_mac, sizeof(expected_mac));

        if (compute_server_name_hash(store->header_mac_key, store->server_name, expected_srv_hash) != 0) {
            set_err(errbuf, errbuf_sz, "failed computing server name binding");
            goto fail;
        }
        if (sodium_memcmp(expected_srv_hash, hdr + 64u, 32u) != 0) {
            sodium_memzero(expected_srv_hash, sizeof(expected_srv_hash));
            set_err(errbuf, errbuf_sz, "history file is bound to a different server name");
            goto fail;
        }
        sodium_memzero(expected_srv_hash, sizeof(expected_srv_hash));

        pos = (off_t)HIST_HEADER_TOTAL_BYTES;
        while (pos < file_size) {
            uint8_t rec_hdr[HIST_REC_HDR_BYTES];
            uint8_t ct[HIST_REC_CT_MAX];
            uint8_t pt[HIST_REC_PT_MAX];
            uint8_t aad[HIST_REC_AAD_BYTES];
            uint64_t seq;
            uint32_t ct_len;
            unsigned long long pt_len = 0;
            size_t rem = (size_t)(file_size - pos);
            tc_history_record rec;
            uint16_t nick_len;
            uint16_t text_len;

            if (store->file_records >= max_allowed_records) {
                set_err(errbuf, errbuf_sz, "history file exceeds maximum allowed record count");
                goto fail;
            }

            if (rem < HIST_REC_HDR_BYTES) {
                set_err(errbuf, errbuf_sz, "incomplete history record header; archive was not modified");
                goto fail;
            }

            if (read_exact_fd(fd, rec_hdr, sizeof(rec_hdr)) != 0) {
                set_err(errbuf, errbuf_sz, "failed reading history record header: %s", strerror(errno));
                goto fail;
            }

            if (memcmp(rec_hdr, HIST_REC_MAGIC, HIST_REC_MAGIC_LEN) != 0) {
                set_err(errbuf, errbuf_sz, "corrupted history record magic at offset %lld", (long long)pos);
                goto fail;
            }
            seq = get_be64(rec_hdr + 4u);
            ct_len = get_be32(rec_hdr + 12u);

            if (seq != expected_seq) {
                set_err(errbuf, errbuf_sz, "history sequence mismatch at offset %lld", (long long)pos);
                goto fail;
            }
            if (ct_len < HIST_REC_CT_MIN || ct_len > HIST_REC_CT_MAX) {
                set_err(errbuf, errbuf_sz, "history record length out of bounds at offset %lld", (long long)pos);
                goto fail;
            }

            if (rem - HIST_REC_HDR_BYTES < (size_t)ct_len) {
                set_err(errbuf, errbuf_sz, "incomplete history record payload; archive was not modified");
                goto fail;
            }

            if (read_exact_fd(fd, ct, (size_t)ct_len) != 0) {
                set_err(errbuf, errbuf_sz, "failed reading history record ciphertext: %s", strerror(errno));
                goto fail;
            }

            build_record_aad(aad, store->file_id, seq, ct_len);
            if (crypto_aead_xchacha20poly1305_ietf_decrypt(pt,
                                                           &pt_len,
                                                           NULL,
                                                           ct,
                                                           (unsigned long long)ct_len,
                                                           aad,
                                                           sizeof(aad),
                                                           rec_hdr + 16u,
                                                           store->record_aead_key) != 0) {
                sodium_memzero(pt, sizeof(pt));
                set_err(errbuf,
                        errbuf_sz,
                        "history record authentication failed at sequence %llu (tampered or corrupted)",
                        (unsigned long long)seq);
                goto fail;
            }

            if (pt_len < HIST_REC_PT_MIN || pt_len > HIST_REC_PT_MAX) {
                sodium_memzero(pt, sizeof(pt));
                set_err(errbuf, errbuf_sz, "decrypted history record has invalid size");
                goto fail;
            }

            memset(&rec, 0, sizeof(rec));
            rec.timestamp = (int64_t)get_be64(pt);
            nick_len = get_be16(pt + 8u);
            text_len = get_be16(pt + 10u);

            if (nick_len == 0u || nick_len > TC_NICK_MAX ||
                text_len == 0u || text_len > TC_MSG_MAX ||
                (unsigned long long)(12u + (size_t)nick_len + (size_t)text_len) != pt_len) {
                sodium_memzero(pt, sizeof(pt));
                set_err(errbuf, errbuf_sz, "decrypted history record framing is invalid");
                goto fail;
            }

            rec.nick_len = nick_len;
            rec.text_len = text_len;
            memcpy(rec.nick, pt + 12u, nick_len);
            rec.nick[nick_len] = '\0';
            memcpy(rec.text, pt + 12u + nick_len, text_len);
            rec.text[text_len] = '\0';
            sodium_memzero(pt, sizeof(pt));

            ring_push(store, &rec);
            pos += (off_t)(HIST_REC_HDR_BYTES + (size_t)ct_len);
            expected_seq++;
            store->file_records++;
        }

        if (lseek(fd, pos, SEEK_SET) != pos) {
            set_err(errbuf, errbuf_sz, "failed seeking to end of history file: %s", strerror(errno));
            goto fail;
        }

        store->fd = fd;
        store->next_seq = expected_seq;

        if (store->file_records >= store->cap * 2u) {
            if (compact_history_file(store, NULL, errbuf, errbuf_sz) != 0) {
                goto fail;
            }
        }
        return store;
    }

fail:
    sodium_memzero(owner_key, sizeof(owner_key));
    sodium_memzero(pass_key, sizeof(pass_key));
    sodium_memzero(expected_mac, sizeof(expected_mac));
    sodium_memzero(expected_srv_hash, sizeof(expected_srv_hash));
    if (fd >= 0 && (store == NULL || store->fd != fd)) {
        (void)close(fd);
        if (created) {
            (void)unlink(history_path);
        }
    }
    tc_history_close(store);
    return NULL;
}

int tc_history_append(tc_history_store *store,
                      int64_t timestamp,
                      const char *nick,
                      size_t nick_len,
                      const char *text,
                      size_t text_len,
                      char *errbuf,
                      size_t errbuf_sz) {
    tc_history_record rec;

    if (store != NULL && store->poisoned) {
        set_err(errbuf, errbuf_sz, "history is locked after an I/O failure");
        return -1;
    }

    if (store == NULL) {
        return 0;
    }
    if (store->retention_secs == 0) {
        return 0;
    }
    if (nick == NULL || text == NULL ||
        nick_len == 0u || nick_len > TC_NICK_MAX ||
        text_len == 0u || text_len > TC_MSG_MAX) {
        set_err(errbuf, errbuf_sz, "history record field length out of bounds");
        return -1;
    }
    tc_history_prune(store, timestamp);

    memset(&rec, 0, sizeof(rec));
    rec.timestamp = timestamp;
    rec.nick_len = (uint16_t)nick_len;
    rec.text_len = (uint16_t)text_len;
    memcpy(rec.nick, nick, nick_len);
    rec.nick[nick_len] = '\0';
    memcpy(rec.text, text, text_len);
    rec.text[text_len] = '\0';

    if (store->fd >= 0) {
        if (store->file_records >= store->cap * 2u) {
            if (compact_history_file(store, &rec, errbuf, errbuf_sz) != 0) {
                sodium_memzero(&rec, sizeof(rec));
                return -1;
            }
        } else {
            uint8_t enc_buf[HIST_REC_HDR_BYTES + HIST_REC_CT_MAX];
            size_t enc_len = 0u;
            off_t start_off;

            if (encode_encrypted_record(enc_buf,
                                        sizeof(enc_buf),
                                        &enc_len,
                                        store->file_id,
                                        store->record_aead_key,
                                        store->next_seq,
                                        &rec) != 0) {
                sodium_memzero(enc_buf, sizeof(enc_buf));
                sodium_memzero(&rec, sizeof(rec));
                set_err(errbuf, errbuf_sz, "failed encrypting history record");
                return -1;
            }

            start_off = lseek(store->fd, 0, SEEK_END);
            if (start_off < 0) {
                sodium_memzero(enc_buf, sizeof(enc_buf));
                sodium_memzero(&rec, sizeof(rec));
                set_err(errbuf, errbuf_sz, "lseek failed on history file: %s", strerror(errno));
                return -1;
            }

            if ((uint64_t)start_off + (uint64_t)enc_len > (uint64_t)TC_HISTORY_MAX_FILE_BYTES) {
                sodium_memzero(enc_buf, sizeof(enc_buf));
                if (compact_history_file(store, &rec, errbuf, errbuf_sz) != 0) {
                    sodium_memzero(&rec, sizeof(rec));
                    return -1;
                }
            } else {
                if (write_all_fd(store->fd, enc_buf, enc_len) != 0 || fsync(store->fd) != 0) {
                    int saved = errno;
                    if (ftruncate(store->fd, start_off) != 0 ||
                        fsync(store->fd) != 0 ||
                        lseek(store->fd, start_off, SEEK_SET) != start_off)
                        store->poisoned = 1;
                    sodium_memzero(enc_buf, sizeof(enc_buf));
                    sodium_memzero(&rec, sizeof(rec));
                    set_err(errbuf, errbuf_sz, store->poisoned ?
                            "history write and rollback failed; stop and inspect the archive: %s" :
                            "history write failed and was rolled back: %s", strerror(saved));
                    return -1;
                }
                sodium_memzero(enc_buf, sizeof(enc_buf));
                store->next_seq++;
                store->file_records++;
            }
        }
    }

    ring_push(store, &rec);
    sodium_memzero(&rec, sizeof(rec));
    return 0;
}

int tc_parse_retention(const char *s, int64_t *out_secs) {
    if (s == NULL || out_secs == NULL || *s == '\0') {
        return -1;
    }
    if (strcmp(s, "0") == 0) {
        *out_secs = 0;
        return 0;
    }
    uint64_t val = 0u;
    const char *p = s;
    if (*p < '0' || *p > '9') {
        return -1;
    }
    while (*p >= '0' && *p <= '9') {
        uint64_t d = (uint64_t)(*p - '0');
        if (val > ((uint64_t)TC_HISTORY_MAX_RETENTION_SECS - d) / 10u) {
            return -1;
        }
        val = val * 10u + d;
        p++;
    }
    uint64_t mult = 0u;
    if (p[0] == '\0' && val == 0u) {
        *out_secs = 0;
        return 0;
    }
    if (p[1] != '\0') {
        return -1;
    }
    switch (p[0]) {
    case 's': case 'S': mult = 1u; break;
    case 'm': case 'M': mult = 60u; break;
    case 'h': case 'H': mult = 3600u; break;
    case 'd': case 'D': mult = 86400u; break;
    default: return -1;
    }
    if (val > (uint64_t)TC_HISTORY_MAX_RETENTION_SECS / mult) {
        return -1;
    }
    *out_secs = (int64_t)(val * mult);
    return 0;
}

void tc_history_prune(tc_history_store *store, int64_t now_ts) {
    if (store == NULL || store->ring == NULL || store->cap == 0u || store->count == 0u) {
        return;
    }
    if (store->retention_secs == 0) {
        sodium_memzero(store->ring, store->cap * sizeof(tc_history_record));
        store->head = 0u;
        store->count = 0u;
        return;
    }
    if (now_ts <= store->retention_secs) {
        return;
    }
    int64_t cutoff = now_ts - store->retention_secs;
    while (store->count > 0u && store->ring[store->head].timestamp < cutoff) {
        sodium_memzero(&store->ring[store->head], sizeof(tc_history_record));
        store->head = (store->head + 1u) % store->cap;
        store->count--;
    }
}

int tc_history_set_retention(tc_history_store *store,
                             int64_t retention_secs,
                             char *errbuf,
                             size_t errbuf_sz) {
    if (retention_secs < 0 || retention_secs > TC_HISTORY_MAX_RETENTION_SECS) {
        set_err(errbuf, errbuf_sz, "invalid history retention");
        return -1;
    }
    if (store == NULL) {
        return 0;
    }
    store->retention_secs = retention_secs;
    size_t before = store->count;
    tc_history_prune(store, (int64_t)time(NULL));
    if (store->fd >= 0 && store->count < before) {
        return compact_history_file(store, NULL, errbuf, errbuf_sz);
    }
    return 0;
}

size_t tc_history_count(const tc_history_store *store) {
    if (store == NULL) {
        return 0u;
    }
    return store->count;
}

int tc_history_get(const tc_history_store *store, size_t idx, tc_history_record *out) {
    size_t slot;
    if (store == NULL || out == NULL || idx >= store->count || store->cap == 0u) {
        return -1;
    }
    slot = (store->head + idx) % store->cap;
    *out = store->ring[slot];
    return 0;
}

void tc_history_close(tc_history_store *store) {
    if (store == NULL) {
        return;
    }
    if (store->fd >= 0) {
        (void)close(store->fd);
        store->fd = -1;
    }
    if (store->ring != NULL) {
        sodium_memzero(store->ring, store->cap * sizeof(tc_history_record));
        free(store->ring);
        store->ring = NULL;
    }
    if (store->path != NULL) {
        free(store->path);
        store->path = NULL;
    }
    sodium_memzero(store, sizeof(*store));
    free(store);
}
