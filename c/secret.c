#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#include "secret.h"

#include <errno.h>
#include <fcntl.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void set_err(char *buf, size_t sz, const char *msg) {
    if (buf && sz > 0) (void)snprintf(buf, sz, "%s", msg);
}

int tc_read_secret_file(const char *path,
                        uint8_t *out,
                        size_t out_cap,
                        size_t *out_len,
                        int strip_nl,
                        char *errbuf,
                        size_t errbuf_sz) {
    if (!path || !*path || !out || !out_len || out_cap == 0) {
        set_err(errbuf, errbuf_sz, "invalid arguments");
        return -1;
    }
    struct stat lst, fst;
    if (lstat(path, &lst) != 0) {
        set_err(errbuf, errbuf_sz, "cannot stat secret file");
        return -1;
    }
    if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        set_err(errbuf, errbuf_sz, "secret file must be a regular non-symlink file");
        return -1;
    }
    if ((lst.st_mode & 0077) != 0 || lst.st_uid != geteuid()) {
        set_err(errbuf, errbuf_sz, "secret file must be owner-only (0600 or 0400)");
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        set_err(errbuf, errbuf_sz, "cannot open secret file");
        return -1;
    }
    if (fstat(fd, &fst) != 0 ||
        fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino ||
        !S_ISREG(fst.st_mode) || (fst.st_mode & 0077) != 0 || fst.st_uid != geteuid()) {
        close(fd);
        set_err(errbuf, errbuf_sz, "secret file failed verification");
        return -1;
    }

    size_t used = 0;
    uint8_t extra = 0;
    for (;;) {
        size_t avail = (used < out_cap) ? (out_cap - used) : 0u;
        ssize_t r = (avail > 0) ? read(fd, out + used, avail) : read(fd, &extra, 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            sodium_memzero(out, out_cap);
            set_err(errbuf, errbuf_sz, "read error");
            return -1;
        }
        if (r == 0) break;
        if (avail == 0) {
            /* Allow up to 2 trailing CRLF bytes when strip_nl is enabled. */
            if (strip_nl && (extra == '\r' || extra == '\n')) continue;
            close(fd);
            sodium_memzero(out, out_cap);
            set_err(errbuf, errbuf_sz, "secret file too large");
            return -1;
        }
        used += (size_t)r;
    }
    close(fd);

    if (strip_nl && used > 0 && out[used - 1u] == '\n') {
        used--;
        if (used > 0 && out[used - 1u] == '\r') used--;
    }
    *out_len = used;
    return 0;
}

static int hex_nibble(uint8_t c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static int decode_hex32(const uint8_t *hex, size_t len, uint8_t out[32]) {
    if (len != 64u) return -1;
    for (size_t i = 0; i < 32u; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

int tc_generate_identity_file(const char *path, uint8_t pub_out[32], char *errbuf, size_t errbuf_sz) {
    if (!path || !*path || !pub_out) {
        set_err(errbuf, errbuf_sz, "invalid arguments");
        return -1;
    }
    uint8_t seed[32], sk[crypto_sign_ed25519_SECRETKEYBYTES];
    randombytes_buf(seed, sizeof(seed));
    if (crypto_sign_ed25519_seed_keypair(pub_out, sk, seed) != 0) {
        sodium_memzero(seed, sizeof(seed));
        sodium_memzero(sk, sizeof(sk));
        set_err(errbuf, errbuf_sz, "ed25519 keygen failed");
        return -1;
    }
    sodium_memzero(sk, sizeof(sk));

    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        sodium_memzero(seed, sizeof(seed));
        set_err(errbuf, errbuf_sz, "cannot create identity file (already exists or permission error)");
        return -1;
    }
    int ok = (fchmod(fd, 0600) == 0);
    size_t off = 0;
    while (ok && off < sizeof(seed)) {
        ssize_t w = write(fd, seed + off, sizeof(seed) - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = 0;
        } else {
            off += (size_t)w;
        }
    }
    if (ok && fsync(fd) != 0) ok = 0;
    if (close(fd) != 0) ok = 0;
    sodium_memzero(seed, sizeof(seed));
    if (!ok) {
        (void)unlink(path);
        sodium_memzero(pub_out, 32);
        set_err(errbuf, errbuf_sz, "failed writing identity file");
        return -1;
    }
    return 0;
}

int tc_load_identity_seed(const char *path, uint8_t seed_out[32], char *errbuf, size_t errbuf_sz) {
    uint8_t raw[128];
    size_t len = 0;
    if (tc_read_secret_file(path, raw, sizeof(raw), &len, 0, errbuf, errbuf_sz) != 0) {
        return -1;
    }
    int rc = -1;
    if (len == 32u) {
        memcpy(seed_out, raw, 32u);
        rc = 0;
    } else {
        size_t tlen = len;
        if (tlen > 0 && raw[tlen - 1u] == '\n') {
            tlen--;
            if (tlen > 0 && raw[tlen - 1u] == '\r') tlen--;
        }
        if (tlen == 64u && decode_hex32(raw, tlen, seed_out) == 0) {
            rc = 0;
        } else {
            set_err(errbuf, errbuf_sz, "identity file must contain 32 raw bytes or 64 hex chars");
        }
    }
    sodium_memzero(raw, sizeof(raw));
    if (rc == 0 && sodium_is_zero(seed_out, 32u)) {
        sodium_memzero(seed_out, 32u);
        set_err(errbuf, errbuf_sz, "identity seed must not be all zeros");
        return -1;
    }
    return rc;
}

int tc_load_trusted_peers(const char *path, tc_trusted_peers *out, char *errbuf, size_t errbuf_sz) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    uint8_t *buf = malloc(65536u);
    if (!buf) {
        set_err(errbuf, errbuf_sz, "out of memory");
        return -1;
    }
    size_t len = 0;
    if (tc_read_secret_file(path, buf, 65535u, &len, 0, errbuf, errbuf_sz) != 0) {
        free(buf);
        return -1;
    }
    buf[len] = '\0';

    size_t pos = 0;
    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t line_end = pos;
        if (pos < len && buf[pos] == '\n') pos++;
        while (line_start < line_end && (buf[line_start] == ' ' || buf[line_start] == '\t' || buf[line_start] == '\r'))
            line_start++;
        while (line_end > line_start && (buf[line_end - 1u] == ' ' || buf[line_end - 1u] == '\t' || buf[line_end - 1u] == '\r'))
            line_end--;
        if (line_start == line_end || buf[line_start] == '#') continue;

        size_t tok_end = line_start;
        while (tok_end < line_end && buf[tok_end] != ' ' && buf[tok_end] != '\t') tok_end++;
        uint8_t pk[32];
        if (decode_hex32(buf + line_start, tok_end - line_start, pk) != 0 || sodium_is_zero(pk, 32u)) {
            free(buf);
            memset(out, 0, sizeof(*out));
            set_err(errbuf, errbuf_sz, "invalid Ed25519 hex public key in trusted peers file");
            return -1;
        }
        if (out->count >= TC_TRUSTED_PEERS_MAX) {
            free(buf);
            memset(out, 0, sizeof(*out));
            set_err(errbuf, errbuf_sz, "too many trusted peers");
            return -1;
        }
        memcpy(out->keys[out->count++], pk, 32u);
    }
    free(buf);
    return 0;
}

int tc_is_trusted_peer(const tc_trusted_peers *tp, const uint8_t id_pub[32]) {
    if (!tp || !id_pub || tp->count == 0) return 0;
    unsigned matched = 0;
    for (size_t i = 0; i < tp->count; i++) {
        if (sodium_memcmp(tp->keys[i], id_pub, 32u) == 0) matched |= 1u;
    }
    return matched != 0;
}
