#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#include "session.h"
#include "relay_map.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int valid_single_line(const char *s) {
    if (!s) return 1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '\r' || *p == '\n') return 0;
    }
    return 1;
}

static int valid_nick_str(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > TC_NICK_MAX) return 0;
    if (s[0] == '#' || s[0] == '@' || s[0] == '*') return 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c < 0x21u || c > 0x7eu) return 0;
    }
    return 1;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *src, uint8_t *out, size_t max_bytes, size_t *out_len) {
    size_t n = strlen(src);
    if (n == 0 || (n & 1u) != 0 || (n / 2u) > max_bytes) return -1;
    for (size_t i = 0; i < n / 2u; i++) {
        int hi = hex_val(src[i * 2u]);
        int lo = hex_val(src[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n / 2u;
    return 0;
}

static void hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hd[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2u]     = hd[(in[i] >> 4) & 0x0fu];
        out[i * 2u + 1] = hd[in[i] & 0x0fu];
    }
    out[len * 2u] = '\0';
}

int tc_default_session_path(const char *filename, char *out, size_t out_cap) {
    if (!filename || !*filename || !out || out_cap < 32u) return -1;
    const char *xdg = getenv("XDG_CONFIG_HOME");
    int n = 0;
    if (xdg && xdg[0] == '/') {
        n = snprintf(out, out_cap, "%s/secure-pq-chat/%s", xdg, filename);
    } else {
        const char *home = getenv("HOME");
        if (!home || !*home) return -1;
        n = snprintf(out, out_cap, "%s/.config/secure-pq-chat/%s", home, filename);
    }
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

static int ensure_dir_0700(const char *dir) {
    if (!dir || !*dir) return -1;
    char tmp[1024];
    size_t len = strlen(dir);
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, dir, len + 1u);
    for (size_t i = 1u; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
    int dfd = open(tmp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -1;
    struct stat st;
    int ok = (fstat(dfd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid());
    if (ok && (st.st_mode & 0077) != 0 && fchmod(dfd, 0700) != 0) ok = 0;
    close(dfd);
    return ok ? 0 : -1;
}

static int write_private_atomic(const char *path, const uint8_t *data, size_t len) {
    if (!path || !*path || !data || len == 0) return -1;
    const char *slash = strrchr(path, '/');
    char dir[1024];
    const char *base = path;
    if (slash) {
        size_t dlen = (size_t)(slash - path);
        if (dlen == 0) {
            dir[0] = '/'; dir[1] = '\0';
        } else {
            if (dlen >= sizeof(dir)) return -1;
            memcpy(dir, path, dlen);
            dir[dlen] = '\0';
        }
        base = slash + 1;
    } else {
        dir[0] = '.'; dir[1] = '\0';
    }
    if (ensure_dir_0700(dir) != 0) return -1;

    uint8_t rnd[8];
    char rhex[17];
    randombytes_buf(rnd, sizeof(rnd));
    hex_encode(rnd, sizeof(rnd), rhex);
    char tmp[1280];
    int tn = snprintf(tmp, sizeof(tmp), "%s/.%s.tmp.%s", dir, base, rhex);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return -1;

    int fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int ok = (fchmod(fd, 0600) == 0);
    size_t off = 0;
    while (ok && off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = 0;
        } else {
            off += (size_t)w;
        }
    }
    if (ok && fsync(fd) != 0) ok = 0;
    if (close(fd) != 0) ok = 0;
    if (!ok || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    return 0;
}

void tc_delete_private_file(const char *path) {
    if (!path || !*path) return;
    struct stat lst;
    if (lstat(path, &lst) == 0 && !S_ISLNK(lst.st_mode) && S_ISREG(lst.st_mode) && lst.st_uid == geteuid()) {
        int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            struct stat fst;
            if (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode) &&
                fst.st_dev == lst.st_dev && fst.st_ino == lst.st_ino && fst.st_uid == geteuid() &&
                fst.st_size > 0 && fst.st_size <= 65536) {
                uint8_t z[512];
                memset(z, 0, sizeof(z));
                size_t rem = (size_t)fst.st_size;
                while (rem > 0) {
                    size_t chunk = rem > sizeof(z) ? sizeof(z) : rem;
                    ssize_t w = write(fd, z, chunk);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (w == 0) break;
                    rem -= (size_t)w;
                }
                (void)fsync(fd);
            }
            close(fd);
        }
    }
    (void)unlink(path);
}

void tc_format_expiry_remaining(uint64_t expires, uint64_t now, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    if (expires <= now) {
        (void)snprintf(out, out_cap, "expired");
        return;
    }
    uint64_t rem = expires - now;
    uint64_t days = rem / 86400u;
    uint64_t hours = (rem % 86400u) / 3600u;
    uint64_t mins = (rem % 3600u) / 60u;
    if (days > 0) (void)snprintf(out, out_cap, "%llud %lluh", (unsigned long long)days, (unsigned long long)hours);
    else if (hours > 0) (void)snprintf(out, out_cap, "%lluh %llum", (unsigned long long)hours, (unsigned long long)mins);
    else (void)snprintf(out, out_cap, "%llum", (unsigned long long)(mins > 0 ? mins : 1u));
}

void tc_saved_client_session_clear(tc_saved_client_session *s) {
    if (s) OPENSSL_cleanse(s, sizeof(*s));
}

void tc_saved_host_state_clear(tc_saved_host_state *h) {
    if (h) OPENSSL_cleanse(h, sizeof(*h));
}

int tc_save_client_session(const char *path, const tc_saved_client_session *s) {
    if (!path || !*path || !s || !valid_nick_str(s->nick) || !s->invite[0]) return -1;
    if (!valid_single_line(s->invite) || !valid_single_line(s->relay_map) || !valid_single_line(s->relay_ca) ||
        !valid_single_line(s->identity_file) || !valid_single_line(s->trusted_peers)) return -1;

    char buf[4096];
    int n = snprintf(buf, sizeof(buf),
                     "v=1\nnick=%s\ninvite=%s\nrelay_map=%s\nrelay_ca=%s\nidentity_file=%s\ntrusted_peers=%s\nrelay_only=%d\np2p_lan=%d\n",
                     s->nick, s->invite, s->relay_map, s->relay_ca,
                     s->identity_file, s->trusted_peers,
                     s->relay_only ? 1 : 0, s->p2p_lan ? 1 : 0);
    int rc = -1;
    if (n > 0 && (size_t)n < sizeof(buf)) {
        rc = write_private_atomic(path, (const uint8_t *)buf, (size_t)n);
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    return rc;
}

static int copy_field(char *dst, size_t dst_cap, const char *val, size_t vlen) {
    if (vlen >= dst_cap) return -1;
    memcpy(dst, val, vlen);
    dst[vlen] = '\0';
    return 0;
}

int tc_load_client_session(const char *path, uint64_t now,
                           tc_saved_client_session *out,
                           tc_relay_invite *inv_out,
                           uint8_t room_key_out[TC_ROOM_KEY_BYTES],
                           int *has_room_key_out) {
    if (!path || !out || !inv_out || !room_key_out || !has_room_key_out) return -1;
    memset(out, 0, sizeof(*out));
    memset(inv_out, 0, sizeof(*inv_out));
    memset(room_key_out, 0, TC_ROOM_KEY_BYTES);
    *has_room_key_out = 0;
    (void)snprintf(out->relay_map, sizeof(out->relay_map), "%s", TC_RELAY_MAP_URL);

    uint8_t *raw = malloc(8192u);
    if (!raw) return -1;
    size_t rlen = 0;
    char err[128];
    if (tc_read_secret_file(path, raw, 8191u, &rlen, 0, err, sizeof(err)) != 0) {
        free(raw);
        return -1;
    }
    raw[rlen] = '\0';

    int ver_ok = 0, field_err = 0;
    size_t pos = 0;
    while (pos < rlen) {
        size_t start = pos;
        while (pos < rlen && raw[pos] != '\n') pos++;
        size_t end = pos;
        if (pos < rlen && raw[pos] == '\n') pos++;
        while (end > start && (raw[end - 1u] == '\r' || raw[end - 1u] == ' ' || raw[end - 1u] == '\t')) end--;
        while (start < end && (raw[start] == ' ' || raw[start] == '\t')) start++;
        if (start == end || raw[start] == '#') continue;
        const char *line = (const char *)(raw + start);
        size_t llen = end - start;
        const char *eq = memchr(line, '=', llen);
        if (!eq) continue;
        size_t klen = (size_t)(eq - line);
        const char *val = eq + 1;
        size_t vlen = llen - klen - 1u;
        if (klen == 1u && line[0] == 'v') {
            ver_ok = (vlen == 1u && val[0] == '1');
        } else if (klen == 4u && memcmp(line, "nick", 4u) == 0) {
            if (copy_field(out->nick, sizeof(out->nick), val, vlen) != 0) field_err = 1;
        } else if (klen == 6u && memcmp(line, "invite", 6u) == 0) {
            if (copy_field(out->invite, sizeof(out->invite), val, vlen) != 0) field_err = 1;
        } else if (klen == 9u && memcmp(line, "relay_map", 9u) == 0 && vlen > 0) {
            if (copy_field(out->relay_map, sizeof(out->relay_map), val, vlen) != 0) field_err = 1;
        } else if (klen == 8u && memcmp(line, "relay_ca", 8u) == 0) {
            if (copy_field(out->relay_ca, sizeof(out->relay_ca), val, vlen) != 0) field_err = 1;
        } else if (klen == 13u && memcmp(line, "identity_file", 13u) == 0) {
            if (copy_field(out->identity_file, sizeof(out->identity_file), val, vlen) != 0) field_err = 1;
        } else if (klen == 13u && memcmp(line, "trusted_peers", 13u) == 0) {
            if (copy_field(out->trusted_peers, sizeof(out->trusted_peers), val, vlen) != 0) field_err = 1;
        } else if (klen == 10u && memcmp(line, "relay_only", 10u) == 0) {
            out->relay_only = (vlen == 1u && val[0] == '1');
        } else if (klen == 7u && memcmp(line, "p2p_lan", 7u) == 0) {
            out->p2p_lan = (vlen == 1u && val[0] == '1');
        }
    }
    OPENSSL_cleanse(raw, 8192u);
    free(raw);

    if (!ver_ok || field_err || !valid_nick_str(out->nick) || !out->invite[0] ||
        tc_invite_parse_with_room_key(out->invite, now, inv_out, room_key_out, has_room_key_out) != 0) {
        tc_saved_client_session_clear(out);
        OPENSSL_cleanse(inv_out, sizeof(*inv_out));
        OPENSSL_cleanse(room_key_out, TC_ROOM_KEY_BYTES);
        *has_room_key_out = 0;
        return -1;
    }
    return 0;
}

int tc_save_host_state(const char *path, const tc_saved_host_state *h) {
    if (!path || !*path || !h || h->region == 0 || h->tls_cert_der_len == 0 ||
        h->tls_cert_der_len > TC_HOST_CERT_DER_MAX) return -1;
    if (!valid_single_line(h->relay_map) || !valid_single_line(h->relay_ca)) return -1;

    char adm_hex[65], derp_hex[65], seed_hex[65];
    char *cert_hex = malloc(h->tls_cert_der_len * 2u + 1u);
    char *buf = malloc(16384u);
    if (!cert_hex || !buf) {
        free(cert_hex);
        free(buf);
        return -1;
    }
    hex_encode(h->admission_secret, 32u, adm_hex);
    hex_encode(h->derp_priv, 32u, derp_hex);
    hex_encode(h->tls_ed25519_seed, 32u, seed_hex);
    hex_encode(h->tls_cert_der, h->tls_cert_der_len, cert_hex);

    int n = snprintf(buf, 16384u,
                     "v=1\nregion=%u\nexpires=%llu\nadmission_secret=%s\nderp_priv=%s\ntls_ed25519_seed=%s\ntls_cert_der=%s\nrelay_map=%s\nrelay_ca=%s\nrelay_only=%d\np2p_lan=%d\n",
                     (unsigned)h->region, (unsigned long long)h->expires,
                     adm_hex, derp_hex, seed_hex, cert_hex,
                     h->relay_map, h->relay_ca,
                     h->relay_only ? 1 : 0, h->p2p_lan ? 1 : 0);
    int rc = -1;
    if (n > 0 && (size_t)n < 16384u) {
        rc = write_private_atomic(path, (const uint8_t *)buf, (size_t)n);
    }
    OPENSSL_cleanse(adm_hex, sizeof(adm_hex));
    OPENSSL_cleanse(derp_hex, sizeof(derp_hex));
    OPENSSL_cleanse(seed_hex, sizeof(seed_hex));
    OPENSSL_cleanse(cert_hex, h->tls_cert_der_len * 2u + 1u);
    OPENSSL_cleanse(buf, 16384u);
    free(cert_hex);
    free(buf);
    return rc;
}

int tc_load_host_state(const char *path, uint64_t now, tc_saved_host_state *out) {
    if (!path || !out) return -1;
    memset(out, 0, sizeof(*out));
    (void)snprintf(out->relay_map, sizeof(out->relay_map), "%s", TC_RELAY_MAP_URL);

    uint8_t *raw = malloc(16384u);
    if (!raw) return -1;
    size_t rlen = 0;
    char err[128];
    if (tc_read_secret_file(path, raw, 16383u, &rlen, 0, err, sizeof(err)) != 0) {
        free(raw);
        return -1;
    }
    raw[rlen] = '\0';

    int ver_ok = 0, field_err = 0;
    size_t pos = 0;
    while (pos < rlen) {
        size_t start = pos;
        while (pos < rlen && raw[pos] != '\n') pos++;
        size_t end = pos;
        if (pos < rlen && raw[pos] == '\n') pos++;
        while (end > start && (raw[end - 1u] == '\r' || raw[end - 1u] == ' ' || raw[end - 1u] == '\t')) end--;
        while (start < end && (raw[start] == ' ' || raw[start] == '\t')) start++;
        if (start == end || raw[start] == '#') continue;
        const char *line = (const char *)(raw + start);
        size_t llen = end - start;
        const char *eq = memchr(line, '=', llen);
        if (!eq) continue;
        size_t klen = (size_t)(eq - line);
        const char *val = eq + 1;
        size_t vlen = llen - klen - 1u;

        char vbuf[8194];
        if (vlen >= sizeof(vbuf)) { field_err = 1; continue; }
        memcpy(vbuf, val, vlen);
        vbuf[vlen] = '\0';

        if (klen == 1u && line[0] == 'v') {
            ver_ok = (vlen == 1u && vbuf[0] == '1');
        } else if (klen == 6u && memcmp(line, "region", 6u) == 0) {
            if (vlen > 0 && vbuf[0] >= '0' && vbuf[0] <= '9') {
                char *ep = NULL;
                errno = 0;
                unsigned long v = strtoul(vbuf, &ep, 10);
                if (errno == 0 && ep && ep != vbuf && *ep == '\0' && v >= 1ul && v <= 65535ul)
                    out->region = (uint16_t)v;
                else
                    field_err = 1;
            } else {
                field_err = 1;
            }
        } else if (klen == 7u && memcmp(line, "expires", 7u) == 0) {
            if (vlen > 0 && vbuf[0] >= '0' && vbuf[0] <= '9') {
                char *ep = NULL;
                errno = 0;
                unsigned long long v = strtoull(vbuf, &ep, 10);
                if (errno == 0 && ep && ep != vbuf && *ep == '\0')
                    out->expires = (uint64_t)v;
                else
                    field_err = 1;
            } else {
                field_err = 1;
            }
        } else if (klen == 16u && memcmp(line, "admission_secret", 16u) == 0) {
            size_t dl = 0;
            if (hex_decode(vbuf, out->admission_secret, 32u, &dl) != 0 || dl != 32u) {
                memset(out->admission_secret, 0, 32u);
                field_err = 1;
            }
        } else if (klen == 9u && memcmp(line, "derp_priv", 9u) == 0) {
            size_t dl = 0;
            if (hex_decode(vbuf, out->derp_priv, 32u, &dl) != 0 || dl != 32u) {
                memset(out->derp_priv, 0, 32u);
                field_err = 1;
            }
        } else if (klen == 16u && memcmp(line, "tls_ed25519_seed", 16u) == 0) {
            size_t dl = 0;
            if (hex_decode(vbuf, out->tls_ed25519_seed, 32u, &dl) != 0 || dl != 32u) {
                memset(out->tls_ed25519_seed, 0, 32u);
                field_err = 1;
            }
        } else if (klen == 12u && memcmp(line, "tls_cert_der", 12u) == 0) {
            size_t dl = 0;
            if (hex_decode(vbuf, out->tls_cert_der, sizeof(out->tls_cert_der), &dl) == 0)
                out->tls_cert_der_len = dl;
            else
                field_err = 1;
        } else if (klen == 9u && memcmp(line, "relay_map", 9u) == 0 && vlen > 0) {
            if (copy_field(out->relay_map, sizeof(out->relay_map), vbuf, vlen) != 0) field_err = 1;
        } else if (klen == 8u && memcmp(line, "relay_ca", 8u) == 0) {
            if (copy_field(out->relay_ca, sizeof(out->relay_ca), vbuf, vlen) != 0) field_err = 1;
        } else if (klen == 10u && memcmp(line, "relay_only", 10u) == 0) {
            out->relay_only = (vlen == 1u && vbuf[0] == '1');
        } else if (klen == 7u && memcmp(line, "p2p_lan", 7u) == 0) {
            out->p2p_lan = (vlen == 1u && vbuf[0] == '1');
        }
        OPENSSL_cleanse(vbuf, vlen);
    }
    OPENSSL_cleanse(raw, 16384u);
    free(raw);

    if (!ver_ok || field_err || out->region == 0 || out->expires <= now ||
        out->expires - now > TC_RELAY_INVITE_MAX_FUTURE ||
        sodium_is_zero(out->admission_secret, 32u) ||
        sodium_is_zero(out->derp_priv, 32u) ||
        sodium_is_zero(out->tls_ed25519_seed, 32u) ||
        out->tls_cert_der_len == 0) {
        tc_saved_host_state_clear(out);
        return -1;
    }
    return 0;
}
