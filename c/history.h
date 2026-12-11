#ifndef TAILCAT_HISTORY_H
#define TAILCAT_HISTORY_H

#include <stddef.h>
#include <stdint.h>

#define TC_NICK_MAX 32u
#define TC_MSG_MAX 1024u
#define TC_SERVER_NAME_MAX 128u
#define TC_HISTORY_DEFAULT_MAX 100u
#define TC_HISTORY_HARD_MAX 500u
#define TC_HISTORY_MAX_FILE_BYTES (2u * 1024u * 1024u)
#define TC_OWNER_KEY_BYTES 32u
#define TC_HISTORY_DEFAULT_RETENTION_SECS (7ll * 24ll * 60ll * 60ll)
#define TC_HISTORY_MAX_RETENTION_SECS (3650ll * 24ll * 60ll * 60ll)

typedef struct {
    int64_t timestamp;
    uint16_t nick_len;
    uint16_t text_len;
    char nick[TC_NICK_MAX + 1u];
    char text[TC_MSG_MAX + 1u];
} tc_history_record;

typedef struct tc_history_store tc_history_store;

/* Generate a new 32-byte random owner key file with mode 0600 (fails if exists). */
int tc_generate_owner_key_file(const char *path, char *errbuf, size_t errbuf_sz);

/* Read a secret from a regular, non-symlink, owner-only (0600/0400) file.
 * If exact_len > 0, the file size must equal exact_len. */
int tc_read_secret_file(const char *path,
                        uint8_t *out,
                        size_t out_cap,
                        size_t *out_len,
                        size_t exact_len,
                        char *errbuf,
                        size_t errbuf_sz);

/* Create an in-memory bounded history store (max_records may be 0 to disable). */
tc_history_store *tc_history_open_mem(size_t max_records, char *errbuf, size_t errbuf_sz);

/* Open or create an encrypted ciphertext-only history file backed by a 32-byte
 * owner key file AND an independent history passphrase. */
tc_history_store *tc_history_open_file(const char *history_path,
                                       const char *owner_key_path,
                                       const uint8_t *history_pass,
                                       size_t history_pass_len,
                                       const char *server_name,
                                       size_t max_records,
                                       char *errbuf,
                                       size_t errbuf_sz);

/* Append a record to the store (and durably to disk if file-backed). */
int tc_history_append(tc_history_store *store,
                      int64_t timestamp,
                      const char *nick,
                      size_t nick_len,
                      const char *text,
                      size_t text_len,
                      char *errbuf,
                      size_t errbuf_sz);

/* Parse a retention duration string ("7d", "24h", "30m", "60s", or "0"). */
int tc_parse_retention(const char *s, int64_t *out_secs);

/* Configure history retention in seconds (0 disables history) and prune expired
 * records from memory and, if disk-backed, compact the archive. */
int tc_history_set_retention(tc_history_store *store,
                             int64_t retention_secs,
                             char *errbuf,
                             size_t errbuf_sz);

/* Drop any in-memory records older than now_ts - retention_secs. */
void tc_history_prune(tc_history_store *store, int64_t now_ts);

size_t tc_history_count(const tc_history_store *store);
int tc_history_get(const tc_history_store *store, size_t idx, tc_history_record *out);
void tc_history_close(tc_history_store *store);

#endif /* TAILCAT_HISTORY_H */
