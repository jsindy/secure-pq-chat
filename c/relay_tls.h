#ifndef TC_RELAY_TLS_H
#define TC_RELAY_TLS_H
#include <stddef.h>
#include <stdint.h>
#include <openssl/ssl.h>
SSL_CTX *tc_relay_tls_host(uint8_t pin[32]);
/* Leaf is valid for 7 days, or never expires (RFC 5280 99991231235959Z) if persistent. */
SSL_CTX *tc_relay_tls_host_ex(int persistent, uint8_t pin[32], uint8_t ed_seed_out[32],
                              uint8_t *cert_der_out, size_t cert_der_cap, size_t *cert_der_len_out);
SSL_CTX *tc_relay_tls_host_load(const uint8_t ed_seed[32],
                                const uint8_t *cert_der, size_t cert_der_len,
                                uint8_t pin_out[32]);
SSL_CTX *tc_relay_tls_join(const uint8_t pin[32]);
int tc_relay_tls_is_hybrid(SSL *ssl);
int tc_relay_tls_export_p2p_key(SSL *ssl, uint8_t out[32]);
#endif
