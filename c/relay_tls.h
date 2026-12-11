#ifndef TC_RELAY_TLS_H
#define TC_RELAY_TLS_H
#include <stdint.h>
#include <openssl/ssl.h>
SSL_CTX *tc_relay_tls_host(uint8_t pin[32]);
SSL_CTX *tc_relay_tls_join(const uint8_t pin[32]);
int tc_relay_tls_is_hybrid(SSL *ssl);
int tc_relay_tls_export_p2p_key(SSL *ssl, uint8_t out[32]);
#endif
