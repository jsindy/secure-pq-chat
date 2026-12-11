#ifndef TC_RELAY_TLS_H
#define TC_RELAY_TLS_H
#include <openssl/ssl.h>
#include <stdint.h>
SSL_CTX *tc_relay_tls_host(uint8_t pin[32]);
/* pin must remain valid for the lifetime of the resulting SSL_CTX. */
SSL_CTX *tc_relay_tls_join(const uint8_t pin[32]);
int tc_relay_tls_is_hybrid(SSL *ssl);
#endif

