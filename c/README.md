# secure-pq-chat (C17 edition)

Standalone native C17 implementation of the Tailcat v4 protocol ([RELAY-V4.md](../RELAY-V4.md)), 100% wire-compatible with the Go edition. No Go helper is required.

## Build

Requires OpenSSL 3.5+ (with `X25519MLKEM768` and `ML-KEM-768`), libsodium, json-c, and libcurl:

```sh
# Linux / pkg-config
make

# macOS (Homebrew)
make OPENSSL_PREFIX="$(brew --prefix openssl@3)" \
     SODIUM_PREFIX="$(brew --prefix libsodium)" \
     JSONC_PREFIX="$(brew --prefix json-c)"
```

All C sources compile warning-free under `-std=c17 -Wall -Wextra -Wconversion -Werror`, disable core dumps (`RLIMIT_CORE=0`), strip `SSLKEYLOGFILE`, zeroize sensitive buffers (`OPENSSL_cleanse` / `sodium_memzero`), and never write chat history to disk.

## Usage

```sh
./secure-pq-chat-c host
./secure-pq-chat-c join --nick bob
./secure-pq-chat-c keygen-id bob.id
```

## Local Verification

```sh
python3 test.py ./secure-pq-chat-c "$(brew --prefix openssl@3)/bin/openssl"
```
