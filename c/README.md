# secure-pq-chat (C edition)

Standalone native C. For shared relay rooms and invite-only setup see [relay-mode setup](../RELAY-V3.md). No Go helper is required.

Build with OpenSSL 3.5+, libsodium, json-c, and libcurl:

```sh
make
# Homebrew without pkg-config:
make OPENSSL_PREFIX="$(brew --prefix openssl@3)" SODIUM_PREFIX="$(brew --prefix libsodium)" JSONC_PREFIX="$(brew --prefix json-c)"
```

The separate `direct-host` / `direct-join` modes are for local or trusted-LAN use and require TLS certificate setup. They do not speak the Go legacy WireGuard protocol. Use `host` and `join` for interoperable relay mode.

## Host retention

Both `host` modes retain public-room history for **7 days** by default (`--retention 7d` in relay `host` mode; accepts `Nd`, `Nh`, `Nm`, `Ns`, or `0` to disable history). Expired records are pruned from memory and compacted out of encrypted disk archives.

## Optional persistent host history

```sh
umask 077
mkdir -p keys logs
./secure-pq-chat-c keygen keys/history.key
./secure-pq-chat-c direct-host 4848 my-room keys/join.txt keys/server.crt keys/server.key \
  logs/room.enc keys/history.key keys/unlock.txt
```

Put a different strong passphrase in the private unlock file. Both the 256-bit history key and history unlock passphrase are needed to recover the archive; the join password alone never opens it. Store the key and passphrase separately from archive backups. The host only persists authenticated ciphertext protected by 256-bit symmetric encryption. An unlocked or compromised host can read it. One host process per archive; replacing a file with an older valid encrypted copy isn't detected without an external trusted record.

Authenticated members see bounded recent `#general` history; PQ E2EE direct messages (`/dm`) are never written to disk. The client app doesn't persist messages. Terminal scrollback, redirection, or copies outside the app can still retain the display.

```sh
python3 test.py ./secure-pq-chat-c /path/to/openssl
```

The test uses loopback and disposable local credentials. Do not include binaries, logs, key material, or certificates in a source archive.

