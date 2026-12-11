# secure-pq-chat

Minimal, auditable **post-quantum peer-to-peer terminal chat** with wire-compatible **Go** and standalone **native C17** implementations. No accounts, no central control plane, and no open firewall ports.

Originally forked from [tailscale/tailcat](https://github.com/tailscale/tailcat), `secure-pq-chat` builds on its zero-config DERP relay and NAT-traversal foundation to deliver a standalone post-quantum chat protocol, end-to-end encrypted direct messages, an IRC-style terminal UI, and a wire-compatible native C17 edition.

## Highlights

- **Mandatory Post-Quantum Transport**: Every connection enforces TLS 1.3 with hybrid **X25519MLKEM768** key exchange and pins the host's ephemeral Ed25519 leaf certificate SHA-256 digest inside the invite token. Non-PQ handshakes and certificate mismatches are rejected unconditionally.
- **Direct P2P with Automatic Relay Fallback**: Bootstraps over HTTPS DERP relays (zero open ports required) and performs dual-stack **IPv4/IPv6 UDP hole punching** via STUN to upgrade to direct peer-to-peer UDP whenever NAT permits, falling back transparently to the encrypted relay otherwise.
- **End-to-End Encrypted PQ Direct Messages (`/dm`)**: Peers in a room can open private 1-on-1 DM sessions with an independent **X25519 + ML-KEM-768** key exchange, **AES-256-GCM** per-message encryption, and a short authentication string (`XXXX-XXXX`) for out-of-band verification. Even the room host cannot decrypt DM content.
- **IRC-Style Terminal UI**: Split scrolling message log, `#general` + DM tabs (`Tab`, `Ctrl-N`, `Ctrl-P`), per-user colored nicknames, live `P2P`/`DERP` status indicator, and a fixed bottom input & shortcut bar on TTYs (falls back cleanly to plain text when piped).
- **Wire-Compatible Go & Native C Editions**: Go and C hosts and clients interoperate seamlessly in the same room using the `tc3.` invite format and binary framing (see [RELAY-V3.md](RELAY-V3.md)).
- **Privacy-First History**: Clients never write messages to disk. Hosts default to a bounded in-memory replay buffer with 7-day retention (`--retention 7d`) and optionally support encrypted disk archives protected by an independent 256-bit owner key and separate unlock passphrase.

## Quick Start

### Build

**Go edition** (Go 1.24+ / toolchain in `go.mod`):

```sh
go build -o secure-pq-chat ./go
```

**Native C edition** (OpenSSL 3.5+, libsodium, json-c, libcurl — see [c/README.md](c/README.md)):

```sh
# Linux / pkg-config
make -C c

# macOS (Homebrew)
make -C c \
  OPENSSL_PREFIX="$(brew --prefix openssl@3)" \
  SODIUM_PREFIX="$(brew --prefix libsodium)" \
  JSONC_PREFIX="$(brew --prefix json-c)"
```

### Host a Room

Either the Go binary or the C binary can host:

```sh
./secure-pq-chat host
# or:
./c/secure-pq-chat-c host
```

You will be prompted (hidden input) for a room join password (at least 16 characters). The host prints a private `tc3.` invite token — share the invite and join password out-of-band.

### Join a Room

Any Go or C client can join any Go or C host:

```sh
./secure-pq-chat join --nick alice
# or:
./c/secure-pq-chat-c join --nick bob
```

You will be prompted separately (hidden input) for the `tc3.` invite token and the room join password.

## In-Chat Commands & Shortcuts

| Command / Key | Action |
| --- | --- |
| `<text>` | Send a message to the active tab (`#general` or active DM, up to 1024 bytes) |
| `/users` or `/who` | List currently online users in the room |
| `/dm <nick>` or `/msg <nick>` | Initiate a post-quantum E2EE direct message with `<nick>` |
| `/accept [nick]` | Accept an incoming PQ E2EE DM request |
| `/decline [nick]` | Decline an incoming DM request |
| `/close` | Close the current DM tab |
| `/general` or `/g` | Switch back to `#general` |
| `/switch <nick>` | Switch to an open DM tab |
| `/help` | Display available commands and shortcuts |
| `Tab` / `Ctrl-N` / `Ctrl-P` | Cycle through open tabs (`#general` and DMs) |
| `Ctrl-C` | Disconnect and exit |

## CLI Options

### `host`

```text
--retention <dur>               History retention window (default: 7d; e.g. 24h, 30m, 0 to disable)
--password-file <path>          Private (0600) file containing the room join password
--history-file <path>           Enable persistent encrypted host archive
--history-key-file <path>       256-bit history owner key (must be in a separate directory)
--history-passphrase-file <path> Private (0600) file for the separate history unlock passphrase
--region <id>                   Relay region ID from the trusted relay map (default: 301)
--relay-map <url>               Custom HTTPS relay map URL
--relay-ca-file <path>          Optional CA PEM bundle for a private relay/map
```

### `join`

```text
--nick <name>                   Display nickname (default: current OS user)
--invite-file <path>            Private (0600) file containing the tc3. invite token
--password-file <path>          Private (0600) file containing the room join password
--relay-map <url>               Custom HTTPS relay map URL (must match host)
--relay-ca-file <path>          Optional CA PEM bundle for a private relay/map
```

### Persistent Encrypted Host History (Optional)

Generate a 256-bit history key in a separate private directory from the archive:

```sh
umask 077
mkdir -p keys logs
./secure-pq-chat -gen-history-key keys/history.key
# or: ./c/secure-pq-chat-c keygen keys/history.key

./secure-pq-chat host \
  --retention 7d \
  --history-file logs/room.enc \
  --history-key-file keys/history.key
```

The host prompts separately for the room join password and the history unlock passphrase (which must differ from the join password). Only `#general` messages are archived; DMs are never stored on disk.

## Security & Trust Model

- **Secrets off the command line**: Invites and passwords are never accepted as literal CLI flags (preventing leakage via shell history or `ps`). Use interactive hidden prompts or `0600` credential files.
- **Ephemeral host identity**: Each host run generates a fresh in-memory Ed25519 certificate and admission secret. Restarting the host invalidates all prior invites.
- **Host vs. relay visibility**:
  - Relays observe connection metadata (such as peer IP addresses and timing) and never see plaintext messages or room credentials.
  - The room host routes `#general` traffic (and can read `#general` while running), but cannot read `/dm` messages protected by peer-to-peer X25519 + ML-KEM-768 + AES-256-GCM encryption.
- **Memory & input hygiene**: Sensitive buffers are zeroized (`zeroBytes` / `OPENSSL_cleanse`), C builds disable core dumps (`RLIMIT_CORE=0`) and strip `SSLKEYLOGFILE`, and untrusted peer input is sanitized against terminal escape/control sequence injection.
- **Detailed wire specification**: See [RELAY-V3.md](RELAY-V3.md).

## Testing & Verification

```sh
# Go unit & race tests
go vet ./...
go test -race ./...

# Native C unit & TLS/history tests
make -C c OPENSSL_PREFIX="$(brew --prefix openssl@3)" SODIUM_PREFIX="$(brew --prefix libsodium)" JSONC_PREFIX="$(brew --prefix json-c)"
python3 c/test.py ./c/secure-pq-chat-c "$(brew --prefix openssl@3)/bin/openssl"

# Cross-implementation C <-> Go relay interoperability tests
go build -o /tmp/v3-go ./go
go build -o /tmp/v3-fixture ./tests/derpfixture
python3 tests/relay_matrix.py /tmp/v3-fixture ./c/secure-pq-chat-c /tmp/v3-go
python3 tests/relay_matrix.py /tmp/v3-fixture /tmp/v3-go ./c/secure-pq-chat-c
rm -f /tmp/v3-go /tmp/v3-fixture
```

*(Omit the `*_PREFIX` overrides on Linux or systems where `pkg-config` locates OpenSSL 3.5+, libsodium, and json-c automatically.)*

## Repository Layout

The Go and native C17 implementations live side by side in [`go/`](go/) and [`c/`](c/) with full wire parity:

```text
go/               Go implementation
  relay_*.go        v3 relay transport, TLS 1.3 X25519MLKEM768, UDP P2P hole punching, room hub
  dm_crypto.go      PQ E2EE DM protocol (X25519 + ML-KEM-768 + AES-256-GCM + SAS)
  tui.go            IRC-style split terminal UI with #general and DM tabs
  auth.go           Join credentials, hidden prompts, and protected secret file loading
  history.go        Bounded in-memory replay and encrypted host archive with retention pruning
  main.go           CLI entrypoint (plus legacy Go WireGuard room mode in transport.go / hub.go)

c/                Standalone native C17 implementation
  relay_*.{c,h}     v3 relay transport, TLS 1.3 X25519MLKEM768, UDP P2P hole punching
  dm_crypto.{c,h}   PQ E2EE DM protocol (X25519 + ML-KEM-768 + AES-256-GCM + SAS)
  history.{c,h}     Bounded in-memory replay and encrypted host archive with retention pruning
  tailcat.c         CLI entrypoint, room server/client, and IRC-style terminal UI
  Makefile, test.py Native build and verification harness

tests/            Loopback DERP fixture and C <-> Go interoperability test matrix
RELAY-V3.md       v3 private invite and relay wire protocol specification
```

## License

Licensed under the [MIT License](LICENSE). Portions derived from `tailscale/tailcat` remain subject to their original BSD 3-Clause License; see [NOTICE](NOTICE).
