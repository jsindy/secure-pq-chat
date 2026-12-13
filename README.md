# secure-pq-chat (Tailcat v4)

Minimal, auditable **post-quantum peer-to-peer terminal chat** with wire-compatible **Go** and standalone **native C17** implementations. No accounts, no central control plane, no disk history, and no open firewall ports.

Originally forked from [tailscale/tailcat](https://github.com/tailscale/tailcat), `secure-pq-chat` v4 strips out legacy transports and host history in favor of a compact, blind-router architecture with **double-layer post-quantum encryption** for both **multi-party channels** and **direct messages**.

## Highlights

- **Blind Headless Host**: The host enforces the server password and routes opaque `peer_id` / `chan_id` frames without ever seeing user nicknames, channel names, channel message plaintext, or DM content. Neither host nor clients ever write chat history to disk.
- **Double-Layer Post-Quantum Confidentiality**:
  - **Outer transport**: Mandatory TLS 1.3 (`X25519MLKEM768`) with pinned Ed25519 host leaf certificates (`tc4.` invites; ephemeral by default).
  - **Inner E2EE**: Signed `X25519 + ML-KEM-768` pairwise channels and ratcheted **AES-256-GCM** Sender Keys for open IRC-style multi-party channels (`/join #chan`) and direct messages (`/dm`), with fixed-bucket padding and automatic Sender Key rotation on member leave.
- **Zero-File Server-Key Mode & 32-Peer Scaling**: Up to **32 concurrent peers** can join a server with **zero files passed around** and **zero manual `/verify` commands** for channels (including late joiners). Peer 1 generates a local 32-byte server key (`tc4.<invite>#<server_key>`, reprinted anytime with `/invite`), keeping the host 100% blind to both the server key and keyed channel IDs while automatically authenticating group peers as `[SERVER MEMBER]` via fail-closed HMAC-SHA256 proofs.
- **Hard Peer-Key Authentication Gate & Strict DM Gate**:
  - `[UNVERIFIED]` peers **never** receive nicknames, channel Sender Keys, or DM content.
  - `[SERVER MEMBER]` peers automatically unlock multi-party channels (`#general`, `/join #ch`), while **`/dm` stays strictly blocked** until upgraded to `[VERIFIED]` via out-of-band `/verify <#id|nick> <XXXX-XXXX-XXXX-XXXX>` or `--trusted-peers`.
- **Automatic Reconnection & Saved Sessions (`0600`, No Password on Disk)**: Both host and clients automatically reconnect across network/DERP outages with exponential backoff (clients keep their TUI, open channels, and rotate Sender Keys on reconnect; hosts keep the exact same `tc4.` invite). Interactive startups offer rejoining/resuming the last non-expired saved session (`~/.config/secure-pq-chat/`, `0600`, never saving the server password; override with `--session-file` / `--state-file` or disable with `--no-save`).
- **Separate DM Consent**: Explicit `/dm <nick>` + `/accept` or `/decline` consent is required before any DM text is exchanged, strictly separate from peer verification.
- **Direct-by-Default P2P with Encrypted Relay Fallback**: Bootstraps over verified HTTPS DERP relays and upgrades automatically to direct dual-stack IPv4/IPv6 UDP via STUN (so DERP sees zero chat traffic once direct UDP is active). P2P candidates travel inside inner PQ-TLS, UDP probes use per-peer TLS 1.3 exporter keys, local LAN interfaces are not scraped by default, and raw peer IPs are never printed.
- **Minimal PII**: `--nick` is required (or prompted interactively on a TTY) with **no OS username lookup**.
- **Wire-Compatible Go & Native C17**: Both editions share 100% protocol compatibility ([RELAY-V4.md](RELAY-V4.md)).

## Quick Start

### Build

**Go edition** (Go 1.24+ — only 3 direct `golang.org/x/*` dependencies):

```sh
go build -o secure-pq-chat ./go
```

**Native C17 edition** (OpenSSL 3.5+, libsodium, json-c, libcurl — see [c/README.md](c/README.md)):

```sh
# Linux / pkg-config
make -C c

# macOS (Homebrew)
make -C c \
  OPENSSL_PREFIX="$(brew --prefix openssl@3)" \
  SODIUM_PREFIX="$(brew --prefix libsodium)" \
  JSONC_PREFIX="$(brew --prefix json-c)"
```

### Host a Server (Headless Blind Router)

```sh
./secure-pq-chat host
# or:
./c/secure-pq-chat-c host
```

Enter a server password (at least 16 bytes, hidden prompt) and share the printed `tc4.` invite and password out-of-band.

### Join a Server

```sh
./secure-pq-chat join --nick alice
# or:
./c/secure-pq-chat-c join --nick bob
```

*(Optional preverified identities: run `keygen-id alice.id`, share the printed 64-char hex Ed25519 public key out-of-band, and pass `--identity-file alice.id --trusted-peers peers.txt` with `0600` permissions.)*

### Persistent Server (Reusable Invite)

Invites expire after 7 days by default. For an always-on peer such as an AI agent, opt in to a server whose invite never expires:

```sh
./secure-pq-chat host --persistent \
  --state-file ~/.config/secure-pq-chat/agent-host.state \
  --password-file ~/.config/secure-pq-chat/server.pass
```

Use a dedicated private directory for the state file, because its parent directory is set to `0700`. Run the same command on every start: it prints the same `tc4.` invite, even after a reboot or network change. Clients need a build that supports persistent invites; older builds reject them.

- **Keep the server key fixed**: give every client the same full `tc4.<invite>#<server_key>` in a `0600` `--invite-file`, or let it resume from `--session-file`. Add `--identity-file` and `--trusted-peers` on both sides to stay `[VERIFIED]` (and keep `/dm` available) across restarts.
- **Start in your own channel**: pass `--channel agent` to `join` on both sides to open `#agent` on every start. Anyone on the server can join an open channel; add a [channel password](#channel-passwords) to keep it private.
- **Run under a supervisor** (launchd, systemd): `host` must be running for anyone to connect, and both `host` and `join` exit if their *first* connection fails.
- **Protect the secrets**: a leaked invite (plus the password, if set) admits anyone until you replace the server, and a stolen state file lets someone impersonate the host. Use a server password and back up the state file privately.
- **Revoke access**: stop the host, delete the state file, start again, and share the new invite. To change only the password, restart the host with a new `--password-file`; the invite stays the same.
- **Fails closed**: if the state file is unreadable, corrupt, or cannot be saved, the host exits instead of printing a different invite.
- **Region**: the invite pins one relay region, so it stops working if that region is removed from the relay map.

### Channel Passwords

One invite (and optional server password) admits people to the **server**; channels live inside it. To keep a channel private from other server members, give it a password of 16-256 bytes:

```text
/join #agent correct horse battery staple
```

or on startup: `join --channel agent --channel-password-file agent.pass` (a `0600` file). In a terminal, opening a channel prints the full server invite and the command to send to others; the password is masked while typing, never printed or stored in input history, and never saved in session files. Send it separately from the invite.

- **There is no "wrong password" error.** The host cannot see channels, so it cannot check passwords. Each password opens its own separate channel: if you seem to be alone in `#agent`, check the password.
- **Enforced by encryption**: without the password, even a modified client cannot read or post. Server members can try guesses offline (slowed by Argon2id), so use a long, random password.
- **Change it** by having everyone `/part #agent` and rejoin with a new password. `#general` cannot have one.

## In-Chat Commands & Shortcuts

| Command / Key | Action |
| --- | --- |
| `<text>` | Send an E2EE message to the active tab (`#channel` or consented `@dm`, max 1024 bytes) |
| `/users` or `/who` | List server peers with `[VERIFIED]`, `[SERVER MEMBER \| SAS ...]`, or `[UNVERIFIED]` status |
| `/sas <nick\|#id>` | Show a peer's trust status and 64-bit transcript-bound SAS code |
| `/invite` | Reprint the copy-pasteable `tc4.<invite>#<server_key>` shareable invite (for late joiners) |
| `/verify <#id\|nick> <SAS>` | Verify an `[UNVERIFIED]` peer or upgrade a `[SERVER MEMBER]` to `[VERIFIED]` (unlocks `/dm`) |
| `/join <#chan> [password]` | Join or create an E2EE channel inside the server, optionally password-protected, and show the invite to share |
| `/part [#chan]` | Leave a channel (rotates Sender Keys for remaining verified members) |
| `/channels` | List currently joined channels |
| `/dm <nick>` | Send an encrypted DM consent request to a verified peer |
| `/accept [nick]` | Consent to an incoming DM request from a verified peer |
| `/decline [nick]` | Decline an incoming DM request |
| `/close` | Close the current DM tab and wipe its in-memory history on both peers (or part the current channel tab) |
| `/switch <#chan\|nick>` | Switch to an open tab (`/general` or `/g` jumps to `#general`) |
| `Tab` / `Ctrl-N` / `Ctrl-P` | Cycle open tabs |
| `Ctrl-C` | Disconnect and exit |

## CLI Options

### `host`

```text
--require-password       Optional: require a server password in addition to the tc4. invite
--password-file <path>   Optional 0600 file containing the server password (enables password)
--region <id>            Relay region ID from the trusted relay map (default: 301)
--state-file <path>      Optional 0600 single-file override (default: multi-session ~/.config/secure-pq-chat/host-sessions/)
--persistent             Never-expiring server: reuse the same tc4. invite on every start (requires --state-file)
--no-save                Disable loading/saving host state files
--relay-map <url>        Custom HTTPS relay map URL
--relay-ca-file <path>   Optional CA PEM bundle for a private relay/map
--relay-only             Disable direct UDP P2P and stay on encrypted DERP relay
--p2p-lan                Opt-in: advertise local LAN interface IPs for P2P punching
```

### `join`

```text
--nick <name>            Display nickname (required; never derived from OS username)
--channel <name>         Open this channel on startup, with or without '#' (default: #general, which always stays open;
                         quote '#name' in shells; not saved in session files)
--channel-password-file <path>  Optional 0600 file containing the password for --channel
--invite-file <path>     Private (0600) file containing tc4.<invite> or tc4.<invite>#<server_key>
--password-file <path>   Optional 0600 password file (only used/prompted if the host enabled a password)
--session-file <path>    Optional 0600 single-file override (default: multi-session ~/.config/secure-pq-chat/sessions/)
--no-save                Disable loading/saving client session files
--identity-file <path>   Optional 0600 Ed25519 seed file (default: ephemeral in memory)
--trusted-peers <path>   Optional 0600 file of preverified Ed25519 public keys (hex)
--relay-map <url>        Custom HTTPS relay map URL (must match host)
--relay-ca-file <path>   Optional CA PEM bundle for a private relay/map
--relay-only             Disable direct UDP P2P and stay on encrypted DERP relay
--p2p-lan                Opt-in: advertise local LAN interface IPs for P2P punching
```

### `keygen-id <path>`

Creates a `0600` 32-byte Ed25519 seed file at `<path>` (refuses to overwrite) and prints the corresponding 64-hex-character public key to stdout.

## Testing & Verification

```sh
# Go unit & race tests
go vet ./...
go test -race ./...
go build -o /tmp/v4-go ./go
go build -o /tmp/v4-fixture ./tests/derpfixture

# Native C17 strict build & fail-closed checks
make -C c OPENSSL_PREFIX="$(brew --prefix openssl@3)" SODIUM_PREFIX="$(brew --prefix libsodium)" JSONC_PREFIX="$(brew --prefix json-c)"
python3 c/test.py ./c/secure-pq-chat-c "$(brew --prefix openssl@3)/bin/openssl"

# Cross-implementation C <-> Go interoperability matrix
python3 tests/relay_matrix.py /tmp/v4-fixture ./c/secure-pq-chat-c /tmp/v4-go
python3 tests/relay_matrix.py /tmp/v4-fixture /tmp/v4-go ./c/secure-pq-chat-c
rm -f /tmp/v4-go /tmp/v4-fixture
```

## Protocol & Trust Model

See [RELAY-V4.md](RELAY-V4.md) for the complete v4 wire specification, cryptographic key schedule, hard peer-verification gate, and trust boundaries.

## License

Licensed under the [MIT License](LICENSE). Portions derived from `tailscale/tailcat` remain subject to their original BSD 3-Clause License; see [NOTICE](NOTICE).
