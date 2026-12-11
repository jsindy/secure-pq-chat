# tailcat — Minimal Post-Quantum IRC Chat

Tailcat has two chat modes:

- **Shared relay rooms:** the updated Go and standalone C programs can join the same room using a private `tc3.` invite and a separate join passphrase. No server name or public listening port. See [relay-mode setup](RELAY-V3.md).
- **Legacy Go rooms:** the original named-room flags and older Go invites still use the original transport described below. A stock upstream Tailcat binary is not a compatible chat client.

The original Go mode is a minimal IRC-like terminal chat built on Tailscale's userspace WireGuard data plane (`magicsock` + DERP + gVisor `netstack`), with **mandatory post-quantum encryption** and **zero open firewall ports**.

The following files describe and implement original Go mode. The C edition can interoperate with Go in the shared relay mode, not with the legacy WireGuard chat mode.

```
transport.go   Invite encoding ("tc...") + PQ WireGuard / DERP / magicsock NAT traversal
hub.go         IRC-like line protocol, rate/resource limits, and room hub
main.go        CLI entrypoint + interactive IRC terminal client
auth.go        Join credentials and the protected authentication exchange
history.go     In-memory replay and encrypted host storage
chat_test.go   Post-quantum enforcement + multi-peer end-to-end tests
```

## Security & Topology

- **No open firewall ports**: Peers bootstrap through a DERP relay (default `https://tailcat.dev/derpmap.json`, or pass `-derp`) and automatically punch holes via STUN/disco (`magicsock`) to upgrade to direct peer-to-peer UDP whenever possible, falling back to end-to-end encrypted DERP relay if NAT traversal is blocked.
- **No accounts, root access, or control plane**: Single userspace binary; share an ephemeral `tc...` invite out-of-band.
- **Mandatory Post-Quantum Encryption**: Every peer tunnel uses WireGuard's Noise `IKhfs+psk2` hybrid post-quantum handshake:
  - **ML-KEM-768** (FIPS 203, via Go stdlib `crypto/mlkem`) + **X25519** ephemeral key exchange for post-quantum forward secrecy.
  - **256-bit random WireGuard Pre-Shared Key (PSK)** in the invite address, also used to HMAC-SHA256 authenticate pre-WireGuard DERP bootstrap packets so non-invitees cannot register or trigger handshakes (relays observe peer IPs and metadata, never message content).
  - **ChaCha20-Poly1305** authenticated encryption + **BLAKE2s** hashing.
  - Classical (non-PQ) handshakes and invites without hybrid mode or a full 256-bit non-zero PSK are rejected unconditionally.
- **Topology & Trust Notes**:
  - **1-on-1 chat** (2 people) is direct peer-to-peer between host and joiner.
  - **Group chat** (3+ people) uses a **host-routed star topology**: every peer has its own PQ-encrypted tunnel to the host, and the host routes channel messages and `/msg` DMs (so the host sees all room traffic, including DMs).
  - NAT endpoint discovery (`disco` `CallMeMaybe` frames) uses classical X25519 for endpoint IP/port metadata only; all chat traffic rides inside the hybrid PQ WireGuard tunnel.
  - Keep the invite address secret (it embeds the room's 256-bit PSK). Prefer `-join` (hidden prompt) or `TAILCAT_INVITE` over passing it on the command line so it stays out of shell history and `ps`.

## Quick start (macOS / Linux / Unix)

```sh
go build .
```

**Host a room** (drops you straight into `#general` — no separate server needed):

```sh
./tailcat -server-name my-room -nick alice
```

**Join from anywhere on the internet** (without exposing the invite PSK in shell history or `ps`):

```sh
./tailcat -join -server-name my-room -nick bob
# or:
TAILCAT_INVITE="tc..." ./tailcat -server-name my-room -nick bob
```

Both sides also provide the same strong room join passphrase when prompted. Do not put it in shell arguments or in the invite. For unattended runs, use `-password-file` pointing to a regular private file (mode 0600). Old clients that do not authenticate cannot join.

## History and privacy

Clients do not write chat messages or history to disk. Terminal scrollback, screen sharing, redirection, or client-side copying can still retain messages. The host can read room traffic and DMs while it is running. Only bounded public-channel messages are replayed to authenticated members of the corresponding channel; DMs are never written to the archive. All clients that know the join credentials can access public history.

By default the host keeps a bounded replay buffer in memory, lost on restart. Persistent history also has bounded retention: compaction keeps recent public messages instead of an indefinite audit log. To retain history, create a distinct 256-bit history owner key in a private directory, separate from the archive:

```sh
umask 077
mkdir -p keys logs
./tailcat -gen-history-key keys/history.key
./tailcat -server-name my-room -nick alice \
  -history-file logs/room.enc -history-key-file keys/history.key
```

The host will ask separately for the room join password and the independent history unlock passphrase. Both the history key file and the separate unlock passphrase are needed after a restart; the join password unlocks neither the key nor the disk archive. Keep the key and passphrase separate from archive backups. If either is lost, Tailcat cannot recover the archived history. An unlocked or compromised host can read history. These local files use symmetric 256-bit authenticated encryption; this is separate from the hybrid post-quantum transport. Do not run multiple host processes against the same archive. Copying back an older, valid archive is not detectable without a trusted external record of its latest version.

## IRC commands

- `<text>` — send a message to the current channel (up to 1024 bytes)
- `/nick <name>` — change nickname
- `/join <#channel>` — join or switch to a channel (creates it if new)
- `/part [#channel]` — leave a channel
- `/channels` — list active channels
- `/names` — list users and their 64-bit WireGuard key fingerprints
- `/msg <nick> <text>` — direct message a user (routed via host)
- `/me <action>` — send an action
- `/topic [text]` — view or set channel topic (up to 256 bytes)
- `/peers` — show handshaked peers, PQ cipher, and live path (direct UDP P2P vs DERP relay)
- `/invite` — re-print the room invite address (host only)
- `/kick <nick>` / `/ban <nick>` — disconnect a user or block their current session key (host only; to permanently revoke access for someone who holds the shared invite, restart the room for a new invite)
- `/help` — show commands
- `/quit` — disconnect and exit

## Flags

```
-nick string   chat nickname (default: current OS user)
-join          join a room by reading the invite from a hidden prompt (or stdin)
-derp string   custom HTTPS DERP map URL (default: https://tailcat.dev/derpmap.json)
-server-name   host-defined room name (required on both ends)
-password-file optional private file for the room join password
-history-file, -history-key-file, -history-passphrase-file  host only
-v             enable verbose network debug logging
```
