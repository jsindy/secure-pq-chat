# Tailcat v4 Protocol & Trust Model (`tc4.`)

Tailcat v4 is a minimal, auditable, zero-disk-history, post-quantum peer-to-peer terminal chat protocol implemented in wire-compatible **Go** and **native C17**.

## 1. Security Goals & Trust Model

| Entity | Trusted For | Visibility | Cannot Learn / Cannot Do |
| --- | --- | --- | --- |
| **DERP Relay** | Initial bootstrap & encrypted fallback when UDP NAT traversal is blocked | Client/host IP during bootstrap or fallback; packet timing | Plaintext messages, nicknames, channel names, server password, **or P2P candidate IPs** (bypassed completely once P2P UDP punches through) |
| **Headless Host** | Server admission enforcement (join password), opaque `peer_id` / `chan_id` packet routing, DoS rate limiting (up to 32 peers) | Opaque 8-byte `peer_id`s, opaque 16-byte `chan_id` subscriptions, timing, P2P UDP IP (when P2P is active) | **User nicknames**, **channel message plaintext**, **DM plaintext**, **server key**, exact message lengths, or DM vs. key-distribution traffic types. **Cannot MITM verified peers or server members.** |
| **Server Members (`[SERVER MEMBER]`)** | Multi-party channels (`#general`, `/join #ch`) when holding the shared `#<server_key>` fragment | Peer nicknames, shared channel messages (from join point forward) | Direct messages (`/dm` stays blocked until upgraded to `[VERIFIED]`), other peers' IP addresses, prior channel messages before joining, or other pairs' `PAIR_MSG` traffic |
| **Verified Server Peers (`[VERIFIED]`)** | Channel & DM participants after independent identity verification | Verified peer nicknames, shared channel messages, consented DM messages | Other peers' IP addresses (star topology through host), unconsented DM content, channel messages after parting/disconnecting |
| **Unverified / Changed-Key Peers** | **Nothing (Hard Gate)** | Only opaque `peer_id` and public handshake material | **Never** receive nicknames, channel Sender Keys, or DM content |

### Hard Peer-Key Authentication Gate

Because the host is untrusted for confidentiality and nickname privacy, a malicious host could attempt to substitute public keys during `PEER_JOIN`. Tailcat v4 enforces **peer-key authentication as a hard gate**, strictly separate from DM consent:

1. **Transcript-Bound Pairwise PQ + Ed25519 Handshake**: Every client generates an Ed25519 identity keypair (ephemeral in memory by default, or loaded from a `0600` `--identity-file`) and ephemeral `X25519` + `ML-KEM-768` prekeys signed by its Ed25519 key. Every pair of peers executes a signed `X25519 + ML-KEM-768` handshake binding both `peer_id`s, both Ed25519 public keys, and all ephemeral PQ public keys/ciphertexts into a single SHA-256 transcript hash `TH`.
2. **Three Verification Paths & Honest Trust Tiers** (all fail closed):
   - **Zero-File Server-Key Mode (`tc4.<invite>#<server_key>`) → `[SERVER MEMBER]`**: The host prints only the bare 148-char `tc4.<invite>` and **never** sees the server key. Peer 1 generates a random 32-byte server key locally in memory and shares `tc4.<invite>#<43-char-base64url-server-key>` (reprinted anytime with `/invite`). Clients strip `#<server_key>` locally before connecting, execute server-key-bound pairwise handshakes (`PAIR_HS` sub-types `0x11`/`0x12`/`0x13`) with fail-closed no-downgrade enforcement and mutual full-length `HMAC-SHA256` key-confirmation proofs, and automatically unlock multi-party channels (`#general`, `/join #ch`) as `[SERVER MEMBER]` with **zero** `/verify` commands (including late joiners). Because any holder of the server key may pick any nick, **`/dm` stays strictly blocked** until upgraded to `[VERIFIED]` via `/verify <#id|nick> <SAS>` (or `--trusted-peers`).
   - **Out-of-Band Comparison (`/verify`) → `[VERIFIED]`**: Both peers execute a 3-message commit/reveal handshake (`PAIR_INIT` commits to `init_nonce`, `PAIR_ACK` signs fresh `resp_nonce` into `TH_2`, `PAIR_CONFIRM` reveals `init_nonce`) and derive a **64-bit** verification code (`XXXX-XXXX-XXXX-XXXX`) from `HMAC-SHA256(PRK, "tc4-sas\x01" || init_nonce || resp_nonce)`. Commit/reveal prevents birthday SAS grinding by an active MITM. A user compares codes over a trusted out-of-band channel and runs `/verify <#peer_id|nick> <XXXX-XXXX-XXXX-XXXX>` (works for both `[UNVERIFIED]` peers and upgrading `[SERVER MEMBER]` peers for DMs).
   - **Preverified Identity (`--trusted-peers`) → `[VERIFIED]`**: A `0600` file listing preverified 32-byte Ed25519 public keys (hex). When a peer's `id_pub` matches an entry in constant time and all Ed25519 signatures over `TH` succeed, the peer is authenticated automatically as `[VERIFIED]`.
3. **Fail-Closed Enforcement**:
   - Until a peer is `[SERVER MEMBER]` or `[VERIFIED]`, a client **never** sends its nickname (`INNER_HELLO`), channel Sender Keys (`INNER_SENDER_KEY`), or DM messages (`INNER_DM_*`) to that peer, and drops any post-handshake `PAIR_MSG` or `CHAN_MSG` from that peer.
   - Server-key mode (`0x11`/`0x12`/`0x13`) and classic mode (`0x01`/`0x02`/`0x03`) strictly reject each other with zero downgrade fallback.
   - If a peer disconnects (`PEER_LEAVE`), parts a channel (`CHAN_PART`), or reconnects with a new or changed key, verification is not carried over, any DM session is cleared and zeroized, and all affected channel Sender Keys are immediately rotated and sent **only** to remaining authorized members.
4. **DM Consent Is Separate from Verification**:
   - Verification proves *who* holds the pairwise PQ key; consent proves both users *want* a DM.
   - `/dm <nick>` requires `peer.id_verified == true` (`[VERIFIED]`, NOT merely `[SERVER MEMBER]`) and sends an encrypted `INNER_DM_OFFER`.
   - DM text (`INNER_DM_TEXT`) and DM offers/accepts are strictly blocked on both send and receive unless **both** `peer.id_verified == true` **and** `dm_state == DM_ACTIVE` (explicit `/accept` after `/dm`).

### Honest Cryptographic Boundaries
- **Post-quantum confidentiality**: Protected by **two independent hybrid PQ layers** — outer TLS 1.3 (`X25519MLKEM768`) and inner E2EE (`X25519 + ML-KEM-768` + ratcheted AES-256-GCM). Harvest-now-decrypt-later is defeated at both the relay and the host; once P2P UDP punches through, DERP does not even see the outer ciphertext.
- **Live session authentication**: Uses Ed25519 signatures (the reviewed signature primitive shared by Go stdlib and OpenSSL 3.5 with zero external dependencies) plus 64-bit hybrid-PQ-bound SAS comparison (and optional 256-bit shared server-key HMAC-SHA256 proofs for group channels).
- **Channel IDs**:
  - Classic mode: `SHA-256("tc4-chan\x00" || lowercase(name))[0:16]`.
  - Server-key mode: `chan_key = HMAC-SHA256(server_key, "tc4-chan-key\x01")`, `chan_id = HMAC-SHA256(chan_key, "tc4-chan\x00" || lowercase(name))[0:16]` — prevents the blind host from dictionary-guessing `#general`, `#ops`, etc.
- **Password channels** (optional, client-side only; the host is unaware of them):
  - `root = Argon2id(password (16..256B), salt = chan_id of the open channel of that name, t=3, m=64 MiB, p=1, 32B)`
  - `chan_id = HMAC-SHA256(root, "tc4-chan-pw-id\x01" || server_key)[0:16]` (32 zero bytes in classic mode)
  - `pw_key = HMAC-SHA256(root, "tc4-chan-pw-msg\x01")`; every channel `msg_key` is replaced by `HMAC-SHA256(pw_key, msg_key)`.
  - A member without the password can observe and subscribe to the `chan_id` and be sent Sender Keys, but can neither decrypt nor forge messages. `INNER_SENDER_KEY` therefore carries `chan_name_len = 0` in password channels, so the name is not revealed either.
  - Members can test password guesses offline against an observed `chan_id`. In server-key mode the host cannot, because it lacks `server_key`; in classic mode it can.
- **No disk history & strict `0600` optional session files**: Clients and hosts never write chat messages, peer nicknames, or server passwords to disk. Optional `0600` multi-session files (`~/.config/secure-pq-chat/sessions/<pin16>.session` and `host-sessions/<pin16>.session`, or single-file `--session-file` / `--state-file`; disabled with `--no-save`) store only non-password reconnect/rejoin parameters and are auto-pruned on invite expiry.

---

## 2. Invite Token (`tc4.`)

ASCII `tc4.` followed by 144 unpadded base64url characters encoding 108 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | Version (`4`) |
| 1 | 1 | Flags (`0x00` = no server password; bit `0x01` = server password required; bit `0x02` = persistent, never expires; all other bits must be `0`) |
| 2 | 2 | Relay region ID (`uint16` big-endian, nonzero) |
| 4 | 8 | Expiry Unix timestamp (`uint64` big-endian; must be `> now` and `<= now + 7d + 5m`, or exactly `0` if and only if flag `0x02` is set) |
| 12 | 32 | DERP host Curve25519 public key (nonzero) |
| 44 | 32 | Inner TLS Ed25519 leaf certificate SHA-256 pin (nonzero) |
| 76 | 32 | Admission secret (nonzero) |

Port, hostname, server password, and private keys are never included in the invite.

### Persistent Servers (flag `0x02`)

`host --persistent --state-file <path>` opts in to an invite that never expires. The host leaf certificate uses `notAfter = 99991231235959Z` (RFC 5280 "no well-defined expiration"), because renewing it would change the pin in the invite. The admission secret, DERP key, and certificate key are reused from the `0600` state file (`persistent=1`, `expires=0`) on every start; a missing file creates the server, and any other load or save failure is fatal rather than generating a new invite. Implementations without this flag reject the invite.

Trade-off: the invite is a standing admission credential and the state file a standing host identity until the operator deletes the state file. Neither reveals the server key or past sessions: TLS and pairwise key exchanges remain ephemeral.

### Optional Client-Side Server-Key Fragment (`#<server_key>`)

Clients may append `#<43-char-canonical-base64url-32-byte-key>` (total 192 chars) when sharing a server invite out-of-band (`tc4.<144>#<43>`). The `#<server_key>` fragment is stripped locally on the client and **never** transmitted to the host or relay.

---

## 3. Transport & P2P Hardening

- **Outer DERP**: HTTPS `GET /derp` (`Upgrade: DERP`), Curve25519 NaCl box handshake (`ServerKey`, `ClientInfo`, `ServerInfo`), `SendPacket`/`RecvPacket`, `Ping`/`Pong`.
- **Reliable Packet Stream (`TCR3`)**: Stop-and-wait authenticated reliable byte stream over DERP or direct UDP (`SYN`, `SYNACK`, `DATA`, `ACK`, `FIN`, `PING`, `PONG`).
- **Inner TLS 1.3**: Mandatory TLS 1.3, `X25519MLKEM768` only, Ed25519 leaf certificate pinned by SHA-256 (7-day by default, non-expiring for persistent servers), session tickets disabled.
- **Direct-by-Default P2P UDP**:
  - Enabled by default; `--relay-only` disables UDP P2P for that endpoint.
  - After `AUTH_OK`, both endpoints export a **per-peer 32-byte P2P MAC key** from TLS 1.3 via `ExportKeyingMaterial("EXPORTER-tailcat-v4-p2p", empty, 32)`.
  - Candidate addresses are sent **inside the inner TLS 1.3 tunnel** via frame `'X'` (`P2P_CAND`), never plaintext over DERP.
  - Only STUN-reflexive candidates (plus loopback on loopback tests) are advertised by default; local LAN/VPN/SLAAC interfaces are not enumerated unless `--p2p-lan` is passed.
  - UDP probes, pongs, and data packets (`TCP2`, kinds `0x02`/`0x04`/`0x03`) are HMAC-SHA256 authenticated with the per-peer TLS exporter key (`"tailcat-v4-p2p"` for probes/pongs; 16-byte truncated `"tailcat-v4-udp-data"` tag + verified peer candidate address check for data packets).
  - Neither host nor client logs or renders raw peer IP addresses.

---

## 4. Wire Framing (Inner PQ-TLS 1.3)

Every frame has a 3-byte header: `payload_len (uint16 BE, 0..2048) || type (1B) || payload`.

| Type | Direction | Payload |
| --- | --- | --- |
| `'A'` `AUTH` | C → H | `pass_len (2B BE) \|\| password (16..256B) \|\| id_pub (32B) \|\| eph_x25519 (32B) \|\| eph_mlkem768_ek (1184B) \|\| prekey_sig (64B)` |
| `'O'` `AUTH_OK` | H → C | `my_peer_id (8B)` |
| `'J'` `PEER_JOIN` | H → C | `peer_id (8B) \|\| id_pub (32B) \|\| eph_x25519 (32B) \|\| eph_mlkem768_ek (1184B) \|\| prekey_sig (64B)` |
| `'L'` `PEER_LEAVE` | H → C | `peer_id (8B)` |
| `'K'` `PAIR_HS` | C ↔ H | `peer_id (8B: dst on C→H, src on H→C) \|\| sub (1B) \|\| body` — Classic: `0x01` `PAIR_INIT` (1216B), `0x02` `PAIR_ACK` (96B), `0x03` `PAIR_CONFIRM` (32B); Server-key: `0x11` `PAIR_INIT_RK` (1216B), `0x12` `PAIR_ACK_RK` (`resp_nonce(32) \|\| sig_resp(64) \|\| proof_resp(32)` = 128B), `0x13` `PAIR_CONFIRM_RK` (`init_nonce(32) \|\| proof_init(32)` = 64B) |
| `'P'` `PAIR_MSG` | C ↔ H | `peer_id (8B: dst on C→H, src on H→C) \|\| seq (8B BE) \|\| aes256gcm_ct_and_tag` |
| `'+'` `CHAN_JOIN` | C ↔ H | C→H: `chan_id (16B)`; H→C: `chan_id (16B) \|\| peer_id (8B)` |
| `'-'` `CHAN_PART` | C ↔ H | C→H: `chan_id (16B)`; H→C: `chan_id (16B) \|\| peer_id (8B)` |
| `'C'` `CHAN_MSG` | C ↔ H | C→H: `chan_id (16B) \|\| key_id (4B BE) \|\| seq (8B BE) \|\| ct_and_tag`; H→C: `chan_id (16B) \|\| src_peer_id (8B) \|\| key_id (4B BE) \|\| seq (8B BE) \|\| ct_and_tag` |
| `'X'` `P2P_CAND` | C ↔ H | `count (1B, 1..8) \|\| count * (family(1B: 4\|6) \|\| ip(16B) \|\| port(2B BE))` |
| `'E'` `ERROR` | H → C | Generic ASCII error message |

### Cryptographic Constructions

- **Prekey signature**: `Ed25519_Sign(id_priv, "tc4-prekey-v1\x00" || id_pub || eph_x25519 || eph_mlkem768_ek)`.
- **Pairwise initiator**: The peer with `memcmp(my_peer_id, other_peer_id, 8) > 0` sends `PAIR_INIT` (committing to a fresh 32-byte `init_nonce`); the responder replies with `PAIR_ACK` (carrying a fresh 32-byte `resp_nonce`); the initiator replies with `PAIR_CONFIRM` (revealing `init_nonce`).
- **SAS commitment & transcript hashes**:
  - `commit_init = SHA-256("tc4-sas-commit\x00" || init_nonce(32))`
  - Classic mode (`0x01`/`0x02`/`0x03`):
    - `TH_1 = SHA-256("tc4-pair-v1\x00" || init_peer_id(8) || resp_peer_id(8) || init_id_pub(32) || resp_id_pub(32) || init_x25519(32) || resp_eph_x25519(32) || resp_eph_mlkem768_ek(1184) || mlkem_ct(1088) || commit_init(32))`
    - `TH_2 = SHA-256("tc4-pair-ack-v1\x00" || TH_1(32) || resp_nonce(32))`
  - Server-key mode (`0x11`/`0x12`/`0x13`):
    - `room_ctx = HMAC-SHA256(server_key(32), "tc4-room-ctx\x01")`
    - `TH_1 = SHA-256("tc4-pair-rk-v1\x00" || room_ctx(32) || init_peer_id(8) || resp_peer_id(8) || init_id_pub(32) || resp_id_pub(32) || init_x25519(32) || resp_eph_x25519(32) || resp_eph_mlkem768_ek(1184) || mlkem_ct(1088) || commit_init(32))`
    - `TH_2 = SHA-256("tc4-pair-rk-ack-v1\x00" || TH_1(32) || resp_nonce(32))`
- **Pairwise signatures**:
  - `sig_init = Ed25519_Sign(init_id_priv, "tc4-pair-init-v1\x00" || TH_1)`
  - `sig_resp = Ed25519_Sign(resp_id_priv, "tc4-pair-resp-v1\x00" || TH_2)`
- **Pairwise key schedule & mutual server-key confirmation**:
  - Classic `PRK = HMAC-SHA256(key = TH_2, msg = ss_X25519(32) || ss_MLKEM768(32))`
  - Server-key `PRK = HMAC-SHA256(key = TH_2, msg = ss_X25519(32) || ss_MLKEM768(32) || server_key(32))`
  - Server-key proofs (constant-time verified):
    - `proof_resp = HMAC-SHA256(PRK, "tc4-rk-ack\x01" || init_peer_id(8) || resp_peer_id(8) || TH_2(32))`
    - `proof_init = HMAC-SHA256(PRK, "tc4-rk-confirm\x01" || init_peer_id(8) || resp_peer_id(8) || TH_2(32) || init_nonce(32))`
  - `chain_i2r = HMAC-SHA256(PRK, "tc4-i2r\x01")`
  - `chain_r2i = HMAC-SHA256(PRK, "tc4-r2i\x01")`
  - `sas = HMAC-SHA256(PRK, "tc4-sas\x01" || init_nonce(32) || resp_nonce(32))[0:8]` → uppercase hex `XXXX-XXXX-XXXX-XXXX`
- **Per-message symmetric ratchet** (pairwise & Sender Keys):
  - `msg_key = HMAC-SHA256(chain_key, "tc4-msg\x01")`
  - `next_chain_key = HMAC-SHA256(chain_key, "tc4-chain\x01")`
  - Overwrite `chain_key = next_chain_key`, zeroize previous `chain_key` and `msg_key` immediately after use.
- **AES-256-GCM**:
  - Nonce (12B): `0x00000000 || seq (uint64 BE)` (`seq` starts at `1`, monotonically increasing, never reused).
  - `PAIR_MSG` AAD: `"tc4-pair-msg\x00" || src_peer_id(8) || dst_peer_id(8) || seq(8 BE)`.
  - `CHAN_MSG` AAD: `"tc4-chan-msg\x00" || chan_id(16) || src_peer_id(8) || key_id(4 BE) || seq(8 BE)`.
- **Fixed-bucket padding** (inside AEAD plaintext):
  - `len (2B BE) || payload (len B) || zero_bytes` padded to the smallest bucket in `{128, 256, 512, 1024, 1536}`. Decrypt rejects invalid length or non-zero padding bytes.

### Inner Encrypted Payloads

- **Pairwise (`PAIR_MSG`)**: `kind (1B) || data`
  - `0x01` `INNER_HELLO`: `nick_len (1B) || nick (1..20B)`
  - `0x02` `INNER_SYNC_REQ`: empty
  - `0x03` `INNER_SENDER_KEY`: `chan_id (16B) || key_id (4B BE) || seq (8B BE) || chain_key (32B) || chan_name_len (1B) || chan_name (2..32B; empty in password channels)`
  - `0x04` `INNER_DM_OFFER`: empty
  - `0x05` `INNER_DM_ACCEPT`: empty
  - `0x06` `INNER_DM_DECLINE`: empty
  - `0x07` `INNER_DM_TEXT`: `text (1..1024B)`
  - `0x08` `INNER_DM_CLOSE`: empty (both initiator and recipient close the DM tab and zeroize in-memory DM message & input history)
- **Channel (`CHAN_MSG`)**: `nick_len (1B) || nick (1..20B) || text (1..1024B)`
