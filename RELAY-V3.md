# Private relay invitation format, version 3 

The invite is a capability, not a password or name. Treat it as secret. The receiving application resolves its region number through a trusted, HTTPS-verified relay map; the invite cannot supply an arbitrary URL. Local test fixtures override the map explicitly on both endpoints. The host relay identity and certificate are ephemeral, so restart/identity rotation invalidates old invites. Persistent encrypted history is keyed separately. Rotation never changes the history key or unlock password.

Wire format: ASCII `tc3.` plus 144 characters of unpadded base64url. The decoded 108 bytes are: version 3 (1 B), reserved 0 (1 B), relay region (2 B, big-endian), expiry Unix seconds (8 B, big-endian), DERP host public key (32 B), inner TLS leaf certificate SHA-256 digest (32 B), and admission secret (32 B). Zero values in any of the three 32-byte fields are forbidden. An invite expires at its timestamp, and clients reject expiries more than 7 days + 5 minutes in the future. This is distinct from the prior Go CBOR `tc…` format. Port, hostname, room password, and private key are never encoded. Certificates are verified before sending room password. Host-side expiration is enforced on session opening, not merely in the decoder.


## Quick start

Build Go with `go build -o secure-pq-chat ./go`; build native C using [its build guide](c/README.md). Either binary can host or join:

```sh
./secure-pq-chat host
./c/secure-pq-chat-c join --nick bob
```

The host prompts for a room join passphrase and prints a private invite. The client prompts separately for the invite and join passphrase. Share the invite and password privately; clients don't need the host address, server name, or history credentials. Peers bootstrap over outbound HTTPS DERP relays and automatically attempt dual-stack IPv4/IPv6 UDP P2P hole punching, falling back to the encrypted relay if NAT traversal is blocked. An old Go invite is not a v3 invite.

To retain host history, generate a 256-bit key (`./c/secure-pq-chat-c keygen keys/history.key` or `./secure-pq-chat -gen-history-key keys/history.key`), keep the key outside the archive's directory, and host with `--history-file logs/room.enc --history-key-file keys/history.key`. Both C and Go hosts default to `--retention 7d` (accepts `Nd`, `Nh`, `Nm`, `Ns`, or `0` to disable history) and prune expired records automatically. The history unlock passphrase must differ from the join passphrase. History formats are native to each edition; protect key and password backups separately. Clients receive bounded public-room history after authentication but do not save messages themselves. A running host can read room messages, and participants can copy their display.

Public relay service can retain connection metadata such as IP addresses. This is distinct from encrypted message content and encrypted host history. Public relays are rate-limited, with no uptime guarantee. [Upstream Tailcat FAQ](https://tailscale.com/tailcat). For a controlled relay, `--relay-map` and optionally `--relay-ca-file` configure a trusted map. Use the same map at both ends; use `--region` on the host when needed. Credentials can be provided using private 0600 files for automation, never as literal arguments.

### Repeatable private relay interoperability test

Build the Go executable and the test-only loopback relay from this directory:

    go build -o /tmp/v3-go ./go
    go build -o /tmp/v3-fixture ./tests/derpfixture
    make -C c
    python3 tests/relay_matrix.py /tmp/v3-fixture ./c/secure-pq-chat-c /tmp/v3-go
    python3 tests/relay_matrix.py /tmp/v3-fixture /tmp/v3-go ./c/secure-pq-chat-c

Set `OPENSSL` to the path of an OpenSSL 3 command if the command on
`PATH` cannot make the fixture certificate. These tests use synthetic data and
generated local credentials. They do not verify access to a public relay.

Set `RELAY_IDLE_SECONDS=25` on either fixture command to leave the
initial member quiet before sending a message. The relay stream challenges
each active peer about every 20 seconds with an authenticated PING; PONG
echoes that stream's challenge number. An unanswered challenge closes the
peer after 45 seconds, subject to scheduling while the device is awake.
This also bounds stale rooms or nicknames after a lost FIN. A normal client
exit can be faster; signal exit and a relay reset do not promise a graceful
exit or automatic room recovery.

The client is for interactive chat, not bulk transfer or pasted transcripts.
Native C hosts disconnect a member that sends more than 12 messages in a
second. Send lines individually; an interrupted stream may leave some pasted
lines undelivered.
