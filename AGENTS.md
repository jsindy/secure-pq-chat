# AGENTS.md

Project guidance for AI agents working on `secure-pq-chat` (post-quantum P2P terminal chat).

## Core Principles

1. **Keep changes minimal and auditable**
   - Favor small, direct, easy-to-read implementations over abstractions or frameworks.
   - Keep the codebase compact so an independent reviewer can audit every change quickly.
   - Avoid unnecessary files, helper layers, or speculative features.

2. **Do not add dependencies**
   - Do not add new Go modules (`go.mod`), C libraries, or external build/runtime tools.
   - Use only the standard library, POSIX/VT100 primitives, and dependencies already present in the repository.

3. **Maintain security invariants**
   - Preserve mandatory TLS 1.3 hybrid post-quantum key exchange (`X25519MLKEM768`), pinned ephemeral host certificates (sole exception: opt-in `host --persistent` servers reuse one non-expiring pinned certificate from a `0600` `--state-file`), and E2EE PQ direct messages (`X25519 + ML-KEM-768` + `AES-256-GCM`).
   - Never weaken authentication, rate limiting, secret file permission checks, or memory zeroization (`OPENSSL_cleanse` / `zeroBytes`).
   - Channel passwords must stay enforced by encryption (mixed into every message key), never only by a hidden channel ID, and must never be printed, saved, or kept in input history.
   - Always sanitize untrusted remote input (nicks, messages, errors) so peers cannot inject control characters or terminal escape sequences.
   - Keep C code completely warning-free under `-std=c17 -Wall -Wextra -Wconversion -Werror`.

4. **Implement every change in both C and Go**
   - Keep the native C (`c/`) and Go (`go/`) editions in lockstep for all features, CLI flags, UI behavior, and protocol handling.
   - Preserve 100% wire compatibility between C (`c/`) and Go (`go/`) hosts and clients (`tc3.` invites, binary framing, P2P UDP hole punching, and PQ E2EE DMs).
   - Activate interactive terminal UI/color only on real TTYs so non-TTY/piped I/O remains plain text and script-compatible.

## Required Verification

Before committing changes, verify both editions and cross-implementation interoperability:

```sh
# Go
go vet ./...
go test -race ./...
go build -o /tmp/v3-go ./go
go build -o /tmp/v3-fixture ./tests/derpfixture

# C (macOS Homebrew paths; omit overrides if pkg-config/system libs are used)
make -C c OPENSSL_PREFIX="$(brew --prefix openssl@3)" SODIUM_PREFIX="$(brew --prefix libsodium)" JSONC_PREFIX="$(brew --prefix json-c)"
python3 c/test.py ./c/secure-pq-chat-c "$(brew --prefix openssl@3)/bin/openssl"

# Cross-implementation C <-> Go relay tests
python3 tests/relay_matrix.py /tmp/v3-fixture ./c/secure-pq-chat-c /tmp/v3-go
python3 tests/relay_matrix.py /tmp/v3-fixture /tmp/v3-go ./c/secure-pq-chat-c
rm -f /tmp/v3-go /tmp/v3-fixture
```
