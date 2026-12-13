package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	minJoinPasswordBytes = 16
	maxPasswordBytes     = 256
	maxNickBytes         = 20
	maxChannelBytes      = 32
	maxTrustedPeers      = 256
)

func zeroBytes(b []byte) {
	clear(b)
}

func validateSecretBytes(secret []byte, label string, minLen int) error {
	if len(secret) < minLen {
		return fmt.Errorf("%s must be at least %d bytes", label, minLen)
	}
	if len(secret) > maxPasswordBytes {
		return fmt.Errorf("%s must be at most %d bytes", label, maxPasswordBytes)
	}
	for _, b := range secret {
		if b == 0 || b == '\r' || b == '\n' {
			return fmt.Errorf("%s must not contain NUL, CR, or LF characters", label)
		}
	}
	return nil
}

func validNick(b []byte) bool {
	if len(b) == 0 || len(b) > maxNickBytes {
		return false
	}
	if b[0] == '#' || b[0] == '@' || b[0] == '*' {
		return false
	}
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validChannelName(s string) bool {
	if len(s) < 2 || len(s) > maxChannelBytes || s[0] != '#' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

var errChannelPassword = errors.New("channel password must be 16-256 bytes, and #general cannot have one")

func checkChannelPassword(channel string, password []byte) error {
	if strings.EqualFold(channel, "#general") || validateSecretBytes(password, "channel password", minJoinPasswordBytes) != nil {
		return errChannelPassword
	}
	return nil
}

// joinPasswordStart returns where the password begins in "/join <#channel> <password>",
// or len(line) if there is none, so it can be masked and kept out of input history.
func joinPasswordStart(line []byte) int {
	i := bytes.IndexByte(line, ' ')
	if i < 0 || (string(line[:i]) != "/join" && string(line[:i]) != "/j") {
		return len(line)
	}
	for i < len(line) && line[i] == ' ' {
		i++
	}
	for i < len(line) && line[i] != ' ' {
		i++
	}
	for i < len(line) && line[i] == ' ' {
		i++
	}
	return i
}

func clipUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func sanitizeDisplayText(s string, maxBytes int) string {
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func openPrivateNoFollow(path string, access int) (*os.File, error) {
	fd, err := unix.Open(path, access|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || st.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return nil, errors.New("expected private regular file owned by current user (mode 0600 or 0400)")
	}
	return os.NewFile(uintptr(fd), path), nil
}

func readProtectedRawFile(path string, maxBytes int) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("secret file path is empty")
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat secret file %q: %w", path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("secret file %q must not be a symlink", path)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("secret file %q must be a regular file", path)
	}
	if linfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secret file %q has insecure permissions %04o (require 0600 or 0400)", path, linfo.Mode().Perm())
	}

	f, err := openPrivateNoFollow(path, unix.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("opening secret file %q: %w", path, err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat secret file %q: %w", path, err)
	}
	if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() || finfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secret file %q failed permission verification", path)
	}

	raw, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+3))
	if err != nil {
		return nil, fmt.Errorf("reading secret file %q: %w", path, err)
	}
	return raw, nil
}

// readProtectedSecretFile reads a secret from a regular, non-symlink file with
// owner-only permissions (mode & 0077 == 0), stripping a single trailing CRLF/LF.
func readProtectedSecretFile(path string, maxBytes int) ([]byte, error) {
	raw, err := readProtectedRawFile(path, maxBytes)
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
		if len(raw) > 0 && raw[len(raw)-1] == '\r' {
			raw = raw[:len(raw)-1]
		}
	}
	if len(raw) > maxBytes {
		zeroBytes(raw)
		return nil, fmt.Errorf("secret file %q exceeds maximum length of %d bytes", path, maxBytes)
	}
	return raw, nil
}

// generateIdentityFile creates a new 0600 Ed25519 identity seed file (fails if exists)
// and returns the corresponding 32-byte public key.
func generateIdentityFile(path string) ([32]byte, error) {
	var pubOut [32]byte
	if strings.TrimSpace(path) == "" {
		return pubOut, errors.New("identity output path is empty")
	}
	var seed [ed25519.SeedSize]byte
	if _, err := cryptorand.Read(seed[:]); err != nil {
		return pubOut, err
	}
	defer zeroBytes(seed[:])

	priv := ed25519.NewKeyFromSeed(seed[:])
	copy(pubOut[:], priv.Public().(ed25519.PublicKey))
	zeroBytes(priv)

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return [32]byte{}, fmt.Errorf("creating identity file %q: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return [32]byte{}, err
	}
	if _, err := f.Write(seed[:]); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return [32]byte{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return [32]byte{}, err
	}
	if err := f.Close(); err != nil {
		return [32]byte{}, err
	}
	return pubOut, nil
}

// loadIdentityFile reads a 32-byte Ed25519 seed (raw 32 bytes or 64 hex chars) from a 0600 file.
// Raw 32-byte seeds are never newline-stripped (preventing 1-in-256 failure when byte 31 is 0x0A).
func loadIdentityFile(path string) (ed25519.PrivateKey, error) {
	raw, err := readProtectedRawFile(path, 128)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(raw)

	var seed [ed25519.SeedSize]byte
	defer zeroBytes(seed[:])
	if len(raw) == ed25519.SeedSize {
		copy(seed[:], raw)
	} else {
		trimmed := raw
		if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\n' {
			trimmed = trimmed[:len(trimmed)-1]
			if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
				trimmed = trimmed[:len(trimmed)-1]
			}
		}
		if len(trimmed) != ed25519.SeedSize*2 {
			return nil, errors.New("identity file must contain 32 raw bytes or 64 hex chars")
		}
		n, err := hex.Decode(seed[:], trimmed)
		if err != nil || n != ed25519.SeedSize {
			return nil, errors.New("identity file contains invalid hex seed")
		}
	}
	var zeros [ed25519.SeedSize]byte
	if subtle.ConstantTimeCompare(seed[:], zeros[:]) == 1 {
		return nil, errors.New("identity seed must not be all zeros")
	}
	return ed25519.NewKeyFromSeed(seed[:]), nil
}

// loadTrustedPeersFile loads preverified Ed25519 public keys from a 0600 file.
// Each non-empty, non-'#' line begins with a 64-hex-char Ed25519 public key.
func loadTrustedPeersFile(path string) ([][32]byte, error) {
	raw, err := readProtectedSecretFile(path, 65536)
	if err != nil {
		return nil, err
	}
	var out [][32]byte
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		tok := fields[0]
		if len(tok) != 64 {
			return nil, fmt.Errorf("trusted peers line %d: expected 64-char hex Ed25519 public key", lineNo)
		}
		var pk [32]byte
		if n, err := hex.Decode(pk[:], []byte(tok)); err != nil || n != 32 {
			return nil, fmt.Errorf("trusted peers line %d: invalid hex key", lineNo)
		}
		var zero [32]byte
		if subtle.ConstantTimeCompare(pk[:], zero[:]) == 1 {
			return nil, fmt.Errorf("trusted peers line %d: zero key forbidden", lineNo)
		}
		if len(out) >= maxTrustedPeers {
			return nil, fmt.Errorf("trusted peers file exceeds limit of %d entries", maxTrustedPeers)
		}
		out = append(out, pk)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func isTrustedPeerKey(trusted [][32]byte, idPub [32]byte) bool {
	matched := 0
	for i := range trusted {
		matched |= subtle.ConstantTimeCompare(trusted[i][:], idPub[:])
	}
	return matched == 1
}

func isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f'
}

func stripAllWhitespace(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for _, b := range in {
		if !isASCIISpace(b) {
			out = append(out, b)
		}
	}
	return out
}

func trimOuterWhitespace(in []byte) []byte {
	start, end := 0, len(in)
	for start < end && isASCIISpace(in[start]) {
		start++
	}
	for end > start && isASCIISpace(in[end-1]) {
		end--
	}
	out := make([]byte, end-start)
	copy(out, in[start:end])
	return out
}

// readHiddenTTY reads a hidden secret from a TTY in raw mode with backspace,
// Ctrl-C, and multi-line paste drain support.
func readHiddenTTY(ctx context.Context, prompt string, maxBytes int, isInvite bool) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, fmt.Errorf("cannot prompt for %s without a TTY; use a protected secret file (chmod 0600)", strings.TrimSuffix(strings.TrimSpace(prompt), ":"))
	}
	orig, err := term.MakeRaw(fd)
	if err != nil {
		return nil, fmt.Errorf("entering raw tty mode: %w", err)
	}
	restore := func() {
		_ = term.Restore(fd, orig)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			restore()
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		case <-done:
		}
	}()

	fmt.Fprint(os.Stderr, prompt)
	buf := make([]byte, 0, maxBytes)
	overflow := false
	interrupted := false
	var b [1]byte
	for {
		n, rerr := os.Stdin.Read(b[:])
		if rerr != nil || n != 1 {
			break
		}
		c := b[0]
		if c == 0x03 {
			interrupted = true
			break
		}
		if c == 0x7f || c == 0x08 {
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
			}
			continue
		}
		if c == '\r' || c == '\n' {
			ttyReadable := func(ms int64) bool {
				var rfds unix.FdSet
				rfds.Set(fd)
				tv := unix.NsecToTimeval(ms * int64(time.Millisecond))
				rn, _ := unix.Select(fd+1, &rfds, nil, nil, &tv)
				return rn > 0 && rfds.IsSet(fd)
			}
			if isInvite {
				if ttyReadable(60) {
					continue
				}
			} else {
				for ttyReadable(30) {
					if rn, _ := os.Stdin.Read(b[:]); rn != 1 {
						break
					}
					if b[0] != '\r' && b[0] != '\n' {
						if len(buf) < maxBytes {
							buf = append(buf, b[0])
						} else {
							overflow = true
						}
					}
				}
			}
			break
		}
		if c == 0 {
			continue
		}
		if isInvite && isASCIISpace(c) {
			continue
		}
		if len(buf) < maxBytes {
			buf = append(buf, c)
		} else {
			overflow = true
		}
	}
	restore()
	fmt.Fprintln(os.Stderr)

	if interrupted {
		zeroBytes(buf)
		return nil, context.Canceled
	}
	if overflow {
		zeroBytes(buf)
		return nil, fmt.Errorf("input exceeds maximum length of %d bytes", maxBytes)
	}
	if !isInvite {
		trimmed := trimOuterWhitespace(buf)
		zeroBytes(buf)
		return trimmed, nil
	}
	return buf, nil
}

// promptVisibleNick prompts interactively on a TTY for a user-chosen nickname.
// Never falls back to OS username lookup.
func promptVisibleNick() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("--nick is required (no OS username fallback)")
	}
	br := bufio.NewReader(os.Stdin)
	for attempt := 1; attempt <= 3; attempt++ {
		fmt.Fprint(os.Stderr, "Nickname (1-20 printable ASCII chars, no spaces): ")
		line, err := br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		nick := strings.TrimSpace(line)
		if validNick([]byte(nick)) {
			return nick, nil
		}
		if attempt < 3 {
			fmt.Fprintf(os.Stderr, "invalid nickname - try again (%d left)\n", 3-attempt)
		}
	}
	return "", errors.New("valid nickname is required")
}
