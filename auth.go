// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
	"tailscale.com/types/key"
)

const (
	chatProtocolVersion       = "v2"
	inviteProtocolVersion     = 2
	maxServerNameBytes        = 64
	minJoinPasswordBytes      = 16
	minHistoryPassphraseBytes = 12
	maxPasswordBytes          = 256
	maxAuthLineBytes          = 512
	authDeadline              = 5 * time.Second
	authFailureWindow         = 60 * time.Second
	maxAuthFailuresPerWindow  = 5
	maxTrackedAuthPeers       = 1024
)

// validateServerName checks that name is a non-empty bounded ASCII token
// containing only [A-Za-z0-9._-].
func validateServerName(name string) (string, error) {
	if len(name) == 0 || len(name) > maxServerNameBytes {
		return "", fmt.Errorf("server name must be 1-%d ASCII characters", maxServerNameBytes)
	}
	for i := range len(name) {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return "", errors.New("server name may only contain ASCII letters, digits, '.', '_', and '-'")
		}
	}
	return name, nil
}

// validateSecretBytes validates password/passphrase bounds and disallows NUL, CR, LF.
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

func zeroBytes(b []byte) {
	clear(b)
}

// constantTimeSecretEqual compares two secrets without leaking their lengths.
func constantTimeSecretEqual(a, b []byte) bool {
	ha := sha256.Sum256(a)
	hb := sha256.Sum256(b)
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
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
		return nil, errors.New("expected private regular file owned by current user")
	}
	return os.NewFile(uintptr(fd), path), nil
}

// readProtectedSecretFile reads a secret from a regular, non-symlink file with
// owner-only permissions (mode & 0077 == 0), stripping a single trailing CRLF/LF.
func readProtectedSecretFile(path string, maxBytes int) ([]byte, error) {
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
		return nil, fmt.Errorf("secret file %q has insecure permissions %04o (require owner-only, e.g. 0600)", path, linfo.Mode().Perm())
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
	if !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("secret file %q changed during open", path)
	}
	if !finfo.Mode().IsRegular() || finfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secret file %q failed permission verification", path)
	}

	raw, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+3))
	if err != nil {
		return nil, fmt.Errorf("reading secret file %q: %w", path, err)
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

// readHiddenSecret prompts on a TTY without echo. Non-TTY callers must supply a
// protected secret file instead of passing secrets over stdin/CLI/env.
func readHiddenSecret(ctx context.Context, prompt string, maxBytes int) ([]byte, error) {
	return readHiddenTTY(ctx, prompt, maxBytes, false)
}

// authVerifier stores per-room HMAC-SHA256 commitments to server name and
// room password so authentication checks are constant-time and never retain
// the raw password in memory after startup.
type authVerifier struct {
	serverName      string
	nonce           [32]byte
	expectedNameMAC [sha256.Size]byte
	expectedPassMAC [sha256.Size]byte
}

func newAuthVerifier(serverName string, password []byte) (*authVerifier, error) {
	name, err := validateServerName(serverName)
	if err != nil {
		return nil, err
	}
	if err := validateSecretBytes(password, "room password", minJoinPasswordBytes); err != nil {
		return nil, err
	}
	v := &authVerifier{serverName: name}
	if _, err := cryptorand.Read(v.nonce[:]); err != nil {
		return nil, fmt.Errorf("generating auth nonce: %w", err)
	}
	v.expectedNameMAC = v.macField("server-name", []byte(name))
	v.expectedPassMAC = v.macField("room-password", password)
	return v, nil
}

func (v *authVerifier) macField(domain string, val []byte) [sha256.Size]byte {
	m := hmac.New(sha256.New, v.nonce[:])
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write(val)
	var out [sha256.Size]byte
	m.Sum(out[:0])
	return out
}

// verify compares both server name and password in constant time without
// short-circuiting so timing does not distinguish which field failed.
func (v *authVerifier) verify(serverName string, password []byte) bool {
	if v == nil {
		return false
	}
	gotName := v.macField("server-name", []byte(serverName))
	gotPass := v.macField("room-password", password)
	nameOK := subtle.ConstantTimeCompare(gotName[:], v.expectedNameMAC[:])
	passOK := subtle.ConstantTimeCompare(gotPass[:], v.expectedPassMAC[:])
	return (nameOK & passOK) == 1
}

// encodeAuthLine builds the wire protocol v2 authentication frame:
//
//	AUTH v2 <server-name> <base64url(password)>\n
func encodeAuthLine(serverName string, password []byte) (string, error) {
	name, err := validateServerName(serverName)
	if err != nil {
		return "", err
	}
	if err := validateSecretBytes(password, "room password", minJoinPasswordBytes); err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(password)
	line := "AUTH " + chatProtocolVersion + " " + name + " " + encoded + "\n"
	if len(line) > maxAuthLineBytes {
		return "", errors.New("authentication frame exceeds maximum length")
	}
	return line, nil
}

// parseAuthLine strictly parses an AUTH v2 line without whitespace mangling.
func parseAuthLine(line string) (serverName string, password []byte, ok bool) {
	line = strings.TrimRight(line, "\r\n")
	if len(line) == 0 || len(line) > maxAuthLineBytes {
		return "", nil, false
	}
	parts := strings.Split(line, " ")
	if len(parts) != 4 {
		return "", nil, false
	}
	if parts[0] != "AUTH" || parts[1] != chatProtocolVersion {
		return "", nil, false
	}
	name, err := validateServerName(parts[2])
	if err != nil {
		return "", nil, false
	}
	if len(parts[3]) == 0 || len(parts[3]) > base64.RawURLEncoding.EncodedLen(maxPasswordBytes) {
		return "", nil, false
	}
	pw, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return "", nil, false
	}
	if err := validateSecretBytes(pw, "room password", minJoinPasswordBytes); err != nil {
		zeroBytes(pw)
		return "", nil, false
	}
	return name, pw, true
}

func encodeAuthOK(serverName string) string {
	return "AUTHOK " + chatProtocolVersion + " " + serverName + "\n"
}

func parseAuthOK(line string) (serverName string, ok bool) {
	line = strings.TrimRight(line, "\r\n")
	parts := strings.Split(line, " ")
	if len(parts) != 3 || parts[0] != "AUTHOK" || parts[1] != chatProtocolVersion {
		return "", false
	}
	name, err := validateServerName(parts[2])
	if err != nil {
		return "", false
	}
	return name, true
}

// authFailureLimiter bounds repeated failed auth attempts per peer key.
type authFailureLimiter struct {
	mu      sync.Mutex
	global  authFailureEntry
	entries map[key.NodePublic]authFailureEntry
}

type authFailureEntry struct {
	count       int
	windowStart time.Time
}

func newAuthFailureLimiter() *authFailureLimiter {
	return &authFailureLimiter{
		entries: make(map[key.NodePublic]authFailureEntry),
	}
}

func (l *authFailureLimiter) allow(pk key.NodePublic, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.global.windowStart) < authFailureWindow && l.global.count >= 64 {
		return false
	}
	e, ok := l.entries[pk]
	if !ok {
		return true
	}
	if now.Sub(e.windowStart) >= authFailureWindow {
		delete(l.entries, pk)
		return true
	}
	return e.count < maxAuthFailuresPerWindow
}

func (l *authFailureLimiter) recordFailure(pk key.NodePublic, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.global.windowStart) >= authFailureWindow {
		l.global = authFailureEntry{windowStart: now}
	}
	l.global.count++
	if len(l.entries) >= maxTrackedAuthPeers {
		for k, e := range l.entries {
			if now.Sub(e.windowStart) >= authFailureWindow {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= maxTrackedAuthPeers {
			var oldest key.NodePublic
			var oldestTime time.Time
			for k, e := range l.entries {
				if oldestTime.IsZero() || e.windowStart.Before(oldestTime) {
					oldest, oldestTime = k, e.windowStart
				}
			}
			delete(l.entries, oldest)
		}
	}
	e, ok := l.entries[pk]
	if !ok || now.Sub(e.windowStart) >= authFailureWindow {
		l.entries[pk] = authFailureEntry{count: 1, windowStart: now}
		return
	}
	e.count++
	l.entries[pk] = e
}

func (l *authFailureLimiter) clearPeer(pk key.NodePublic) {
	l.mu.Lock()
	delete(l.entries, pk)
	l.mu.Unlock()
}
