package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	sessionChoiceUse    = 0
	sessionChoiceNew    = 1
	sessionChoiceDelete = 2
)

// savedClientSession stores non-password client join settings in a 0600 file.
// Passwords, chat history, and peer nicknames are NEVER persisted.
type savedClientSession struct {
	Nick         string
	Invite       []byte // tc4.<144> or tc4.<144>#<43>
	RelayMap     string
	RelayCA      string
	IdentityFile string
	TrustedPeers string
	RelayOnly    bool
	P2PLAN       bool
}

func (s *savedClientSession) Clear() {
	if s == nil {
		return
	}
	zeroBytes(s.Invite)
	s.Invite = nil
}

// savedHostState stores host identity & invite credentials in a 0600 file so a
// restarted host can resume the exact same tc4. invite without saving the password.
type savedHostState struct {
	Region          uint16
	Expires         uint64
	AdmissionSecret [32]byte
	DERPPriv        [32]byte
	TLSEd25519Seed  [32]byte
	TLSCertDER      []byte
	RelayMap        string
	RelayCA         string
	RelayOnly       bool
	P2PLAN          bool
}

func (h *savedHostState) Clear() {
	if h == nil {
		return
	}
	zeroBytes(h.AdmissionSecret[:])
	zeroBytes(h.DERPPriv[:])
	zeroBytes(h.TLSEd25519Seed[:])
	zeroBytes(h.TLSCertDER)
	h.TLSCertDER = nil
}

func defaultSessionPath(filename string) (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "secure-pq-chat", filename), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("could not determine user home directory")
	}
	return filepath.Join(home, ".config", "secure-pq-chat", filename), nil
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.New("session directory must be a real directory, not a symlink")
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != uint32(os.Geteuid()) {
		return errors.New("session directory is not owned by current user")
	}
	if st.Mode&0o077 != 0 {
		if err := unix.Fchmod(fd, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func writePrivateFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%s", filepath.Base(path), hex.EncodeToString(rnd[:])))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func deletePrivateFile(path string) {
	if path == "" {
		return
	}
	if f, err := openPrivateNoFollow(path, unix.O_WRONLY); err == nil {
		if st, serr := f.Stat(); serr == nil && st.Size() > 0 && st.Size() <= 65536 {
			zeros := make([]byte, st.Size())
			_, _ = f.WriteAt(zeros, 0)
			_ = f.Sync()
		}
		_ = f.Close()
	}
	_ = os.Remove(path)
}

func validSingleLine(s string) bool {
	return !strings.ContainsAny(s, "\r\n\x00")
}

func formatExpiryRemaining(expires uint64, now time.Time) string {
	n := now.Unix()
	if n <= 0 || expires <= uint64(n) {
		return "expired"
	}
	rem := expires - uint64(n)
	days := rem / 86400
	hours := (rem % 86400) / 3600
	mins := (rem % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", max(mins, 1))
}

func saveClientSessionFile(path string, s *savedClientSession) error {
	if path == "" || s == nil || !validNick([]byte(s.Nick)) || len(s.Invite) == 0 {
		return errors.New("invalid client session")
	}
	if bytes.ContainsAny(s.Invite, "\r\n\x00") ||
		!validSingleLine(s.RelayMap) || !validSingleLine(s.RelayCA) ||
		!validSingleLine(s.IdentityFile) || !validSingleLine(s.TrustedPeers) {
		return errors.New("invalid session path value")
	}
	var buf bytes.Buffer
	buf.Grow(512 + len(s.Invite) + len(s.RelayMap) + len(s.RelayCA) + len(s.IdentityFile) + len(s.TrustedPeers))
	defer func() { zeroBytes(buf.Bytes()) }()
	fmt.Fprintf(&buf, "v=1\nnick=%s\ninvite=", s.Nick)
	buf.Write(s.Invite)
	fmt.Fprintf(&buf, "\nrelay_map=%s\nrelay_ca=%s\nidentity_file=%s\ntrusted_peers=%s\nrelay_only=%d\np2p_lan=%d\n",
		s.RelayMap, s.RelayCA, s.IdentityFile, s.TrustedPeers, boolToInt(s.RelayOnly), boolToInt(s.P2PLAN))
	return writePrivateFileAtomic(path, buf.Bytes())
}

func loadClientSessionFile(path string, now time.Time) (*savedClientSession, relayInvite, [relayRoomKeyBytes]byte, bool, error) {
	raw, err := readProtectedSecretFile(path, 8192)
	if err != nil {
		return nil, relayInvite{}, [relayRoomKeyBytes]byte{}, false, err
	}
	defer zeroBytes(raw)

	s := &savedClientSession{RelayMap: defaultDERPMapURL}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	verOK := false
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		kb, vb, ok := bytes.Cut(line, []byte("="))
		if !ok {
			continue
		}
		switch string(kb) {
		case "v":
			verOK = bytes.Equal(vb, []byte("1"))
		case "nick":
			s.Nick = string(vb)
		case "invite":
			zeroBytes(s.Invite)
			s.Invite = append([]byte(nil), vb...)
		case "relay_map":
			if len(vb) > 0 {
				s.RelayMap = string(vb)
			}
		case "relay_ca":
			s.RelayCA = string(vb)
		case "identity_file":
			s.IdentityFile = string(vb)
		case "trusted_peers":
			s.TrustedPeers = string(vb)
		case "relay_only":
			s.RelayOnly = bytes.Equal(vb, []byte("1"))
		case "p2p_lan":
			s.P2PLAN = bytes.Equal(vb, []byte("1"))
		}
	}
	if !verOK || !validNick([]byte(s.Nick)) || len(s.Invite) == 0 {
		s.Clear()
		return nil, relayInvite{}, [relayRoomKeyBytes]byte{}, false, errors.New("invalid saved client session")
	}
	inv, rk, hasRK, perr := parseRelayInviteWithRoomKey(string(s.Invite), now)
	if perr != nil {
		s.Clear()
		return nil, relayInvite{}, [relayRoomKeyBytes]byte{}, false, perr
	}
	return s, inv, rk, hasRK, nil
}

func saveHostStateFile(path string, h *savedHostState) error {
	if path == "" || h == nil || h.Region == 0 || len(h.TLSCertDER) == 0 || len(h.TLSCertDER) > 4096 {
		return errors.New("invalid host state")
	}
	if !validSingleLine(h.RelayMap) || !validSingleLine(h.RelayCA) {
		return errors.New("invalid host state path value")
	}
	var admHex, derpHex, seedHex [64]byte
	defer zeroBytes(admHex[:])
	defer zeroBytes(derpHex[:])
	defer zeroBytes(seedHex[:])
	hex.Encode(admHex[:], h.AdmissionSecret[:])
	hex.Encode(derpHex[:], h.DERPPriv[:])
	hex.Encode(seedHex[:], h.TLSEd25519Seed[:])
	certHex := make([]byte, len(h.TLSCertDER)*2)
	defer zeroBytes(certHex)
	hex.Encode(certHex, h.TLSCertDER)

	var buf bytes.Buffer
	buf.Grow(512 + len(certHex) + len(h.RelayMap) + len(h.RelayCA))
	defer func() { zeroBytes(buf.Bytes()) }()
	fmt.Fprintf(&buf, "v=1\nregion=%d\nexpires=%d\nadmission_secret=", h.Region, h.Expires)
	buf.Write(admHex[:])
	buf.WriteString("\nderp_priv=")
	buf.Write(derpHex[:])
	buf.WriteString("\ntls_ed25519_seed=")
	buf.Write(seedHex[:])
	buf.WriteString("\ntls_cert_der=")
	buf.Write(certHex)
	fmt.Fprintf(&buf, "\nrelay_map=%s\nrelay_ca=%s\nrelay_only=%d\np2p_lan=%d\n",
		h.RelayMap, h.RelayCA, boolToInt(h.RelayOnly), boolToInt(h.P2PLAN))
	return writePrivateFileAtomic(path, buf.Bytes())
}

func loadHostStateFile(path string, now time.Time) (*savedHostState, error) {
	raw, err := readProtectedSecretFile(path, 16384)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(raw)

	h := &savedHostState{RelayMap: defaultDERPMapURL}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	verOK := false
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		kb, vb, ok := bytes.Cut(line, []byte("="))
		if !ok {
			continue
		}
		switch string(kb) {
		case "v":
			verOK = bytes.Equal(vb, []byte("1"))
		case "region":
			if n, perr := strconv.ParseUint(string(vb), 10, 16); perr == nil {
				h.Region = uint16(n)
			}
		case "expires":
			if n, perr := strconv.ParseUint(string(vb), 10, 64); perr == nil {
				h.Expires = n
			}
		case "admission_secret":
			if len(vb) == 64 {
				if dn, herr := hex.Decode(h.AdmissionSecret[:], vb); herr != nil || dn != 32 {
					zeroBytes(h.AdmissionSecret[:])
				}
			}
		case "derp_priv":
			if len(vb) == 64 {
				if dn, herr := hex.Decode(h.DERPPriv[:], vb); herr != nil || dn != 32 {
					zeroBytes(h.DERPPriv[:])
				}
			}
		case "tls_ed25519_seed":
			if len(vb) == 64 {
				if dn, herr := hex.Decode(h.TLSEd25519Seed[:], vb); herr != nil || dn != 32 {
					zeroBytes(h.TLSEd25519Seed[:])
				}
			}
		case "tls_cert_der":
			if len(vb) > 0 && len(vb)%2 == 0 && len(vb)/2 <= 4096 {
				b := make([]byte, len(vb)/2)
				if dn, herr := hex.Decode(b, vb); herr == nil && dn > 0 {
					zeroBytes(h.TLSCertDER)
					h.TLSCertDER = b[:dn]
				} else {
					zeroBytes(b)
				}
			}
		case "relay_map":
			if len(vb) > 0 {
				h.RelayMap = string(vb)
			}
		case "relay_ca":
			h.RelayCA = string(vb)
		case "relay_only":
			h.RelayOnly = bytes.Equal(vb, []byte("1"))
		case "p2p_lan":
			h.P2PLAN = bytes.Equal(vb, []byte("1"))
		}
	}
	var zero [32]byte
	n := now.Unix()
	if !verOK || n <= 0 || h.Region == 0 || h.Expires <= uint64(n) ||
		h.Expires-uint64(n) > relayInviteMaxFuture ||
		subtle.ConstantTimeCompare(h.AdmissionSecret[:], zero[:]) == 1 ||
		subtle.ConstantTimeCompare(h.DERPPriv[:], zero[:]) == 1 ||
		subtle.ConstantTimeCompare(h.TLSEd25519Seed[:], zero[:]) == 1 ||
		len(h.TLSCertDER) == 0 {
		h.Clear()
		return nil, errors.New("invalid or expired saved host state")
	}
	return h, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func promptSavedSessionChoice(ctx context.Context, summary, prompt string) (int, error) {
	fmt.Fprintln(os.Stderr, summary)
	for attempt := 1; attempt <= 3; attempt++ {
		if ctx.Err() != nil {
			return sessionChoiceNew, ctx.Err()
		}
		fmt.Fprint(os.Stderr, prompt)
		var line [64]byte
		n := 0
		var b [1]byte
		gotEOF := false
		for {
			rn, err := os.Stdin.Read(b[:])
			if err != nil || rn != 1 {
				if ctx.Err() != nil {
					return sessionChoiceNew, ctx.Err()
				}
				if errors.Is(err, io.EOF) {
					gotEOF = true
				}
				break
			}
			if b[0] == '\n' {
				break
			}
			if n < len(line) {
				line[n] = b[0]
				n++
			}
		}
		if gotEOF && n == 0 {
			return sessionChoiceNew, io.EOF
		}
		ans := strings.ToLower(strings.TrimSpace(string(line[:n])))
		switch ans {
		case "", "y", "yes", "r", "rejoin", "resume":
			return sessionChoiceUse, nil
		case "n", "new":
			return sessionChoiceNew, nil
		case "d", "del", "delete":
			return sessionChoiceDelete, nil
		default:
			if attempt < 3 {
				fmt.Fprintf(os.Stderr, "invalid choice (Enter = resume, 'n' = new, 'd' = delete) - try again (%d left)\n", 3-attempt)
			}
		}
	}
	return sessionChoiceNew, nil
}
