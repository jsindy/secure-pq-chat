// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/sys/unix"
)

const (
	defaultHistoryLimit = 200
	maxHistoryLimit     = 1000
	defaultRetention    = 7 * 24 * time.Hour
	maxRetention        = 3650 * 24 * time.Hour
	maxArchiveRecords   = 10000
	maxReplayRecords    = 2048
	maxArchiveBytes     = 16 * 1024 * 1024

	historyMagic         = "TCHIST01"
	historyFormatVersion = 1
	historyCipherXChaCha = 1
	historyHeaderSize    = 96
	historyArgonSaltSize = 16
	historyHKDFSaltSize  = 32
	historyArchiveIDSize = 16
	historyKeyBytes      = 32
	historyNonceSize     = chacha20poly1305.NonceSizeX // 24
	historyTagSize       = chacha20poly1305.Overhead   // 16
	historyRecHeaderSize = 8 + 4 + historyNonceSize    // seq(8) + ct_len(4) + nonce(24) = 36
	historyAADSize       = historyHeaderSize + 8 + 4   // 108
	historyMaxCiphertext = 4096

	historyMinArgonTime   = 3
	historyMaxArgonTime   = 16
	historyMinArgonMemKiB = 65536
	historyMaxArgonMemKiB = 1048576
	historyArgonThreads   = 1

	historyRecTypeSentinel = 0x00
	historyRecTypeMsg      = 0x01
	historyRecTypeMe       = 0x02

	historySentinelPayload = "TAILCAT-HDR-OK!\x00"
	historyHKDFInfoPrefix  = "tailcat-history-v2-record-key\x00"
)

// historyRecord represents a single public channel chat event.
// Private DMs and sensitive metadata are never stored.
type historyRecord struct {
	Channel   string
	Kind      string // "MSG" or "ME"
	Nick      string
	Text      string
	Timestamp int64
}

type historyConfig struct {
	ArchivePath      string
	ServerName       string
	KeyFilePath      string
	UnlockPassphrase []byte
	JoinPassword     []byte
	Limit            int
	Retention        time.Duration
	RetentionSet     bool
}

// historyStore manages bounded per-channel public history in memory and, when
// configured, persists records exclusively as authenticated XChaCha20-Poly1305
// ciphertext keyed via Argon2id + HKDF-SHA256 composition of a distinct
// 256-bit key file and an independent strong unlock passphrase.
type historyStore struct {
	mu        sync.Mutex
	limit     int
	retention time.Duration
	records   []historyRecord

	// Disk-backed encrypted archive fields (nil/zero in memory-only mode).
	file        *os.File
	archiveLock *os.File
	archivePath string
	serverName  string
	diskFault   bool
	header      [historyHeaderSize]byte
	recordKey   [historyKeyBytes]byte
	nextSeq     uint64
	fileSize    int64
	closed      bool
}

func newMemoryHistoryStore(limit int) *historyStore {
	if limit <= 0 {
		limit = defaultHistoryLimit
	}
	if limit > maxHistoryLimit {
		limit = maxHistoryLimit
	}
	return &historyStore{
		limit:     limit,
		retention: defaultRetention,
	}
}

// parseRetention parses a host retention duration string ("7d", "24h", "30m",
// "60s", or "0" to disable history). Negative or out-of-range values fail.
func parseRetention(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "0" {
		return 0, nil
	}
	if num, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseInt(num, 10, 64)
		if err != nil || days < 0 || days > 3650 {
			return 0, fmt.Errorf("invalid retention %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d > maxRetention {
		return 0, fmt.Errorf("invalid retention %q", s)
	}
	return d, nil
}

// generateHistoryKeyFile writes 32 CSPRNG bytes to a new owner-only (0600) file.
// It fails closed if the destination already exists.
func generateHistoryKeyFile(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("history key output path is empty")
	}
	var raw [historyKeyBytes]byte
	if _, err := cryptorand.Read(raw[:]); err != nil {
		return fmt.Errorf("generating history key: %w", err)
	}
	defer zeroBytes(raw[:])

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("creating history key file %q: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("setting permissions on %q: %w", path, err)
	}
	if _, err := f.Write(raw[:]); err != nil {
		f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("writing history key file %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("syncing history key file %q: %w", path, err)
	}
	return f.Close()
}

// readHistoryKeyFile loads a 256-bit random key from a protected file (either
// exact 32 raw bytes or 64 hex characters with optional trailing newline).
func readHistoryKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("history key file path is required")
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat history key file %q: %w", path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("history key file %q must not be a symlink", path)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("history key file %q must be a regular file", path)
	}
	if linfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("history key file %q has insecure permissions %04o (require 0600 or 0400)", path, linfo.Mode().Perm())
	}

	f, err := openPrivateNoFollow(path, unix.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("opening history key file %q: %w", path, err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat history key file %q: %w", path, err)
	}
	if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() || finfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("history key file %q failed verification", path)
	}

	raw, err := io.ReadAll(io.LimitReader(f, 128))
	if err != nil {
		return nil, fmt.Errorf("reading history key file %q: %w", path, err)
	}
	defer zeroBytes(raw)

	var keyBytes []byte
	if len(raw) == historyKeyBytes {
		keyBytes = make([]byte, historyKeyBytes)
		copy(keyBytes, raw)
	} else {
		trimmed := raw
		if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\n' {
			trimmed = trimmed[:len(trimmed)-1]
			if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
				trimmed = trimmed[:len(trimmed)-1]
			}
		}
		if len(trimmed) != historyKeyBytes*2 {
			return nil, fmt.Errorf("history key file %q must contain 32 raw bytes or 64 hex chars", path)
		}
		decoded, err := hex.DecodeString(string(trimmed))
		if err != nil || len(decoded) != historyKeyBytes {
			return nil, fmt.Errorf("history key file %q contains invalid hex key", path)
		}
		keyBytes = decoded
	}

	var zeros [historyKeyBytes]byte
	if subtle.ConstantTimeCompare(keyBytes, zeros[:]) == 1 {
		zeroBytes(keyBytes)
		return nil, errors.New("history key must not be all zeros")
	}
	return keyBytes, nil
}

func resolveDirForComparison(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(abs)
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Clean(resolved), nil
	}
	return filepath.Clean(dir), nil
}

// validateKeyPathSeparation enforces that the high-entropy key file is never
// stored in the same directory as the encrypted history archive.
func validateKeyPathSeparation(archivePath, keyPath string) error {
	absArch, err := filepath.Abs(archivePath)
	if err != nil {
		return fmt.Errorf("resolving history archive path: %w", err)
	}
	absKey, err := filepath.Abs(keyPath)
	if err != nil {
		return fmt.Errorf("resolving history key path: %w", err)
	}
	if filepath.Clean(absArch) == filepath.Clean(absKey) {
		return errors.New("history key file must not be the same path as history archive")
	}
	archDir, err := resolveDirForComparison(absArch)
	if err != nil {
		return err
	}
	keyDir, err := resolveDirForComparison(absKey)
	if err != nil {
		return err
	}
	if archDir == keyDir {
		return errors.New("history key file must not be stored in the same directory as the history archive")
	}
	return nil
}

func deriveHistoryRecordKey(fileKey, passphrase, argonSalt, hkdfSalt, archiveID []byte, serverName string, timeCost, memKiB uint32) ([historyKeyBytes]byte, error) {
	var out [historyKeyBytes]byte
	if len(fileKey) != historyKeyBytes || len(argonSalt) != historyArgonSaltSize || len(hkdfSalt) != historyHKDFSaltSize || len(archiveID) != historyArchiveIDSize {
		return out, errors.New("invalid KDF input lengths")
	}
	passKey := argon2.IDKey(passphrase, argonSalt, timeCost, memKiB, historyArgonThreads, historyKeyBytes)
	defer zeroBytes(passKey)

	ikm := make([]byte, historyKeyBytes*2)
	copy(ikm[:historyKeyBytes], fileKey)
	copy(ikm[historyKeyBytes:], passKey)
	defer zeroBytes(ikm)

	info := make([]byte, 0, len(historyHKDFInfoPrefix)+len(archiveID))
	info = append(info, historyHKDFInfoPrefix...)
	info = append(info, archiveID...)
	info = append(info, serverName...)

	r := hkdf.New(sha256.New, ikm, hkdfSalt, info)
	if _, err := io.ReadFull(r, out[:]); err != nil {
		zeroBytes(out[:])
		return out, fmt.Errorf("HKDF key derivation failed: %w", err)
	}
	return out, nil
}

func buildHistoryAAD(header []byte, seq uint64, ctLen uint32) [historyAADSize]byte {
	var aad [historyAADSize]byte
	copy(aad[:historyHeaderSize], header)
	binary.BigEndian.PutUint64(aad[historyHeaderSize:historyHeaderSize+8], seq)
	binary.BigEndian.PutUint32(aad[historyHeaderSize+8:historyHeaderSize+12], ctLen)
	return aad
}

func encodeHistoryHeader(timeCost, memKiB uint32, argonSalt, hkdfSalt, archiveID []byte) [historyHeaderSize]byte {
	var hdr [historyHeaderSize]byte
	copy(hdr[0:8], historyMagic)
	binary.BigEndian.PutUint16(hdr[8:10], historyFormatVersion)
	binary.BigEndian.PutUint16(hdr[10:12], historyCipherXChaCha)
	binary.BigEndian.PutUint32(hdr[12:16], timeCost)
	binary.BigEndian.PutUint32(hdr[16:20], memKiB)
	binary.BigEndian.PutUint32(hdr[20:24], historyArgonThreads)
	copy(hdr[24:40], argonSalt)
	copy(hdr[40:72], hkdfSalt)
	copy(hdr[72:88], archiveID)
	// bytes [88:96] remain zero (reserved)
	return hdr
}

func parseHistoryHeader(hdr []byte) (timeCost, memKiB uint32, argonSalt, hkdfSalt, archiveID []byte, err error) {
	if len(hdr) != historyHeaderSize {
		return 0, 0, nil, nil, nil, errors.New("truncated history header")
	}
	if string(hdr[0:8]) != historyMagic {
		return 0, 0, nil, nil, nil, errors.New("invalid history archive magic")
	}
	if ver := binary.BigEndian.Uint16(hdr[8:10]); ver != historyFormatVersion {
		return 0, 0, nil, nil, nil, fmt.Errorf("unsupported history archive version %d", ver)
	}
	if cid := binary.BigEndian.Uint16(hdr[10:12]); cid != historyCipherXChaCha {
		return 0, 0, nil, nil, nil, fmt.Errorf("unsupported history cipher ID %d", cid)
	}
	timeCost = binary.BigEndian.Uint32(hdr[12:16])
	memKiB = binary.BigEndian.Uint32(hdr[16:20])
	threads := binary.BigEndian.Uint32(hdr[20:24])
	if timeCost < historyMinArgonTime || timeCost > historyMaxArgonTime {
		return 0, 0, nil, nil, nil, fmt.Errorf("history KDF time cost %d out of allowed bounds", timeCost)
	}
	if memKiB < historyMinArgonMemKiB || memKiB > historyMaxArgonMemKiB {
		return 0, 0, nil, nil, nil, fmt.Errorf("history KDF memory %d KiB out of allowed bounds", memKiB)
	}
	if threads != historyArgonThreads {
		return 0, 0, nil, nil, nil, fmt.Errorf("history KDF parallelism %d unsupported", threads)
	}
	for _, b := range hdr[88:96] {
		if b != 0 {
			return 0, 0, nil, nil, nil, errors.New("history archive header has non-zero reserved bytes")
		}
	}
	return timeCost, memKiB, hdr[24:40], hdr[40:72], hdr[72:88], nil
}

func encodeHistoryRecordPlaintext(rec historyRecord) ([]byte, error) {
	var recType byte
	switch rec.Kind {
	case "MSG":
		recType = historyRecTypeMsg
	case "ME":
		recType = historyRecTypeMe
	default:
		return nil, fmt.Errorf("unsupported history record kind %q", rec.Kind)
	}
	if !strings.HasPrefix(rec.Channel, "#") || len(rec.Channel) < 2 || len(rec.Channel) > 32 {
		return nil, errors.New("history only accepts valid public #channels")
	}
	if len(rec.Nick) == 0 || len(rec.Nick) > 20 {
		return nil, errors.New("invalid history nick length")
	}
	if len(rec.Text) == 0 || len(rec.Text) > maxTextBytes {
		return nil, errors.New("invalid history text length")
	}
	buf := make([]byte, 15+len(rec.Channel)+len(rec.Nick)+len(rec.Text))
	buf[0] = recType
	binary.BigEndian.PutUint64(buf[1:9], uint64(rec.Timestamp))
	binary.BigEndian.PutUint16(buf[9:11], uint16(len(rec.Channel)))
	binary.BigEndian.PutUint16(buf[11:13], uint16(len(rec.Nick)))
	binary.BigEndian.PutUint16(buf[13:15], uint16(len(rec.Text)))
	off := 15
	copy(buf[off:], rec.Channel)
	off += len(rec.Channel)
	copy(buf[off:], rec.Nick)
	off += len(rec.Nick)
	copy(buf[off:], rec.Text)
	return buf, nil
}

func decodeHistoryRecordPlaintext(pt []byte) (historyRecord, error) {
	if len(pt) < 15 {
		return historyRecord{}, errors.New("truncated history record plaintext")
	}
	var kind string
	switch pt[0] {
	case historyRecTypeMsg:
		kind = "MSG"
	case historyRecTypeMe:
		kind = "ME"
	default:
		return historyRecord{}, fmt.Errorf("unexpected history record type 0x%02x", pt[0])
	}
	ts := int64(binary.BigEndian.Uint64(pt[1:9]))
	chLen := int(binary.BigEndian.Uint16(pt[9:11]))
	nickLen := int(binary.BigEndian.Uint16(pt[11:13]))
	textLen := int(binary.BigEndian.Uint16(pt[13:15]))
	if chLen < 2 || chLen > 32 || nickLen < 1 || nickLen > 20 || textLen < 1 || textLen > maxTextBytes {
		return historyRecord{}, errors.New("history record field lengths out of bounds")
	}
	if len(pt) != 15+chLen+nickLen+textLen {
		return historyRecord{}, errors.New("history record length mismatch")
	}
	off := 15
	chRaw := string(pt[off : off+chLen])
	off += chLen
	nickRaw := string(pt[off : off+nickLen])
	off += nickLen
	textRaw := string(pt[off : off+textLen])

	chNorm, err := normalizeChannel(chRaw)
	if err != nil || chNorm != chRaw {
		return historyRecord{}, errors.New("invalid channel in history record")
	}
	nick := sanitizeNick(nickRaw)
	text := clipUTF8(sanitizeText(textRaw), maxTextBytes)
	if text == "" {
		return historyRecord{}, errors.New("empty sanitized text in history record")
	}
	return historyRecord{
		Channel:   chNorm,
		Kind:      kind,
		Nick:      nick,
		Text:      text,
		Timestamp: ts,
	}, nil
}

func encryptHistoryFrame(recordKey *[historyKeyBytes]byte, header *[historyHeaderSize]byte, seq uint64, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(recordKey[:])
	if err != nil {
		return nil, err
	}
	ctLen := len(plaintext) + historyTagSize
	if ctLen < historyTagSize || ctLen > historyMaxCiphertext {
		return nil, errors.New("history record exceeds maximum ciphertext length")
	}
	frame := make([]byte, historyRecHeaderSize+ctLen)
	binary.BigEndian.PutUint64(frame[0:8], seq)
	binary.BigEndian.PutUint32(frame[8:12], uint32(ctLen))
	nonce := frame[12 : 12+historyNonceSize]
	if _, err := cryptorand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generating AEAD nonce: %w", err)
	}
	aad := buildHistoryAAD(header[:], seq, uint32(ctLen))
	aead.Seal(frame[historyRecHeaderSize:historyRecHeaderSize], nonce, plaintext, aad[:])
	return frame, nil
}

// openHistoryStore opens or initializes an encrypted host history archive.
// If ArchivePath is empty, returns a bounded memory-only store.
// Fails closed on wrong/missing key, wrong/weak/reused unlock passphrase,
// bad permissions, symlinks, or altered/truncated archives without overwriting them.
func openHistoryStore(cfg historyConfig) (*historyStore, error) {
	limit := cfg.Limit
	if limit <= 0 {
		limit = defaultHistoryLimit
	}
	if limit > maxHistoryLimit {
		return nil, fmt.Errorf("history limit must be between 1 and %d", maxHistoryLimit)
	}
	if strings.TrimSpace(cfg.ArchivePath) == "" {
		s := newMemoryHistoryStore(limit)
		if cfg.RetentionSet {
			if err := s.SetRetention(cfg.Retention); err != nil {
				return nil, err
			}
		}
		return s, nil
	}
	if strings.TrimSpace(cfg.KeyFilePath) == "" {
		return nil, errors.New("encrypted host history requires -history-key-file")
	}
	if err := validateSecretBytes(cfg.UnlockPassphrase, "history unlock passphrase", minHistoryPassphraseBytes); err != nil {
		return nil, err
	}
	if len(cfg.JoinPassword) > 0 && constantTimeSecretEqual(cfg.UnlockPassphrase, cfg.JoinPassword) {
		return nil, errors.New("history unlock passphrase must be different from the room join password")
	}
	if err := validateKeyPathSeparation(cfg.ArchivePath, cfg.KeyFilePath); err != nil {
		return nil, err
	}
	fileKey, err := readHistoryKeyFile(cfg.KeyFilePath)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(fileKey)
	if constantTimeSecretEqual(fileKey, cfg.JoinPassword) || constantTimeSecretEqual(fileKey, cfg.UnlockPassphrase) {
		return nil, errors.New("history owner key must be independent of both passphrases")
	}

	store := &historyStore{
		limit:     limit,
		retention: defaultRetention,
	}

	// The stable sidecar remains locked across atomic archive replacement.
	fd, err := unix.Open(cfg.ArchivePath+".lock", unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("opening history lock: %w", err)
	}
	lock := os.NewFile(uintptr(fd), "history lock")
	fi, err := lock.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		lock.Close()
		return nil, errors.New("history lock must be an owner-only regular file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("history archive already locked or lock unavailable: %w", err)
	}
	store.archiveLock, store.archivePath, store.serverName = lock, cfg.ArchivePath, cfg.ServerName
	keep := false
	defer func() {
		if !keep {
			store.Close()
		}
	}()
	linfo, statErr := os.Lstat(cfg.ArchivePath)
	if errors.Is(statErr, os.ErrNotExist) {
		if err := store.initNewArchive(cfg.ArchivePath, fileKey, cfg.UnlockPassphrase); err != nil {
			store.Close()
			return nil, err
		}
		keep = true
		return store, nil
	}
	if statErr != nil {
		return nil, fmt.Errorf("stat history archive %q: %w", cfg.ArchivePath, statErr)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("history archive %q must not be a symlink", cfg.ArchivePath)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("history archive %q must be a regular file", cfg.ArchivePath)
	}
	if linfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("history archive %q has insecure permissions %04o (require 0600)", cfg.ArchivePath, linfo.Mode().Perm())
	}
	if linfo.Size() == 0 {
		return nil, fmt.Errorf("history archive %q is empty/truncated (refusing to overwrite)", cfg.ArchivePath)
	}
	if linfo.Size() > maxArchiveBytes {
		return nil, fmt.Errorf("history archive %q exceeds maximum size (%d bytes)", cfg.ArchivePath, maxArchiveBytes)
	}

	if err := store.loadExistingArchive(cfg.ArchivePath, linfo, fileKey, cfg.UnlockPassphrase); err != nil {
		store.Close()
		return nil, err
	}
	if cfg.RetentionSet {
		if err := store.SetRetention(cfg.Retention); err != nil {
			store.Close()
			return nil, err
		}
	}
	keep = true
	return store, nil
}

func (s *historyStore) initNewArchive(path string, fileKey, passphrase []byte) error {
	var argonSalt [historyArgonSaltSize]byte
	var hkdfSalt [historyHKDFSaltSize]byte
	var archiveID [historyArchiveIDSize]byte
	if _, err := cryptorand.Read(argonSalt[:]); err != nil {
		return err
	}
	if _, err := cryptorand.Read(hkdfSalt[:]); err != nil {
		return err
	}
	if _, err := cryptorand.Read(archiveID[:]); err != nil {
		return err
	}
	hdr := encodeHistoryHeader(historyMinArgonTime, historyMinArgonMemKiB, argonSalt[:], hkdfSalt[:], archiveID[:])
	recKey, err := deriveHistoryRecordKey(fileKey, passphrase, argonSalt[:], hkdfSalt[:], archiveID[:], s.serverName, historyMinArgonTime, historyMinArgonMemKiB)
	if err != nil {
		return err
	}

	sentinelPT := make([]byte, 1+len(historySentinelPayload))
	sentinelPT[0] = historyRecTypeSentinel
	copy(sentinelPT[1:], historySentinelPayload)
	sentinelFrame, err := encryptHistoryFrame(&recKey, &hdr, 0, sentinelPT)
	zeroBytes(sentinelPT)
	if err != nil {
		zeroBytes(recKey[:])
		return err
	}

	// O_CREATE|O_EXCL fails if path already exists (and never follows a trailing symlink).
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		zeroBytes(recKey[:])
		return fmt.Errorf("creating history archive %q: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		zeroBytes(recKey[:])
		_ = os.Remove(path)
		return err
	}
	initial := make([]byte, 0, len(hdr)+len(sentinelFrame))
	initial = append(initial, hdr[:]...)
	initial = append(initial, sentinelFrame...)
	if err := writeAllFile(f, initial); err != nil {
		f.Close()
		zeroBytes(recKey[:])
		_ = os.Remove(path)
		return fmt.Errorf("writing initial history archive: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		zeroBytes(recKey[:])
		_ = os.Remove(path)
		return fmt.Errorf("syncing initial history archive: %w", err)
	}

	s.file = f
	s.header = hdr
	s.recordKey = recKey
	s.nextSeq = 1
	s.fileSize = int64(len(initial))
	return nil
}

func (s *historyStore) loadExistingArchive(path string, linfo os.FileInfo, fileKey, passphrase []byte) error {
	f, err := openPrivateNoFollow(path, unix.O_RDWR)
	if err != nil {
		return fmt.Errorf("opening history archive %q: %w", path, err)
	}
	finfo, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() || finfo.Mode().Perm()&0o077 != 0 || finfo.Size() > maxArchiveBytes {
		f.Close()
		return fmt.Errorf("history archive %q changed or failed permission check", path)
	}

	var hdr [historyHeaderSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		f.Close()
		return fmt.Errorf("reading history archive header: %w", err)
	}
	timeCost, memKiB, argonSalt, hkdfSalt, archiveID, err := parseHistoryHeader(hdr[:])
	if err != nil {
		f.Close()
		return err
	}
	recKey, err := deriveHistoryRecordKey(fileKey, passphrase, argonSalt, hkdfSalt, archiveID, s.serverName, timeCost, memKiB)
	if err != nil {
		f.Close()
		return err
	}
	aead, err := chacha20poly1305.NewX(recKey[:])
	if err != nil {
		f.Close()
		zeroBytes(recKey[:])
		return err
	}

	var seq uint64
	var recHdr [historyRecHeaderSize]byte
	offset := int64(historyHeaderSize)
	for {
		n, err := io.ReadFull(f, recHdr[:])
		if err == io.EOF && n == 0 {
			break
		}
		if err != nil {
			f.Close()
			zeroBytes(recKey[:])
			return fmt.Errorf("history archive truncated at record %d: %w", seq, err)
		}
		if seq >= maxArchiveRecords {
			f.Close()
			zeroBytes(recKey[:])
			return errors.New("history archive exceeds maximum record count")
		}
		gotSeq := binary.BigEndian.Uint64(recHdr[0:8])
		ctLen := binary.BigEndian.Uint32(recHdr[8:12])
		nonce := recHdr[12 : 12+historyNonceSize]
		if gotSeq != seq {
			f.Close()
			zeroBytes(recKey[:])
			return fmt.Errorf("history archive sequence mismatch: got %d, want %d", gotSeq, seq)
		}
		if ctLen < historyTagSize || ctLen > historyMaxCiphertext {
			f.Close()
			zeroBytes(recKey[:])
			return fmt.Errorf("history archive invalid record ciphertext length %d", ctLen)
		}
		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(f, ct); err != nil {
			f.Close()
			zeroBytes(recKey[:])
			return fmt.Errorf("history archive truncated ciphertext at record %d: %w", seq, err)
		}
		aad := buildHistoryAAD(hdr[:], gotSeq, ctLen)
		pt, err := aead.Open(nil, nonce, ct, aad[:])
		if err != nil {
			f.Close()
			zeroBytes(recKey[:])
			return errors.New("history archive authentication failed (wrong key, wrong unlock passphrase, or tampered archive)")
		}
		if seq == 0 {
			want := append([]byte{historyRecTypeSentinel}, []byte(historySentinelPayload)...)
			ok := len(pt) == len(want) && subtle.ConstantTimeCompare(pt, want) == 1
			zeroBytes(pt)
			if !ok {
				f.Close()
				zeroBytes(recKey[:])
				return errors.New("history archive sentinel record invalid")
			}
		} else {
			rec, err := decodeHistoryRecordPlaintext(pt)
			zeroBytes(pt)
			if err != nil {
				f.Close()
				zeroBytes(recKey[:])
				return fmt.Errorf("history archive record %d malformed: %w", seq, err)
			}
			s.pushMemoryLocked(rec)
		}
		offset += int64(historyRecHeaderSize) + int64(ctLen)
		seq++
	}

	if seq == 0 {
		f.Close()
		zeroBytes(recKey[:])
		return errors.New("history archive missing sentinel record (truncated)")
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		zeroBytes(recKey[:])
		return err
	}

	s.file = f
	s.header = hdr
	s.recordKey = recKey
	s.nextSeq = seq
	s.fileSize = offset
	return nil
}

func (s *historyStore) pushMemoryLocked(rec historyRecord) {
	count, oldest := 0, -1
	for i, existing := range s.records {
		if existing.Channel == rec.Channel {
			if oldest < 0 {
				oldest = i
			}
			count++
		}
	}
	if count >= s.limit || len(s.records) == maxReplayRecords {
		if count < s.limit {
			oldest = 0
		}
		copy(s.records[oldest:], s.records[oldest+1:])
		s.records[len(s.records)-1] = rec
		return
	}
	s.records = append(s.records, rec)
}

// Compact only while holding the stable archive lock and history mutex.
func (s *historyStore) compactLocked() error {
	f, err := os.CreateTemp(filepath.Dir(s.archivePath), ".tailcat-history-*")
	if err != nil {
		return err
	}
	name := f.Name()
	swapped := false
	defer func() {
		if !swapped {
			f.Close()
			os.Remove(name)
		}
	}()
	if err := writeAllFile(f, s.header[:]); err != nil {
		return err
	}
	write := func(seq uint64, pt []byte) error {
		defer zeroBytes(pt)
		frame, err := encryptHistoryFrame(&s.recordKey, &s.header, seq, pt)
		if err != nil {
			return err
		}
		return writeAllFile(f, frame)
	}
	if err := write(0, append([]byte{historyRecTypeSentinel}, []byte(historySentinelPayload)...)); err != nil {
		return err
	}
	for i, rec := range s.records {
		pt, err := encodeHistoryRecordPlaintext(rec)
		if err != nil {
			return err
		}
		if err := write(uint64(i)+1, pt); err != nil {
			return err
		}
	}
	size, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(s.archivePath))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := os.Rename(name, s.archivePath); err != nil {
		return err
	}
	swapped = true
	old := s.file
	s.file, s.fileSize, s.nextSeq = f, size, uint64(len(s.records))+1
	if err := errors.Join(old.Close(), dir.Sync()); err != nil {
		s.diskFault = true
		return fmt.Errorf("history replaced but directory sync failed: %w", err)
	}
	return nil
}

func (s *historyStore) Append(rec historyRecord) error {
	if s == nil {
		return nil
	}
	if !strings.HasPrefix(rec.Channel, "#") {
		return errors.New("refusing to store non-public/DM message in history")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("history store is closed")
	}
	if s.retention == 0 {
		return nil
	}
	s.pruneLocked(time.Now().Unix())
	if s.file == nil {
		s.pushMemoryLocked(rec)
		return nil
	}
	pt, err := encodeHistoryRecordPlaintext(rec)
	if err != nil {
		return err
	}
	defer zeroBytes(pt)
	if s.diskFault {
		return errors.New("encrypted archive disabled after an I/O failure")
	}
	frame, err := encryptHistoryFrame(&s.recordKey, &s.header, s.nextSeq, pt)
	if err != nil {
		return err
	}
	if s.nextSeq >= maxArchiveRecords || s.fileSize+int64(len(frame)) > maxArchiveBytes {
		if err := s.compactLocked(); err != nil {
			return fmt.Errorf("compacting encrypted history: %w", err)
		}
		frame, err = encryptHistoryFrame(&s.recordKey, &s.header, s.nextSeq, pt)
		if err != nil {
			return err
		}
	}
	if err := writeAllFile(s.file, frame); err == nil {
		err = s.file.Sync()
		if err == nil {
			s.nextSeq++
			s.fileSize += int64(len(frame))
			s.pushMemoryLocked(rec)
			return nil
		}
		return s.handleAppendFailureLocked(err)
	} else {
		return s.handleAppendFailureLocked(err)
	}
}

func (s *historyStore) handleAppendFailureLocked(cause error) error {
	// Never continue extending an archive whose committed offset is uncertain.
	if err := s.file.Truncate(s.fileSize); err != nil {
		s.diskFault = true
	}
	if _, err := s.file.Seek(s.fileSize, io.SeekStart); err != nil {
		s.diskFault = true
	}
	if err := s.file.Sync(); err != nil {
		s.diskFault = true
	}
	if s.diskFault {
		return fmt.Errorf("encrypted archive write and rollback failed: %w", cause)
	}
	return fmt.Errorf("encrypted history write rolled back: %w", cause)
}

func (s *historyStore) SetRetention(d time.Duration) error {
	if s == nil {
		return nil
	}
	if d < 0 || d > maxRetention {
		return fmt.Errorf("invalid retention %v", d)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("history store is closed")
	}
	s.retention = d
	pruned := s.pruneLocked(time.Now().Unix())
	if pruned && s.file != nil {
		return s.compactLocked()
	}
	return nil
}

func (s *historyStore) pruneLocked(nowUnix int64) bool {
	if len(s.records) == 0 {
		return false
	}
	if s.retention == 0 {
		clear(s.records)
		s.records = nil
		return true
	}
	retSecs := int64(s.retention / time.Second)
	if retSecs <= 0 || nowUnix <= retSecs {
		return false
	}
	cutoff := nowUnix - retSecs
	kept := s.records[:0]
	pruned := false
	for _, rec := range s.records {
		if rec.Timestamp < cutoff {
			pruned = true
			continue
		}
		kept = append(kept, rec)
	}
	clear(s.records[len(kept):])
	s.records = kept
	return pruned
}

func (s *historyStore) Replay(chName string) []historyRecord {
	if s == nil || !strings.HasPrefix(chName, "#") {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(time.Now().Unix())
	if s.retention == 0 {
		return nil
	}
	var out []historyRecord
	for _, rec := range s.records {
		if rec.Channel == chName {
			out = append(out, rec)
		}
	}
	return out
}

func (s *historyStore) Limit() int {
	if s == nil {
		return defaultHistoryLimit
	}
	return s.limit
}

func (s *historyStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	zeroBytes(s.recordKey[:])
	var err error
	if s.file != nil {
		err = s.file.Close()
		s.file = nil
	}
	if s.archiveLock != nil {
		err = errors.Join(err, s.archiveLock.Close())
		s.archiveLock = nil
	}
	return err
}

func writeAllFile(f *os.File, data []byte) error {
	for len(data) > 0 {
		n, err := f.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}
