// Private relay invitations intentionally use a different prefix than legacy
// Tailcat's "tc"+CBOR. Never log a relay invite; it carries an admission secret.
package main

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

const (
	relayInvitePrefix              = "tc4."
	relayInviteVersion             = 4
	relayInviteFlagRequirePassword = uint8(1 << 0)
	relayInviteFlagPersistent      = uint8(1 << 1) // never expires; requires Expires == 0
	relayInviteKnownFlags          = relayInviteFlagRequirePassword | relayInviteFlagPersistent
	relayInviteBytes               = 108
	relayInviteChars               = len(relayInvitePrefix) + 144
	relayRoomKeyBytes              = 32
	relayRoomKeyChars              = 43
	relayInviteWithKeyChars        = relayInviteChars + 1 + relayRoomKeyChars
	relayInviteInputMaxChars       = 256
	relayInviteMaxFuture           = uint64(7*24*60*60 + 300)
)

type relayInvite struct {
	Flags           uint8
	Region          uint16
	Expires         uint64
	HostKey         [32]byte
	HostCertPin     [32]byte
	AdmissionSecret [32]byte
}

func (i relayInvite) RequirePassword() bool {
	return (i.Flags & relayInviteFlagRequirePassword) != 0
}

func (i relayInvite) Persistent() bool {
	return (i.Flags & relayInviteFlagPersistent) != 0
}

// validRelayExpiry requires persistent rooms to carry exactly 0 and all other
// rooms to expire within relayInviteMaxFuture.
func validRelayExpiry(expires uint64, persistent bool, now time.Time) bool {
	if persistent {
		return expires == 0
	}
	n := now.Unix()
	return n > 0 && expires > uint64(n) && expires-uint64(n) <= relayInviteMaxFuture
}

func (i relayInvite) valid(now time.Time) bool {
	return (i.Flags&^relayInviteKnownFlags) == 0 && i.Region != 0 &&
		validRelayExpiry(i.Expires, i.Persistent(), now) &&
		i.HostKey != [32]byte{} && i.HostCertPin != [32]byte{} &&
		i.AdmissionSecret != [32]byte{}
}

func (i relayInvite) encode(now time.Time) (string, error) {
	if !i.valid(now) {
		return "", errors.New("invalid relay invite fields")
	}
	var b [relayInviteBytes]byte
	defer zeroBytes(b[:])
	b[0] = relayInviteVersion
	b[1] = i.Flags
	binary.BigEndian.PutUint16(b[2:4], i.Region)
	binary.BigEndian.PutUint64(b[4:12], i.Expires)
	copy(b[12:44], i.HostKey[:])
	copy(b[44:76], i.HostCertPin[:])
	copy(b[76:], i.AdmissionSecret[:])
	return relayInvitePrefix + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func parseRelayInvite(s string, now time.Time) (relayInvite, error) {
	var i relayInvite
	bad := errors.New("invalid or expired relay invite")
	if len(s) != relayInviteChars || s[:len(relayInvitePrefix)] != relayInvitePrefix {
		return i, bad
	}
	var b [relayInviteBytes]byte
	defer zeroBytes(b[:])
	n, e := base64.RawURLEncoding.Strict().Decode(b[:], []byte(s[len(relayInvitePrefix):]))
	if e != nil || n != len(b) || b[0] != relayInviteVersion || (b[1]&^relayInviteKnownFlags) != 0 {
		return i, bad
	}
	i.Flags = b[1]
	i.Region = binary.BigEndian.Uint16(b[2:4])
	i.Expires = binary.BigEndian.Uint64(b[4:12])
	copy(i.HostKey[:], b[12:44])
	copy(i.HostCertPin[:], b[44:76])
	copy(i.AdmissionSecret[:], b[76:])
	if !i.valid(now) {
		return relayInvite{}, bad
	}
	return i, nil
}

func encodeRoomKey(key [relayRoomKeyBytes]byte) string {
	return base64.RawURLEncoding.EncodeToString(key[:])
}

func parseRoomKey(s string) ([relayRoomKeyBytes]byte, error) {
	var key [relayRoomKeyBytes]byte
	bad := errors.New("invalid server key")
	if len(s) != relayRoomKeyChars {
		return key, bad
	}
	var b [relayRoomKeyBytes]byte
	defer zeroBytes(b[:])
	n, err := base64.RawURLEncoding.Strict().Decode(b[:], []byte(s))
	if err != nil || n != relayRoomKeyBytes {
		return key, bad
	}
	var zero [relayRoomKeyBytes]byte
	if subtle.ConstantTimeCompare(b[:], zero[:]) == 1 {
		return key, bad
	}
	copy(key[:], b[:])
	return key, nil
}

func parseRelayInviteWithRoomKey(s string, now time.Time) (inv relayInvite, roomKey [relayRoomKeyBytes]byte, hasRoomKey bool, err error) {
	bad := errors.New("invalid or expired relay invite")
	idx := strings.IndexByte(s, '#')
	if idx < 0 {
		inv, err = parseRelayInvite(s, now)
		return inv, roomKey, false, err
	}
	bare := s[:idx]
	frag := s[idx+1:]
	inv, err = parseRelayInvite(bare, now)
	if err != nil {
		return relayInvite{}, [relayRoomKeyBytes]byte{}, false, bad
	}
	roomKey, err = parseRoomKey(frag)
	if err != nil {
		zeroBytes(inv.AdmissionSecret[:])
		return relayInvite{}, [relayRoomKeyBytes]byte{}, false, bad
	}
	return inv, roomKey, true, nil
}

func formatRelayInviteWithRoomKey(bareInvite []byte, roomKey [relayRoomKeyBytes]byte) []byte {
	out := make([]byte, len(bareInvite)+1+relayRoomKeyChars)
	copy(out, bareInvite)
	out[len(bareInvite)] = '#'
	base64.RawURLEncoding.Encode(out[len(bareInvite)+1:], roomKey[:])
	return out
}
