// Private relay invitations intentionally use a different prefix than legacy
// Tailcat's "tc"+CBOR. Never log a relay invite; it carries an admission secret.
package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"
)

const (
	relayInvitePrefix    = "tc4."
	relayInviteVersion   = 4
	relayInviteBytes     = 108
	relayInviteChars     = len(relayInvitePrefix) + 144
	relayInviteMaxFuture = uint64(7*24*60*60 + 300)
)

type relayInvite struct {
	Region          uint16
	Expires         uint64
	HostKey         [32]byte
	HostCertPin     [32]byte
	AdmissionSecret [32]byte
}

func (i relayInvite) valid(now time.Time) bool {
	n := now.Unix()
	return n > 0 && i.Region != 0 &&
		i.Expires > uint64(n) && i.Expires-uint64(n) <= relayInviteMaxFuture &&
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
	if e != nil || n != len(b) || b[0] != relayInviteVersion || b[1] != 0 {
		return i, bad
	}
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
