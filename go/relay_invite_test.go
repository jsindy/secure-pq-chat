package main

import (
	"testing"
	"time"
)

func TestRelayInviteWireVector(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var i relayInvite
	i.Region = 42
	i.Expires = 1700003600
	for n := range i.HostKey {
		i.HostKey[n] = byte(n + 1)
		i.HostCertPin[n] = byte(n + 33)
		i.AdmissionSecret[n] = byte(n + 65)
	}
	const wire = "tc4.BAAAKgAAAABlU_8QAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9g"
	if x, e := i.encode(now); e != nil || x != wire {
		t.Fatal("shared wire vector encoding failed", e)
	}
	if x, e := parseRelayInvite(wire, now); e != nil || x != i {
		t.Fatal("shared wire vector decoding failed", e)
	}
	for _, s := range []string{wire + "=", wire[:len(wire)-1], wire[:25] + "!" + wire[26:], "tc3." + wire[4:], wire[:10] + "\n" + wire[11:]} {
		if got, e := parseRelayInvite(s, now); e == nil || got != (relayInvite{}) {
			t.Fatal("invalid invite accepted or returned credentials")
		}
	}
	if got, e := parseRelayInvite(wire, time.Unix(int64(i.Expires), 0)); e == nil || got != (relayInvite{}) {
		t.Fatal("expired invite accepted")
	}
	i.HostCertPin = [32]byte{}
	if _, e := i.encode(now); e == nil {
		t.Fatal("zero cert pin accepted")
	}

	// Optional room-password flag bit (0x01) round-trips; unknown flag bits (0x02) fail closed.
	var pwInv relayInvite
	pwInv.Flags = relayInviteFlagRequirePassword
	pwInv.Region = 42
	pwInv.Expires = 1700003600
	for n := range pwInv.HostKey {
		pwInv.HostKey[n] = byte(n + 1)
		pwInv.HostCertPin[n] = byte(n + 33)
		pwInv.AdmissionSecret[n] = byte(n + 65)
	}
	pwWire, e := pwInv.encode(now)
	if e != nil {
		t.Fatalf("password-flag invite encode failed: %v", e)
	}
	gotPW, e := parseRelayInvite(pwWire, now)
	if e != nil || !gotPW.RequirePassword() || gotPW != pwInv {
		t.Fatalf("password-flag invite decode mismatch: err=%v got=%+v", e, gotPW)
	}
	pwInv.Flags = 0x04
	if _, e := pwInv.encode(now); e == nil {
		t.Fatal("unknown invite flag bit accepted on encode")
	}
}

func TestRelayInvitePersistent(t *testing.T) {
	// Shared Go/C vector: flag 0x02 with Expires == 0 is valid at any time.
	const wire = "tc4.BAIAKgAAAAAAAAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9g"
	now := time.Unix(1700000000, 0)
	for _, at := range []time.Time{now, now.AddDate(50, 0, 0)} {
		i, err := parseRelayInvite(wire, at)
		if err != nil || !i.Persistent() || i.RequirePassword() || i.Expires != 0 || i.Region != 42 {
			t.Fatalf("persistent invite rejected at %v: %v", at, err)
		}
		if x, err := i.encode(at); err != nil || x != wire {
			t.Fatalf("persistent wire vector encoding failed: %v", err)
		}
	}
	i, _ := parseRelayInvite(wire, now)
	i.Flags |= relayInviteFlagRequirePassword
	if _, err := i.encode(now); err != nil {
		t.Fatalf("persistent invite with password flag rejected: %v", err)
	}
	// The flag and a zero expiry are only valid together.
	i.Expires = 1700003600
	if _, err := i.encode(now); err == nil {
		t.Fatal("persistent invite with an expiry accepted")
	}
	i.Flags, i.Expires = 0, 0
	if _, err := i.encode(now); err == nil {
		t.Fatal("zero expiry without persistent flag accepted")
	}
}

func TestRelayInviteWithRoomKey(t *testing.T) {
	now := time.Unix(1700000000, 0)
	const wire = "tc4.BAAAKgAAAABlU_8QAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9g"

	var rk [relayRoomKeyBytes]byte
	for n := range rk {
		rk[n] = byte(n + 100)
	}
	share := string(formatRelayInviteWithRoomKey([]byte(wire), rk))
	if len(share) != relayInviteWithKeyChars {
		t.Fatalf("unexpected share invite len %d, want %d", len(share), relayInviteWithKeyChars)
	}
	inv, gotRK, hasRK, err := parseRelayInviteWithRoomKey(share, now)
	if err != nil || !hasRK || gotRK != rk || inv.Region != 42 {
		t.Fatalf("valid invite+roomKey rejected: err=%v hasRK=%v", err, hasRK)
	}
	// Bare invite must return hasRK == false.
	inv2, gotRK2, hasRK2, err := parseRelayInviteWithRoomKey(wire, now)
	if err != nil || hasRK2 || gotRK2 != ([relayRoomKeyBytes]byte{}) || inv2.Region != 42 {
		t.Fatalf("bare invite parse failed: err=%v hasRK=%v", err, hasRK2)
	}
	// Malformed fragments must fail closed and return zero credentials.
	encRK := encodeRoomKey(rk)
	// Flip bottom trailing pad bit on 43rd char to make non-canonical base64url.
	nonCanon := []byte(encRK)
	if nonCanon[42] == 'A' {
		nonCanon[42] = 'B'
	} else {
		nonCanon[42] = 'B' // 'B' = 0x01 has non-zero low 2 bits
	}
	badInputs := []string{
		wire + "#",
		wire + "#" + encRK[:42],
		wire + "#" + encRK + "A",
		wire + "#" + encRK + "=",
		wire + "#" + encRK[:10] + "!" + encRK[11:],
		wire + "#" + string(nonCanon),
		wire + "#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // all-zero 32 bytes
		wire + "#" + encRK + "#extra",
	}
	for _, s := range badInputs {
		gInv, gRK, gHas, gErr := parseRelayInviteWithRoomKey(s, now)
		if gErr == nil || gHas || gRK != ([relayRoomKeyBytes]byte{}) || gInv != (relayInvite{}) {
			t.Fatalf("malformed server-key invite accepted: %q", s)
		}
	}
}
