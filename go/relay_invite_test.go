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
			t.Fatalf("malformed room-key invite accepted: %q", s)
		}
	}
}
