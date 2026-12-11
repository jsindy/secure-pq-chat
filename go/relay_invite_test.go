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
