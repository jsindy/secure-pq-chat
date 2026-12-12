package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func newTestTTYUI(out *bytes.Buffer) *ircTUI {
	ui := &ircTUI{
		active:     true,
		useColor:   false,
		out:        out,
		rows:       24,
		cols:       80,
		nick:       "alice",
		peers:      make(map[[e2eePeerIDLen]byte]*roomPeer),
		seenNickKeys: make(map[string][32]byte),
		input:      make([]byte, 0, relayRoomMaxMsg),
		histPos:    -1,
		focused:    true,
		notifyMode: notifyModeAuto,
	}
	ui.tabs[0] = tuiTab{used: true, name: "#general", chanID: computeChannelID("#general")}
	return ui
}

func TestTUILineEditingAndHistory(t *testing.T) {
	var out bytes.Buffer
	ui := newTestTTYUI(&out)

	// Type "hello world", move left 5, insert "pq ", check middle insertion.
	ui.feedTTYLocked([]byte("hello world"))
	if got := string(ui.input); got != "hello world" || ui.cursor != 11 {
		t.Fatalf("initial input=%q cursor=%d", got, ui.cursor)
	}
	// Move left 5 chars -> before "world"
	ui.feedTTYLocked([]byte("\033[D\033[D\033[D\033[D\033[D"))
	if ui.cursor != 6 {
		t.Fatalf("after 5 left arrows cursor=%d, want 6", ui.cursor)
	}
	ui.feedTTYLocked([]byte("pq "))
	if got := string(ui.input); got != "hello pq world" || ui.cursor != 9 {
		t.Fatalf("after middle insert input=%q cursor=%d", got, ui.cursor)
	}

	// Home (Ctrl-A), forward delete (Delete key \033[3~), End (Ctrl-E), backspace.
	ui.feedTTYLocked([]byte{0x01})
	if ui.cursor != 0 {
		t.Fatalf("Ctrl-A cursor=%d, want 0", ui.cursor)
	}
	ui.feedTTYLocked([]byte("\033[3~"))
	if got := string(ui.input); got != "ello pq world" || ui.cursor != 0 {
		t.Fatalf("after Delete input=%q cursor=%d", got, ui.cursor)
	}
	ui.feedTTYLocked([]byte("H"))
	if got := string(ui.input); got != "Hello pq world" || ui.cursor != 1 {
		t.Fatalf("after H insert input=%q cursor=%d", got, ui.cursor)
	}
	// Ctrl-E -> End, Ctrl-D on non-empty is no-op at end, left + Ctrl-D deletes last char.
	ui.feedTTYLocked([]byte{0x05})
	if ui.cursor != len(ui.input) {
		t.Fatalf("Ctrl-E cursor=%d, want %d", ui.cursor, len(ui.input))
	}
	ui.feedTTYLocked([]byte("\033[D\x04"))
	if got := string(ui.input); got != "Hello pq worl" {
		t.Fatalf("after Left+Ctrl-D input=%q", got)
	}

	// Word navigation (Option/Ctrl-Left, Alt-F) and word deletion (Ctrl-W, Alt-D).
	ui.feedTTYLocked([]byte("\033[1;5D")) // back over "worl"
	if ui.cursor != 9 {
		t.Fatalf("Ctrl-Left cursor=%d, want 9", ui.cursor)
	}
	ui.feedTTYLocked([]byte("\033d")) // Alt-D deletes "worl"
	if got := string(ui.input); got != "Hello pq " || ui.cursor != 9 {
		t.Fatalf("after Alt-D input=%q cursor=%d", got, ui.cursor)
	}
	ui.feedTTYLocked([]byte{0x17}) // Ctrl-W deletes "pq "
	if got := string(ui.input); got != "Hello " || ui.cursor != 6 {
		t.Fatalf("after Ctrl-W input=%q cursor=%d", got, ui.cursor)
	}

	// UTF-8 multi-byte insertion, cursor left, backspace, forward delete.
	ui.feedTTYLocked([]byte("café✓"))
	if got := string(ui.input); got != "Hello café✓" {
		t.Fatalf("utf8 input=%q", got)
	}
	ui.feedTTYLocked([]byte("\033[D\x7f")) // move left over ✓, backspace deletes é
	if got := string(ui.input); got != "Hello caf✓" {
		t.Fatalf("after utf8 backspace input=%q", got)
	}
	ui.feedTTYLocked([]byte("\033[3~")) // forward delete ✓
	if got := string(ui.input); got != "Hello caf" {
		t.Fatalf("after utf8 delete input=%q", got)
	}

	// Ctrl-K kills to end, Ctrl-U kills to start.
	ui.feedTTYLocked([]byte("\033b")) // back over "caf" -> cursor at 6
	ui.feedTTYLocked([]byte{0x0b})    // Ctrl-K deletes "caf"
	if got := string(ui.input); got != "Hello " {
		t.Fatalf("after Ctrl-K input=%q", got)
	}
	ui.feedTTYLocked([]byte("world"))
	ui.feedTTYLocked([]byte("\033b")) // cursor before "world"
	ui.feedTTYLocked([]byte{0x15})    // Ctrl-U deletes "Hello "
	if got := string(ui.input); got != "world" || ui.cursor != 0 {
		t.Fatalf("after Ctrl-U input=%q cursor=%d", got, ui.cursor)
	}

	// Submit lines and verify Up/Down history with draft restoration.
	lines, stop, eof := ui.feedTTYLocked([]byte("\r"))
	if stop || eof || len(lines) != 1 || string(lines[0]) != "world" {
		t.Fatalf("submit 1 got lines=%q stop=%v eof=%v", lines, stop, eof)
	}
	lines, _, _ = ui.feedTTYLocked([]byte("second\r"))
	if len(lines) != 1 || string(lines[0]) != "second" {
		t.Fatalf("submit 2 got lines=%q", lines)
	}
	ui.feedTTYLocked([]byte("draft"))
	ui.feedTTYLocked([]byte("\033[A")) // Up -> "second"
	if got := string(ui.input); got != "second" {
		t.Fatalf("Up 1 got %q, want second", got)
	}
	ui.feedTTYLocked([]byte("\033[A")) // Up -> "world"
	if got := string(ui.input); got != "world" {
		t.Fatalf("Up 2 got %q, want world", got)
	}
	ui.feedTTYLocked([]byte("\033[B")) // Down -> "second"
	if got := string(ui.input); got != "second" {
		t.Fatalf("Down 1 got %q, want second", got)
	}
	ui.feedTTYLocked([]byte("\033[B")) // Down -> "draft"
	if got := string(ui.input); got != "draft" {
		t.Fatalf("Down 2 got %q, want draft", got)
	}

	// Ctrl-D on empty input triggers EOF.
	ui.feedTTYLocked([]byte{0x15, 0x04})
	_, _, eof = ui.feedTTYLocked([]byte{0x04})
	if !eof {
		t.Fatal("expected Ctrl-D on empty input to signal EOF")
	}

	// Cursor positioning escape sequence emitted on redraw.
	out.Reset()
	ui.feedTTYLocked([]byte("abcd\033[D\033[D"))
	// prompt "alice [#general]> " is 18 cols; cursor after "ab" is col 18+1+2 = 21 on row 23.
	if !strings.Contains(out.String(), "\033[23;21H") {
		t.Fatalf("expected cursor positioning \\033[23;21H in output, got %q", out.String())
	}
}

func TestTUIFocusNotificationsPrivacyAndModes(t *testing.T) {
	var out bytes.Buffer
	ui := newTestTTYUI(&out)

	// Focused + auto mode: no bell/OSC emitted.
	ui.notifyIncomingLocked()
	if out.Len() != 0 {
		t.Fatalf("expected no notification while focused, got %q", out.String())
	}

	// Terminal sends Focus Out (\033[O).
	ui.feedTTYLocked([]byte("\033[O"))
	if ui.focused || !ui.focusSeen {
		t.Fatalf("expected focused=false focusSeen=true, got focused=%v focusSeen=%v", ui.focused, ui.focusSeen)
	}

	// Incoming message while unfocused triggers title badge, BEL, and privacy-safe OSC 9.
	out.Reset()
	ui.notifyIncomingLocked()
	got := out.String()
	if !strings.Contains(got, "\a") {
		t.Fatalf("expected BEL in unfocused notification, got %q", got)
	}
	if !strings.Contains(got, "\033]0;(1) secure-pq-chat\033\\") {
		t.Fatalf("expected unread title badge, got %q", got)
	}
	if !strings.Contains(got, "\033]9;New message in secure-pq-chat\033\\") {
		t.Fatalf("expected OSC 9 notification, got %q", got)
	}

	// Rapid second message within 2s updates title badge to (2) but rate-limits BEL/OSC 9.
	out.Reset()
	ui.notifyIncomingLocked()
	got2 := out.String()
	if !strings.Contains(got2, "\033]0;(2) secure-pq-chat\033\\") {
		t.Fatalf("expected unread count (2), got %q", got2)
	}
	if strings.Contains(got2, "\a") || strings.Contains(got2, "\033]9;") {
		t.Fatalf("expected BEL/OSC 9 to be rate-limited within 2s, got %q", got2)
	}

	// Focus In (\033[I) resets unfocusedUnread and clears window title badge.
	out.Reset()
	ui.feedTTYLocked([]byte("\033[I"))
	if !ui.focused || ui.unfocusedUnread != 0 {
		t.Fatalf("expected focused=true unread=0, got focused=%v unread=%d", ui.focused, ui.unfocusedUnread)
	}
	if !strings.Contains(out.String(), "\033]0;secure-pq-chat\033\\") {
		t.Fatalf("expected title reset on focus in, got %q", out.String())
	}

	// /notify always alerts even when focused.
	if err := ui.SubmitLine([]byte("/notify always")); err != nil {
		t.Fatal(err)
	}
	ui.lastNotify = time.Time{}
	out.Reset()
	ui.notifyIncomingLocked()
	if !strings.Contains(out.String(), "\a") {
		t.Fatalf("expected BEL in /notify always mode, got %q", out.String())
	}

	// /notify off suppresses notifications even when unfocused.
	if err := ui.SubmitLine([]byte("/notify off")); err != nil {
		t.Fatal(err)
	}
	ui.feedTTYLocked([]byte("\033[O"))
	ui.lastNotify = time.Time{}
	out.Reset()
	ui.notifyIncomingLocked()
	if out.Len() != 0 {
		t.Fatalf("expected silence in /notify off mode, got %q", out.String())
	}

	// Non-TTY (active=false) never emits BEL or OSC.
	ui.active = false
	ui.notifyMode = notifyModeAlways
	ui.lastNotify = time.Time{}
	out.Reset()
	ui.notifyIncomingLocked()
	if out.Len() != 0 {
		t.Fatalf("expected silence when non-TTY, got %q", out.String())
	}
}

func TestTUIRoomMemberTrustDMGateAndInvite(t *testing.T) {
	idA, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idA.Clear()
	idB, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idB.Clear()

	peerA := [e2eePeerIDLen]byte{0x99, 0xaa, 1, 2, 3, 4, 5, 6}
	peerB := [e2eePeerIDLen]byte{0x11, 0xbb, 1, 2, 3, 4, 5, 6}
	var rk [relayRoomKeyBytes]byte
	for i := range rk {
		rk[i] = byte(i + 7)
	}
	const bare = "tc4.BAAAKgAAAABlU_8QAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9g"

	var outA, outB bytes.Buffer
	var sentA, sentB []outFrame
	uiA := newClientUI(nil, &outA, "alice", peerA, idA, nil, &rk, []byte(bare), func(ft byte, body []byte) error {
		sentA = append(sentA, outFrame{ft: ft, body: append([]byte(nil), body...)})
		return nil
	})
	defer uiA.Close()
	uiB := newClientUI(nil, &outB, "bob", peerB, idB, nil, &rk, []byte(bare), func(ft byte, body []byte) error {
		sentB = append(sentB, outFrame{ft: ft, body: append([]byte(nil), body...)})
		return nil
	})
	defer uiB.Close()

	// Route pairwise handshake via HandlePeerJoin + HandlePairHS.
	joinB := append(append([]byte(nil), peerB[:]...), idB.EncodePrekeyBundle()...)
	joinA := append(append([]byte(nil), peerA[:]...), idA.EncodePrekeyBundle()...)
	uiA.HandlePeerJoin(joinB)
	uiB.HandlePeerJoin(joinA)

	// Downgrade injection (classic 0x01) must be ignored fail-closed.
	classicFake := make([]byte, e2eePeerIDLen+1+e2eePairInitLen)
	copy(classicFake[:e2eePeerIDLen], peerA[:])
	classicFake[e2eePeerIDLen] = pairSubInit
	uiB.HandlePairHS(classicFake)

	// Pump frames between A and B.
	pump := func() {
		for round := 0; round < 6; round++ {
			aBatch := sentA
			sentA = nil
			for _, f := range aBatch {
				if f.ft == relayFramePairHS {
					fwd := append([]byte(nil), f.body...)
					copy(fwd[:e2eePeerIDLen], peerA[:])
					uiB.HandlePairHS(fwd)
				} else if f.ft == relayFramePairMsg {
					fwd := append([]byte(nil), f.body...)
					copy(fwd[:e2eePeerIDLen], peerA[:])
					uiB.HandlePairMsg(fwd)
				}
			}
			bBatch := sentB
			sentB = nil
			for _, f := range bBatch {
				if f.ft == relayFramePairHS {
					fwd := append([]byte(nil), f.body...)
					copy(fwd[:e2eePeerIDLen], peerB[:])
					uiA.HandlePairHS(fwd)
				} else if f.ft == relayFramePairMsg {
					fwd := append([]byte(nil), f.body...)
					copy(fwd[:e2eePeerIDLen], peerB[:])
					uiA.HandlePairMsg(fwd)
				}
			}
		}
	}
	pump()

	if !strings.Contains(outA.String(), "[ROOM MEMBER]") || !strings.Contains(outA.String(), "is bob [ROOM MEMBER]") {
		t.Fatalf("expected bob as [ROOM MEMBER] on alice, got: %s", outA.String())
	}

	// /invite prints shareable tc4.<invite>#<room_key>.
	outA.Reset()
	if err := uiA.SubmitLine([]byte("/invite")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outA.String(), "Share room invite: "+bare+"#"+encodeRoomKey(rk)) {
		t.Fatalf("unexpected /invite output: %s", outA.String())
	}

	// /dm MUST be blocked for [ROOM MEMBER].
	outA.Reset()
	if err := uiA.SubmitLine([]byte("/dm bob")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outA.String(), "blocked:") || !strings.Contains(outA.String(), "[ROOM MEMBER]") {
		t.Fatalf("expected /dm blocked for ROOM MEMBER, got: %s", outA.String())
	}

	// Upgrade via /verify bob <SAS> -> /dm then succeeds!
	sasStr := formatSASCode(uiA.peers[peerB].pair.sas)
	outA.Reset()
	if err := uiA.SubmitLine([]byte("/verify bob " + sasStr)); err != nil {
		t.Fatal(err)
	}
	if err := uiB.SubmitLine([]byte("/verify alice " + sasStr)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outA.String(), "verified (out-of-band SAS)") {
		t.Fatalf("expected /verify upgrade on alice, got: %s", outA.String())
	}
	outA.Reset()
	outB.Reset()
	if err := uiA.SubmitLine([]byte("/dm bob")); err != nil {
		t.Fatal(err)
	}
	pump()
	if !strings.Contains(outB.String(), "wants a PQ E2EE DM") {
		t.Fatalf("expected DM offer after /verify upgrade, got: %s", outB.String())
	}
}
