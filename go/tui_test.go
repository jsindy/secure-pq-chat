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
	if stop || eof || len(lines) != 1 || string(lines[0].data) != "world" {
		t.Fatalf("submit 1 got lines=%+v stop=%v eof=%v", lines, stop, eof)
	}
	lines, _, _ = ui.feedTTYLocked([]byte("second\r"))
	if len(lines) != 1 || string(lines[0].data) != "second" {
		t.Fatalf("submit 2 got lines=%+v", lines)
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

	if !strings.Contains(outA.String(), "[SERVER MEMBER]") || !strings.Contains(outA.String(), "is bob [SERVER MEMBER]") {
		t.Fatalf("expected bob as [SERVER MEMBER] on alice, got: %s", outA.String())
	}

	// /invite prints shareable tc4.<invite>#<room_key>.
	outA.Reset()
	if err := uiA.SubmitLine([]byte("/invite")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outA.String(), "Share server invite: "+bare+"#"+encodeRoomKey(rk)) {
		t.Fatalf("unexpected /invite output: %s", outA.String())
	}

	// /dm MUST be blocked for [SERVER MEMBER].
	outA.Reset()
	if err := uiA.SubmitLine([]byte("/dm bob")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outA.String(), "blocked:") || !strings.Contains(outA.String(), "[SERVER MEMBER]") {
		t.Fatalf("expected /dm blocked for SERVER MEMBER, got: %s", outA.String())
	}

	// Upgrade via /verify bob <SAS> on Alice ONLY -> Alice sends /dm bob ->
	// Bob (who still sees Alice as [SERVER MEMBER]) MUST be notified once and
	// remember the pending DM offer until Bob runs /verify!
	sasStr := formatSASCode(uiA.peers[peerB].pair.sas)
	outA.Reset()
	outB.Reset()
	if err := uiA.SubmitLine([]byte("/verify bob " + sasStr)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outA.String(), "verified (out-of-band SAS)") {
		t.Fatalf("expected /verify upgrade on alice, got: %s", outA.String())
	}
	if err := uiA.SubmitLine([]byte("/dm bob")); err != nil {
		t.Fatal(err)
	}
	pump()
	if !strings.Contains(outB.String(), "wants a PQ E2EE DM") || !strings.Contains(outB.String(), "/verify") {
		t.Fatalf("expected server-member DM notification with /verify hint on bob, got: %s", outB.String())
	}
	if uiB.peers[peerA].dmState != dmStateNone || !uiB.peers[peerA].pendingDMOffer {
		t.Fatalf("expected dmState=None and pendingDMOffer=true before bob verifies, got dmState=%d pending=%v idV=%v rmV=%v outB=%q",
			uiB.peers[peerA].dmState, uiB.peers[peerA].pendingDMOffer, uiB.peers[peerA].pair.idVerified, uiB.peers[peerA].pair.roomVerified, outB.String())
	}

	// Now Bob verifies Alice -> pending DM offer auto-promotes so Bob can immediately /accept!
	outB.Reset()
	if err := uiB.SubmitLine([]byte("/verify alice " + sasStr)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outB.String(), "type /accept alice or /decline alice") {
		t.Fatalf("expected pending DM offer promotion after /verify on bob, got: %s", outB.String())
	}
	if err := uiB.SubmitLine([]byte("/accept alice")); err != nil {
		t.Fatal(err)
	}
	pump()
	if uiA.peers[peerB].dmState != dmStateActive || uiB.peers[peerA].dmState != dmStateActive {
		t.Fatalf("expected active DM after /verify -> /accept, got A=%d B=%d", uiA.peers[peerB].dmState, uiB.peers[peerA].dmState)
	}

	// Reconnecting peer with a new ephemeral key claiming "bob" must print key-change WARNING exactly ONCE.
	idB2, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idB2.Clear()
	peerB2 := [e2eePeerIDLen]byte{0x22, 0xbb, 1, 2, 3, 4, 5, 6}
	var outB2 bytes.Buffer
	var sentB2 []outFrame
	uiB2 := newClientUI(nil, &outB2, "bob", peerB2, idB2, nil, &rk, []byte(bare), func(ft byte, body []byte) error {
		sentB2 = append(sentB2, outFrame{ft: ft, body: append([]byte(nil), body...)})
		return nil
	})
	defer uiB2.Close()

	uiA.HandlePeerLeave(peerB[:])
	outA.Reset()
	uiA.HandlePeerJoin(append(append([]byte(nil), peerB2[:]...), idB2.EncodePrekeyBundle()...))
	uiB2.HandlePeerJoin(joinA)
	for round := 0; round < 6; round++ {
		aBatch := sentA
		sentA = nil
		for _, f := range aBatch {
			fwd := append([]byte(nil), f.body...)
			copy(fwd[:e2eePeerIDLen], peerA[:])
			if f.ft == relayFramePairHS {
				uiB2.HandlePairHS(fwd)
			} else if f.ft == relayFramePairMsg {
				uiB2.HandlePairMsg(fwd)
			}
		}
		bBatch := sentB2
		sentB2 = nil
		for _, f := range bBatch {
			fwd := append([]byte(nil), f.body...)
			copy(fwd[:e2eePeerIDLen], peerB2[:])
			if f.ft == relayFramePairHS {
				uiA.HandlePairHS(fwd)
			} else if f.ft == relayFramePairMsg {
				uiA.HandlePairMsg(fwd)
			}
		}
	}
	if cnt := strings.Count(outA.String(), "WARNING: peer"); cnt != 1 {
		t.Fatalf("expected exactly 1 nick key-change warning on reconnect, got %d in: %s", cnt, outA.String())
	}
}

func TestTUIDMCloseWipesHistory(t *testing.T) {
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

	peerA := [e2eePeerIDLen]byte{0x99, 0xcc, 1, 2, 3, 4, 5, 6}
	peerB := [e2eePeerIDLen]byte{0x11, 0xdd, 1, 2, 3, 4, 5, 6}
	var outA, outB bytes.Buffer
	var sentA, sentB []outFrame

	uiA := newClientUI(nil, &outA, "alice", peerA, idA, [][32]byte{idB.idPub}, nil, nil, func(ft byte, body []byte) error {
		sentA = append(sentA, outFrame{ft: ft, body: append([]byte(nil), body...)})
		return nil
	})
	defer uiA.Close()
	uiB := newClientUI(nil, &outB, "bob", peerB, idB, [][32]byte{idA.idPub}, nil, nil, func(ft byte, body []byte) error {
		sentB = append(sentB, outFrame{ft: ft, body: append([]byte(nil), body...)})
		return nil
	})
	defer uiB.Close()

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

	uiA.HandlePeerJoin(append(append([]byte(nil), peerB[:]...), idB.EncodePrekeyBundle()...))
	uiB.HandlePeerJoin(append(append([]byte(nil), peerA[:]...), idA.EncodePrekeyBundle()...))
	pump()

	// Record a #general input-history entry on both peers before opening DM.
	uiA.pushHistoryLocked([]byte("general_keep_alice"))
	uiB.pushHistoryLocked([]byte("general_keep_bob"))

	if err := uiA.SubmitLine([]byte("/dm bob")); err != nil {
		t.Fatal(err)
	}
	pump()
	if err := uiB.SubmitLine([]byte("/accept alice")); err != nil {
		t.Fatal(err)
	}
	pump()

	// Exchange secret DM messages and record DM entries in Up/Down input history.
	uiA.pushHistoryLocked([]byte("TOP_SECRET_ALICE_INPUT"))
	if err := uiA.SubmitLine([]byte("TOP_SECRET_ALICE_MSG")); err != nil {
		t.Fatal(err)
	}
	pump()
	uiB.pushHistoryLocked([]byte("TOP_SECRET_BOB_INPUT"))
	if err := uiB.SubmitLine([]byte("TOP_SECRET_BOB_MSG")); err != nil {
		t.Fatal(err)
	}
	pump()

	aIdx := uiA.findDMTabByPeerLocked(peerB)
	bIdx := uiB.findDMTabByPeerLocked(peerA)
	if aIdx <= 0 || bIdx <= 0 {
		t.Fatalf("expected open DM tabs, got aIdx=%d bIdx=%d", aIdx, bIdx)
	}
	if uiA.curTab != aIdx || uiB.curTab != bIdx {
		t.Fatalf("expected active DM tabs, got curA=%d curB=%d", uiA.curTab, uiB.curTab)
	}

	// Capture backing slices of all stored DM lines to verify deterministic in-place zeroization.
	var aLineBufs, bLineBufs [][]byte
	for i := 0; i < uiA.tabs[aIdx].count; i++ {
		aLineBufs = append(aLineBufs, uiA.tabs[aIdx].lines[i].nick, uiA.tabs[aIdx].lines[i].text)
	}
	for i := 0; i < uiB.tabs[bIdx].count; i++ {
		bLineBufs = append(bLineBufs, uiB.tabs[bIdx].lines[i].nick, uiB.tabs[bIdx].lines[i].text)
	}
	if len(aLineBufs) == 0 || len(bLineBufs) == 0 {
		t.Fatal("expected non-empty DM tab line history before close")
	}

	// Bob has an unsent secret draft in the DM tab input buffer.
	uiB.setInputLocked([]byte("UNSENT_BOB_DM_DRAFT"))

	// Alice initiates /close on the DM tab (also pushing /close into history like TTY mode).
	outA.Reset()
	outB.Reset()
	uiA.pushHistoryLocked([]byte("/close"))
	if err := uiA.SubmitLine([]byte("/close")); err != nil {
		t.Fatal(err)
	}
	pump()

	// Verify both DM tabs are closed, switched to #general, and reported as wiped.
	if uiA.curTab != 0 || uiA.tabs[aIdx].used || uiA.tabs[aIdx].count != 0 {
		t.Fatalf("alice DM tab not closed/wiped: curTab=%d used=%v count=%d", uiA.curTab, uiA.tabs[aIdx].used, uiA.tabs[aIdx].count)
	}
	if uiB.curTab != 0 || uiB.tabs[bIdx].used || uiB.tabs[bIdx].count != 0 {
		t.Fatalf("bob DM tab not closed/wiped: curTab=%d used=%v count=%d", uiB.curTab, uiB.tabs[bIdx].used, uiB.tabs[bIdx].count)
	}
	if !strings.Contains(outA.String(), "closed DM with bob (history wiped)") {
		t.Fatalf("unexpected alice close output: %s", outA.String())
	}
	if !strings.Contains(outB.String(), "alice closed the DM (history wiped)") {
		t.Fatalf("unexpected bob close output: %s", outB.String())
	}

	// Verify every byte of every captured DM line backing buffer was overwritten with 0x00.
	assertAllZero := func(who string, bufs [][]byte) {
		t.Helper()
		for _, b := range bufs {
			for _, c := range b {
				if c != 0 {
					t.Fatalf("%s DM line buffer not zeroed: %q", who, string(b))
				}
			}
		}
	}
	assertAllZero("alice", aLineBufs)
	assertAllZero("bob", bLineBufs)

	// Verify Bob's unsent DM draft was wiped.
	if len(uiB.input) != 0 {
		t.Fatalf("expected bob DM draft wiped, got %q", string(uiB.input))
	}

	// Verify DM input history was removed & compacted while #general history survived.
	if uiA.histCount != 1 || !uiA.historyNavLocked(-1) || string(uiA.input) != "general_keep_alice" {
		t.Fatalf("alice history after DM close: count=%d input=%q", uiA.histCount, string(uiA.input))
	}
	if uiB.histCount != 1 || !uiB.historyNavLocked(-1) || string(uiB.input) != "general_keep_bob" {
		t.Fatalf("bob history after DM close: count=%d input=%q", uiB.histCount, string(uiB.input))
	}
	for i := range uiA.hist {
		if bytes.Contains(uiA.hist[i], []byte("TOP_SECRET")) {
			t.Fatalf("alice hist slot %d leaked DM secret", i)
		}
	}
	for i := range uiB.hist {
		if bytes.Contains(uiB.hist[i], []byte("TOP_SECRET")) {
			t.Fatalf("bob hist slot %d leaked DM secret", i)
		}
	}

	// Re-open DM, have Bob switch to #general while browsing a DM history entry, then Alice closes.
	// Bob's #general draft must be restored and DM tab + history wiped.
	if err := uiA.SubmitLine([]byte("/dm bob")); err != nil {
		t.Fatal(err)
	}
	pump()
	if err := uiB.SubmitLine([]byte("/accept alice")); err != nil {
		t.Fatal(err)
	}
	pump()
	uiB.pushHistoryLocked([]byte("SECOND_DM_SECRET"))
	uiB.histPos = -1
	uiB.switchTabLocked(0)
	uiB.setInputLocked([]byte("bob_general_draft"))
	if !uiB.historyNavLocked(-1) || string(uiB.input) != "SECOND_DM_SECRET" {
		t.Fatalf("expected bob Up arrow to show SECOND_DM_SECRET, got %q", string(uiB.input))
	}
	if err := uiA.SubmitLine([]byte("/close")); err != nil {
		t.Fatal(err)
	}
	pump()
	if string(uiB.input) != "bob_general_draft" || uiB.histPos != -1 {
		t.Fatalf("expected bob general draft restored after remote DM close, got input=%q histPos=%d", string(uiB.input), uiB.histPos)
	}
	if uiB.findDMTabByPeerLocked(peerA) >= 0 {
		t.Fatal("expected bob DM tab wiped even when not active")
	}

	// Verify /close works and wipes DM history even while disconnected.
	uiA.openDMTabLocked(peerB, "bob")
	offIdx := uiA.findDMTabByPeerLocked(peerB)
	uiA.switchTabLocked(offIdx)
	uiA.appendTabMsgLocked(offIdx, time.Now().Unix(), "bob", "OFFLINE_DM_SECRET")
	offBuf := uiA.tabs[offIdx].lines[0].text
	uiA.OnDisconnect()
	if err := uiA.SubmitLine([]byte("/close")); err != nil {
		t.Fatal(err)
	}
	if uiA.curTab != 0 || uiA.tabs[offIdx].used {
		t.Fatalf("offline /close failed to close DM tab: curTab=%d used=%v", uiA.curTab, uiA.tabs[offIdx].used)
	}
	assertAllZero("alice offline", [][]byte{offBuf})

	// Verify DM close race cannot broadcast private DM plaintext to #general:
	// simulate ReadInput capturing a DM line on Bob's DM tab just before Alice's
	// innerDMClose switches Bob's curTab to #general.
	uiB.openDMTabLocked(peerA, "alice")
	raceIdx := uiB.findDMTabByPeerLocked(peerA)
	uiB.switchTabLocked(raceIdx)
	raceLines, _, _ := uiB.feedTTYLocked([]byte("PRIVATE_DM_MUST_NOT_LEAK_TO_GENERAL\r"))
	if len(raceLines) != 1 || !raceLines[0].isDM || raceLines[0].peerID != peerA {
		t.Fatalf("expected DM target metadata captured on feedTTYLocked, got %+v", raceLines)
	}
	// Remote close arrives before SubmitLineTarget runs, switching Bob to tab 0 (#general).
	uiB.wipeTabLocked(raceIdx)
	uiB.switchTabLocked(0)
	sentB = nil
	outB.Reset()
	if err := uiB.SubmitLineTarget(raceLines[0]); err != nil {
		t.Fatal(err)
	}
	if len(sentB) != 0 {
		t.Fatalf("DM plaintext leaked to #general after DM close race: sent %d frames", len(sentB))
	}
	if !strings.Contains(outB.String(), "DM was closed — message not sent") {
		t.Fatalf("expected drop notice on DM close race, got %q", outB.String())
	}
}

func TestTUIStartupBanner(t *testing.T) {
	var out bytes.Buffer
	ui := newTestTTYUI(&out)

	// Plain TTY (NO_COLOR): appends 6 banner lines without SGR color codes.
	ui.useColor = false
	ui.appendBannerLocked()
	if ui.tabs[0].count != len(tuiBannerPlain) {
		t.Fatalf("banner tab line count=%d, want %d", ui.tabs[0].count, len(tuiBannerPlain))
	}
	var plainBuf bytes.Buffer
	for i := 0; i < ui.tabs[0].count; i++ {
		ln := ui.tabs[0].lines[i]
		ui.appendChatLineLocked(&plainBuf, ln.stamp, ln.nick, ln.text)
	}
	gotPlain := plainBuf.String()
	for _, want := range tuiBannerPlain {
		if !strings.Contains(gotPlain, want) {
			t.Fatalf("plain banner missing line %q", want)
		}
	}
	if strings.Contains(gotPlain, "\033[1;36m") {
		t.Fatalf("plain banner unexpectedly emitted color codes: %q", gotPlain)
	}

	// Colored TTY: emits BitchX ANSI palette with clean resets.
	ui.useColor = true
	var colorBuf bytes.Buffer
	for i := 0; i < ui.tabs[0].count; i++ {
		ln := ui.tabs[0].lines[i]
		ui.appendChatLineLocked(&colorBuf, ln.stamp, ln.nick, ln.text)
	}
	gotColor := colorBuf.String()
	for _, want := range tuiBannerColor {
		if !strings.Contains(gotColor, want) {
			t.Fatalf("colored banner missing line %q", want)
		}
	}

	// Non-TTY must not emit startup banner lines.
	var nonTTYOut bytes.Buffer
	nonTTY := newTestTTYUI(&nonTTYOut)
	nonTTY.active = false
	nonTTY.appendBannerLocked()
	if nonTTY.tabs[0].count != 0 {
		t.Fatalf("non-TTY banner count=%d, want 0", nonTTY.tabs[0].count)
	}
}

func TestTUIChannelPassword(t *testing.T) {
	id, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer id.Clear()
	rk := [relayRoomKeyBytes]byte{1}
	bare := "tc4." + strings.Repeat("A", 144)
	var out bytes.Buffer
	ui := newClientUI(nil, &out, "alice", [e2eePeerIDLen]byte{1}, id, nil, &rk, []byte(bare), func(byte, []byte) error { return nil })
	defer ui.Close()
	submit := func(s string) string {
		out.Reset()
		if err := ui.SubmitLine([]byte(s)); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	const pw = "correct horse battery"
	if got := submit("/join #agent tooshort"); !strings.Contains(got, errChannelPassword.Error()) || ui.curTab != 0 {
		t.Fatalf("short channel password accepted: %q", got)
	}
	if got := submit("/join #general " + pw); !strings.Contains(got, errChannelPassword.Error()) {
		t.Fatalf("#general password accepted: %q", got)
	}
	got := submit("/join #agent  " + pw + " ")
	tab := &ui.tabs[ui.curTab]
	wantCID, wantKey := deriveChannelPassword("#agent", []byte(pw), &rk)
	if tab.name != "#agent" || !tab.hasPw || tab.chanID != wantCID || tab.pwKey != wantKey {
		t.Fatal("password channel not opened with the expected keys")
	}
	if !strings.Contains(got, "password-protected") || strings.Contains(got, pw) || strings.Contains(got, bare) {
		t.Fatalf("piped output must explain the channel without leaking secrets: %q", got)
	}
	if got := submit("/join #agent another password here"); !strings.Contains(got, "already open") || tab.chanID != wantCID {
		t.Fatalf("channel password silently changed: %q", got)
	}
	submit("/general")
	submit("/join #agent")
	if ui.curTab == 0 || !strings.Contains(submit("/channels"), "#agent (password)") {
		t.Fatal("/join without a password should switch to the open password channel")
	}
	if strings.Contains(submit("/part #agent"), "cannot part") || ui.tabs[1].used || ui.tabs[1].pwKey != ([32]byte{}) {
		t.Fatal("password channel was not parted and wiped")
	}

	// On a TTY the invite is shown and the password is masked and kept out of history.
	ui.active, ui.rows, ui.cols = true, 24, 120
	submit("/join #tty " + pw)
	if got := out.String(); !strings.Contains(got, "Share server invite: ") || strings.Contains(got, pw) {
		t.Fatalf("TTY join must show the invite but never the password: %q", got)
	}
	ui.setInputLocked([]byte("/join #x sécret pass"))
	var bar bytes.Buffer
	ui.appendInputBarLocked(&bar)
	if s := bar.String(); !strings.Contains(s, "/join #x ***********") || strings.Contains(s, "cret") {
		t.Fatalf("password not masked in the input bar: %q", s)
	}
	for _, c := range []struct {
		line string
		want int
	}{{"/join #x pw", 9}, {"/j #x pw", 6}, {"/join #x ", 9}, {"/join #x", 8}, {"/joiner #x pw", 13}, {"hello a b", 9}} {
		if n := joinPasswordStart([]byte(c.line)); n != c.want {
			t.Fatalf("joinPasswordStart(%q) = %d, want %d", c.line, n, c.want)
		}
	}
	ui.active = false
}
