// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
	"tailscale.com/util/clientmetric"
)

func init() {
	allowInsecureDERPForTest = true
}

func TestParseInviteEnforcesPQAndStrictCBOR(t *testing.T) {
	priv := key.NewNode()
	valid := connInfo{
		ServerPublic:      priv.Public(),
		ServerDiscoPublic: discoPrivateForNode(priv).Public(),
		PresharedKey:      newPresharedKey(),
		RegionID:          10,
	}

	got, err := parseInvite(valid.encode())
	if err != nil {
		t.Fatalf("parseInvite(valid) failed: %v", err)
	}
	if got.PresharedKey != valid.PresharedKey || got.RegionID != 10 {
		t.Fatalf("round-trip mismatch: got %+v", got)
	}

	encodeRaw := func(m map[string]any) inviteAddr {
		b, err := cbor.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return "tc" + inviteAddr(base64.RawURLEncoding.EncodeToString(b))
	}
	pubRaw := priv.Public().AppendTo(nil)
	discoRaw := discoPrivateForNode(priv).Public().AppendTo(nil)
	psk := newPresharedKey()

	cases := map[string]inviteAddr{
		"bad-prefix":     "xx1234",
		"too-long":       "tc" + inviteAddr(strings.Repeat("A", maxInviteChars+10)),
		"missing-ver":    encodeRaw(map[string]any{"p": pubRaw, "k": discoRaw, "q": psk[:], "y": true, "i": 10}),
		"old-ver-1":      encodeRaw(map[string]any{"v": 1, "p": pubRaw, "k": discoRaw, "q": psk[:], "y": true, "i": 10}),
		"non-hybrid":     encodeRaw(map[string]any{"v": 2, "p": pubRaw, "k": discoRaw, "q": psk[:], "y": false, "i": 10}),
		"short-psk":      encodeRaw(map[string]any{"v": 2, "p": pubRaw, "k": discoRaw, "q": psk[:16], "y": true, "i": 10}),
		"zero-psk":       encodeRaw(map[string]any{"v": 2, "p": pubRaw, "k": discoRaw, "q": make([]byte, 32), "y": true, "i": 10}),
		"missing-disco":  encodeRaw(map[string]any{"v": 2, "p": pubRaw, "q": psk[:], "y": true, "i": 10}),
		"missing-region": encodeRaw(map[string]any{"v": 2, "p": pubRaw, "k": discoRaw, "q": psk[:], "y": true}),
		"negative-rid":   encodeRaw(map[string]any{"v": 2, "p": pubRaw, "k": discoRaw, "q": psk[:], "y": true, "i": -1}),
		"unknown-field":  encodeRaw(map[string]any{"v": 2, "p": pubRaw, "k": discoRaw, "q": psk[:], "y": true, "i": 10, "z": 1}),
		"empty-nodes":    encodeRaw(map[string]any{"v": 2, "p": pubRaw, "k": discoRaw, "q": psk[:], "y": true, "r": map[string]any{"N": []any{}}}),
	}
	for name, addr := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseInvite(addr); err == nil {
				t.Fatalf("parseInvite(%s) succeeded; want error", name)
			}
		})
	}

	// Verify STUNPort == -1 (tailcfg's "STUN disabled" sentinel) is accepted.
	stunOff := encodeRaw(map[string]any{
		"v": 2, "p": pubRaw, "k": discoRaw, "q": psk[:], "y": true,
		"r": map[string]any{"N": []any{map[string]any{"h": "derp.example", "s": -1}}},
	})
	if _, err := parseInvite(stunOff); err != nil {
		t.Fatalf("parseInvite rejected STUNPort=-1: %v", err)
	}

	// Verify InsecureForTests is rejected when allowInsecureDERPForTest is false.
	prev := allowInsecureDERPForTest
	allowInsecureDERPForTest = false
	defer func() { allowInsecureDERPForTest = prev }()
	insec := encodeRaw(map[string]any{
		"v": 2, "p": pubRaw, "k": discoRaw, "q": psk[:], "y": true,
		"r": map[string]any{"N": []any{map[string]any{"h": "derp.example", "x": true}}},
	})
	if _, err := parseInvite(insec); err == nil {
		t.Fatal("parseInvite accepted InsecureForTests in production mode")
	}
}

func TestMeowMACAuthentication(t *testing.T) {
	psk := newPresharedKey()
	wrongPSK := newPresharedKey()
	clientPub := key.NewNode().Public()
	serverPub := key.NewNode().Public()
	discoPub := key.NewDisco().Public()

	ping := encodeMeowPing(psk, clientPub, serverPub, discoPub)
	gotDisco, ok := parseAndVerifyMeowPing(psk, clientPub, serverPub, ping)
	if !ok || gotDisco != discoPub {
		t.Fatalf("valid meow ping rejected")
	}
	if _, ok := parseAndVerifyMeowPing(wrongPSK, clientPub, serverPub, ping); ok {
		t.Fatal("meow ping accepted with wrong PSK")
	}
	if _, ok := parseAndVerifyMeowPing(psk, key.NewNode().Public(), serverPub, ping); ok {
		t.Fatal("meow ping accepted with spoofed DERP src")
	}

	pong := encodeMeowed(psk, clientPub, serverPub)
	if !verifyMeowed(psk, clientPub, serverPub, pong) {
		t.Fatal("valid meowed pong rejected")
	}
	if verifyMeowed(wrongPSK, clientPub, serverPub, pong) {
		t.Fatal("meowed pong accepted with wrong PSK")
	}
}

func TestProtocolSanitizationAndBounds(t *testing.T) {
	// Strips ANSI escapes, control chars, Unicode bidi overrides (Cf), and collapses spaces.
	dirty := "hello   \x1b[31mred\x1b[0m\u202eevil\t\tpad\r\nFAKE"
	clean := sanitizeText(dirty)
	if strings.ContainsAny(clean, "\x1b\r\n\u202e") || clean != "hello redevil padFAKE" {
		t.Fatalf("sanitizeText = %q", clean)
	}
	// Params are also sanitized in parseLine.
	msg, ok := parseLine("NICK \x1b[31mbo\u202eb :ignored")
	if !ok || len(msg.Params) != 1 || msg.Params[0] != "bob" {
		t.Fatalf("parseLine did not sanitize param: %+v", msg)
	}
	if got := sanitizeNick(" Al!ce_1 \n"); got != "Alce_1" {
		t.Fatalf("sanitizeNick = %q", got)
	}
	if got, err := normalizeChannel("Ops-Room!"); err != nil || got != "#ops-room" {
		t.Fatalf("normalizeChannel = %q, %v", got, err)
	}
	if _, err := normalizeChannel("#!!!"); err == nil {
		t.Fatal("normalizeChannel accepted invalid channel name")
	}
	// 64-bit hex fingerprint = 16 hex chars.
	if fp := keyFingerprint(key.NewNode().Public()); len(fp) != 16 {
		t.Fatalf("keyFingerprint len = %d (%q), want 16", len(fp), fp)
	}
	// readBoundedLine gracefully drops moderately oversized lines and aborts past 16*limit.
	_, oversized, err := readBoundedLine(bufio.NewReader(strings.NewReader(strings.Repeat("a", 200)+"\n")), 64)
	if err != nil || !oversized {
		t.Fatalf("readBoundedLine(200, 64) = oversized=%v err=%v; want true, nil", oversized, err)
	}
	_, _, err = readBoundedLine(bufio.NewReader(strings.NewReader(strings.Repeat("a", 2000)+"\n")), 64)
	if err == nil {
		t.Fatal("readBoundedLine did not abort stream exceeding 16*limit")
	}
}

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func waitForOutput(t *testing.T, buf *syncBuf, substr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), substr) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in output:\n%s", substr, buf.String())
}

func TestMandatoryPQRejectionBothDirections(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, t.Logf, "127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Direction 1: Hybrid PQ server rejects a classical (non-PQ) client even with the right PSK.
	hybridSrv := &tunnelServer{Region: dm.Regions[1]}
	t.Cleanup(func() { hybridSrv.Close() })
	ln1, err := hybridSrv.Listen(ctx, chatPort)
	if err != nil {
		t.Fatalf("hybridSrv Listen: %v", err)
	}
	defer ln1.Close()

	classicCli := &tunnelClient{Invite: hybridSrv.Invite(), forceClassicForTest: true}
	dialCtx1, c1 := context.WithTimeout(ctx, 1200*time.Millisecond)
	if conn, err := classicCli.Dial(dialCtx1, chatPort); err == nil {
		conn.Close()
		t.Fatal("classical client established tunnel with hybrid PQ server")
	}
	c1()
	if peers := hybridSrv.PeerStatus(); len(peers) != 0 {
		t.Fatalf("hybrid server completed handshake with classical client: %+v", peers)
	}
	classicCli.Close()

	// Direction 2: Hybrid PQ client rejects a classical (non-PQ) server even with the right PSK.
	classicSrv := &tunnelServer{Region: dm.Regions[1], forceClassicForTest: true}
	t.Cleanup(func() { classicSrv.Close() })
	ln2, err := classicSrv.Listen(ctx, chatPort)
	if err != nil {
		t.Fatalf("classicSrv Listen: %v", err)
	}
	defer ln2.Close()

	hybridCli := &tunnelClient{Invite: classicSrv.Invite()}
	dialCtx2, c2 := context.WithTimeout(ctx, 1200*time.Millisecond)
	if conn, err := hybridCli.Dial(dialCtx2, chatPort); err == nil {
		conn.Close()
		t.Fatal("hybrid PQ client established tunnel with classical server")
	}
	c2()
	if peers := hybridCli.PeerStatus(); len(peers) != 0 {
		t.Fatalf("hybrid client completed handshake with classical server: %+v", peers)
	}
	hybridCli.Close()
}

func TestEndToEndPQMultiPeerChat(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, t.Logf, "127.0.0.1")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Alice hosts the room.
	srv := &tunnelServer{Region: dm.Regions[1]}
	t.Cleanup(func() { srv.Close() })
	ln, err := srv.Listen(ctx, chatPort)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	const testServerName = "test-room.local"
	testPassword := []byte("correct-room-join-pass-42")

	hub, err := newChatHub(hubConfig{
		PeerKey:    srv.PeerKey,
		BanPeer:    srv.BanPeer,
		ServerName: testServerName,
		Password:   testPassword,
	})
	if err != nil {
		t.Fatalf("newChatHub: %v", err)
	}
	defer hub.Close()
	go hub.Serve(ln)

	// A peer with the wrong 256-bit PSK is rejected at the authenticated meow layer
	// and never added to srv.lb.clients.
	wrongCI, err := parseInvite(srv.Invite())
	if err != nil {
		t.Fatal(err)
	}
	wrongCI.PresharedKey = newPresharedKey()
	wrongTC := &tunnelClient{Invite: wrongCI.encode()}
	wrongCtx, wrongCancel := context.WithTimeout(ctx, 900*time.Millisecond)
	if conn, err := wrongTC.Dial(wrongCtx, chatPort); err == nil {
		conn.Close()
		t.Fatal("client with wrong PSK established tunnel")
	}
	wrongCancel()
	wrongTC.Close()
	srv.lb.mu.Lock()
	wrongClients := len(srv.lb.clients)
	srv.lb.mu.Unlock()
	if wrongClients != 0 {
		t.Fatalf("unauthenticated wrong-PSK peer created %d server client entries", wrongClients)
	}

	// Sample PQ handshake counter after negative tests.
	beforePQ := hybridResponderHandshakes()

	type peerHarness struct {
		in  *io.PipeWriter
		out *syncBuf
	}
	spawn := func(nick string, tc *tunnelClient, local bool) *peerHarness {
		inR, inW := io.Pipe()
		out := &syncBuf{}
		pwCopy := append([]byte(nil), testPassword...)
		var client *chatClient
		if local {
			conn := hub.AttachLocal(srv.PublicKey())
			t.Cleanup(func() { conn.Close() })
			client = &chatClient{Conn: conn, Nick: nick, ServerName: testServerName, AuthPassword: pwCopy, Invite: srv.Invite(), StatusFn: srv.PeerStatus, KickFn: hub.Kick, In: inR, Out: out}
		} else {
			conn, err := tc.Dial(ctx, chatPort)
			if err != nil {
				t.Fatalf("%s Dial: %v", nick, err)
			}
			t.Cleanup(func() { conn.Close() })
			client = &chatClient{Conn: conn, Nick: nick, ServerName: testServerName, AuthPassword: pwCopy, StatusFn: tc.PeerStatus, In: inR, Out: out}
		}
		go client.Run(ctx)
		t.Cleanup(func() { inW.Close() })
		return &peerHarness{in: inW, out: out}
	}

	alice := spawn("alice", nil, true)
	waitForOutput(t, alice.out, "connected as alice")

	bobTC := &tunnelClient{Invite: srv.Invite()}
	t.Cleanup(func() { bobTC.Close() })
	bob := spawn("bob", bobTC, false)
	waitForOutput(t, bob.out, "connected as bob")

	charlieTC := &tunnelClient{Invite: srv.Invite()}
	t.Cleanup(func() { charlieTC.Close() })
	charlie := spawn("charlie", charlieTC, false)
	waitForOutput(t, charlie.out, "connected as charlie")

	// Verify both remote peers completed hybrid ML-KEM-768 + X25519 handshakes.
	if afterPQ := hybridResponderHandshakes(); afterPQ < beforePQ+2 {
		t.Fatalf("expected at least 2 hybrid PQ handshakes, got delta %d", afterPQ-beforePQ)
	}
	// Verify direct UDP P2P path upgrades via magicsock.
	deadline := time.Now().Add(3 * time.Second)
	gotDirect := false
	for time.Now().Before(deadline) {
		for _, p := range bobTC.PeerStatus() {
			if p.DirectAddr != "" {
				gotDirect = true
			}
		}
		if gotDirect {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !gotDirect {
		t.Fatalf("bob did not upgrade to direct UDP P2P path; status=%+v", bobTC.PeerStatus())
	}

	// Regression C1: sending a 4081-byte message must NOT disconnect any peer or host.
	huge := strings.Repeat("x", 4081)
	io.WriteString(bob.in, huge+"\n")
	io.WriteString(bob.in, "still alive after huge line\n")
	waitForOutput(t, alice.out, "[#general] <bob> still alive after huge line")
	waitForOutput(t, charlie.out, "[#general] <bob> still alive after huge line")

	// Topic + /me action.
	io.WriteString(alice.in, "/topic quantum-safe chat\n")
	waitForOutput(t, charlie.out, "[#general] topic set by alice: quantum-safe chat")
	io.WriteString(charlie.in, "/me waves\n")
	waitForOutput(t, alice.out, "[#general] * charlie waves")

	// Direct message: Alice -> Charlie (must not leak to Bob).
	io.WriteString(alice.in, "/msg charlie top secret note\n")
	waitForOutput(t, charlie.out, "[DM <- alice] top secret note")
	waitForOutput(t, alice.out, "[DM -> charlie] top secret note")
	if strings.Contains(bob.out.String(), "top secret note") {
		t.Fatalf("DM leaked to bob:\n%s", bob.out.String())
	}

	// Channel isolation: Alice & Bob join #ops.
	io.WriteString(alice.in, "/join #ops\n")
	waitForOutput(t, alice.out, "joined #ops")
	io.WriteString(bob.in, "/join #ops\n")
	waitForOutput(t, bob.out, "joined #ops")
	io.WriteString(bob.in, "ops-only message\n")
	waitForOutput(t, alice.out, "[#ops] <bob> ops-only message")
	if strings.Contains(charlie.out.String(), "ops-only message") {
		t.Fatalf("#ops message leaked to charlie:\n%s", charlie.out.String())
	}

	// Nick change, /peers status, host /kick, and /ban.
	io.WriteString(charlie.in, "/nick chuck\n")
	waitForOutput(t, alice.out, "* charlie is now known as chuck")

	io.WriteString(alice.in, "/peers\n")
	waitForOutput(t, alice.out, cipherDesc)

	io.WriteString(alice.in, "/ban chuck\n")
	waitForOutput(t, alice.out, "* banned chuck's current session key")
	waitForOutput(t, charlie.out, "* disconnected from room")
	// Banned peer must be immediately removed from wireguard-go (PeerStatus) and rejected on reconnect.
	for _, p := range srv.PeerStatus() {
		if p.Key == charlieTC.PublicKey() {
			t.Fatalf("banned peer %v still present in wireguard-go PeerStatus", p.Key)
		}
	}
	if srv.lb.registerClient(charlieTC.PublicKey(), key.NewDisco().Public()) {
		t.Fatal("banned peer key was allowed to re-register")
	}
	banDialCtx, banCancel := context.WithTimeout(ctx, 800*time.Millisecond)
	if c, err := charlieTC.Dial(banDialCtx, chatPort); err == nil {
		authLine, _ := encodeAuthLine(testServerName, testPassword)
		io.WriteString(c, authLine+"NICK back\n")
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		out, _ := io.ReadAll(c)
		c.Close()
		if strings.Contains(string(out), "WELCOME") {
			t.Fatalf("banned peer reconnected and received WELCOME: %q", out)
		}
	}
	banCancel()
}

func TestStalePeerSlotReclaim(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, t.Logf, "127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv := &tunnelServer{Region: dm.Regions[1]}
	t.Cleanup(func() { srv.Close() })
	ln, err := srv.Listen(ctx, chatPort)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	// Lower cap to 1 slot and staleTTL to 150ms so we can prove departed
	// handshaked peers are evicted and the next client succeeds.
	srv.lb.mu.Lock()
	srv.lb.maxPeers = 1
	srv.lb.staleTTL = 150 * time.Millisecond
	srv.lb.mu.Unlock()

	c1 := &tunnelClient{Invite: srv.Invite()}
	conn1, err := c1.Dial(ctx, chatPort)
	if err != nil {
		t.Fatalf("c1 Dial: %v", err)
	}
	conn1.Close()
	c1.Close()

	time.Sleep(250 * time.Millisecond)

	c2 := &tunnelClient{Invite: srv.Invite()}
	t.Cleanup(func() { c2.Close() })
	conn2, err := c2.Dial(ctx, chatPort)
	if err != nil {
		t.Fatalf("c2 Dial after stale slot reclaim: %v", err)
	}
	conn2.Close()

	// Evicted c1 must also be removed from wireguard-go PeerStatus.
	for _, p := range srv.PeerStatus() {
		if p.Key == c1.PublicKey() {
			t.Fatalf("evicted peer %v still present in wireguard-go PeerStatus", p.Key)
		}
	}
}

func TestHubLimitsAndRateLimiting(t *testing.T) {
	pk := key.NewNode().Public()
	const srvName = "limits-room"
	pw := []byte("limits-room-password")
	hub, err := newChatHub(hubConfig{
		ServerName: srvName,
		Password:   pw,
	})
	if err != nil {
		t.Fatalf("newChatHub: %v", err)
	}
	defer hub.Close()

	// maxConnsPerPeer must cap connections per peerKey.
	var conns []io.Closer
	for i := range maxConnsPerPeer {
		a, b := net.Pipe()
		if !hub.admitConn(a, pk, false) {
			t.Fatalf("connection %d unexpectedly rejected", i)
		}
		go hub.handleConn(a, pk, false)
		conns = append(conns, b)
	}
	aExtra, bExtra := net.Pipe()
	if hub.admitConn(aExtra, pk, false) {
		t.Fatal("exceeding maxConnsPerPeer was admitted")
	}
	aExtra.Close()
	bExtra.Close()
	for _, c := range conns {
		c.Close()
	}

	// Sustained rate abuse gets ERR then disconnected.
	a, b := net.Pipe()
	defer b.Close()
	pk2 := key.NewNode().Public()
	if !hub.admitConn(a, pk2, false) {
		t.Fatal("admitConn failed")
	}
	go hub.handleConn(a, pk2, false)
	outCh := make(chan string, 1)
	go func() {
		b.SetReadDeadline(time.Now().Add(2 * time.Second))
		out, _ := io.ReadAll(b)
		outCh <- string(out)
	}()
	authLine, err := encodeAuthLine(srvName, pw)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(b, authLine)
	io.WriteString(b, "NICK spammer\n")
	for range 30 {
		if _, err := io.WriteString(b, "PING\n"); err != nil {
			break
		}
	}
	out := <-outCh
	if !strings.Contains(out, "rate limit exceeded") {
		t.Fatalf("expected rate limit ERR, got:\n%s", out)
	}
}

func hybridResponderHandshakes() int64 {
	for _, m := range clientmetric.Metrics() {
		if m.Name() == "wireguard_handshake_hybrid_responder_completed" {
			return m.Value()
		}
	}
	return 0
}
