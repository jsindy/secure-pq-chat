// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"tailscale.com/types/key"
)

const (
	chatPort             uint16 = 6667
	defaultChannel              = "#general"
	maxLineBytes                = 4096 // wire receive buffer on both sides
	maxTextBytes                = 1024 // structural cap so relayed lines stay well below maxLineBytes
	maxTopicBytes               = 256
	maxParams                   = 4
	maxTokenBytes               = 64
	maxListLineBytes            = 900
	maxTotalMembers             = 256
	maxConnsPerPeer             = 4
	maxChannelsPerMember        = 16
	maxTotalChannels            = 256
	rateLimitPerSec             = 5.0
	rateLimitBurst              = 20.0
	handshakeDeadline           = 10 * time.Second
	idleReadDeadline            = 90 * time.Second
)

// ircMsg is a single line in the IRC-like wire protocol:
//
//	CMD param1 param2 :trailing text
type ircMsg struct {
	Cmd      string
	Params   []string
	Trailing string
}

func clipUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func (m ircMsg) encode() string {
	var b strings.Builder
	b.WriteString(strings.ToUpper(clipUTF8(sanitizeToken(m.Cmd), 16)))
	for i, p := range m.Params {
		if i >= maxParams {
			break
		}
		tok := clipUTF8(sanitizeToken(p), maxTokenBytes)
		if tok == "" {
			continue
		}
		b.WriteByte(' ')
		b.WriteString(tok)
	}
	if m.Trailing != "" {
		b.WriteString(" :")
		b.WriteString(clipUTF8(sanitizeText(m.Trailing), maxTextBytes))
	}
	b.WriteByte('\n')
	return b.String()
}

func parseLine(line string) (ircMsg, bool) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return ircMsg{}, false
	}
	head, trailing := line, ""
	if i := strings.Index(line, " :"); i >= 0 {
		head = line[:i]
		trailing = clipUTF8(sanitizeText(line[i+2:]), maxTextBytes)
	}
	rawFields := strings.Fields(head)
	if len(rawFields) == 0 {
		return ircMsg{}, false
	}
	cmd := strings.ToUpper(clipUTF8(sanitizeToken(rawFields[0]), 16))
	if cmd == "" {
		return ircMsg{}, false
	}
	params := make([]string, 0, min(len(rawFields)-1, maxParams))
	for _, f := range rawFields[1:] {
		if len(params) >= maxParams {
			break
		}
		if tok := clipUTF8(sanitizeToken(f), maxTokenBytes); tok != "" {
			params = append(params, tok)
		}
	}
	return ircMsg{Cmd: cmd, Params: params, Trailing: trailing}, true
}

// readBoundedLine reads one '\n'-terminated line up to limit bytes. If a line
// exceeds limit, up to 16*limit bytes are discarded through '\n' and
// oversized=true is returned; beyond that an error is returned to abort abuse.
func readBoundedLine(r *bufio.Reader, limit int) (line string, oversized bool, err error) {
	maxDiscard := 16 * limit
	var buf []byte
	discarded := 0
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", false, err
		}
		if !oversized {
			if len(buf)+len(frag) > limit {
				oversized = true
				discarded = len(buf) + len(frag)
				buf = nil
			} else {
				buf = append(buf, frag...)
			}
		} else {
			discarded += len(frag)
		}
		if oversized && discarded > maxDiscard {
			return "", true, errors.New("stream exceeded maximum line discard limit")
		}
		if !isPrefix {
			if oversized {
				return "", true, nil
			}
			return string(buf), false, nil
		}
	}
}

// sanitizeText strips ANSI escape sequences, control characters, and Unicode
// format/bidi-override characters (unicode.Cf), and collapses runs of
// whitespace to a single space to prevent terminal injection and line-wrap spoofing.
func sanitizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inCSI := false
	prevSpace := false
	for _, r := range s {
		if r == 0x1b {
			inCSI = true
			continue
		}
		if inCSI {
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '~' {
				inCSI = false
			}
			continue
		}
		if unicode.IsControl(r) && r != '\t' {
			continue
		}
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		if unicode.IsSpace(r) || r == '\u2800' || r == '\u3164' || r == '\u115f' || r == '\u1160' || r == '\uffa0' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func sanitizeToken(s string) string {
	var b strings.Builder
	for _, r := range sanitizeText(s) {
		if !unicode.IsSpace(r) && r != ':' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sanitizeNick(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= 20 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "anon"
	}
	return b.String()
}

// normalizeChannel validates and normalizes a channel name to "#name" lowercase ASCII.
func normalizeChannel(s string) (string, error) {
	s = strings.TrimLeft(strings.ToLower(strings.TrimSpace(s)), "#")
	var b strings.Builder
	b.WriteByte('#')
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= 32 {
				break
			}
		}
	}
	if b.Len() <= 1 {
		return "", errors.New("invalid channel name")
	}
	return b.String(), nil
}

// keyFingerprint returns a 64-bit hex fingerprint (SHA-256 prefix) of k.
func keyFingerprint(k key.NodePublic) string {
	if k.IsZero() {
		return "unknown"
	}
	sum := sha256.Sum256(k.AppendTo(nil))
	return hex.EncodeToString(sum[:8])
}

// hubConfig configures an authenticated chatHub.
// ServerName and Password are required; newChatHub fails closed if missing.
type hubConfig struct {
	PeerKey    func(net.Addr) (key.NodePublic, bool)
	BanPeer    func(key.NodePublic)
	ServerName string
	Password   []byte
	History    *historyStore // optional; defaults to bounded memory-only store
}

// chatHub routes IRC channels, nicknames, and DMs across peers in a room.
type chatHub struct {
	peerKey     func(net.Addr) (key.NodePublic, bool)
	banPeer     func(key.NodePublic)
	auth        *authVerifier
	authLimiter *authFailureLimiter
	history     *historyStore
	historyWarn time.Time

	mu           sync.Mutex
	closed       bool
	pendingConns map[net.Conn]struct{}
	members      map[*member]struct{}
	byNick       map[string]*member
	connsPerPeer map[key.NodePublic]int
	bannedPeers  map[key.NodePublic]bool
	channels     map[string]*channel
}

type channel struct {
	topic   string
	members map[*member]struct{}
}

type member struct {
	conn    net.Conn
	peerKey key.NodePublic
	isHost  bool
	nick    string
	chans   map[string]struct{}
	send    chan string
	tokens  float64
	lastMsg time.Time
}

func newChatHub(cfg hubConfig) (*chatHub, error) {
	verifier, err := newAuthVerifier(cfg.ServerName, cfg.Password)
	if err != nil {
		return nil, fmt.Errorf("configuring room authentication: %w", err)
	}
	hist := cfg.History
	if hist == nil {
		hist = newMemoryHistoryStore(defaultHistoryLimit)
	}
	h := &chatHub{
		peerKey:      cfg.PeerKey,
		banPeer:      cfg.BanPeer,
		auth:         verifier,
		authLimiter:  newAuthFailureLimiter(),
		history:      hist,
		pendingConns: make(map[net.Conn]struct{}),
		members:      make(map[*member]struct{}),
		byNick:       make(map[string]*member),
		connsPerPeer: make(map[key.NodePublic]int),
		bannedPeers:  make(map[key.NodePublic]bool),
		channels:     make(map[string]*channel),
	}
	h.channels[defaultChannel] = &channel{members: make(map[*member]struct{})}
	return h, nil
}

func (h *chatHub) Serve(ln net.Listener) error {
	if h.peerKey == nil {
		return errors.New("chatHub requires peerKey lookup")
	}
	if h.auth == nil {
		return errors.New("chatHub requires room authentication configuration")
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		pk, ok := h.peerKey(conn.RemoteAddr())
		if !ok || pk.IsZero() {
			conn.Close()
			continue
		}
		if !h.admitConn(conn, pk, false) {
			conn.Close()
			continue
		}
		go h.handleConn(conn, pk, false)
	}
}

func (h *chatHub) AttachLocal(hostKey key.NodePublic) net.Conn {
	serverSide, clientSide := net.Pipe()
	if !h.admitConn(serverSide, hostKey, true) {
		serverSide.Close()
		clientSide.Close()
		return clientSide
	}
	go h.handleConn(serverSide, hostKey, true)
	return clientSide
}

func (h *chatHub) admitConn(conn net.Conn, pk key.NodePublic, isHost bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	if !isHost {
		if h.bannedPeers[pk] {
			return false
		}
		if len(h.members)+len(h.pendingConns) >= maxTotalMembers {
			return false
		}
		if h.connsPerPeer[pk] >= maxConnsPerPeer {
			return false
		}
		h.connsPerPeer[pk]++
	}
	h.pendingConns[conn] = struct{}{}
	return true
}

func (h *chatHub) Close() {
	h.mu.Lock()
	h.closed = true
	conns := make([]net.Conn, 0, len(h.members)+len(h.pendingConns))
	for c := range h.pendingConns {
		conns = append(conns, c)
	}
	for m := range h.members {
		conns = append(conns, m.conn)
	}
	h.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// Kick disconnects the member with targetNick. If ban is true, the peer's
// WireGuard key is also banned and dropped from the tunnel.
func (h *chatHub) Kick(targetNick string, ban bool) error {
	h.mu.Lock()
	dst := h.byNick[strings.ToLower(strings.TrimSpace(targetNick))]
	if dst == nil {
		h.mu.Unlock()
		return fmt.Errorf("no such user %q", targetNick)
	}
	if dst.isHost {
		h.mu.Unlock()
		return errors.New("cannot kick room host")
	}
	pk := dst.peerKey
	var conns []net.Conn
	if ban {
		h.bannedPeers[pk] = true
		for m := range h.members {
			if m.peerKey == pk {
				conns = append(conns, m.conn)
			}
		}
	} else {
		conns = append(conns, dst.conn)
	}
	h.mu.Unlock()

	for _, c := range conns {
		c.Close()
	}
	if ban && h.banPeer != nil {
		// Briefly let TCP FIN flush over the tunnel before dropping the peer's WireGuard route.
		time.Sleep(50 * time.Millisecond)
		h.banPeer(pk)
	}
	return nil
}

// enqueue delivers line to m. Slow remote consumers are disconnected rather
// than silently dropping messages; a stalled host terminal drops rather than
// tearing down the room.
func (m *member) enqueue(line string) {
	select {
	case m.send <- line:
	default:
		if !m.isHost {
			m.conn.Close()
		}
	}
}

func (m *member) allowRate(now time.Time) bool {
	if m.isHost {
		return true
	}
	elapsed := now.Sub(m.lastMsg).Seconds()
	if elapsed > 0 {
		m.tokens = min(rateLimitBurst, m.tokens+elapsed*rateLimitPerSec)
		m.lastMsg = now
	}
	if m.tokens < 1.0 {
		return false
	}
	m.tokens -= 1.0
	return true
}

func (h *chatHub) handleConn(conn net.Conn, pk key.NodePublic, isHost bool) {
	sendCap := max(256, h.history.Limit()+128)
	m := &member{
		conn:    conn,
		peerKey: pk,
		isHost:  isHost,
		chans:   make(map[string]struct{}),
		send:    make(chan string, sendCap),
		tokens:  rateLimitBurst,
		lastMsg: time.Now(),
	}

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for line := range m.send {
			if !isHost {
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			}
			if _, err := conn.Write([]byte(line)); err != nil {
				conn.Close()
				return
			}
		}
	}()

	registered := false
	flushFinal := false
	defer func() {
		h.unregisterMember(m, registered)
		close(m.send)
		if flushFinal {
			select {
			case <-writerDone:
				conn.Close()
			case <-time.After(200 * time.Millisecond):
				conn.Close()
				<-writerDone
			}
		} else {
			conn.Close()
			<-writerDone
		}
		h.releaseConnQuota(m)
	}()

	// Fail closed: require valid protocol v2 authentication inside the encrypted
	// transport before any nick registration, room state, history replay, or chat.
	if h.auth == nil {
		return
	}
	br := bufio.NewReaderSize(conn, maxLineBytes)
	if !isHost {
		_ = conn.SetReadDeadline(time.Now().Add(authDeadline))
	}
	authLine, oversized, err := readBoundedLine(br, maxAuthLineBytes)
	if err != nil || oversized {
		if err == nil {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: "authentication failed"}.encode())
			flushFinal = true
		}
		return
	}
	now := time.Now()
	gotServer, gotPass, ok := parseAuthLine(authLine)
	if !ok {
		if !isHost {
			h.authLimiter.recordFailure(pk, now)
		}
		m.enqueue(ircMsg{Cmd: "ERR", Trailing: "authentication failed"}.encode())
		flushFinal = true
		return
	}
	if !isHost && !h.authLimiter.allow(pk, now) {
		zeroBytes(gotPass)
		m.enqueue(ircMsg{Cmd: "ERR", Trailing: "authentication failed"}.encode())
		flushFinal = true
		return
	}
	authed := h.auth.verify(gotServer, gotPass)
	zeroBytes(gotPass)
	if !authed {
		if !isHost {
			h.authLimiter.recordFailure(pk, now)
		}
		m.enqueue(ircMsg{Cmd: "ERR", Trailing: "authentication failed"}.encode())
		flushFinal = true
		return
	}
	if !isHost {
		h.authLimiter.clearPeer(pk)
	}
	m.enqueue(encodeAuthOK(h.auth.serverName))

	if !isHost {
		_ = conn.SetReadDeadline(time.Now().Add(handshakeDeadline))
	}
	line, oversized, err := readBoundedLine(br, maxLineBytes)
	if err != nil || oversized {
		return
	}
	msg, ok := parseLine(line)
	if !ok || msg.Cmd != "NICK" || len(msg.Params) == 0 {
		return
	}
	if !h.registerMember(m, msg.Params[0]) {
		return
	}
	registered = true

	rateViolations := 0
	for {
		if !isHost {
			_ = conn.SetReadDeadline(time.Now().Add(idleReadDeadline))
		}
		line, oversized, err := readBoundedLine(br, maxLineBytes)
		if err != nil {
			return
		}
		if !m.allowRate(time.Now()) {
			rateViolations++
			if rateViolations >= 5 {
				m.enqueue(ircMsg{Cmd: "ERR", Trailing: "rate limit exceeded; disconnecting"}.encode())
				flushFinal = true
				return
			}
			if rateViolations == 1 {
				m.enqueue(ircMsg{Cmd: "ERR", Trailing: "rate limit exceeded (slow down)"}.encode())
			}
			continue
		}
		rateViolations = 0
		if oversized {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: "line too long (ignored)"}.encode())
			continue
		}
		if msg, ok := parseLine(line); ok {
			if !h.dispatch(m, msg) {
				return
			}
		}
	}
}

func (h *chatHub) registerMember(m *member, desired string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.pendingConns, m.conn)
	if h.closed || (!m.isHost && h.bannedPeers[m.peerKey]) {
		return false
	}
	base := sanitizeNick(desired)
	nick := base
	for i := 2; h.byNick[strings.ToLower(nick)] != nil; i++ {
		suffix := strconv.Itoa(i)
		stem := base
		if len(stem)+len(suffix) > 20 {
			stem = stem[:20-len(suffix)]
		}
		nick = stem + suffix
	}
	m.nick = nick
	h.members[m] = struct{}{}
	h.byNick[strings.ToLower(nick)] = m
	m.enqueue(ircMsg{Cmd: "WELCOME", Params: []string{nick, keyFingerprint(m.peerKey)}}.encode())
	h.joinLocked(m, defaultChannel)
	return true
}

func (h *chatHub) unregisterMember(m *member, registered bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.pendingConns, m.conn)
	if !registered {
		return
	}
	if _, ok := h.members[m]; !ok {
		return
	}
	delete(h.members, m)
	delete(h.byNick, strings.ToLower(m.nick))

	notified := make(map[*member]struct{})
	quitLine := ircMsg{Cmd: "QUIT", Params: []string{m.nick}}.encode()
	for chName := range m.chans {
		ch := h.channels[chName]
		if ch == nil {
			continue
		}
		delete(ch.members, m)
		for peer := range ch.members {
			if _, seen := notified[peer]; !seen {
				notified[peer] = struct{}{}
				peer.enqueue(quitLine)
			}
		}
		if len(ch.members) == 0 && chName != defaultChannel {
			delete(h.channels, chName)
		}
	}
	clear(m.chans)
}

func (h *chatHub) releaseConnQuota(m *member) {
	if m.isHost {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.connsPerPeer[m.peerKey] > 1 {
		h.connsPerPeer[m.peerKey]--
	} else {
		delete(h.connsPerPeer, m.peerKey)
	}
}

func (h *chatHub) dispatch(m *member, msg ircMsg) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	switch msg.Cmd {
	case "PING":
		m.enqueue(ircMsg{Cmd: "PONG"}.encode())

	case "QUIT":
		return false

	case "NICK":
		if len(msg.Params) == 0 {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: "usage: /nick <name>"}.encode())
			return true
		}
		newNick := sanitizeNick(msg.Params[0])
		if strings.EqualFold(newNick, m.nick) {
			return true
		}
		if h.byNick[strings.ToLower(newNick)] != nil {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: fmt.Sprintf("nickname %q is already in use", newNick)}.encode())
			return true
		}
		oldNick := m.nick
		delete(h.byNick, strings.ToLower(oldNick))
		m.nick = newNick
		h.byNick[strings.ToLower(newNick)] = m
		line := ircMsg{Cmd: "NICK", Params: []string{oldNick, newNick}}.encode()
		sent := map[*member]struct{}{m: {}}
		m.enqueue(line)
		for chName := range m.chans {
			for peer := range h.channels[chName].members {
				if _, ok := sent[peer]; !ok {
					sent[peer] = struct{}{}
					peer.enqueue(line)
				}
			}
		}

	case "JOIN":
		if len(msg.Params) == 0 {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: "usage: /join <#channel>"}.encode())
			return true
		}
		chName, err := normalizeChannel(msg.Params[0])
		if err != nil {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: err.Error()}.encode())
			return true
		}
		h.joinLocked(m, chName)

	case "PART":
		chName := defaultChannel
		if len(msg.Params) > 0 {
			var err error
			chName, err = normalizeChannel(msg.Params[0])
			if err != nil {
				m.enqueue(ircMsg{Cmd: "ERR", Trailing: err.Error()}.encode())
				return true
			}
		}
		ch := h.channels[chName]
		if ch == nil || !hasMember(ch, m) {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: fmt.Sprintf("you are not in %s", chName)}.encode())
			return true
		}
		partLine := ircMsg{Cmd: "PART", Params: []string{chName, m.nick}}.encode()
		for peer := range ch.members {
			peer.enqueue(partLine)
		}
		delete(ch.members, m)
		delete(m.chans, chName)
		if len(ch.members) == 0 && chName != defaultChannel {
			delete(h.channels, chName)
		}

	case "MSG":
		if len(msg.Params) == 0 || msg.Trailing == "" {
			return true
		}
		target := msg.Params[0]
		if strings.HasPrefix(target, "#") {
			chName, err := normalizeChannel(target)
			if err != nil {
				m.enqueue(ircMsg{Cmd: "ERR", Trailing: err.Error()}.encode())
				return true
			}
			ch := h.channels[chName]
			if ch == nil || !hasMember(ch, m) {
				m.enqueue(ircMsg{Cmd: "ERR", Trailing: fmt.Sprintf("you are not in %s", chName)}.encode())
				return true
			}
			if h.history != nil {
				h.appendHistoryLocked(historyRecord{
					Channel:   chName,
					Kind:      "MSG",
					Nick:      m.nick,
					Text:      msg.Trailing,
					Timestamp: time.Now().Unix(),
				})
			}
			ch = h.channels[chName]
			if ch == nil || !hasMember(ch, m) {
				return true
			}
			line := ircMsg{Cmd: "MSG", Params: []string{chName, m.nick}, Trailing: msg.Trailing}.encode()
			for peer := range ch.members {
				peer.enqueue(line)
			}
		} else {
			dst := h.byNick[strings.ToLower(target)]
			if dst == nil {
				m.enqueue(ircMsg{Cmd: "ERR", Trailing: fmt.Sprintf("no such user %q", target)}.encode())
				return true
			}
			line := ircMsg{Cmd: "MSG", Params: []string{dst.nick, m.nick}, Trailing: msg.Trailing}.encode()
			dst.enqueue(line)
			if dst != m {
				m.enqueue(line)
			}
		}

	case "ME":
		if len(msg.Params) == 0 || msg.Trailing == "" {
			return true
		}
		chName, err := normalizeChannel(msg.Params[0])
		if err != nil {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: err.Error()}.encode())
			return true
		}
		ch := h.channels[chName]
		if ch == nil || !hasMember(ch, m) {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: fmt.Sprintf("you are not in %s", chName)}.encode())
			return true
		}
		if h.history != nil {
			h.appendHistoryLocked(historyRecord{
				Channel:   chName,
				Kind:      "ME",
				Nick:      m.nick,
				Text:      msg.Trailing,
				Timestamp: time.Now().Unix(),
			})
		}
		ch = h.channels[chName]
		if ch == nil || !hasMember(ch, m) {
			return true
		}
		line := ircMsg{Cmd: "ME", Params: []string{chName, m.nick}, Trailing: msg.Trailing}.encode()
		for peer := range ch.members {
			peer.enqueue(line)
		}

	case "TOPIC":
		if len(msg.Params) == 0 {
			return true
		}
		chName, err := normalizeChannel(msg.Params[0])
		if err != nil {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: err.Error()}.encode())
			return true
		}
		ch := h.channels[chName]
		if ch == nil || !hasMember(ch, m) {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: fmt.Sprintf("you are not in %s", chName)}.encode())
			return true
		}
		if msg.Trailing == "" {
			topic := ch.topic
			if topic == "" {
				topic = "(no topic set)"
			}
			m.enqueue(ircMsg{Cmd: "TOPIC", Params: []string{chName, "*"}, Trailing: topic}.encode())
			return true
		}
		ch.topic = clipUTF8(msg.Trailing, maxTopicBytes)
		line := ircMsg{Cmd: "TOPIC", Params: []string{chName, m.nick}, Trailing: ch.topic}.encode()
		for peer := range ch.members {
			peer.enqueue(line)
		}

	case "NAMES":
		chName := defaultChannel
		if len(msg.Params) > 0 {
			var err error
			chName, err = normalizeChannel(msg.Params[0])
			if err != nil {
				m.enqueue(ircMsg{Cmd: "ERR", Trailing: err.Error()}.encode())
				return true
			}
		}
		h.sendNamesLocked(m, chName)

	case "LIST":
		names := make([]string, 0, len(h.channels))
		for name := range h.channels {
			names = append(names, name)
		}
		slices.Sort(names)
		entries := make([]string, 0, len(names))
		for _, name := range names {
			entries = append(entries, fmt.Sprintf("%s(%d)", name, len(h.channels[name].members)))
		}
		emitChunked(m, "LIST", nil, entries)

	default:
		m.enqueue(ircMsg{Cmd: "ERR", Trailing: fmt.Sprintf("unknown command %q", msg.Cmd)}.encode())
	}
	return true
}

func (h *chatHub) appendHistoryLocked(rec historyRecord) {
	// History serializes its own operations. Don't hold the room lock across
	// filesystem syncs; callers re-check membership before broadcasting.
	h.mu.Unlock()
	err := h.history.Append(rec)
	h.mu.Lock()
	if err != nil && time.Since(h.historyWarn) >= time.Minute {
		h.historyWarn = time.Now()
		log.Printf("secure-pq-chat: encrypted history persistence needs attention: %v", err)
	}
}

func (h *chatHub) joinLocked(m *member, chName string) {
	ch := h.channels[chName]
	if ch != nil && hasMember(ch, m) {
		h.sendNamesLocked(m, chName)
		return
	}
	if len(m.chans) >= maxChannelsPerMember {
		m.enqueue(ircMsg{Cmd: "ERR", Trailing: fmt.Sprintf("channel limit (%d) reached", maxChannelsPerMember)}.encode())
		return
	}
	if ch == nil {
		if len(h.channels) >= maxTotalChannels {
			m.enqueue(ircMsg{Cmd: "ERR", Trailing: "room channel limit reached"}.encode())
			return
		}
		ch = &channel{members: make(map[*member]struct{})}
		h.channels[chName] = ch
	}
	ch.members[m] = struct{}{}
	m.chans[chName] = struct{}{}

	joinLine := ircMsg{Cmd: "JOIN", Params: []string{chName, m.nick, keyFingerprint(m.peerKey)}}.encode()
	for peer := range ch.members {
		peer.enqueue(joinLine)
	}
	if ch.topic != "" {
		m.enqueue(ircMsg{Cmd: "TOPIC", Params: []string{chName, "*"}, Trailing: ch.topic}.encode())
	}
	h.sendNamesLocked(m, chName)
	if h.history != nil {
		for _, rec := range h.history.Replay(chName) {
			m.enqueue(ircMsg{
				Cmd:      "HIST",
				Params:   []string{rec.Channel, strconv.FormatInt(rec.Timestamp, 10), rec.Kind, rec.Nick},
				Trailing: rec.Text,
			}.encode())
		}
	}
}

func (h *chatHub) sendNamesLocked(m *member, chName string) {
	ch := h.channels[chName]
	if ch == nil {
		m.enqueue(ircMsg{Cmd: "ERR", Trailing: fmt.Sprintf("no such channel %s", chName)}.encode())
		return
	}
	entries := make([]string, 0, len(ch.members))
	for peer := range ch.members {
		entries = append(entries, fmt.Sprintf("%s(%s)", peer.nick, keyFingerprint(peer.peerKey)))
	}
	slices.Sort(entries)
	emitChunked(m, "NAMES", []string{chName}, entries)
}

// emitChunked splits comma-separated lists into bounded protocol lines.
func emitChunked(m *member, cmd string, params []string, entries []string) {
	if len(entries) == 0 {
		m.enqueue(ircMsg{Cmd: cmd, Params: params, Trailing: "(none)"}.encode())
		return
	}
	var chunk []string
	size := 0
	flush := func() {
		if len(chunk) > 0 {
			m.enqueue(ircMsg{Cmd: cmd, Params: params, Trailing: strings.Join(chunk, ", ")}.encode())
			chunk = nil
			size = 0
		}
	}
	for _, e := range entries {
		if size > 0 && size+2+len(e) > maxListLineBytes {
			flush()
		}
		chunk = append(chunk, e)
		size += len(e) + 2
	}
	flush()
}

func hasMember(ch *channel, m *member) bool {
	_, ok := ch.members[m]
	return ok
}
