package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
)

const (
	tuiMaxTabs  = 16
	tuiTabLines = 128
	tuiHistMax  = 32
)

const (
	dmStateNone = iota
	dmStateOutgoing
	dmStateIncoming
	dmStateActive
)

const (
	notifyModeAuto = iota
	notifyModeAlways
	notifyModeOff
)

var tuiBannerPlain = [6]string{
	".-=:==================================================================:=-.",
	"   ____ ____ ____ __  __ ___  ____    ___  ____    ____ __ __ ___  _____",
	"  / __// __// __// / / // _ \\/ __/   / _ \\/ __ \\  / __// // // _ |/_  __/",
	" _\\ \\ / _/ / /_ / /_/ // , _/ _/ -- / ___/ /_/ /-/ /_ / _  // __ | / /",
	"/___//___/ \\__/ \\____//_/|_/___/   /_/   \\___\\_\\ \\__//_//_//_/ |_|/_/",
	"'-=[ secure-pq-chat :: X25519+ML-KEM-768 :: E2EE AES-256-GCM :: /help ]=-'",
}

var tuiBannerColor = [6]string{
	"\033[90m.-\033[1;34m=:\033[34m==================================================================\033[1;34m:=\033[90m-.\033[0m",
	"\033[1;37m   ____ ____ ____ __  __ ___  ____    ___  ____    ____ __ __ ___  _____\033[0m",
	"\033[1;36m  / __// __// __// / / // _ \\/ __/   / _ \\/ __ \\  / __// // // _ |/_  __/\033[0m",
	"\033[36m _\\ \\ / _/ / /_ / /_/ // , _/ _/ \033[1;34m--\033[36m / ___/ /_/ /\033[1;34m-\033[36m/ /_ / _  // __ | / /\033[0m",
	"\033[1;34m/___//___/ \\__/ \\____//_/|_/___/   /_/   \\___\\_\\ \\__//_//_//_/ |_|/_/\033[0m",
	"\033[90m'-\033[1;34m=[\033[0m \033[1;37msecure-pq-chat\033[0m \033[90m::\033[0m \033[36mX25519+ML-KEM-768\033[0m \033[90m::\033[0m \033[36mE2EE AES-256-GCM\033[0m \033[90m::\033[0m \033[33m/help\033[0m \033[1;34m]=\033[90m-'\033[0m",
}

var errTUIInt = errors.New("tui interrupt")

func nickColorCodeBytes(nick []byte) int {
	palette := [7]int{36, 32, 35, 94, 91, 96, 95}
	var h uint32 = 2166136261
	for i := 0; i < len(nick); i++ {
		c := nick[i]
		if c >= 'A' && c <= 'Z' {
			c = c - 'A' + 'a'
		}
		h ^= uint32(c)
		h *= 16777619
	}
	return palette[h%7]
}

func nickColorCode(nick string) int {
	palette := [7]int{36, 32, 35, 94, 91, 96, 95}
	var h uint32 = 2166136261
	for i := 0; i < len(nick); i++ {
		c := nick[i]
		if c >= 'A' && c <= 'Z' {
			c = c - 'A' + 'a'
		}
		h ^= uint32(c)
		h *= 16777619
	}
	return palette[h%7]
}

type tuiLine struct {
	stamp int64
	nick  []byte
	text  []byte
}

type tuiTab struct {
	used       bool
	isDM       bool
	unread     bool
	needRotate bool
	name       string
	chanID     [e2eeChanIDLen]byte
	hasPw      bool
	pwKey      [32]byte
	peerID     [e2eePeerIDLen]byte
	myChain    senderChain
	lines      [tuiTabLines]tuiLine
	head       int
	count      int
}

// passwordKey returns the channel-password key, or nil for an open channel.
func (tab *tuiTab) passwordKey() *[32]byte {
	if tab.hasPw {
		return &tab.pwKey
	}
	return nil
}

type roomPeer struct {
	id           [e2eePeerIDLen]byte
	shortID      string
	pair         pairSession
	nick           string
	displayNick    string
	dmState        int
	pendingDMOffer bool
	gotHello       bool
	lastSyncResp time.Time
	channels     map[[e2eeChanIDLen]byte]bool
	sentKeyID    map[[e2eeChanIDLen]byte]uint32
	senderKeys   map[[e2eeChanIDLen]byte]*senderChain
}

type outFrame struct {
	ft   byte
	body []byte
}

type tuiSubmittedLine struct {
	data   []byte
	isDM   bool
	peerID [e2eePeerIDLen]byte
}

// ircTUI owns the v4 client E2EE state machine (hard peer verification gate,
// separate DM consent gate, multi-party Sender Key channels) and renders an
// IRC-style split TTY view (or plain text when piped).
type ircTUI struct {
	mu           sync.Mutex
	active       bool
	useColor     bool
	isP2P        bool
	disconnected bool
	inFd         int
	outFd        int
	out          io.Writer
	origState    *term.State
	rows         int
	cols         int
	nick         string
	myPeerID     [e2eePeerIDLen]byte
	localID      *localIdentity
	trustedPeers [][32]byte
	hasRoomKey   bool
	roomKey      [relayRoomKeyBytes]byte
	bareInvite   []byte
	shareInvite  []byte
	writeFrame   func(frameType byte, body []byte) error

	peers        map[[e2eePeerIDLen]byte]*roomPeer
	seenNickKeys map[string][32]byte // lowercase nick -> first verified idPub

	input     []byte
	cursor    int
	viewStart int
	escState  int
	escBuf    [32]byte
	escLen    int
	hist       [tuiHistMax][]byte
	histIsDM   [tuiHistMax]bool
	histPeerID [tuiHistMax][e2eePeerIDLen]byte
	histHead   int
	histCount  int
	histPos    int
	histDraft  []byte

	focused         bool
	focusSeen       bool
	notifyMode      int
	unfocusedUnread int
	lastNotify      time.Time
	isAppleTerminal bool
	isKitty         bool
	inMux           bool

	tabs      [tuiMaxTabs]tuiTab
	curTab    int
	winchCh   chan os.Signal
	stopWinch chan struct{}
}

func newClientUI(
	in io.Reader,
	out io.Writer,
	nick string,
	myPeerID [e2eePeerIDLen]byte,
	localID *localIdentity,
	trustedPeers [][32]byte,
	roomKey *[relayRoomKeyBytes]byte,
	bareInvite []byte,
	writeFrame func(frameType byte, body []byte) error,
) *ircTUI {
	t := &ircTUI{
		out:             out,
		nick:            nick,
		myPeerID:        myPeerID,
		localID:         localID,
		trustedPeers:    trustedPeers,
		writeFrame:      writeFrame,
		peers:           make(map[[e2eePeerIDLen]byte]*roomPeer),
		seenNickKeys:    make(map[string][32]byte),
		input:           make([]byte, 0, relayRoomMaxMsg),
		histPos:         -1,
		focused:         true,
		notifyMode:      notifyModeAuto,
		isAppleTerminal: os.Getenv("TERM_PROGRAM") == "Apple_Terminal",
		isKitty:         os.Getenv("KITTY_WINDOW_ID") != "",
		inMux:           os.Getenv("TMUX") != "" || os.Getenv("STY") != "",
	}
	if len(bareInvite) > 0 {
		t.bareInvite = append([]byte(nil), bareInvite...)
	}
	if roomKey != nil {
		t.hasRoomKey = true
		t.roomKey = *roomKey
		if len(t.bareInvite) > 0 {
			t.shareInvite = formatRelayInviteWithRoomKey(t.bareInvite, t.roomKey)
		}
	}
	genID := t.channelID("#general")
	t.tabs[0] = tuiTab{used: true, isDM: false, name: "#general", chanID: genID}
	_ = t.tabs[0].myChain.Rotate()
	t.curTab = 0

	inFile, ok1 := in.(*os.File)
	outFile, ok2 := out.(*os.File)
	if !ok1 || !ok2 {
		return t
	}
	inFd := int(inFile.Fd())
	outFd := int(outFile.Fd())
	if !term.IsTerminal(inFd) || !term.IsTerminal(outFd) {
		return t
	}
	origState, err := term.MakeRaw(inFd)
	if err != nil {
		return t
	}

	t.active = true
	t.useColor = os.Getenv("NO_COLOR") == ""
	t.inFd = inFd
	t.outFd = outFd
	t.origState = origState
	t.winchCh = make(chan os.Signal, 4)
	t.stopWinch = make(chan struct{})

	t.mu.Lock()
	_, _ = io.WriteString(t.out, "\033[?1004h")
	t.querySizeLocked()
	t.appendBannerLocked()
	t.fullRedrawLocked()
	t.mu.Unlock()

	signal.Notify(t.winchCh, syscall.SIGWINCH)
	go func() {
		for {
			select {
			case <-t.winchCh:
				t.Resize()
			case <-t.stopWinch:
				return
			}
		}
	}()
	return t
}

func (t *ircTUI) IsTTY() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	a := t.active
	t.mu.Unlock()
	return a
}

func (t *ircTUI) roomKeyPtr() *[relayRoomKeyBytes]byte {
	if t != nil && t.hasRoomKey {
		return &t.roomKey
	}
	return nil
}

func (t *ircTUI) channelID(name string) [e2eeChanIDLen]byte {
	return computeChannelIDWithKey(name, t.roomKeyPtr())
}

func (t *ircTUI) ShareInvite() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hasRoomKey && len(t.shareInvite) > 0 {
		return string(t.shareInvite)
	}
	return ""
}

func (t *ircTUI) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	zeroBytes(t.roomKey[:])
	t.hasRoomKey = false
	zeroBytes(t.bareInvite)
	t.bareInvite = nil
	zeroBytes(t.shareInvite)
	t.shareInvite = nil
	for _, p := range t.peers {
		p.pair.Clear()
		for _, sc := range p.senderKeys {
			sc.Clear()
		}
	}
	t.peers = nil
	for i := range t.tabs {
		t.wipeTabLocked(i)
	}
	zeroBytes(t.input)
	t.input = t.input[:0]
	zeroBytes(t.histDraft)
	t.histDraft = nil
	for i := range t.hist {
		zeroBytes(t.hist[i])
		t.hist[i] = nil
		t.histIsDM[i] = false
		zeroBytes(t.histPeerID[i][:])
	}
	t.histHead = 0
	t.histCount = 0
	t.histPos = -1
	if !t.active {
		t.mu.Unlock()
		return
	}
	t.active = false
	rows := t.rows
	_, _ = fmt.Fprintf(t.out, "\033[?1004l\033]0;\033\\\033[r\033[%d;1H\033[2K\033[%d;1H\033[2K\r\n", rows-1, rows)
	orig := t.origState
	inFd := t.inFd
	winchCh := t.winchCh
	stopWinch := t.stopWinch
	t.mu.Unlock()

	if winchCh != nil {
		signal.Stop(winchCh)
	}
	if stopWinch != nil {
		close(stopWinch)
	}
	if orig != nil {
		_ = term.Restore(inFd, orig)
	}
}

func (t *ircTUI) flushFrames(frames []outFrame) error {
	defer func() {
		for _, f := range frames {
			zeroBytes(f.body)
		}
	}()
	t.mu.Lock()
	wf := t.writeFrame
	disc := t.disconnected
	t.mu.Unlock()
	if wf == nil || disc {
		return nil
	}
	for _, f := range frames {
		if err := wf(f.ft, f.body); err != nil {
			return err
		}
	}
	return nil
}

func (t *ircTUI) OnDisconnect() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.disconnected = true
	t.isP2P = false
	t.writeFrame = nil
	for _, p := range t.peers {
		p.pair.Clear()
		for _, sc := range p.senderKeys {
			sc.Clear()
		}
	}
	t.peers = make(map[[e2eePeerIDLen]byte]*roomPeer)
	for i := range t.tabs {
		if t.tabs[i].used && !t.tabs[i].isDM {
			_ = t.tabs[i].myChain.Rotate()
			t.tabs[i].needRotate = false
		}
	}
	t.appendTabMsgLocked(0, time.Now().Unix(), "*", "disconnected from host — reconnecting...")
	if t.active {
		t.redrawBarsLocked()
	}
	t.mu.Unlock()
}

func (t *ircTUI) OnReconnect(newPeerID [e2eePeerIDLen]byte, writeFrame func(frameType byte, body []byte) error) error {
	if t == nil {
		return nil
	}
	var frames []outFrame
	t.mu.Lock()
	t.myPeerID = newPeerID
	t.writeFrame = writeFrame
	t.disconnected = false
	for i := range t.tabs {
		tab := &t.tabs[i]
		if tab.used && !tab.isDM {
			if !tab.myChain.active {
				_ = tab.myChain.Rotate()
			}
			frames = append(frames, outFrame{ft: relayFrameChanJoin, body: append([]byte(nil), tab.chanID[:]...)})
		}
	}
	t.appendTabMsgLocked(0, time.Now().Unix(), "*", fmt.Sprintf("reconnected as %s (%s)", t.nick, formatPeerIDShort(newPeerID)))
	if t.active {
		t.redrawBarsLocked()
	}
	t.mu.Unlock()
	return t.flushFrames(frames)
}

// JoinChannel opens (or switches to) a channel. A non-empty password selects the
// separate password-protected channel of that name.
func (t *ircTUI) JoinChannel(name string, password []byte) error {
	name = strings.ToLower(name)
	if !validChannelName(name) {
		return errors.New("invalid channel name")
	}
	cid := t.channelID(name)
	var pwKey [32]byte
	defer zeroBytes(pwKey[:])
	if len(password) > 0 {
		if err := checkChannelPassword(name, password); err != nil {
			return err
		}
		cid, pwKey = deriveChannelPassword(name, password, t.roomKeyPtr())
	}
	var frames []outFrame

	t.mu.Lock()
	if t.disconnected {
		t.mu.Unlock()
		t.PrintSys("offline — waiting to reconnect (Ctrl-C to quit)")
		return nil
	}
	idx := t.findChanTabByNameLocked(name)
	opened := idx < 0
	if opened {
		idx = t.openChanTabLocked(name, cid)
		if idx < 0 {
			t.mu.Unlock()
			t.PrintSys("max tabs open (use /part or /close first)")
			return nil
		}
		t.tabs[idx].hasPw = len(password) > 0
		t.tabs[idx].pwKey = pwKey
	} else if len(password) > 0 && t.tabs[idx].chanID != cid {
		t.mu.Unlock()
		t.PrintSys(name + " is already open with a different or no password (use /part " + name + " first)")
		return nil
	} else {
		cid = t.tabs[idx].chanID
	}
	if !t.tabs[idx].myChain.active {
		_ = t.tabs[idx].myChain.Rotate()
	}
	frames = append(frames, outFrame{ft: relayFrameChanJoin, body: append([]byte(nil), cid[:]...)})
	// Distribute our Sender Key ONLY to channel-authorized peers in this channel.
	for _, p := range t.peers {
		if p.pair.canChannel() && p.channels[cid] {
			if f, ok := t.buildSenderKeyFrameLocked(p, &t.tabs[idx]); ok {
				frames = append(frames, f)
			}
		}
	}
	if idx != t.curTab {
		t.curTab = idx
		t.tabs[idx].unread = false
		if t.active {
			t.fullRedrawLocked()
		}
	}
	if opened {
		t.announceChannelLocked(idx)
	}
	t.mu.Unlock()
	return t.flushFrames(frames)
}

func (t *ircTUI) encodePairMsgLocked(p *roomPeer, inner []byte) (outFrame, bool) {
	if !p.pair.canChannel() {
		return outFrame{}, false
	}
	seq, ct, err := p.pair.encryptPair(inner)
	if err != nil {
		return outFrame{}, false
	}
	body := make([]byte, e2eePeerIDLen+8+len(ct))
	copy(body[:e2eePeerIDLen], p.id[:])
	binary.BigEndian.PutUint64(body[e2eePeerIDLen:e2eePeerIDLen+8], seq)
	copy(body[e2eePeerIDLen+8:], ct)
	return outFrame{ft: relayFramePairMsg, body: body}, true
}

func (t *ircTUI) buildHelloFrameLocked(p *roomPeer) (outFrame, bool) {
	inner := make([]byte, 2+len(t.nick))
	inner[0] = innerHello
	inner[1] = byte(len(t.nick))
	copy(inner[2:], t.nick)
	f, ok := t.encodePairMsgLocked(p, inner)
	zeroBytes(inner)
	return f, ok
}

func (t *ircTUI) buildSyncReqFrameLocked(p *roomPeer) (outFrame, bool) {
	return t.encodePairMsgLocked(p, []byte{innerSyncReq})
}

// announceChannelLocked explains how to invite someone to a newly opened channel.
// The invite carries secrets, so it is shown only on a TTY, never in piped output.
func (t *ircTUI) announceChannelLocked(idx int) {
	now, tab := time.Now().Unix(), &t.tabs[idx]
	if tab.hasPw {
		t.appendTabMsgLocked(idx, now, "*", tab.name+" is password-protected: only people who join with the same password are here (a different password opens a separate, empty channel)")
	}
	if !t.active {
		return
	}
	how := "to invite someone, send them this server invite, then have them run: /join " + tab.name
	if tab.hasPw {
		how += " <channel password> (send the password separately)"
	}
	t.appendTabMsgLocked(idx, now, "*", how)
	t.appendTabMsgLocked(idx, now, "*", t.inviteLineLocked())
}

func (t *ircTUI) inviteLineLocked() string {
	if t.hasRoomKey && len(t.shareInvite) > 0 {
		return "Share server invite: " + string(t.shareInvite)
	}
	if len(t.bareInvite) > 0 {
		return "Server invite (manual /verify mode): " + string(t.bareInvite)
	}
	return "no server invite available"
}

func (t *ircTUI) buildSenderKeyFrameLocked(p *roomPeer, tab *tuiTab) (outFrame, bool) {
	if !p.pair.canChannel() || tab == nil || !tab.used || tab.isDM || !tab.myChain.active || tab.needRotate {
		return outFrame{}, false
	}
	if !p.gotHello && p.sentKeyID[tab.chanID] == tab.myChain.keyID {
		return outFrame{}, false
	}
	// kind(1) || chan_id(16) || key_id(4) || seq(8) || chain_key(32) || name_len(1) || name
	// Password channels send no name: the recipient has not proven it knows the password.
	name := tab.name
	if tab.hasPw {
		name = ""
	}
	inner := make([]byte, 1+e2eeChanIDLen+4+8+32+1+len(name))
	off := 0
	inner[off] = innerSenderKey
	off++
	off += copy(inner[off:], tab.chanID[:])
	binary.BigEndian.PutUint32(inner[off:off+4], tab.myChain.keyID)
	off += 4
	binary.BigEndian.PutUint64(inner[off:off+8], tab.myChain.seq)
	off += 8
	off += copy(inner[off:], tab.myChain.chain[:])
	inner[off] = byte(len(name))
	off++
	copy(inner[off:], name)
	f, ok := t.encodePairMsgLocked(p, inner)
	zeroBytes(inner)
	if ok {
		p.sentKeyID[tab.chanID] = tab.myChain.keyID
	}
	return f, ok
}

func (t *ircTUI) sendPeerUnlockFramesLocked(p *roomPeer) []outFrame {
	var frames []outFrame
	if f, ok := t.buildHelloFrameLocked(p); ok {
		frames = append(frames, f)
	}
	for i := range t.tabs {
		tab := &t.tabs[i]
		if !tab.used || tab.isDM {
			continue
		}
		if p.channels[tab.chanID] {
			if f, ok := t.buildSenderKeyFrameLocked(p, tab); ok {
				frames = append(frames, f)
			}
		}
	}
	if f, ok := t.buildSyncReqFrameLocked(p); ok {
		frames = append(frames, f)
	}
	return frames
}

func (t *ircTUI) onPairReadyLocked(p *roomPeer) []outFrame {
	if isTrustedPeerKey(t.trustedPeers, p.pair.peerBundle.idPub) {
		if t.hasRoomKey && p.pair.useRoomKey {
			p.pair.roomVerified = true
		}
		return t.markPeerVerifiedLocked(p, "preverified identity")
	}
	if t.hasRoomKey && p.pair.useRoomKey {
		p.pair.roomVerified = true
		t.appendTabMsgLocked(0, time.Now().Unix(), "*",
			fmt.Sprintf("peer %s connected [SERVER MEMBER] | SAS %s (channels unlocked; run /verify %s <SAS> to enable /dm)",
				p.shortID, formatSASCode(p.pair.sas), p.shortID))
		return t.sendPeerUnlockFramesLocked(p)
	}
	t.appendTabMsgLocked(0, time.Now().Unix(), "*",
		fmt.Sprintf("peer %s connected [UNVERIFIED] — your code: %s (compare out-of-band, then run /verify %s <peer's code>)",
			p.shortID, formatSASCode(p.pair.sas), p.shortID))
	return nil
}

func (t *ircTUI) markPeerVerifiedLocked(p *roomPeer, reason string) []outFrame {
	if p.pair.state != pairStateReady {
		return nil
	}
	wasUnlocked := p.pair.canChannel()
	p.pair.idVerified = true
	if p.nick != "" {
		low := strings.ToLower(p.nick)
		if _, exists := t.seenNickKeys[low]; exists || len(t.seenNickKeys) < 128 {
			t.seenNickKeys[low] = p.pair.peerBundle.idPub
		}
	}
	t.appendTabMsgLocked(0, time.Now().Unix(), "*",
		fmt.Sprintf("peer %s verified (%s) | SAS %s", p.shortID, reason, formatSASCode(p.pair.sas)))
	if p.pendingDMOffer {
		p.pendingDMOffer = false
		if p.dmState == dmStateNone {
			p.dmState = dmStateIncoming
			label := p.displayNick
			if label == "" {
				label = p.shortID
			}
			idx := t.openDMTabLocked(p.id, label)
			msg := fmt.Sprintf("%s wants a PQ E2EE DM — type /accept %s or /decline %s", label, label, label)
			if idx >= 0 {
				t.appendTabMsgLocked(idx, time.Now().Unix(), "*", msg)
			}
			if idx != 0 {
				t.appendTabMsgLocked(0, time.Now().Unix(), "*", msg)
			}
			if t.curTab > 0 && t.curTab != idx && !t.tabs[t.curTab].isDM {
				t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", msg)
			}
		}
	}
	if wasUnlocked {
		return nil
	}
	return t.sendPeerUnlockFramesLocked(p)
}

func (t *ircTUI) rotateChannelKeyLocked(tab *tuiTab) []outFrame {
	if tab == nil || !tab.used || tab.isDM {
		return nil
	}
	if err := tab.myChain.Rotate(); err != nil {
		return nil
	}
	tab.needRotate = false
	var frames []outFrame
	for _, p := range t.peers {
		// HARD GATE: never send rotated Sender Key to unverified peers.
		if p.pair.canChannel() && p.channels[tab.chanID] {
			if f, ok := t.buildSenderKeyFrameLocked(p, tab); ok {
				frames = append(frames, f)
			}
		}
	}
	return frames
}

func (t *ircTUI) HandlePeerJoin(body []byte) {
	if len(body) != e2eePeerIDLen+e2eePrekeyBundleLen {
		return
	}
	var peerID [e2eePeerIDLen]byte
	copy(peerID[:], body[:e2eePeerIDLen])
	if peerID == [e2eePeerIDLen]byte{} {
		return
	}
	bundle, err := parseAndVerifyPrekeyBundle(body[e2eePeerIDLen:])
	if err != nil {
		return
	}

	var frames []outFrame
	t.mu.Lock()
	if peerID == t.myPeerID {
		t.mu.Unlock()
		return
	}
	if _, exists := t.peers[peerID]; exists {
		t.mu.Unlock()
		return
	}
	if len(t.peers) >= relayRoomMaxClients {
		t.mu.Unlock()
		return
	}
	p := &roomPeer{
		id:         peerID,
		shortID:    formatPeerIDShort(peerID),
		channels:   make(map[[e2eeChanIDLen]byte]bool),
		sentKeyID:  make(map[[e2eeChanIDLen]byte]uint32),
		senderKeys: make(map[[e2eeChanIDLen]byte]*senderChain),
	}
	p.pair.peerBundle = bundle
	t.peers[peerID] = p

	// Deterministic initiator: higher peer_id sends PAIR_INIT (or PAIR_INIT_RK in room-key mode).
	if bytes.Compare(t.myPeerID[:], peerID[:]) > 0 {
		rk := t.roomKeyPtr()
		initBody, ierr := p.pair.initiate(t.localID, t.myPeerID, peerID, bundle, rk)
		if ierr == nil {
			pkt := make([]byte, e2eePeerIDLen+1+len(initBody))
			copy(pkt[:e2eePeerIDLen], peerID[:])
			if rk != nil {
				pkt[e2eePeerIDLen] = pairSubInitRK
			} else {
				pkt[e2eePeerIDLen] = pairSubInit
			}
			copy(pkt[e2eePeerIDLen+1:], initBody)
			frames = append(frames, outFrame{ft: relayFramePairHS, body: pkt})
		}
	}
	t.mu.Unlock()
	_ = t.flushFrames(frames)
}

func (t *ircTUI) HandlePeerLeave(body []byte) {
	if len(body) != e2eePeerIDLen {
		return
	}
	var peerID [e2eePeerIDLen]byte
	copy(peerID[:], body)

	t.mu.Lock()
	p := t.peers[peerID]
	if p != nil {
		wasVerified := p.pair.canChannel()
		label := p.displayNick
		if label == "" {
			label = p.shortID
		}
		affected := make([][e2eeChanIDLen]byte, 0, len(p.channels))
		for cid := range p.channels {
			affected = append(affected, cid)
		}
		p.pair.Clear()
		for _, sc := range p.senderKeys {
			sc.Clear()
		}
		delete(t.peers, peerID)

		if wasVerified {
			for _, cid := range affected {
				if idx := t.findChanTabLocked(cid); idx >= 0 {
					t.tabs[idx].needRotate = true
				}
			}
		}
		if dmIdx := t.findDMTabByPeerLocked(peerID); dmIdx >= 0 {
			t.appendTabMsgLocked(dmIdx, time.Now().Unix(), "*", label+" disconnected (DM closed)")
		}
		t.appendTabMsgLocked(0, time.Now().Unix(), "*", label+" left")
		if t.active {
			t.redrawBarsLocked()
		}
	}
	t.mu.Unlock()
}

func (t *ircTUI) HandlePairHS(body []byte) {
	if len(body) < e2eePeerIDLen+1 {
		return
	}
	var srcID [e2eePeerIDLen]byte
	copy(srcID[:], body[:e2eePeerIDLen])
	sub := body[e2eePeerIDLen]
	payload := body[e2eePeerIDLen+1:]

	var frames []outFrame
	t.mu.Lock()
	p := t.peers[srcID]
	if p != nil {
		rk := t.roomKeyPtr()
		wantInit, wantAck, wantConfirm := pairSubInit, pairSubAck, pairSubConfirm
		if rk != nil {
			wantInit, wantAck, wantConfirm = pairSubInitRK, pairSubAckRK, pairSubConfirmRK
		}
		// Fail-closed no-downgrade: accept ONLY the sub-types matching our active mode.
		switch sub {
		case wantInit:
			if p.pair.state == pairStateNone && bytes.Compare(srcID[:], t.myPeerID[:]) > 0 {
				ackBody, err := p.pair.respond(t.localID, t.myPeerID, srcID, p.pair.peerBundle, payload, rk)
				if err == nil {
					pkt := make([]byte, e2eePeerIDLen+1+len(ackBody))
					copy(pkt[:e2eePeerIDLen], srcID[:])
					pkt[e2eePeerIDLen] = wantAck
					copy(pkt[e2eePeerIDLen+1:], ackBody)
					frames = append(frames, outFrame{ft: relayFramePairHS, body: pkt})
				}
			}
		case wantAck:
			confirmBody, err := p.pair.finishAck(payload, rk)
			if err == nil {
				pkt := make([]byte, e2eePeerIDLen+1+len(confirmBody))
				copy(pkt[:e2eePeerIDLen], srcID[:])
				pkt[e2eePeerIDLen] = wantConfirm
				copy(pkt[e2eePeerIDLen+1:], confirmBody)
				frames = append(frames, outFrame{ft: relayFramePairHS, body: pkt})
				frames = append(frames, t.onPairReadyLocked(p)...)
			}
		case wantConfirm:
			if err := p.pair.finishConfirm(payload, rk); err == nil {
				frames = append(frames, t.onPairReadyLocked(p)...)
			}
		}
	}
	t.mu.Unlock()
	_ = t.flushFrames(frames)
}

func (t *ircTUI) HandlePairMsg(body []byte) {
	if len(body) <= e2eePeerIDLen+8+e2eeGCMTagLen {
		return
	}
	var srcID [e2eePeerIDLen]byte
	copy(srcID[:], body[:e2eePeerIDLen])
	seq := binary.BigEndian.Uint64(body[e2eePeerIDLen : e2eePeerIDLen+8])
	ct := body[e2eePeerIDLen+8:]

	var frames []outFrame
	t.mu.Lock()
	p := t.peers[srcID]
	// HARD VERIFICATION GATE: drop any PAIR_MSG from an unverified peer.
	if p == nil || !p.pair.canChannel() {
		t.mu.Unlock()
		return
	}
	pt, err := p.pair.decryptPair(seq, ct)
	if err != nil || len(pt) == 0 {
		t.mu.Unlock()
		return
	}
	defer zeroBytes(pt)

	kind := pt[0]
	data := pt[1:]
	switch kind {
	case innerHello:
		if len(data) >= 2 {
			nlen := int(data[0])
			if nlen > 0 && nlen <= maxNickBytes && 1+nlen == len(data) && validNick(data[1:]) {
				nick := string(data[1:])
				low := strings.ToLower(nick)
				first := p.nick == ""
				changed := first || !strings.EqualFold(p.nick, nick)
				if changed {
					if prevKey, seen := t.seenNickKeys[low]; seen && prevKey != p.pair.peerBundle.idPub {
						t.appendTabMsgLocked(0, time.Now().Unix(), "*",
							fmt.Sprintf("WARNING: peer %s claims nick %s previously held by a different key", p.shortID, nick))
					} else if !seen && len(t.seenNickKeys) < 128 {
						t.seenNickKeys[low] = p.pair.peerBundle.idPub
					}
				}
				disp := nick
				for _, other := range t.peers {
					if other != p && other.pair.canChannel() && strings.EqualFold(other.nick, nick) {
						disp = nick + p.shortID
						break
					}
				}
				p.gotHello = true
				p.nick = nick
				p.displayNick = disp
				if dmIdx := t.findDMTabByPeerLocked(p.id); dmIdx >= 0 {
					t.tabs[dmIdx].name = disp
				}
				if first {
					if p.pair.idVerified {
						t.appendTabMsgLocked(0, time.Now().Unix(), "*", fmt.Sprintf("peer %s is %s", p.shortID, disp))
					} else {
						t.appendTabMsgLocked(0, time.Now().Unix(), "*", fmt.Sprintf("peer %s is %s [SERVER MEMBER]", p.shortID, disp))
					}
				}
				if t.active {
					t.redrawBarsLocked()
				}
			}
		}

	case innerSyncReq:
		now := time.Now()
		if !p.lastSyncResp.IsZero() && now.Sub(p.lastSyncResp) < time.Second {
			break
		}
		p.gotHello = true
		p.lastSyncResp = now
		if f, ok := t.buildHelloFrameLocked(p); ok {
			frames = append(frames, f)
		}
		for i := range t.tabs {
			tab := &t.tabs[i]
			if tab.used && !tab.isDM && p.channels[tab.chanID] {
				if f, ok := t.buildSenderKeyFrameLocked(p, tab); ok {
					frames = append(frames, f)
				}
			}
		}

	case innerSenderKey:
		// chan_id(16) || key_id(4) || seq(8) || chain_key(32) || name_len(1) || name
		if len(data) >= e2eeChanIDLen+4+8+32+1 {
			var cid [e2eeChanIDLen]byte
			copy(cid[:], data[:e2eeChanIDLen])
			keyID := binary.BigEndian.Uint32(data[e2eeChanIDLen : e2eeChanIDLen+4])
			startSeq := binary.BigEndian.Uint64(data[e2eeChanIDLen+4 : e2eeChanIDLen+12])
			var ckey [32]byte
			copy(ckey[:], data[e2eeChanIDLen+12:e2eeChanIDLen+44])
			nlen := int(data[e2eeChanIDLen+44])
			if idx := t.findChanTabLocked(cid); idx >= 0 && startSeq > 0 && startSeq < math.MaxUint64 && e2eeChanIDLen+45+nlen == len(data) {
				cname := string(data[e2eeChanIDLen+45:])
				if (t.tabs[idx].hasPw && nlen == 0) ||
					(!t.tabs[idx].hasPw && validChannelName(cname) && t.channelID(cname) == cid) {
					sc := p.senderKeys[cid]
					if sc == nil {
						sc = &senderChain{}
						p.senderKeys[cid] = sc
					} else {
						sc.Clear()
					}
					sc.active = true
					sc.keyID = keyID
					sc.seq = startSeq
					sc.chain = ckey
				}
			}
			zeroBytes(ckey[:])
		}

	case innerDMOffer:
		// STRICT DM GATE: require full identity verification (idVerified), NOT merely [SERVER MEMBER].
		// If a [SERVER MEMBER] peer requests a DM before we verified them, notify the user
		// once and remember the pending offer so /verify immediately promotes it to /accept.
		if !p.pair.canDM() {
			if p.pair.roomVerified && !p.pendingDMOffer {
				p.pendingDMOffer = true
				label := p.displayNick
				if label == "" {
					label = p.shortID
				}
				msg := fmt.Sprintf("%s (%s) wants a PQ E2EE DM — compare SAS %s out-of-band, then run /verify %s <SAS> and /accept %s",
					label, p.shortID, formatSASCode(p.pair.sas), p.shortID, label)
				t.appendTabMsgLocked(0, time.Now().Unix(), "*", msg)
				if t.curTab > 0 && !t.tabs[t.curTab].isDM {
					t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", msg)
				}
				t.notifyIncomingLocked()
				if t.active {
					t.redrawBarsLocked()
				}
			}
			break
		}
		if p.dmState == dmStateOutgoing {
			// Simultaneous /dm: both verified peers already explicitly consented.
			p.dmState = dmStateActive
			if f, ok := t.encodePairMsgLocked(p, []byte{innerDMAccept}); ok {
				frames = append(frames, f)
			}
			label := p.displayNick
			if label == "" {
				label = p.shortID
			}
			idx := t.openDMTabLocked(p.id, label)
			if idx >= 0 {
				t.appendTabMsgLocked(idx, time.Now().Unix(), "*", fmt.Sprintf("PQ E2EE DM active with %s | SAS %s", label, formatSASCode(p.pair.sas)))
			}
			if t.active {
				t.redrawBarsLocked()
			}
		} else if p.dmState != dmStateActive {
			p.dmState = dmStateIncoming
			label := p.displayNick
			if label == "" {
				label = p.shortID
			}
			idx := t.openDMTabLocked(p.id, label)
			msg := fmt.Sprintf("%s wants a PQ E2EE DM — type /accept %s or /decline %s", label, label, label)
			if idx >= 0 {
				t.appendTabMsgLocked(idx, time.Now().Unix(), "*", msg)
			}
			if idx != 0 {
				t.appendTabMsgLocked(0, time.Now().Unix(), "*", msg)
			}
			if t.curTab > 0 && t.curTab != idx && !t.tabs[t.curTab].isDM {
				t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", msg)
			}
			t.notifyIncomingLocked()
			if t.active {
				t.redrawBarsLocked()
			}
		}

	case innerDMAccept:
		if !p.pair.canDM() {
			break
		}
		if p.dmState == dmStateOutgoing {
			p.dmState = dmStateActive
			label := p.displayNick
			if label == "" {
				label = p.shortID
			}
			idx := t.openDMTabLocked(p.id, label)
			msg := fmt.Sprintf("PQ E2EE DM active with %s | SAS %s", label, formatSASCode(p.pair.sas))
			if idx >= 0 {
				t.appendTabMsgLocked(idx, time.Now().Unix(), "*", msg)
			}
			if t.active {
				t.redrawBarsLocked()
			}
		}

	case innerDMDecline:
		if !p.pair.canDM() {
			break
		}
		if p.dmState == dmStateOutgoing {
			p.dmState = dmStateNone
			label := p.displayNick
			if label == "" {
				label = p.shortID
			}
			idx := t.findDMTabByPeerLocked(p.id)
			if idx >= 0 {
				t.appendTabMsgLocked(idx, time.Now().Unix(), "*", label+" declined your DM request")
			} else {
				t.appendTabMsgLocked(0, time.Now().Unix(), "*", label+" declined your DM request")
			}
			if t.active {
				t.redrawBarsLocked()
			}
		}

	case innerDMText:
		// HARD SEPARATE CONSENT + FULL IDENTITY VERIFICATION GATE:
		if !p.pair.canDM() || p.dmState != dmStateActive {
			break
		}
		clean := sanitizeDisplayText(string(data), relayRoomMaxMsg)
		if clean == "" {
			break
		}
		label := p.displayNick
		if label == "" {
			label = p.shortID
		}
		idx := t.openDMTabLocked(p.id, label)
		if idx >= 0 {
			t.appendTabMsgLocked(idx, time.Now().Unix(), label, clean)
			t.notifyIncomingLocked()
		}

	case innerDMClose:
		if !p.pair.canDM() {
			p.pendingDMOffer = false
			break
		}
		hadDM := p.dmState != dmStateNone
		p.dmState = dmStateNone
		label := p.displayNick
		if label == "" {
			label = p.shortID
		}
		idx := t.findDMTabByPeerLocked(p.id)
		wasCur := idx >= 0 && t.curTab == idx
		if idx >= 0 {
			hadDM = true
			t.wipeTabLocked(idx)
		}
		t.wipeDMInputHistoryLocked(p.id, wasCur)
		if wasCur {
			t.switchTabLocked(0)
		} else if t.active {
			t.redrawBarsLocked()
		}
		if hadDM {
			t.appendTabMsgLocked(0, time.Now().Unix(), "*", label+" closed the DM (history wiped)")
		}
	}
	t.mu.Unlock()
	_ = t.flushFrames(frames)
}

func (t *ircTUI) HandleChanPeerJoin(body []byte) {
	if len(body) != e2eeChanIDLen+e2eePeerIDLen {
		return
	}
	var cid [e2eeChanIDLen]byte
	var peerID [e2eePeerIDLen]byte
	copy(cid[:], body[:e2eeChanIDLen])
	copy(peerID[:], body[e2eeChanIDLen:])

	var frames []outFrame
	t.mu.Lock()
	p := t.peers[peerID]
	if p != nil {
		if len(p.channels) < relayRoomMaxChannels || p.channels[cid] {
			p.channels[cid] = true
		}
		if idx := t.findChanTabLocked(cid); idx >= 0 && p.pair.canChannel() {
			if f, ok := t.buildSenderKeyFrameLocked(p, &t.tabs[idx]); ok {
				frames = append(frames, f)
			}
		}
	}
	t.mu.Unlock()
	_ = t.flushFrames(frames)
}

func (t *ircTUI) HandleChanPeerPart(body []byte) {
	if len(body) != e2eeChanIDLen+e2eePeerIDLen {
		return
	}
	var cid [e2eeChanIDLen]byte
	var peerID [e2eePeerIDLen]byte
	copy(cid[:], body[:e2eeChanIDLen])
	copy(peerID[:], body[e2eeChanIDLen:])

	t.mu.Lock()
	p := t.peers[peerID]
	if p != nil {
		wasIn := p.channels[cid]
		delete(p.channels, cid)
		delete(p.sentKeyID, cid)
		if sc := p.senderKeys[cid]; sc != nil {
			sc.Clear()
			delete(p.senderKeys, cid)
		}
		if wasIn && p.pair.canChannel() {
			if idx := t.findChanTabLocked(cid); idx >= 0 {
				t.tabs[idx].needRotate = true
			}
		}
	}
	t.mu.Unlock()
}

func (t *ircTUI) HandleChanMsg(body []byte) {
	// H->C: chan_id(16) || src_peer_id(8) || key_id(4) || seq(8) || ct
	if len(body) <= e2eeChanIDLen+e2eePeerIDLen+4+8+e2eeGCMTagLen {
		return
	}
	var cid [e2eeChanIDLen]byte
	var srcID [e2eePeerIDLen]byte
	copy(cid[:], body[:e2eeChanIDLen])
	copy(srcID[:], body[e2eeChanIDLen:e2eeChanIDLen+e2eePeerIDLen])
	keyID := binary.BigEndian.Uint32(body[e2eeChanIDLen+e2eePeerIDLen : e2eeChanIDLen+e2eePeerIDLen+4])
	seq := binary.BigEndian.Uint64(body[e2eeChanIDLen+e2eePeerIDLen+4 : e2eeChanIDLen+e2eePeerIDLen+12])
	ct := body[e2eeChanIDLen+e2eePeerIDLen+12:]

	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.peers[srcID]
	// HARD VERIFICATION GATE: drop channel messages from unverified peers.
	if p == nil || !p.pair.canChannel() {
		return
	}
	idx := t.findChanTabLocked(cid)
	if idx < 0 {
		return
	}
	sc := p.senderKeys[cid]
	if sc == nil {
		return
	}
	rawNick, rawText, err := sc.Decrypt(cid, srcID, keyID, seq, ct, t.tabs[idx].passwordKey())
	if err != nil {
		return
	}
	cleanText := sanitizeDisplayText(rawText, relayRoomMaxMsg)
	if cleanText == "" {
		return
	}
	disp := p.displayNick
	if disp == "" {
		disp = sanitizeDisplayText(rawNick, maxNickBytes)
	}
	t.appendTabMsgLocked(idx, time.Now().Unix(), disp, cleanText)
	t.notifyIncomingLocked()
}

func (t *ircTUI) findPeerByRefLocked(ref string) *roomPeer {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	if strings.HasPrefix(ref, "#") {
		low := strings.ToLower(ref)
		for _, p := range t.peers {
			if strings.ToLower(p.shortID) == low {
				return p
			}
		}
		return nil
	}
	for _, p := range t.peers {
		if p.pair.canChannel() && strings.EqualFold(p.displayNick, ref) {
			return p
		}
	}
	var nickMatch *roomPeer
	for _, p := range t.peers {
		if p.pair.canChannel() && strings.EqualFold(p.nick, ref) {
			if nickMatch != nil {
				return nil
			}
			nickMatch = p
		}
	}
	return nickMatch
}

func (t *ircTUI) SubmitLine(raw []byte) error {
	return t.submitLineTargeted(raw, false, [e2eePeerIDLen]byte{})
}

func (t *ircTUI) SubmitLineTarget(ln tuiSubmittedLine) error {
	return t.submitLineTargeted(ln.data, ln.isDM, ln.peerID)
}

func (t *ircTUI) submitLineTargeted(raw []byte, expectDM bool, expectPeer [e2eePeerIDLen]byte) error {
	// Split off a /join password before the line is copied into (unwipeable) strings.
	var password []byte
	if at := joinPasswordStart(raw); at < len(raw) {
		password = append([]byte(nil), bytes.TrimRight(raw[at:], " ")...)
		defer zeroBytes(password)
		zeroBytes(raw[at:])
		raw = raw[:at]
	}
	line := string(raw)
	if len(line) == 0 {
		return nil
	}
	if len(line) > relayRoomMaxMsg {
		line = clipUTF8(line, relayRoomMaxMsg)
	}

	if strings.HasPrefix(line, "/") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return nil
		}
		cmd := fields[0]
		switch cmd {
		case "/join", "/j":
			if len(fields) < 2 {
				t.PrintSys("usage: /join <#channel> [password]")
				return nil
			}
			ch := fields[1]
			if !strings.HasPrefix(ch, "#") {
				ch = "#" + ch
			}
			if !validChannelName(ch) {
				t.PrintSys("invalid channel name (use #name, 2-32 chars [a-z0-9._-])")
				return nil
			}
			if len(password) > 0 {
				if err := checkChannelPassword(ch, password); err != nil {
					t.PrintSys(err.Error())
					return nil
				}
			}
			return t.JoinChannel(ch, password)

		case "/part":
			var targetName string
			if len(fields) >= 2 {
				targetName = strings.ToLower(fields[1])
				if !strings.HasPrefix(targetName, "#") {
					targetName = "#" + targetName
				}
			}
			return t.partChannel(targetName)

		case "/channels":
			t.mu.Lock()
			var list []string
			for i := range t.tabs {
				if t.tabs[i].used && !t.tabs[i].isDM {
					name := t.tabs[i].name
					if t.tabs[i].hasPw {
						name += " (password)"
					}
					list = append(list, name)
				}
			}
			t.mu.Unlock()
			t.PrintSys("channels: " + strings.Join(list, ", "))
			return nil

		case "/users", "/who":
			t.mu.Lock()
			type item struct {
				sortKey string
				line    string
			}
			items := make([]item, 0, len(t.peers)+1)
			items = append(items, item{sortKey: "0", line: fmt.Sprintf("%s (%s, you)", t.nick, formatPeerIDShort(t.myPeerID))})
			for _, p := range t.peers {
				if p.pair.idVerified {
					name := p.displayNick
					if name == "" {
						name = "(syncing nick)"
					}
					items = append(items, item{
						sortKey: "1" + strings.ToLower(name),
						line:    fmt.Sprintf("%s (%s) [VERIFIED]", name, p.shortID),
					})
				} else if p.pair.roomVerified {
					name := p.displayNick
					if name == "" {
						name = "(syncing nick)"
					}
					items = append(items, item{
						sortKey: "2" + strings.ToLower(name),
						line:    fmt.Sprintf("%s (%s) [SERVER MEMBER | SAS %s]", name, p.shortID, formatSASCode(p.pair.sas)),
					})
				} else {
					sas := "(handshaking)"
					if p.pair.state == pairStateReady {
						sas = "SAS " + formatSASCode(p.pair.sas)
					}
					items = append(items, item{
						sortKey: "3" + p.shortID,
						line:    fmt.Sprintf("%s [UNVERIFIED: %s]", p.shortID, sas),
					})
				}
			}
			t.mu.Unlock()
			sort.Slice(items, func(i, j int) bool { return items[i].sortKey < items[j].sortKey })
			var line strings.Builder
			fmt.Fprintf(&line, "peers (%d): ", len(items))
			firstInChunk := true
			for i := range items {
				sep := ""
				if !firstInChunk {
					sep = " | "
				}
				if !firstInChunk && line.Len()+len(sep)+len(items[i].line) > 900 {
					t.PrintSys(line.String())
					line.Reset()
					line.WriteString("peers (cont): ")
					sep = ""
				}
				line.WriteString(sep)
				line.WriteString(items[i].line)
				firstInChunk = false
			}
			if line.Len() > 0 {
				t.PrintSys(line.String())
			}
			return nil

		case "/sas":
			if len(fields) < 2 {
				t.PrintSys("usage: /sas <nick|#peer_id>")
				return nil
			}
			t.mu.Lock()
			p := t.findPeerByRefLocked(fields[1])
			if p == nil {
				t.mu.Unlock()
				t.PrintSys("unknown peer " + fields[1] + " (use /users to list peers)")
				return nil
			}
			if p.pair.state != pairStateReady {
				t.mu.Unlock()
				t.PrintSys("peer handshake not yet complete")
				return nil
			}
			label := p.displayNick
			if label == "" {
				label = p.shortID
			}
			status := "UNVERIFIED"
			if p.pair.idVerified {
				status = "VERIFIED"
			} else if p.pair.roomVerified {
				status = "SERVER MEMBER"
			}
			sasStr := formatSASCode(p.pair.sas)
			sid := p.shortID
			t.mu.Unlock()
			t.PrintSys(fmt.Sprintf("%s (%s) [%s] | SAS %s", label, sid, status, sasStr))
			return nil

		case "/invite":
			t.mu.Lock()
			out := t.inviteLineLocked()
			t.mu.Unlock()
			t.PrintSys(out)
			return nil

		case "/verify":
			if len(fields) < 3 {
				t.PrintSys("usage: /verify <#peer_id|nick> <XXXX-XXXX-XXXX-XXXX>")
				return nil
			}
			ref := fields[1]
			code := strings.Join(fields[2:], "")
			var frames []outFrame
			t.mu.Lock()
			p := t.findPeerByRefLocked(ref)
			if p == nil {
				t.mu.Unlock()
				t.PrintSys("unknown peer " + ref + " (use /users to list peers)")
				return nil
			}
			if p.pair.state != pairStateReady {
				t.mu.Unlock()
				t.PrintSys("peer handshake not yet complete")
				return nil
			}
			if p.pair.idVerified {
				t.mu.Unlock()
				t.PrintSys("peer " + p.shortID + " is already verified")
				return nil
			}
			if !verifySASInput(p.pair.sas, code) {
				remStatus := "UNVERIFIED"
				if p.pair.roomVerified {
					remStatus = "SERVER MEMBER"
				}
				t.mu.Unlock()
				t.PrintSys("verification FAILED: code does not match transcript SAS (peer remains " + remStatus + ")")
				return nil
			}
			frames = t.markPeerVerifiedLocked(p, "out-of-band SAS")
			if t.active {
				t.redrawBarsLocked()
			}
			t.mu.Unlock()
			return t.flushFrames(frames)

		case "/dm", "/msg":
			if len(fields) < 2 {
				t.PrintSys("usage: /dm <verified-nick|#peer_id>")
				return nil
			}
			ref := fields[1]
			var frames []outFrame
			t.mu.Lock()
			p := t.findPeerByRefLocked(ref)
			if p == nil {
				t.mu.Unlock()
				t.PrintSys("peer not found or not verified (verify first with /verify <#id> <SAS>)")
				return nil
			}
			if !p.pair.canDM() {
				label := p.displayNick
				if label == "" {
					label = p.shortID
				}
				sid := p.shortID
				isRM := p.pair.roomVerified
				t.mu.Unlock()
				if isRM {
					t.PrintSys(fmt.Sprintf("blocked: peer %s (%s) is [SERVER MEMBER] — verify first with /verify %s <SAS> to enable /dm", label, sid, sid))
				} else {
					t.PrintSys("blocked: peer " + sid + " is UNVERIFIED — verify first with /verify")
				}
				return nil
			}
			label := p.displayNick
			if label == "" {
				label = p.shortID
			}
			idx := t.openDMTabLocked(p.id, label)
			if idx < 0 {
				t.mu.Unlock()
				t.PrintSys("max tabs open (use /close or /part first)")
				return nil
			}
			if p.dmState == dmStateActive {
				t.switchTabLocked(idx)
				t.mu.Unlock()
				t.PrintSys(fmt.Sprintf("PQ E2EE DM already active with %s", label))
				return nil
			}
			p.dmState = dmStateOutgoing
			if f, ok := t.encodePairMsgLocked(p, []byte{innerDMOffer}); ok {
				frames = append(frames, f)
			}
			t.switchTabLocked(idx)
			t.appendTabMsgLocked(idx, time.Now().Unix(), "*", fmt.Sprintf("sent DM consent request to %s (waiting for /accept...)", label))
			t.mu.Unlock()
			return t.flushFrames(frames)

		case "/accept":
			var ref string
			if len(fields) >= 2 {
				ref = fields[1]
			}
			var frames []outFrame
			t.mu.Lock()
			var p *roomPeer
			if ref != "" {
				p = t.findPeerByRefLocked(ref)
			} else {
				for _, cand := range t.peers {
					if cand.pair.canDM() && cand.dmState == dmStateIncoming {
						p = cand
						break
					}
				}
			}
			if p == nil || !p.pair.canDM() || p.dmState != dmStateIncoming {
				t.mu.Unlock()
				t.PrintSys("no pending DM consent request from a verified peer")
				return nil
			}
			p.dmState = dmStateActive
			if f, ok := t.encodePairMsgLocked(p, []byte{innerDMAccept}); ok {
				frames = append(frames, f)
			}
			label := p.displayNick
			if label == "" {
				label = p.shortID
			}
			idx := t.openDMTabLocked(p.id, label)
			if idx >= 0 {
				t.switchTabLocked(idx)
				t.appendTabMsgLocked(idx, time.Now().Unix(), "*", fmt.Sprintf("PQ E2EE DM active with %s | SAS %s", label, formatSASCode(p.pair.sas)))
			}
			t.mu.Unlock()
			return t.flushFrames(frames)

		case "/decline":
			var ref string
			if len(fields) >= 2 {
				ref = fields[1]
			}
			var frames []outFrame
			t.mu.Lock()
			var p *roomPeer
			if ref != "" {
				p = t.findPeerByRefLocked(ref)
			} else {
				for _, cand := range t.peers {
					if cand.pair.canDM() && cand.dmState == dmStateIncoming {
						p = cand
						break
					}
				}
			}
			if p == nil || !p.pair.canDM() || p.dmState != dmStateIncoming {
				t.mu.Unlock()
				t.PrintSys("no pending DM request to decline")
				return nil
			}
			p.dmState = dmStateNone
			if f, ok := t.encodePairMsgLocked(p, []byte{innerDMDecline}); ok {
				frames = append(frames, f)
			}
			label := p.displayNick
			if label == "" {
				label = p.shortID
			}
			if idx := t.findDMTabByPeerLocked(p.id); idx >= 0 {
				wasCur := t.curTab == idx
				t.wipeTabLocked(idx)
				t.wipeDMInputHistoryLocked(p.id, wasCur)
				if wasCur {
					t.switchTabLocked(0)
				} else if t.active {
					t.redrawBarsLocked()
				}
			}
			t.appendTabMsgLocked(0, time.Now().Unix(), "*", "declined DM request from "+label)
			t.mu.Unlock()
			return t.flushFrames(frames)

		case "/close":
			t.mu.Lock()
			if t.curTab == 0 {
				t.mu.Unlock()
				t.PrintSys("cannot close #general (use Ctrl-C to exit)")
				return nil
			}
			if !t.tabs[t.curTab].isDM {
				name := t.tabs[t.curTab].name
				t.mu.Unlock()
				return t.partChannel(name)
			}
			peerID := t.tabs[t.curTab].peerID
			name := t.tabs[t.curTab].name
			var frames []outFrame
			if !t.disconnected {
				if p := t.peers[peerID]; p != nil && p.pair.canDM() && p.dmState != dmStateNone {
					p.dmState = dmStateNone
					if f, ok := t.encodePairMsgLocked(p, []byte{innerDMClose}); ok {
						frames = append(frames, f)
					}
				}
			}
			t.wipeTabLocked(t.curTab)
			t.wipeDMInputHistoryLocked(peerID, true)
			t.switchTabLocked(0)
			t.appendTabMsgLocked(0, time.Now().Unix(), "*", "closed DM with "+name+" (history wiped)")
			t.mu.Unlock()
			return t.flushFrames(frames)

		case "/general", "/g":
			t.mu.Lock()
			t.switchTabLocked(0)
			t.mu.Unlock()
			return nil

		case "/switch":
			if len(fields) < 2 {
				t.PrintSys("usage: /switch <#channel|nick>")
				return nil
			}
			target := fields[1]
			t.mu.Lock()
			idx := -1
			for i := range t.tabs {
				if t.tabs[i].used && strings.EqualFold(t.tabs[i].name, target) {
					if !t.tabs[i].isDM || t.peers[t.tabs[i].peerID] != nil {
						idx = i
						break
					}
					if idx < 0 {
						idx = i
					}
				}
			}
			if idx < 0 {
				t.mu.Unlock()
				t.PrintSys("no open tab for " + target)
				return nil
			}
			t.switchTabLocked(idx)
			t.mu.Unlock()
			return nil

		case "/notify":
			t.mu.Lock()
			if len(fields) < 2 {
				modeStr := "auto (unfocused)"
				switch t.notifyMode {
				case notifyModeAlways:
					modeStr = "always"
				case notifyModeOff:
					modeStr = "off"
				}
				t.mu.Unlock()
				t.PrintSys("notify: " + modeStr + " — usage: /notify [auto|always|off]")
				return nil
			}
			switch strings.ToLower(fields[1]) {
			case "auto", "on":
				t.notifyMode = notifyModeAuto
				t.mu.Unlock()
				t.PrintSys("notify set to auto (when unfocused)")
			case "always":
				t.notifyMode = notifyModeAlways
				t.mu.Unlock()
				t.PrintSys("notify set to always")
			case "off":
				t.notifyMode = notifyModeOff
				t.clearFocusUnreadLocked()
				t.mu.Unlock()
				t.PrintSys("notify set to off")
			default:
				t.mu.Unlock()
				t.PrintSys("usage: /notify [auto|always|off]")
			}
			return nil

		case "/help":
			t.PrintSys("commands: /join <#chan> [password], /part [#chan], /channels, /users, /sas <peer>, /invite, /verify <#id> <SAS>, /dm <nick>, /accept [nick], /decline [nick], /close, /switch <tab>, /notify [auto|always|off] | tabs: Tab, Shift-Tab, ^N, ^P | edit: <-/->, Opt/Ctrl+<-/->, Home/End/^A/^E, Del, ^K, ^U, ^W, Up/Down")
			return nil

		default:
			t.PrintSys("unknown command (try /help)")
			return nil
		}
	}

	// Send chat message to active tab (#channel or verified+consented @dm).
	clean := sanitizeDisplayText(line, relayRoomMaxMsg)
	if clean == "" {
		return nil
	}

	var frames []outFrame
	t.mu.Lock()
	if t.disconnected {
		t.mu.Unlock()
		t.PrintSys("offline — waiting to reconnect (Ctrl-C to quit)")
		return nil
	}
	tab := &t.tabs[t.curTab]
	if expectDM && (!tab.isDM || tab.peerID != expectPeer) {
		t.mu.Unlock()
		t.PrintSysTab(0, "DM was closed — message not sent")
		return nil
	}
	if !tab.isDM {
		if tab.needRotate {
			frames = append(frames, t.rotateChannelKeyLocked(tab)...)
		}
		keyID, seq, ct, err := tab.myChain.Encrypt(tab.chanID, t.myPeerID, t.nick, clean, tab.passwordKey())
		if err != nil {
			t.mu.Unlock()
			t.PrintSys("failed to encrypt channel message")
			return nil
		}
		// C->H: chan_id(16) || key_id(4) || seq(8) || ct
		body := make([]byte, e2eeChanIDLen+4+8+len(ct))
		copy(body[:e2eeChanIDLen], tab.chanID[:])
		binary.BigEndian.PutUint32(body[e2eeChanIDLen:e2eeChanIDLen+4], keyID)
		binary.BigEndian.PutUint64(body[e2eeChanIDLen+4:e2eeChanIDLen+12], seq)
		copy(body[e2eeChanIDLen+12:], ct)
		frames = append(frames, outFrame{ft: relayFrameChanMsg, body: body})
		t.appendTabMsgLocked(t.curTab, time.Now().Unix(), t.nick, clean)
		t.mu.Unlock()
		return t.flushFrames(frames)
	}

	p := t.peers[tab.peerID]
	if p == nil {
		t.mu.Unlock()
		t.PrintSys("peer is offline (use /close)")
		return nil
	}
	// HARD GATE: require BOTH independent identity verification AND explicit DM consent.
	if !p.pair.canDM() {
		t.mu.Unlock()
		t.PrintSys("blocked: peer is not identity-verified — verify first with /verify")
		return nil
	}
	if p.dmState == dmStateOutgoing {
		t.mu.Unlock()
		t.PrintSys("waiting for peer to /accept DM consent...")
		return nil
	}
	if p.dmState == dmStateIncoming {
		t.mu.Unlock()
		t.PrintSys("type /accept to consent or /decline to reject this DM")
		return nil
	}
	if p.dmState != dmStateActive {
		t.mu.Unlock()
		t.PrintSys("DM not active — use /dm <nick> to request consent or /close")
		return nil
	}
	inner := make([]byte, 1+len(clean))
	inner[0] = innerDMText
	copy(inner[1:], clean)
	if f, ok := t.encodePairMsgLocked(p, inner); ok {
		frames = append(frames, f)
		t.appendTabMsgLocked(t.curTab, time.Now().Unix(), t.nick, clean)
	}
	zeroBytes(inner)
	t.mu.Unlock()
	return t.flushFrames(frames)
}

func (t *ircTUI) partChannel(name string) error {
	var frames []outFrame
	t.mu.Lock()
	idx := t.curTab
	if name != "" {
		idx = t.findChanTabByNameLocked(name)
	}
	if idx <= 0 || !t.tabs[idx].used || t.tabs[idx].isDM {
		t.mu.Unlock()
		t.PrintSys("cannot part #general (specify a joined #channel)")
		return nil
	}
	cid := t.tabs[idx].chanID
	cname := t.tabs[idx].name
	t.wipeTabLocked(idx)
	for _, p := range t.peers {
		delete(p.channels, cid)
		delete(p.sentKeyID, cid)
		if sc := p.senderKeys[cid]; sc != nil {
			sc.Clear()
			delete(p.senderKeys, cid)
		}
	}
	frames = append(frames, outFrame{ft: relayFrameChanPart, body: append([]byte(nil), cid[:]...)})
	if t.curTab == idx {
		t.switchTabLocked(0)
	} else if t.active {
		t.redrawBarsLocked()
	}
	t.appendTabMsgLocked(0, time.Now().Unix(), "*", "left "+cname)
	t.mu.Unlock()
	return t.flushFrames(frames)
}

func (t *ircTUI) findChanTabLocked(cid [e2eeChanIDLen]byte) int {
	for i := 0; i < tuiMaxTabs; i++ {
		if t.tabs[i].used && !t.tabs[i].isDM && t.tabs[i].chanID == cid {
			return i
		}
	}
	return -1
}

func (t *ircTUI) findChanTabByNameLocked(name string) int {
	for i := range t.tabs {
		if t.tabs[i].used && !t.tabs[i].isDM && strings.EqualFold(t.tabs[i].name, name) {
			return i
		}
	}
	return -1
}

func (t *ircTUI) openChanTabLocked(name string, cid [e2eeChanIDLen]byte) int {
	if idx := t.findChanTabLocked(cid); idx >= 0 {
		return idx
	}
	for i := 1; i < tuiMaxTabs; i++ {
		if !t.tabs[i].used {
			t.tabs[i] = tuiTab{used: true, isDM: false, name: name, chanID: cid}
			_ = t.tabs[i].myChain.Rotate()
			return i
		}
	}
	return -1
}

func (t *ircTUI) findDMTabByPeerLocked(peerID [e2eePeerIDLen]byte) int {
	for i := 1; i < tuiMaxTabs; i++ {
		if t.tabs[i].used && t.tabs[i].isDM && t.tabs[i].peerID == peerID {
			return i
		}
	}
	return -1
}

func (t *ircTUI) openDMTabLocked(peerID [e2eePeerIDLen]byte, name string) int {
	if idx := t.findDMTabByPeerLocked(peerID); idx >= 0 {
		t.tabs[idx].name = name
		return idx
	}
	// Replace any orphaned offline DM tab with the same nick (e.g. after reconnect).
	for i := 1; i < tuiMaxTabs; i++ {
		if t.tabs[i].used && t.tabs[i].isDM && strings.EqualFold(t.tabs[i].name, name) && t.peers[t.tabs[i].peerID] == nil {
			oldPeer := t.tabs[i].peerID
			t.wipeTabLocked(i)
			t.wipeDMInputHistoryLocked(oldPeer, t.curTab == i)
			t.tabs[i] = tuiTab{used: true, isDM: true, name: name, peerID: peerID}
			return i
		}
	}
	for i := 1; i < tuiMaxTabs; i++ {
		if !t.tabs[i].used {
			t.tabs[i] = tuiTab{used: true, isDM: true, name: name, peerID: peerID}
			return i
		}
	}
	return -1
}

func (t *ircTUI) switchTabLocked(idx int) {
	if idx < 0 || idx >= tuiMaxTabs || !t.tabs[idx].used {
		return
	}
	t.curTab = idx
	t.tabs[idx].unread = false
	if t.active {
		t.fullRedrawLocked()
	}
}

func (t *ircTUI) cycleTabLocked(dir int) {
	for step := 1; step <= tuiMaxTabs; step++ {
		var cand int
		if dir >= 0 {
			cand = (t.curTab + step) % tuiMaxTabs
		} else {
			cand = (t.curTab + tuiMaxTabs - (step % tuiMaxTabs)) % tuiMaxTabs
		}
		if t.tabs[cand].used {
			if cand != t.curTab {
				t.switchTabLocked(cand)
			}
			return
		}
	}
}

func (t *ircTUI) querySizeLocked() {
	cols, rows, err := term.GetSize(t.outFd)
	if err != nil || rows <= 0 || cols <= 0 {
		rows, cols = 24, 80
	}
	if rows < 5 {
		rows = 5
	}
	if cols < 20 {
		cols = 20
	}
	t.rows = rows
	t.cols = cols
}

func (t *ircTUI) appendStatusBarLocked(b *bytes.Buffer) {
	fmt.Fprintf(b, "\033[%d;1H\033[2K", t.rows-2)
	const dash = "─"
	const sep = "│"
	used := 0
	maxc := t.cols

	if t.useColor {
		b.WriteString("\033[36m")
	}
	for i := 0; i < 2 && used < maxc; i++ {
		b.WriteString(dash)
		used++
	}

	for i := 0; i < tuiMaxTabs; i++ {
		tab := &t.tabs[i]
		if !tab.used {
			continue
		}
		tag := ""
		if tab.isDM {
			if p := t.peers[tab.peerID]; p != nil {
				switch p.dmState {
				case dmStateActive:
					tag = "[PQ]"
				case dmStateIncoming:
					tag = "?"
				case dmStateOutgoing:
					tag = "..."
				}
			}
		}
		um := ""
		if tab.unread {
			um = "*"
		}
		var label string
		if i == t.curTab {
			if tab.isDM {
				label = fmt.Sprintf(" [@%s%s] ", tab.name, tag)
			} else {
				label = fmt.Sprintf(" [%s] ", tab.name)
			}
		} else {
			if tab.isDM {
				label = fmt.Sprintf(" @%s%s%s ", tab.name, tag, um)
			} else {
				label = fmt.Sprintf(" %s%s ", tab.name, um)
			}
		}
		need := len(label)
		if i > 0 {
			need++
		}
		if used+need > maxc {
			break
		}
		if i > 0 {
			if t.useColor {
				b.WriteString("\033[0;36m")
			}
			b.WriteString(sep)
			used++
		}
		if t.useColor {
			if i == t.curTab {
				if tab.isDM {
					b.WriteString("\033[1;32m")
				} else {
					b.WriteString("\033[1;37m")
				}
			} else if tab.unread {
				b.WriteString("\033[1;33m")
			} else {
				b.WriteString("\033[0;90m")
			}
		}
		b.WriteString(label)
		used += len(label)
	}

	mode := " DERP "
	if t.disconnected {
		mode = " OFFLINE "
	} else if t.isP2P {
		mode = " P2P "
	}
	if used+1+len(mode) <= maxc {
		if t.useColor {
			b.WriteString("\033[0;36m")
		}
		b.WriteString(sep)
		if t.useColor {
			if t.disconnected {
				b.WriteString("\033[1;31m")
			} else if t.isP2P {
				b.WriteString("\033[1;32m")
			} else {
				b.WriteString("\033[33m")
			}
		}
		b.WriteString(mode)
		used += 1 + len(mode)
	}

	const pq = " E2EE-PQ "
	if used+1+len(pq) <= maxc {
		if t.useColor {
			b.WriteString("\033[0;36m")
		}
		b.WriteString(sep)
		if t.useColor {
			b.WriteString("\033[90m")
		}
		b.WriteString(pq)
		used += 1 + len(pq)
	}

	if t.useColor {
		b.WriteString("\033[0;36m")
	}
	for used < maxc {
		b.WriteString(dash)
		used++
	}
	if t.useColor {
		b.WriteString("\033[0m")
	}
}

func (t *ircTUI) appendHintBarLocked(b *bytes.Buffer) {
	hints := []struct{ key, desc string }{
		{"Tab/^N/^P", " tabs"},
		{"/join #ch", ""},
		{"/users", ""},
		{"/verify", ""},
		{"/dm", ""},
		{"/accept", ""},
		{"/notify", ""},
		{"^C", " quit"},
	}
	fmt.Fprintf(b, "\033[%d;1H\033[2K", t.rows)
	used := 0
	for i, h := range hints {
		need := len(h.key) + len(h.desc)
		if i > 0 {
			need += 2
		}
		if used+need > t.cols {
			break
		}
		if i > 0 {
			b.WriteString("  ")
			used += 2
		}
		if t.useColor {
			b.WriteString("\033[36m")
		}
		b.WriteString(h.key)
		if h.desc != "" {
			if t.useColor {
				b.WriteString("\033[90m")
			}
			b.WriteString(h.desc)
		}
		used += len(h.key) + len(h.desc)
	}
	if t.useColor {
		b.WriteString("\033[0m")
	}
}

func (t *ircTUI) appendInputBarLocked(b *bytes.Buffer) {
	fmt.Fprintf(b, "\033[%d;1H\033[2K", t.rows-1)
	tab := &t.tabs[t.curTab]
	var chanLbl string
	if tab.isDM {
		if p := t.peers[tab.peerID]; p != nil && p.dmState == dmStateActive {
			chanLbl = fmt.Sprintf("[@%s PQ]", tab.name)
		} else {
			chanLbl = fmt.Sprintf("[@%s]", tab.name)
		}
	} else {
		chanLbl = fmt.Sprintf("[%s]", tab.name)
	}
	promptCols := 2
	if len(t.nick)+1+len(chanLbl)+6 <= t.cols {
		if t.useColor {
			cc := "36"
			if tab.isDM {
				if p := t.peers[tab.peerID]; p != nil && p.dmState == dmStateActive {
					cc = "1;32"
				}
			}
			fmt.Fprintf(b, "\033[1;%dm%s \033[0;%sm%s\033[0;90m> \033[0m", nickColorCode(t.nick), t.nick, cc, chanLbl)
		} else {
			fmt.Fprintf(b, "%s %s> ", t.nick, chanLbl)
		}
		promptCols = len(t.nick) + 1 + len(chanLbl) + 2
	} else {
		b.WriteString("> ")
	}
	avail := 1
	if t.cols > promptCols+1 {
		avail = t.cols - promptCols - 1
	}
	if t.cursor < 0 {
		t.cursor = 0
	}
	if t.cursor > len(t.input) {
		t.cursor = len(t.input)
	}
	if t.viewStart < 0 {
		t.viewStart = 0
	}
	if t.viewStart > t.cursor {
		t.viewStart = t.cursor
	}
	for t.viewStart < len(t.input) && (t.input[t.viewStart]&0xc0) == 0x80 {
		t.viewStart++
	}
	if t.viewStart > t.cursor {
		t.viewStart = t.cursor
	}
	colsBefore := utf8RuneCountBytes(t.input[t.viewStart:t.cursor])
	for colsBefore > avail && t.viewStart < t.cursor {
		t.viewStart = nextUTF8Pos(t.input, t.viewStart)
		colsBefore--
	}
	end := t.viewStart
	shown := 0
	for end < len(t.input) && shown < avail {
		end = nextUTF8Pos(t.input, end)
		shown++
	}
	maskFrom := joinPasswordStart(t.input)
	for i := t.viewStart; i < end; i++ {
		if i < maskFrom {
			b.WriteByte(t.input[i])
		} else if t.input[i]&0xc0 != 0x80 {
			b.WriteByte('*') // one per character of a /join password
		}
	}
	curCol := promptCols + 1 + colsBefore
	if curCol > t.cols {
		curCol = t.cols
	}
	fmt.Fprintf(b, "\033[%d;%dH", t.rows-1, curCol)
}

func utf8RuneCountBytes(b []byte) int {
	n := 0
	for _, c := range b {
		if (c & 0xc0) != 0x80 {
			n++
		}
	}
	return n
}

func prevUTF8Pos(b []byte, pos int) int {
	if pos <= 0 {
		return 0
	}
	if pos > len(b) {
		pos = len(b)
	}
	pos--
	for pos > 0 && (b[pos]&0xc0) == 0x80 {
		pos--
	}
	return pos
}

func nextUTF8Pos(b []byte, pos int) int {
	if pos >= len(b) {
		return len(b)
	}
	pos++
	for pos < len(b) && (b[pos]&0xc0) == 0x80 {
		pos++
	}
	return pos
}

func prevWordPos(b []byte, pos int) int {
	if pos > len(b) {
		pos = len(b)
	}
	for pos > 0 && b[pos-1] == ' ' {
		pos--
	}
	for pos > 0 && b[pos-1] != ' ' {
		pos--
	}
	return pos
}

func nextWordPos(b []byte, pos int) int {
	for pos < len(b) && b[pos] == ' ' {
		pos++
	}
	for pos < len(b) && b[pos] != ' ' {
		pos++
	}
	return pos
}

func (t *ircTUI) deleteRangeLocked(start, end int) {
	if start < 0 {
		start = 0
	}
	if end > len(t.input) {
		end = len(t.input)
	}
	if start >= end {
		return
	}
	oldLen := len(t.input)
	copy(t.input[start:], t.input[end:])
	newLen := oldLen - (end - start)
	zeroBytes(t.input[newLen:oldLen])
	t.input = t.input[:newLen]
	t.cursor = start
}

func (t *ircTUI) insertByteLocked(b byte) bool {
	if len(t.input) >= relayRoomMaxMsg {
		return false
	}
	if t.cursor > len(t.input) {
		t.cursor = len(t.input)
	}
	t.input = append(t.input, 0)
	copy(t.input[t.cursor+1:], t.input[t.cursor:len(t.input)-1])
	t.input[t.cursor] = b
	t.cursor++
	return true
}

func (t *ircTUI) wipeTabLocked(idx int) {
	if idx < 0 || idx >= tuiMaxTabs {
		return
	}
	tab := &t.tabs[idx]
	tab.myChain.Clear()
	for i := range tab.lines {
		zeroBytes(tab.lines[i].nick)
		tab.lines[i].nick = nil
		zeroBytes(tab.lines[i].text)
		tab.lines[i].text = nil
		tab.lines[i].stamp = 0
	}
	zeroBytes(tab.chanID[:])
	zeroBytes(tab.pwKey[:])
	zeroBytes(tab.peerID[:])
	*tab = tuiTab{}
}

func (t *ircTUI) wipeDMInputHistoryLocked(peerID [e2eePeerIDLen]byte, onTab bool) {
	if t.histCount > 0 {
		oldest := (t.histHead + tuiHistMax - t.histCount) % tuiHistMax
		kept := 0
		for i := 0; i < t.histCount; i++ {
			src := (oldest + i) % tuiHistMax
			if t.histIsDM[src] && t.histPeerID[src] == peerID {
				zeroBytes(t.hist[src])
				t.hist[src] = nil
				t.histIsDM[src] = false
				zeroBytes(t.histPeerID[src][:])
				continue
			}
			dst := (oldest + kept) % tuiHistMax
			if dst != src {
				zeroBytes(t.hist[dst])
				t.hist[dst] = t.hist[src]
				t.histIsDM[dst] = t.histIsDM[src]
				t.histPeerID[dst] = t.histPeerID[src]
				t.hist[src] = nil
				t.histIsDM[src] = false
				zeroBytes(t.histPeerID[src][:])
			}
			kept++
		}
		t.histCount = kept
		t.histHead = (oldest + kept) % tuiHistMax
	}
	if onTab {
		zeroBytes(t.input)
		t.input = t.input[:0]
		t.cursor = 0
		t.viewStart = 0
		t.histPos = -1
		zeroBytes(t.histDraft)
		t.histDraft = nil
	} else if t.histPos != -1 {
		t.histPos = -1
		t.setInputLocked(t.histDraft)
		zeroBytes(t.histDraft)
		t.histDraft = nil
	}
}

func (t *ircTUI) pushHistoryLocked(line []byte) {
	if len(line) == 0 {
		return
	}
	isDM := t.tabs[t.curTab].used && t.tabs[t.curTab].isDM
	var peerID [e2eePeerIDLen]byte
	if isDM {
		peerID = t.tabs[t.curTab].peerID
	}
	if t.histCount > 0 {
		lastIdx := (t.histHead + tuiHistMax - 1) % tuiHistMax
		if bytes.Equal(t.hist[lastIdx], line) &&
			t.histIsDM[lastIdx] == isDM &&
			(!isDM || t.histPeerID[lastIdx] == peerID) {
			return
		}
	}
	zeroBytes(t.hist[t.histHead])
	t.hist[t.histHead] = append([]byte(nil), line...)
	t.histIsDM[t.histHead] = isDM
	t.histPeerID[t.histHead] = peerID
	t.histHead = (t.histHead + 1) % tuiHistMax
	if t.histCount < tuiHistMax {
		t.histCount++
	}
}

func (t *ircTUI) setInputLocked(src []byte) {
	zeroBytes(t.input)
	t.input = t.input[:0]
	if len(src) > relayRoomMaxMsg {
		src = src[:relayRoomMaxMsg]
	}
	t.input = append(t.input, src...)
	t.cursor = len(t.input)
	t.viewStart = 0
}

func (t *ircTUI) historyNavLocked(dir int) bool {
	if t.histCount == 0 {
		return false
	}
	if dir < 0 { // older (Up)
		if t.histPos == -1 {
			zeroBytes(t.histDraft)
			t.histDraft = append([]byte(nil), t.input...)
			t.histPos = 0
		} else if t.histPos+1 < t.histCount {
			t.histPos++
		} else {
			return false
		}
		idx := (t.histHead + tuiHistMax - 1 - t.histPos) % tuiHistMax
		t.setInputLocked(t.hist[idx])
		return true
	}
	// newer (Down)
	if t.histPos == -1 {
		return false
	}
	if t.histPos == 0 {
		t.histPos = -1
		t.setInputLocked(t.histDraft)
		zeroBytes(t.histDraft)
		t.histDraft = nil
		return true
	}
	t.histPos--
	idx := (t.histHead + tuiHistMax - 1 - t.histPos) % tuiHistMax
	t.setInputLocked(t.hist[idx])
	return true
}

func (t *ircTUI) clearFocusUnreadLocked() {
	if t.unfocusedUnread == 0 {
		return
	}
	t.unfocusedUnread = 0
	if t.active {
		_, _ = io.WriteString(t.out, "\033]0;secure-pq-chat\033\\")
	}
}

func (t *ircTUI) notifyIncomingLocked() {
	if !t.active || t.notifyMode == notifyModeOff {
		return
	}
	unfocused := !t.focused
	shouldAlert := t.notifyMode == notifyModeAlways || unfocused || (t.isAppleTerminal && !t.focusSeen)
	if !shouldAlert {
		return
	}
	var b bytes.Buffer
	if unfocused {
		if t.unfocusedUnread < 9999 {
			t.unfocusedUnread++
		}
		fmt.Fprintf(&b, "\033]0;(%d) secure-pq-chat\033\\", t.unfocusedUnread)
	}
	now := time.Now()
	if t.lastNotify.IsZero() || now.Sub(t.lastNotify) >= 2*time.Second {
		t.lastNotify = now
		b.WriteByte('\a')
		// Privacy-safe static notification: never expose E2EE plaintext or peer nicks to OS notification logs.
		if !t.inMux && !t.isAppleTerminal {
			if t.isKitty {
				b.WriteString("\033]99;i=1:d=0;New message in secure-pq-chat\033\\")
			} else {
				b.WriteString("\033]9;New message in secure-pq-chat\033\\")
			}
		}
	}
	if b.Len() > 0 {
		_, _ = t.out.Write(b.Bytes())
	}
}

func formatChatStamp(stamp int64) string {
	var tm time.Time
	if stamp > 0 {
		tm = time.Unix(stamp, 0).Local()
	} else {
		tm = time.Now().Local()
	}
	return tm.Format("15:04:05")
}

func (t *ircTUI) appendBannerLocked() {
	if !t.active {
		return
	}
	tab := &t.tabs[0]
	for i := range tuiBannerPlain {
		zeroBytes(tab.lines[tab.head].nick)
		zeroBytes(tab.lines[tab.head].text)
		tab.lines[tab.head] = tuiLine{
			stamp: int64(i),
			nick:  []byte("*!"),
			text:  append([]byte(nil), tuiBannerPlain[i]...),
		}
		tab.head = (tab.head + 1) % tuiTabLines
		if tab.count < tuiTabLines {
			tab.count++
		}
	}
}

func (t *ircTUI) appendChatLineLocked(b *bytes.Buffer, stamp int64, sn, st []byte) {
	fmt.Fprintf(b, "\033[%d;1H\r\n", t.rows-3)
	if len(sn) == 2 && sn[0] == '*' && sn[1] == '!' {
		if stamp >= 0 && int(stamp) < len(tuiBannerPlain) {
			if t.useColor {
				b.WriteString(tuiBannerColor[stamp])
			} else {
				b.WriteString(tuiBannerPlain[stamp])
			}
		}
		return
	}
	ts := formatChatStamp(stamp)
	if len(sn) == 1 && sn[0] == '*' {
		if t.useColor {
			fmt.Fprintf(b, "\033[90m[%s]\033[0m \033[33m* ", ts)
			b.Write(st)
			b.WriteString("\033[0m")
		} else {
			fmt.Fprintf(b, "[%s] * ", ts)
			b.Write(st)
		}
		return
	}
	if t.useColor {
		fmt.Fprintf(b, "\033[90m[%s]\033[0m \033[1;%dm", ts, nickColorCodeBytes(sn))
		b.Write(sn)
		b.WriteString("\033[0m: ")
		b.Write(st)
	} else {
		fmt.Fprintf(b, "[%s] ", ts)
		b.Write(sn)
		b.WriteString(": ")
		b.Write(st)
	}
}

func (t *ircTUI) redrawInputLocked() {
	if !t.active {
		return
	}
	var b bytes.Buffer
	t.appendInputBarLocked(&b)
	_, _ = t.out.Write(b.Bytes())
	zeroBytes(b.Bytes())
}

func (t *ircTUI) redrawBarsLocked() {
	if !t.active {
		return
	}
	var b bytes.Buffer
	t.appendStatusBarLocked(&b)
	t.appendHintBarLocked(&b)
	t.appendInputBarLocked(&b)
	_, _ = t.out.Write(b.Bytes())
	zeroBytes(b.Bytes())
}

func (t *ircTUI) fullRedrawLocked() {
	if !t.active {
		return
	}
	t.querySizeLocked()
	var b bytes.Buffer
	fmt.Fprintf(&b, "\033[2J\033[1;%dr", t.rows-3)
	tab := &t.tabs[t.curTab]
	show := tab.count
	maxShow := (t.rows - 3) * 2
	if show > maxShow {
		show = maxShow
	}
	first := (tab.head + tuiTabLines - show) % tuiTabLines
	for i := 0; i < show; i++ {
		ln := &tab.lines[(first+i)%tuiTabLines]
		t.appendChatLineLocked(&b, ln.stamp, ln.nick, ln.text)
	}
	t.appendStatusBarLocked(&b)
	t.appendHintBarLocked(&b)
	t.appendInputBarLocked(&b)
	_, _ = t.out.Write(b.Bytes())
	zeroBytes(b.Bytes())
}

func (t *ircTUI) Resize() {
	t.mu.Lock()
	if t.active {
		t.fullRedrawLocked()
	}
	t.mu.Unlock()
}

func (t *ircTUI) appendTabMsgLocked(tabIdx int, stamp int64, sn, st string) {
	if tabIdx < 0 || tabIdx >= tuiMaxTabs || !t.tabs[tabIdx].used {
		return
	}
	tab := &t.tabs[tabIdx]
	zeroBytes(tab.lines[tab.head].nick)
	zeroBytes(tab.lines[tab.head].text)
	nickBuf := append([]byte(nil), sn...)
	textBuf := append([]byte(nil), st...)
	tab.lines[tab.head] = tuiLine{stamp: stamp, nick: nickBuf, text: textBuf}
	tab.head = (tab.head + 1) % tuiTabLines
	if tab.count < tuiTabLines {
		tab.count++
	}

	if !t.active {
		if sn == "*" {
			_, _ = fmt.Fprintf(t.out, "[%s] * %s\n", tab.name, st)
		} else if tab.isDM {
			_, _ = fmt.Fprintf(t.out, "[DM @%s] %s: %s\n", tab.name, sn, st)
		} else {
			_, _ = fmt.Fprintf(t.out, "[%s] %s: %s\n", tab.name, sn, st)
		}
		return
	}

	if tabIdx == t.curTab {
		var b bytes.Buffer
		t.appendChatLineLocked(&b, stamp, nickBuf, textBuf)
		t.appendInputBarLocked(&b)
		_, _ = t.out.Write(b.Bytes())
		zeroBytes(b.Bytes())
	} else {
		tab.unread = true
		t.redrawBarsLocked()
	}
}

func (t *ircTUI) PrintSysTab(tabIdx int, msg string) {
	t.mu.Lock()
	t.appendTabMsgLocked(tabIdx, time.Now().Unix(), "*", msg)
	t.mu.Unlock()
}

func (t *ircTUI) PrintSys(msg string) {
	t.mu.Lock()
	t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", msg)
	t.mu.Unlock()
}

func (t *ircTUI) SetTransport(isP2P bool) {
	t.mu.Lock()
	if !t.active {
		t.mu.Unlock()
		return
	}
	t.isP2P = isP2P
	t.redrawBarsLocked()
	if isP2P {
		t.appendTabMsgLocked(0, time.Now().Unix(), "*", "transport upgraded: direct P2P")
	} else {
		t.appendTabMsgLocked(0, time.Now().Unix(), "*", "transport fallback: DERP relay")
	}
	t.mu.Unlock()
}

func (t *ircTUI) noteUserInputLocked() {
	if !t.focused {
		t.focused = true
		t.clearFocusUnreadLocked()
	}
}

func (t *ircTUI) dispatchCSILocked(final byte, dirty *bool) {
	if t.escLen > len(t.escBuf) {
		return
	}
	params := string(t.escBuf[:t.escLen])
	if params == "" {
		switch final {
		case 'I':
			t.focused = true
			t.focusSeen = true
			t.clearFocusUnreadLocked()
			return
		case 'O':
			t.focused = false
			t.focusSeen = true
			return
		}
	}
	t.noteUserInputLocked()
	if params == "" {
		switch final {
		case 'D':
			if next := prevUTF8Pos(t.input, t.cursor); next != t.cursor {
				t.cursor = next
				*dirty = true
			}
		case 'C':
			if next := nextUTF8Pos(t.input, t.cursor); next != t.cursor {
				t.cursor = next
				*dirty = true
			}
		case 'A':
			if t.historyNavLocked(-1) {
				*dirty = true
			}
		case 'B':
			if t.historyNavLocked(+1) {
				*dirty = true
			}
		case 'H':
			if t.cursor != 0 {
				t.cursor = 0
				*dirty = true
			}
		case 'F':
			if t.cursor != len(t.input) {
				t.cursor = len(t.input)
				*dirty = true
			}
		case 'Z':
			t.cycleTabLocked(-1)
			*dirty = false
		}
		return
	}

	switch final {
	case '~':
		switch params {
		case "1", "7":
			if t.cursor != 0 {
				t.cursor = 0
				*dirty = true
			}
		case "4", "8":
			if t.cursor != len(t.input) {
				t.cursor = len(t.input)
				*dirty = true
			}
		case "3":
			if t.cursor < len(t.input) {
				t.deleteRangeLocked(t.cursor, nextUTF8Pos(t.input, t.cursor))
				*dirty = true
			}
		case "3;3", "3;5":
			if t.cursor < len(t.input) {
				t.deleteRangeLocked(t.cursor, nextWordPos(t.input, t.cursor))
				*dirty = true
			}
		}
	case 'D':
		switch params {
		case "1;3", "1;5", "3", "5":
			if next := prevWordPos(t.input, t.cursor); next != t.cursor {
				t.cursor = next
				*dirty = true
			}
		case "1;9":
			if t.cursor != 0 {
				t.cursor = 0
				*dirty = true
			}
		}
	case 'C':
		switch params {
		case "1;3", "1;5", "3", "5":
			if next := nextWordPos(t.input, t.cursor); next != t.cursor {
				t.cursor = next
				*dirty = true
			}
		case "1;9":
			if t.cursor != len(t.input) {
				t.cursor = len(t.input)
				*dirty = true
			}
		}
	case 'H':
		if t.cursor != 0 {
			t.cursor = 0
			*dirty = true
		}
	case 'F':
		if t.cursor != len(t.input) {
			t.cursor = len(t.input)
			*dirty = true
		}
	}
}

func (t *ircTUI) feedTTYLocked(data []byte) (lines []tuiSubmittedLine, stop bool, eof bool) {
	dirty := false
	for _, b := range data {
		if t.escState == 1 {
			switch b {
			case '[':
				t.escState = 2
				t.escLen = 0
			case 'O':
				t.escState = 3
			case 'b', 'B':
				t.escState = 0
				t.noteUserInputLocked()
				if next := prevWordPos(t.input, t.cursor); next != t.cursor {
					t.cursor = next
					dirty = true
				}
			case 'f', 'F':
				t.escState = 0
				t.noteUserInputLocked()
				if next := nextWordPos(t.input, t.cursor); next != t.cursor {
					t.cursor = next
					dirty = true
				}
			case 'd', 'D':
				t.escState = 0
				t.noteUserInputLocked()
				if t.cursor < len(t.input) {
					t.deleteRangeLocked(t.cursor, nextWordPos(t.input, t.cursor))
					dirty = true
				}
			case 0x7f, 0x08:
				t.escState = 0
				t.noteUserInputLocked()
				if start := prevWordPos(t.input, t.cursor); start < t.cursor {
					t.deleteRangeLocked(start, t.cursor)
					dirty = true
				}
			default:
				t.escState = 0
			}
			continue
		}
		if t.escState == 2 {
			if b >= 0x40 && b <= 0x7e {
				t.escState = 0
				t.dispatchCSILocked(b, &dirty)
				t.escLen = 0
			} else if b >= 0x20 && b <= 0x3f {
				if t.escLen < len(t.escBuf) {
					t.escBuf[t.escLen] = b
					t.escLen++
				} else {
					t.escLen = len(t.escBuf) + 1
				}
			} else {
				t.escState = 0
				t.escLen = 0
			}
			continue
		}
		if t.escState == 3 {
			t.escState = 0
			t.noteUserInputLocked()
			switch b {
			case 'D':
				if next := prevUTF8Pos(t.input, t.cursor); next != t.cursor {
					t.cursor = next
					dirty = true
				}
			case 'C':
				if next := nextUTF8Pos(t.input, t.cursor); next != t.cursor {
					t.cursor = next
					dirty = true
				}
			case 'A':
				if t.historyNavLocked(-1) {
					dirty = true
				}
			case 'B':
				if t.historyNavLocked(+1) {
					dirty = true
				}
			case 'H':
				if t.cursor != 0 {
					t.cursor = 0
					dirty = true
				}
			case 'F':
				if t.cursor != len(t.input) {
					t.cursor = len(t.input)
					dirty = true
				}
			}
			continue
		}
		if b == 0x1b {
			t.escState = 1
			continue
		}
		// Any direct user keystroke implies the terminal currently has focus.
		t.noteUserInputLocked()
		switch {
		case b == 0x01: // Ctrl-A: Home
			if t.cursor != 0 {
				t.cursor = 0
				dirty = true
			}
		case b == 0x02: // Ctrl-B: Left
			if next := prevUTF8Pos(t.input, t.cursor); next != t.cursor {
				t.cursor = next
				dirty = true
			}
		case b == 0x03:
			return lines, true, false
		case b == 0x04: // Ctrl-D: EOF on empty line, otherwise Delete forward
			if len(t.input) == 0 {
				return lines, false, true
			}
			if t.cursor < len(t.input) {
				t.deleteRangeLocked(t.cursor, nextUTF8Pos(t.input, t.cursor))
				dirty = true
			}
		case b == 0x05: // Ctrl-E: End
			if t.cursor != len(t.input) {
				t.cursor = len(t.input)
				dirty = true
			}
		case b == 0x06: // Ctrl-F: Right
			if next := nextUTF8Pos(t.input, t.cursor); next != t.cursor {
				t.cursor = next
				dirty = true
			}
		case b == 0x09 || b == 0x0e:
			t.cycleTabLocked(+1)
			dirty = false
		case b == 0x0b: // Ctrl-K: kill to end of line
			if t.cursor < len(t.input) {
				t.deleteRangeLocked(t.cursor, len(t.input))
				dirty = true
			}
		case b == 0x10:
			t.cycleTabLocked(-1)
			dirty = false
		case b == '\r' || b == '\n':
			if len(t.input) > 0 {
				cp := append([]byte(nil), t.input...)
				isDM := t.tabs[t.curTab].used && t.tabs[t.curTab].isDM
				var peerID [e2eePeerIDLen]byte
				if isDM {
					peerID = t.tabs[t.curTab].peerID
				}
				if joinPasswordStart(cp) == len(cp) { // never keep channel passwords in history
					t.pushHistoryLocked(cp)
				}
				zeroBytes(t.input)
				t.input = t.input[:0]
				t.cursor = 0
				t.viewStart = 0
				t.histPos = -1
				zeroBytes(t.histDraft)
				t.histDraft = nil
				lines = append(lines, tuiSubmittedLine{data: cp, isDM: isDM, peerID: peerID})
				dirty = true
			}
		case b == 0x7f || b == 0x08: // Backspace before cursor
			if t.cursor > 0 {
				t.deleteRangeLocked(prevUTF8Pos(t.input, t.cursor), t.cursor)
				dirty = true
			}
		case b == 0x15: // Ctrl-U: kill from start to cursor
			if t.cursor > 0 {
				t.deleteRangeLocked(0, t.cursor)
				dirty = true
			}
		case b == 0x17: // Ctrl-W: delete word before cursor
			if start := prevWordPos(t.input, t.cursor); start < t.cursor {
				t.deleteRangeLocked(start, t.cursor)
				dirty = true
			}
		case b == 0x0c:
			t.fullRedrawLocked()
			dirty = false
		case b >= 0x20 && b != 0x7f:
			if t.insertByteLocked(b) {
				dirty = true
			}
		}
	}
	if dirty && t.active {
		t.redrawInputLocked()
	}
	return lines, false, false
}

func (t *ircTUI) ReadInput(in io.Reader, onLine func(tuiSubmittedLine) error) error {
	var tmp [256]byte
	defer zeroBytes(tmp[:])
	for {
		n, err := in.Read(tmp[:])
		if n > 0 {
			t.mu.Lock()
			lines, stop, eof := t.feedTTYLocked(tmp[:n])
			t.mu.Unlock()
			zeroBytes(tmp[:n])

			for i := range lines {
				if lerr := onLine(lines[i]); lerr != nil {
					for j := i; j < len(lines); j++ {
						zeroBytes(lines[j].data)
					}
					return lerr
				}
				zeroBytes(lines[i].data)
			}
			if stop {
				return errTUIInt
			}
			if eof {
				return nil
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}
