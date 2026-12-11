package main

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
)

const (
	tuiMaxTabs  = 8
	tuiTabLines = 128
)

var errTUIInt = errors.New("tui interrupt")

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
	nick  string
	text  string
}

type tuiTab struct {
	used   bool
	isDM   bool
	unread bool
	name   string
	dm     dmSession
	lines  [tuiTabLines]tuiLine
	head   int
	count  int
}

// ircTUI manages multi-channel client state (#general + E2EE DM tabs) and,
// when both stdin and stdout are real TTYs, renders an IRC-style split view
// with scrolling messages above a fixed tab/status bar and bottom input line.
type ircTUI struct {
	mu        sync.Mutex
	active    bool
	useColor  bool
	isP2P     bool
	inFd      int
	outFd     int
	out       io.Writer
	origState *term.State
	rows      int
	cols      int
	nick      string
	input     []byte
	escState  int
	tabs      [tuiMaxTabs]tuiTab
	curTab    int
	winchCh   chan os.Signal
	stopWinch chan struct{}
}

func newClientUI(in io.Reader, out io.Writer, nick string) *ircTUI {
	t := &ircTUI{
		out:   out,
		nick:  nick,
		input: make([]byte, 0, relayRoomMaxMsg),
	}
	t.tabs[0] = tuiTab{used: true, isDM: false, name: "#general"}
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
	t.querySizeLocked()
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

func (t *ircTUI) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	for i := range t.tabs {
		t.tabs[i].dm.clear()
	}
	if !t.active {
		t.mu.Unlock()
		return
	}
	t.active = false
	rows := t.rows
	_, _ = fmt.Fprintf(t.out, "\033[r\033[%d;1H\033[2K\033[%d;1H\033[2K\r\n", rows-1, rows)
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
			switch tab.dm.state {
			case dmStateActive:
				tag = "[PQ]"
			case dmStateIncoming:
				tag = "?"
			case dmStateOutgoing:
				tag = "..."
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
			} else if tab.unread || (tab.isDM && tab.dm.state == dmStateIncoming) {
				b.WriteString("\033[1;33m")
			} else {
				b.WriteString("\033[0;90m")
			}
		}
		b.WriteString(label)
		used += len(label)
	}

	mode := " DERP "
	if t.isP2P {
		mode = " P2P "
	}
	if used+1+len(mode) <= maxc {
		if t.useColor {
			b.WriteString("\033[0;36m")
		}
		b.WriteString(sep)
		if t.useColor {
			if t.isP2P {
				b.WriteString("\033[1;32m")
			} else {
				b.WriteString("\033[33m")
			}
		}
		b.WriteString(mode)
		used += 1 + len(mode)
	}

	const pq = " X25519MLKEM768 "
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
		{"/users", ""},
		{"/dm <nick>", ""},
		{"/accept", ""},
		{"/decline", ""},
		{"/close", ""},
		{"^C", " quit"},
	}
	fmt.Fprintf(b, "\033[%d;1H\033[2K", t.rows)
	used, maxc := 0, t.cols
	for i, h := range hints {
		need := len(h.key) + len(h.desc)
		if i > 0 {
			need += 2
		}
		if used+need > maxc {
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
		if len(h.desc) > 0 {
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
	maxc := t.cols
	tab := &t.tabs[t.curTab]
	var chanLabel string
	if tab.isDM {
		if tab.dm.state == dmStateActive {
			chanLabel = fmt.Sprintf("[@%s PQ]", tab.name)
		} else {
			chanLabel = fmt.Sprintf("[@%s]", tab.name)
		}
	} else {
		chanLabel = fmt.Sprintf("[%s]", tab.name)
	}
	promptCols := 2
	if len(t.nick)+1+len(chanLabel)+6 <= maxc {
		if t.useColor {
			chanColor := "36"
			if tab.isDM && tab.dm.state == dmStateActive {
				chanColor = "1;32"
			}
			fmt.Fprintf(b, "\033[1;%dm%s \033[0;%sm%s\033[0;90m> \033[0m",
				nickColorCode(t.nick), t.nick, chanColor, chanLabel)
		} else {
			b.WriteString(t.nick)
			b.WriteByte(' ')
			b.WriteString(chanLabel)
			b.WriteString("> ")
		}
		promptCols = len(t.nick) + 1 + len(chanLabel) + 2
	} else if len(chanLabel)+6 <= maxc {
		if t.useColor {
			fmt.Fprintf(b, "\033[36m%s\033[0;90m> \033[0m", chanLabel)
		} else {
			b.WriteString(chanLabel)
			b.WriteString("> ")
		}
		promptCols = len(chanLabel) + 2
	} else {
		if t.useColor {
			b.WriteString("\033[90m> \033[0m")
		} else {
			b.WriteString("> ")
		}
	}
	avail := 1
	if maxc > promptCols+1 {
		avail = maxc - promptCols - 1
	}
	start := 0
	if len(t.input) > avail {
		start = len(t.input) - avail
	}
	for start < len(t.input) && (t.input[start]&0xc0) == 0x80 {
		start++
	}
	if start < len(t.input) {
		b.Write(t.input[start:])
	}
}

func formatTUITime(ts int64) string {
	var tm time.Time
	if ts > 0 {
		tm = time.Unix(ts, 0).Local()
	} else {
		tm = time.Now().Local()
	}
	now := time.Now().Local()
	if tm.Year() == now.Year() && tm.YearDay() == now.YearDay() {
		return tm.Format("15:04:05")
	}
	return tm.Format("01-02 15:04")
}

func (t *ircTUI) appendChatLineLocked(b *bytes.Buffer, ts int64, nick, text string) {
	stamp := formatTUITime(ts)
	fmt.Fprintf(b, "\033[%d;1H\r\n", t.rows-3)
	if nick == "*" {
		if t.useColor {
			fmt.Fprintf(b, "\033[90m[%s]\033[0m \033[33m* %s\033[0m", stamp, text)
		} else {
			fmt.Fprintf(b, "[%s] * %s", stamp, text)
		}
	} else {
		if t.useColor {
			fmt.Fprintf(b, "\033[90m[%s]\033[0m \033[1;%dm%s\033[0m: %s",
				stamp, nickColorCode(nick), nick, text)
		} else {
			fmt.Fprintf(b, "[%s] %s: %s", stamp, nick, text)
		}
	}
}

func (t *ircTUI) redrawInputLocked() {
	if !t.active {
		return
	}
	var b bytes.Buffer
	b.Grow(len(t.input) + 128)
	t.appendInputBarLocked(&b)
	_, _ = t.out.Write(b.Bytes())
}

func (t *ircTUI) redrawBarsLocked() {
	if !t.active {
		return
	}
	var b bytes.Buffer
	b.Grow(len(t.input) + 768)
	t.appendStatusBarLocked(&b)
	t.appendHintBarLocked(&b)
	t.appendInputBarLocked(&b)
	_, _ = t.out.Write(b.Bytes())
}

func (t *ircTUI) fullRedrawLocked() {
	if !t.active {
		return
	}
	var b bytes.Buffer
	b.Grow(8192)
	fmt.Fprintf(&b, "\033[2J\033[1;%dr", t.rows-3)
	tab := &t.tabs[t.curTab]
	show := tab.count
	maxShow := (t.rows - 3) * 2
	if show > maxShow {
		show = maxShow
	}
	first := (tab.head + tuiTabLines - show) % tuiTabLines
	for i := 0; i < show; i++ {
		ln := tab.lines[(first+i)%tuiTabLines]
		t.appendChatLineLocked(&b, ln.stamp, ln.nick, ln.text)
	}
	t.appendStatusBarLocked(&b)
	t.appendHintBarLocked(&b)
	t.appendInputBarLocked(&b)
	_, _ = t.out.Write(b.Bytes())
}

func (t *ircTUI) Resize() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.active {
		return
	}
	t.querySizeLocked()
	t.fullRedrawLocked()
}

func (t *ircTUI) findDMTabLocked(peer string) int {
	for i := 1; i < tuiMaxTabs; i++ {
		if t.tabs[i].used && strings.EqualFold(t.tabs[i].name, peer) {
			return i
		}
	}
	return -1
}

func (t *ircTUI) openDMTabLocked(peer string) int {
	if idx := t.findDMTabLocked(peer); idx >= 0 {
		return idx
	}
	for i := 1; i < tuiMaxTabs; i++ {
		if !t.tabs[i].used {
			t.tabs[i] = tuiTab{used: true, isDM: true, name: peer}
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

func (t *ircTUI) appendTabMsgLocked(tabIdx int, ts int64, nick, text string) error {
	if tabIdx < 0 || tabIdx >= tuiMaxTabs || !t.tabs[tabIdx].used {
		return nil
	}
	tab := &t.tabs[tabIdx]
	tab.lines[tab.head] = tuiLine{stamp: ts, nick: nick, text: text}
	tab.head = (tab.head + 1) % tuiTabLines
	if tab.count < tuiTabLines {
		tab.count++
	}

	if !t.active {
		if !tab.isDM {
			stamp := time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05Z")
			_, err := fmt.Fprintf(t.out, "[%s] %s: %s\n", stamp, nick, text)
			return err
		}
		if nick == "*" {
			_, err := fmt.Fprintf(t.out, "[DM @%s] * %s\n", tab.name, text)
			return err
		}
		_, err := fmt.Fprintf(t.out, "[DM @%s] %s: %s\n", tab.name, nick, text)
		return err
	}

	if tabIdx == t.curTab {
		var b bytes.Buffer
		b.Grow(len(nick) + len(text) + len(t.input) + 256)
		t.appendChatLineLocked(&b, ts, nick, text)
		t.appendInputBarLocked(&b)
		_, err := t.out.Write(b.Bytes())
		return err
	}
	tab.unread = true
	t.redrawBarsLocked()
	return nil
}

func (t *ircTUI) PrintGeneralChat(ts int64, nick, text string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.appendTabMsgLocked(0, ts, nick, text)
}

func (t *ircTUI) PrintSysTab(tabIdx int, msg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.appendTabMsgLocked(tabIdx, time.Now().Unix(), "*", msg)
}

func (t *ircTUI) PrintSys(msg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", msg)
}

func (t *ircTUI) SetTransport(isP2P bool, addr string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if !t.active {
		t.mu.Unlock()
		return
	}
	t.isP2P = isP2P
	t.redrawBarsLocked()
	var msg string
	if isP2P && addr != "" {
		msg = "transport upgraded: direct P2P (" + addr + ")"
	} else if isP2P {
		msg = "transport upgraded: direct P2P"
	} else {
		msg = "transport fallback: DERP relay"
	}
	_ = t.appendTabMsgLocked(0, time.Now().Unix(), "*", msg)
	t.mu.Unlock()
}

func (t *ircTUI) HandleDMFrame(payload []byte) {
	if len(payload) < 2 {
		return
	}
	fnLen := int(payload[0])
	if fnLen == 0 || fnLen > relayRoomMaxNick || 1+fnLen >= len(payload) {
		return
	}
	from := relayRoomSanitizeText(string(payload[1 : 1+fnLen]))
	if !validRelayRoomNick([]byte(from)) {
		return
	}
	body := payload[1+fnLen:]
	sub := body[0]

	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now().Unix()

	switch sub {
	case dmSubOffline:
		idx := t.findDMTabLocked(from)
		if idx >= 0 && t.tabs[idx].dm.state == dmStateOutgoing {
			t.tabs[idx].dm.clear()
		}
		targetTab := 0
		if idx >= 0 {
			targetTab = idx
		}
		_ = t.appendTabMsgLocked(targetTab, now, "*", from+" is not online")
		if t.active {
			t.redrawBarsLocked()
		}

	case dmSubOffer:
		if len(body) != dmOfferLen {
			return
		}
		idx := t.openDMTabLocked(from)
		if idx < 0 {
			_ = t.appendTabMsgLocked(0, now, "*", "DM offer from "+from+" ignored (max tabs open; /close one first)")
			return
		}
		if err := t.tabs[idx].dm.storeOffer(body); err != nil {
			return
		}
		notice := fmt.Sprintf("%s wants a PQ E2EE DM - type /accept %s or /decline %s", from, from, from)
		_ = t.appendTabMsgLocked(idx, now, "*", notice)
		if t.curTab != idx {
			_ = t.appendTabMsgLocked(0, now, "*", notice)
		}
		if t.active {
			t.redrawBarsLocked()
		}

	case dmSubAccept:
		if len(body) != dmAcceptLen {
			return
		}
		idx := t.findDMTabLocked(from)
		if idx < 0 {
			return
		}
		if err := t.tabs[idx].dm.finishAccept(t.nick, from, body); err != nil {
			_ = t.appendTabMsgLocked(idx, now, "*", "PQ DM handshake verification failed")
			return
		}
		msg := fmt.Sprintf("PQ E2EE DM active with %s (X25519+ML-KEM-768) | Safety code: %s", from, t.tabs[idx].dm.sas)
		_ = t.appendTabMsgLocked(idx, now, "*", msg)
		if t.active {
			t.redrawBarsLocked()
		}

	case dmSubDecline:
		if len(body) != dmCtrlLen {
			return
		}
		idx := t.findDMTabLocked(from)
		if idx < 0 || t.tabs[idx].dm.state == dmStateNone {
			return
		}
		if subtle.ConstantTimeCompare(body[1:1+dmSIDLen], t.tabs[idx].dm.sid[:]) != 1 {
			return
		}
		t.tabs[idx].dm.clear()
		_ = t.appendTabMsgLocked(idx, now, "*", from+" declined your DM request")
		if t.active {
			t.redrawBarsLocked()
		}

	case dmSubClose:
		if len(body) != dmCtrlLen {
			return
		}
		idx := t.findDMTabLocked(from)
		if idx < 0 || t.tabs[idx].dm.state == dmStateNone {
			return
		}
		if subtle.ConstantTimeCompare(body[1:1+dmSIDLen], t.tabs[idx].dm.sid[:]) != 1 {
			return
		}
		t.tabs[idx].dm.clear()
		_ = t.appendTabMsgLocked(idx, now, "*", from+" closed the PQ DM session")
		if t.active {
			t.redrawBarsLocked()
		}

	case dmSubMsg:
		if len(body) <= dmMsgOverhead {
			return
		}
		idx := t.findDMTabLocked(from)
		if idx < 0 || t.tabs[idx].dm.state != dmStateActive {
			return
		}
		pt, err := t.tabs[idx].dm.decrypt(body)
		if err != nil {
			return
		}
		clean := relayRoomSanitizeText(string(pt))
		zeroBytes(pt)
		_ = t.appendTabMsgLocked(idx, now, from, clean)
	}
}

func (t *ircTUI) SubmitLine(line []byte, sendRoom func([]byte) error, sendDM func(target string, body []byte) error, sendUsers func() error) error {
	if len(line) == 0 {
		return nil
	}
	if len(line) > relayRoomMaxMsg {
		line = line[:relayRoomMaxMsg]
	}
	s := string(line)

	if strings.HasPrefix(s, "/") {
		fields := strings.Fields(s)
		cmd := fields[0]
		arg := ""
		if len(fields) >= 2 {
			arg = fields[1]
		}

		switch cmd {
		case "/dm", "/msg":
			if arg == "" || !validRelayRoomNick([]byte(arg)) {
				t.PrintSys("usage: /dm <nick>")
				return nil
			}
			if strings.EqualFold(arg, t.nick) {
				t.PrintSys("cannot start a DM with yourself")
				return nil
			}
			t.mu.Lock()
			idx := t.openDMTabLocked(arg)
			if idx < 0 {
				_ = t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", "max DM tabs open (use /close on an existing DM)")
				t.mu.Unlock()
				return nil
			}
			if t.tabs[idx].dm.state == dmStateActive {
				t.switchTabLocked(idx)
				msg := fmt.Sprintf("already in PQ E2EE DM with %s | Safety code: %s", t.tabs[idx].name, t.tabs[idx].dm.sas)
				_ = t.appendTabMsgLocked(idx, time.Now().Unix(), "*", msg)
				t.mu.Unlock()
				return nil
			}
			offer, err := t.tabs[idx].dm.createOffer()
			target := t.tabs[idx].name
			if err != nil {
				_ = t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", "failed to generate PQ DM keys")
				t.mu.Unlock()
				return nil
			}
			t.switchTabLocked(idx)
			_ = t.appendTabMsgLocked(idx, time.Now().Unix(), "*", "sent PQ DM request to "+target+" (waiting for /accept...)")
			t.mu.Unlock()
			err = sendDM(target, offer)
			zeroBytes(offer)
			return err

		case "/accept":
			t.mu.Lock()
			idx := -1
			if arg != "" {
				idx = t.findDMTabLocked(arg)
			} else {
				for i := tuiMaxTabs - 1; i >= 1; i-- {
					if t.tabs[i].used && t.tabs[i].dm.state == dmStateIncoming {
						idx = i
						break
					}
				}
			}
			if idx < 0 || t.tabs[idx].dm.state != dmStateIncoming {
				_ = t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", "no pending DM request to accept")
				t.mu.Unlock()
				return nil
			}
			target := t.tabs[idx].name
			acc, err := t.tabs[idx].dm.acceptOffer(target, t.nick)
			if err != nil {
				_ = t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", "failed to accept PQ DM handshake")
				t.mu.Unlock()
				return nil
			}
			t.switchTabLocked(idx)
			msg := fmt.Sprintf("PQ E2EE DM active with %s (X25519+ML-KEM-768) | Safety code: %s", target, t.tabs[idx].dm.sas)
			_ = t.appendTabMsgLocked(idx, time.Now().Unix(), "*", msg)
			t.mu.Unlock()
			err = sendDM(target, acc)
			zeroBytes(acc)
			return err

		case "/decline":
			t.mu.Lock()
			idx := -1
			if arg != "" {
				idx = t.findDMTabLocked(arg)
			} else {
				for i := tuiMaxTabs - 1; i >= 1; i-- {
					if t.tabs[i].used && t.tabs[i].dm.state == dmStateIncoming {
						idx = i
						break
					}
				}
			}
			if idx < 0 || t.tabs[idx].dm.state != dmStateIncoming {
				_ = t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", "no pending DM request to decline")
				t.mu.Unlock()
				return nil
			}
			target := t.tabs[idx].name
			var ctrl [dmCtrlLen]byte
			ctrl[0] = dmSubDecline
			copy(ctrl[1:], t.tabs[idx].dm.sid[:])
			t.tabs[idx].dm.clear()
			t.tabs[idx] = tuiTab{}
			if t.curTab == idx {
				t.switchTabLocked(0)
			} else if t.active {
				t.redrawBarsLocked()
			}
			_ = t.appendTabMsgLocked(0, time.Now().Unix(), "*", "declined DM request from "+target)
			t.mu.Unlock()
			return sendDM(target, ctrl[:])

		case "/close":
			t.mu.Lock()
			if t.curTab == 0 {
				_ = t.appendTabMsgLocked(0, time.Now().Unix(), "*", "already in #general (use Ctrl-C or Ctrl-D to exit)")
				t.mu.Unlock()
				return nil
			}
			tab := &t.tabs[t.curTab]
			target := tab.name
			sendCtrl := tab.dm.state != dmStateNone
			var ctrl [dmCtrlLen]byte
			if sendCtrl {
				ctrl[0] = dmSubClose
				copy(ctrl[1:], tab.dm.sid[:])
			}
			tab.dm.clear()
			*tab = tuiTab{}
			t.switchTabLocked(0)
			_ = t.appendTabMsgLocked(0, time.Now().Unix(), "*", "closed DM with "+target)
			t.mu.Unlock()
			if sendCtrl {
				return sendDM(target, ctrl[:])
			}
			return nil

		case "/general", "/g":
			t.mu.Lock()
			t.switchTabLocked(0)
			t.mu.Unlock()
			return nil

		case "/switch":
			if arg == "" {
				t.PrintSys("usage: /switch <nick>")
				return nil
			}
			t.mu.Lock()
			if strings.EqualFold(arg, "general") || strings.EqualFold(arg, "#general") {
				t.switchTabLocked(0)
				t.mu.Unlock()
				return nil
			}
			idx := t.findDMTabLocked(arg)
			if idx < 0 {
				_ = t.appendTabMsgLocked(t.curTab, time.Now().Unix(), "*", "no DM tab open for that nick")
				t.mu.Unlock()
				return nil
			}
			t.switchTabLocked(idx)
			t.mu.Unlock()
			return nil

		case "/users", "/who":
			if sendUsers != nil {
				return sendUsers()
			}
			return nil

		case "/help":
			t.PrintSys("commands: /users, /dm <nick>, /accept [nick], /decline [nick], /close, /general | tabs: Tab, Ctrl-N, Ctrl-P")
			return nil

		default:
			t.PrintSys("unknown command (try /help)")
			return nil
		}
	}

	t.mu.Lock()
	cur := t.curTab
	if cur == 0 {
		t.mu.Unlock()
		return sendRoom(line)
	}
	tab := &t.tabs[cur]
	switch tab.dm.state {
	case dmStateOutgoing:
		_ = t.appendTabMsgLocked(cur, time.Now().Unix(), "*", "waiting for peer to /accept PQ DM...")
		t.mu.Unlock()
		return nil
	case dmStateIncoming:
		_ = t.appendTabMsgLocked(cur, time.Now().Unix(), "*", "type /accept to accept or /decline to reject this DM")
		t.mu.Unlock()
		return nil
	case dmStateActive:
		target := tab.name
		enc, err := tab.dm.encrypt(line)
		if err != nil {
			_ = t.appendTabMsgLocked(cur, time.Now().Unix(), "*", "failed to encrypt DM")
			t.mu.Unlock()
			return nil
		}
		clean := relayRoomSanitizeText(string(line))
		_ = t.appendTabMsgLocked(cur, time.Now().Unix(), t.nick, clean)
		t.mu.Unlock()
		err = sendDM(target, enc)
		zeroBytes(enc)
		return err
	default:
		_ = t.appendTabMsgLocked(cur, time.Now().Unix(), "*", "DM closed - run /dm <nick> to renegotiate or /close")
		t.mu.Unlock()
		return nil
	}
}

func (t *ircTUI) ReadInput(in io.Reader, onLine func(line []byte) error) error {
	var tmp [256]byte
	for {
		n, err := in.Read(tmp[:])
		dirty := false
		for i := 0; i < n; i++ {
			b := tmp[i]
			var toSend []byte
			tooLong := false
			ctrlC := false
			ctrlD := false

			t.mu.Lock()
			switch t.escState {
			case 1:
				if b == '[' {
					t.escState = 2
				} else if b == 'O' {
					t.escState = 3
				} else {
					t.escState = 0
				}
			case 2:
				if b >= 0x40 && b <= 0x7e {
					t.escState = 0
				}
			case 3:
				t.escState = 0
			default:
				switch {
				case b == 0x1b:
					t.escState = 1
				case b == 0x03:
					ctrlC = true
				case b == 0x04:
					if len(t.input) == 0 {
						ctrlD = true
					}
				case b == 0x09 || b == 0x0e:
					t.cycleTabLocked(+1)
					dirty = false
				case b == 0x10:
					t.cycleTabLocked(-1)
					dirty = false
				case b == '\r' || b == '\n':
					if len(t.input) > 0 {
						toSend = append([]byte(nil), t.input...)
						t.input = t.input[:0]
						t.redrawInputLocked()
						dirty = false
					}
				case b == 0x7f || b == 0x08:
					for len(t.input) > 0 && (t.input[len(t.input)-1]&0xc0) == 0x80 {
						t.input = t.input[:len(t.input)-1]
					}
					if len(t.input) > 0 {
						t.input = t.input[:len(t.input)-1]
					}
					dirty = true
				case b == 0x15:
					t.input = t.input[:0]
					dirty = true
				case b == 0x17:
					for len(t.input) > 0 && t.input[len(t.input)-1] == ' ' {
						t.input = t.input[:len(t.input)-1]
					}
					for len(t.input) > 0 && t.input[len(t.input)-1] != ' ' {
						t.input = t.input[:len(t.input)-1]
					}
					dirty = true
				case b == 0x0c:
					t.querySizeLocked()
					t.fullRedrawLocked()
					dirty = false
				case b >= 0x20 && b != 0x7f:
					if len(t.input) < relayRoomMaxMsg {
						t.input = append(t.input, b)
						dirty = true
					} else {
						tooLong = true
						dirty = false
					}
				}
			}
			t.mu.Unlock()

			if ctrlC {
				return errTUIInt
			}
			if ctrlD {
				return nil
			}
			if tooLong {
				t.PrintSys("message too long (max 1024)")
			}
			if len(toSend) > 0 {
				if sendErr := onLine(toSend); sendErr != nil {
					return sendErr
				}
			}
		}
		if dirty {
			t.mu.Lock()
			t.redrawInputLocked()
			t.mu.Unlock()
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}
