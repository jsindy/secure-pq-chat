// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Minimal post-quantum P2P IRC-like chat over Tailscale's userspace WireGuard
// data plane (ML-KEM-768 + X25519 + 256-bit PSK) with automatic NAT traversal,
// mandatory server-name/password authentication, zero client disk logging, and
// opt-in post-quantum encrypted host public-channel history.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
	"tailscale.com/types/logger"
)

const clientPingInterval = 30 * time.Second

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "host" || os.Args[1] == "join") {
		if err := runRelayCommand(os.Args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "relay chat: %v\n", err)
			os.Exit(1)
		}
		return
	}
	flagNick := flag.String("nick", defaultNick(), "chat nickname")
	flagServerName := flag.String("server-name", "", "explicit room server name (required on both host and client)")
	flagPasswordFile := flag.String("password-file", "", "protected file (chmod 0600) containing the room join password (otherwise hidden TTY prompt)")
	flagJoin := flag.Bool("join", false, "join a room by reading the invite from a no-echo prompt (or stdin)")
	flagDERP := flag.String("derp", "", "custom DERP map URL (default: "+defaultDERPMapURL+")")
	flagVerbose := flag.Bool("v", false, "enable verbose network debug logging (never logs chat content or secrets)")
	flagHistoryFile := flag.String("history-file", "", "host only: opt-in encrypted public-channel history archive path (mode 0600)")
	flagHistoryKeyFile := flag.String("history-key-file", "", "host only: separate protected 256-bit history key file (must not be in archive directory)")
	flagHistoryPassFile := flag.String("history-passphrase-file", "", "host only: protected file (chmod 0600) containing independent history unlock passphrase")
	flagHistoryLimit := flag.Int("history-limit", defaultHistoryLimit, "host only: maximum public history messages replayed per channel (1-1000)")
	flagRetention := flag.String("retention", "7d", "host only: public history retention (e.g. 7d, 24h, 0 to disable)")
	flagGenHistoryKey := flag.String("gen-history-key", "", "generate a new 256-bit history key file (chmod 0600) at path and exit")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage:\n  secure-pq-chat host [flags]                       Start relay chat and print a private invite\n  secure-pq-chat join [flags]                       Join with an invite and separate password\n\nLegacy WireGuard mode:\n")
		fmt.Fprintf(os.Stderr, "  secure-pq-chat -server-name <name> [flags]       Host a PQ-encrypted authenticated chat room\n")
		fmt.Fprintf(os.Stderr, "  secure-pq-chat -join -server-name <name> [flags] Join a room (hidden prompts for invite and password)\n")
		fmt.Fprintf(os.Stderr, "  secure-pq-chat -gen-history-key <path>           Generate a separate 256-bit host history key (0600)\n\n")
		fmt.Fprintf(os.Stderr, "Passwords and history unlock passphrases are never accepted as CLI arguments,\n")
		fmt.Fprintf(os.Stderr, "environment variables, or embedded in invites.\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *flagGenHistoryKey != "" {
		if err := generateHistoryKeyFile(*flagGenHistoryKey); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "wrote 256-bit history key (mode 0600) to %s\n", *flagGenHistoryKey)
		return
	}

	if flag.NArg() > 1 {
		flag.Usage()
		os.Exit(2)
	}

	serverName, err := validateServerName(*flagServerName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: -server-name is required: %v\n", err)
		os.Exit(2)
	}

	var logf logger.Logf = logger.Discard
	if *flagVerbose {
		logf = log.Printf
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
	}()

	var invite inviteAddr
	var joinIn io.Reader = os.Stdin
	switch {
	case *flagJoin:
		invite, joinIn, err = readInviteSecret(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case flag.NArg() == 1:
		invite = inviteAddr(strings.TrimSpace(flag.Arg(0)))
		if invite == "" {
			fmt.Fprintln(os.Stderr, "error: empty invite")
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "note: passing the invite as an argument exposes the PSK in shell history/ps; prefer -join or TAILCAT_INVITE")
	case os.Getenv("TAILCAT_INVITE") != "":
		invite = inviteAddr(strings.TrimSpace(os.Getenv("TAILCAT_INVITE")))
		if invite == "" {
			fmt.Fprintln(os.Stderr, "error: empty TAILCAT_INVITE")
			os.Exit(1)
		}
	}

	isClient := invite != ""
	if isClient && (*flagHistoryFile != "" || *flagHistoryKeyFile != "" || *flagHistoryPassFile != "") {
		fmt.Fprintln(os.Stderr, "error: clients keep messages in memory only and do not accept host history flags")
		os.Exit(2)
	}

	var password []byte
	if *flagPasswordFile != "" {
		password, err = readProtectedSecretFile(*flagPasswordFile, maxPasswordBytes)
	} else {
		password, err = readHiddenSecret(ctx, "room password (hidden): ", maxPasswordBytes)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer zeroBytes(password)
	if err := validateSecretBytes(password, "room password", minJoinPasswordBytes); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	if !isClient {
		retention, retErr := parseRetention(*flagRetention)
		if retErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", retErr)
			os.Exit(2)
		}
		histCfg := historyConfig{
			ArchivePath:  *flagHistoryFile,
			ServerName:   serverName,
			KeyFilePath:  *flagHistoryKeyFile,
			JoinPassword: password,
			Limit:        *flagHistoryLimit,
			Retention:    retention,
			RetentionSet: true,
		}
		var histPass []byte
		if histCfg.ArchivePath != "" {
			if histCfg.KeyFilePath == "" || sameCleanPath(histCfg.KeyFilePath, *flagPasswordFile) {
				fmt.Fprintln(os.Stderr, "error: -history-file requires -history-key-file (separate protected key file)")
				os.Exit(2)
			}
			if *flagHistoryPassFile != "" {
				if sameCleanPath(*flagHistoryPassFile, *flagPasswordFile) ||
					sameCleanPath(*flagHistoryPassFile, *flagHistoryKeyFile) ||
					sameCleanPath(*flagHistoryPassFile, *flagHistoryFile) ||
					validateKeyPathSeparation(*flagHistoryFile, *flagHistoryPassFile) != nil {
					fmt.Fprintln(os.Stderr, "error: -history-passphrase-file must be distinct from password, key, and archive files")
					os.Exit(2)
				}
				histPass, err = readProtectedSecretFile(*flagHistoryPassFile, maxPasswordBytes)
			} else {
				histPass, err = readHiddenSecret(ctx, "history unlock passphrase (hidden): ", maxPasswordBytes)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			defer zeroBytes(histPass)
			histCfg.UnlockPassphrase = histPass
		}
		err = runHost(ctx, *flagNick, serverName, password, histCfg, *flagDERP, *flagVerbose, logf)
	} else {
		err = runJoin(ctx, *flagNick, serverName, password, invite, *flagDERP, *flagVerbose, logf, joinIn)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func sameCleanPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if ai, e1 := os.Stat(a); e1 == nil {
		if bi, e2 := os.Stat(b); e2 == nil && os.SameFile(ai, bi) {
			return true
		}
	}
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	return filepath.Clean(aa) == filepath.Clean(bb)
}

func readInviteSecret(ctx context.Context) (inviteAddr, io.Reader, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		st, _ := term.GetState(fd)
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-ctx.Done():
				if st != nil {
					_ = term.Restore(fd, st)
				}
				fmt.Fprintln(os.Stderr)
				os.Exit(130)
			case <-done:
			}
		}()
		fmt.Fprint(os.Stderr, "invite (hidden): ")
		raw, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			zeroBytes(raw)
			return "", nil, fmt.Errorf("reading invite: %w", err)
		}
		inv := inviteAddr(strings.TrimSpace(string(raw)))
		zeroBytes(raw)
		if inv == "" {
			return "", nil, errors.New("empty invite")
		}
		return inv, os.Stdin, nil
	}
	br := bufio.NewReaderSize(os.Stdin, maxLineBytes)
	line, oversized, err := readBoundedLine(br, maxInviteChars)
	if err != nil {
		return "", nil, fmt.Errorf("reading invite from stdin: %w", err)
	}
	if oversized {
		return "", nil, errors.New("invite too long")
	}
	inv := inviteAddr(strings.TrimSpace(line))
	if inv == "" {
		return "", nil, errors.New("empty invite")
	}
	return inv, br, nil
}

func runHost(ctx context.Context, nick, serverName string, password []byte, histCfg historyConfig, derpURL string, verbose bool, logf logger.Logf) error {
	hist, err := openHistoryStore(histCfg)
	if err != nil {
		return err
	}
	defer hist.Close()
	zeroBytes(histCfg.UnlockPassphrase)

	fmt.Println("starting post-quantum chat room...")
	srv := &tunnelServer{DERPMapURL: derpURL, Logf: logf}
	defer srv.Close()

	ln, err := srv.Listen(ctx, chatPort)
	if err != nil {
		return err
	}
	defer ln.Close()

	hub, err := newChatHub(hubConfig{
		PeerKey:    srv.PeerKey,
		BanPeer:    srv.BanPeer,
		ServerName: serverName,
		Password:   password,
		History:    hist,
	})
	if err != nil {
		return err
	}
	localPass := append([]byte(nil), password...)
	zeroBytes(password)

	defer func() {
		hub.Close()
		time.Sleep(300 * time.Millisecond) // allow TCP FINs to flush before engine teardown
	}()
	go hub.Serve(ln)

	invite := srv.Invite()
	fmt.Println()
	fmt.Printf("server:     %s\n", serverName)
	fmt.Printf("encryption: %s\n", cipherDesc)
	fmt.Printf("bootstrap:  %s (auto-upgrades to direct UDP P2P; no firewall ports needed)\n", srv.RegionName())
	if histCfg.ArchivePath != "" {
		fmt.Printf("history:    encrypted public-channel archive enabled (limit %d/channel)\n", hist.Limit())
	} else {
		fmt.Printf("history:    in-memory public-channel buffer only (limit %d/channel)\n", hist.Limit())
	}
	fmt.Printf("invite:     %s\n\n", invite)
	fmt.Printf("share the invite, server name, and room password out-of-band (password is NOT in invite):\n")
	fmt.Printf("  secure-pq-chat -join -server-name %s -nick <name>\n\n", serverName)
	fmt.Printf("type /help for IRC commands.\n")

	localConn := hub.AttachLocal(srv.PublicKey())
	defer localConn.Close()

	client := &chatClient{
		Conn:         localConn,
		Nick:         nick,
		ServerName:   serverName,
		AuthPassword: localPass,
		Invite:       invite,
		StatusFn:     srv.PeerStatus,
		KickFn:       hub.Kick,
		DisableRaw:   verbose,
	}
	return client.Run(ctx)
}

func runJoin(ctx context.Context, nick, serverName string, password []byte, invite inviteAddr, derpURL string, verbose bool, logf logger.Logf, in io.Reader) error {
	if _, err := parseInvite(invite); err != nil {
		return err
	}
	fmt.Printf("connecting to %s over %s...\n", serverName, cipherDesc)
	tc := &tunnelClient{Invite: invite, DERPMapURL: derpURL, Logf: logf}
	defer tc.Close()

	dialCtx, dialCancel := context.WithTimeout(ctx, 30*time.Second)
	conn, err := tc.Dial(dialCtx, chatPort)
	dialCancel()
	if err != nil {
		return err
	}
	defer conn.Close()

	authPass := append([]byte(nil), password...)
	zeroBytes(password)

	client := &chatClient{
		Conn:         conn,
		Nick:         nick,
		ServerName:   serverName,
		AuthPassword: authPass,
		StatusFn:     tc.PeerStatus,
		In:           in,
		DisableRaw:   verbose,
		PaceWrites:   true,
	}
	return client.Run(ctx)
}

func defaultNick() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return sanitizeNick(u.Username)
	}
	return "anon"
}

// --- Interactive IRC terminal client (strictly in-memory; never writes chat to disk) ---

type chatClient struct {
	Conn         net.Conn
	Nick         string
	ServerName   string
	AuthPassword []byte
	Invite       inviteAddr
	StatusFn     func() []peerInfo
	KickFn       func(nick string, ban bool) error
	In           io.Reader
	Out          io.Writer
	DisableRaw   bool
	PaceWrites   bool
	PingInterval time.Duration // defaults to clientPingInterval

	mu          sync.Mutex
	writeMu     sync.Mutex
	paceTokens  float64
	paceLast    time.Time
	pingEvery   time.Duration
	nick        string
	currentChan string
	joinedChans map[string]bool
	memHistory  []string // bounded in-memory display history; never persisted to disk
	terminal    *term.Terminal
}

type stdioRW struct {
	r io.Reader
	w io.Writer
}

func (s stdioRW) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s stdioRW) Write(p []byte) (int, error) { return s.w.Write(p) }

func (c *chatClient) authenticate(br *bufio.Reader) error {
	defer func() {
		zeroBytes(c.AuthPassword)
		c.AuthPassword = nil
	}()
	authLine, err := encodeAuthLine(c.ServerName, c.AuthPassword)
	if err != nil {
		return err
	}
	_ = c.Conn.SetWriteDeadline(time.Now().Add(authDeadline))
	if _, err := io.WriteString(c.Conn, authLine); err != nil {
		return fmt.Errorf("sending authentication: %w", err)
	}
	_ = c.Conn.SetReadDeadline(time.Now().Add(authDeadline))
	resp, oversized, err := readBoundedLine(br, maxAuthLineBytes)
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}
	if oversized {
		return errors.New("authentication failed: oversized server response")
	}
	gotServer, ok := parseAuthOK(resp)
	if !ok {
		if msg, parsed := parseLine(resp); parsed && msg.Cmd == "ERR" && msg.Trailing != "" {
			return errors.New(msg.Trailing)
		}
		return errors.New("authentication failed")
	}
	if gotServer != c.ServerName {
		return errors.New("authentication failed: server name mismatch")
	}
	return nil
}

func (c *chatClient) Run(ctx context.Context) error {
	if c.In == nil {
		c.In = os.Stdin
	}
	if c.Out == nil {
		c.Out = os.Stdout
	}
	c.nick = sanitizeNick(c.Nick)
	c.currentChan = defaultChannel
	c.joinedChans = map[string]bool{defaultChannel: true}

	br := bufio.NewReaderSize(c.Conn, maxLineBytes)
	if err := c.authenticate(br); err != nil {
		c.Conn.Close()
		return err
	}

	stopWinch := make(chan struct{})
	defer close(stopWinch)

	if !c.DisableRaw {
		if inFile, ok := c.In.(*os.File); ok {
			if outFile, ok2 := c.Out.(*os.File); ok2 && term.IsTerminal(int(inFile.Fd())) && term.IsTerminal(int(outFile.Fd())) {
				fd := int(inFile.Fd())
				outFd := int(outFile.Fd())
				if oldState, err := term.MakeRaw(fd); err == nil {
					defer term.Restore(fd, oldState)
					t := term.NewTerminal(stdioRW{r: inFile, w: outFile}, c.prompt())
					if w, h, err := term.GetSize(outFd); err == nil && w > 0 && h > 0 {
						_ = t.SetSize(w, h)
					}
					c.terminal = t
					go watchTermResize(outFd, t, &c.mu, stopWinch)
				}
			}
		}
	}

	c.pingEvery = c.PingInterval
	if c.pingEvery <= 0 {
		c.pingEvery = clientPingInterval
	}

	if err := c.send(ircMsg{Cmd: "NICK", Params: []string{c.nick}}); err != nil {
		return fmt.Errorf("sending nick: %w", err)
	}

	pingStop := make(chan struct{})
	defer close(pingStop)
	go func() {
		t := time.NewTicker(c.pingEvery)
		defer t.Stop()
		for {
			select {
			case <-pingStop:
				return
			case <-t.C:
				if err := c.send(ircMsg{Cmd: "PING"}); err != nil {
					return
				}
			}
		}
	}()

	remoteDone := make(chan error, 1)
	go func() { remoteDone <- c.readLoop(br) }()

	inputDone := make(chan error, 1)
	go func() { inputDone <- c.inputLoop() }()

	select {
	case <-ctx.Done():
		c.gracefulQuit(remoteDone)
		return nil
	case err := <-inputDone:
		c.gracefulQuit(remoteDone)
		return err
	case err := <-remoteDone:
		c.printf("* disconnected from room")
		c.Conn.Close()
		return err
	}
}

func watchTermResize(fd int, t *term.Terminal, mu *sync.Mutex, stop <-chan struct{}) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	defer signal.Stop(ch)
	for {
		select {
		case <-stop:
			return
		case <-ch:
			if w, h, err := term.GetSize(fd); err == nil && w > 0 && h > 0 {
				mu.Lock()
				_ = t.SetSize(w, h)
				mu.Unlock()
			}
		}
	}
}

// gracefulQuit sends QUIT without blocking exit on a dead connection and
// waits briefly for readLoop to observe EOF so FIN flushes before teardown.
func (c *chatClient) gracefulQuit(remoteDone <-chan error) {
	go func() { _ = c.send(ircMsg{Cmd: "QUIT"}) }()
	select {
	case <-remoteDone:
	case <-time.After(500 * time.Millisecond):
	}
	c.Conn.Close()
}

func (c *chatClient) prompt() string { return fmt.Sprintf("[%s] > ", c.currentChan) }

func (c *chatClient) updatePrompt() {
	c.mu.Lock()
	t, p := c.terminal, c.prompt()
	c.mu.Unlock()
	if t != nil {
		t.SetPrompt(p)
	}
}

func (c *chatClient) recordMemoryLine(line string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.memHistory) >= maxHistoryLimit {
		copy(c.memHistory, c.memHistory[1:])
		c.memHistory[len(c.memHistory)-1] = line
	} else {
		c.memHistory = append(c.memHistory, line)
	}
}

func (c *chatClient) printf(format string, args ...any) {
	msg := sanitizeText(fmt.Sprintf(format, args...))
	out := fmt.Sprintf("[%s] %s\n", time.Now().Format("15:04"), msg)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.terminal != nil {
		_, _ = c.terminal.Write([]byte(out))
		return
	}
	_, _ = io.WriteString(c.Out, out)
}

func (c *chatClient) send(msg ircMsg) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.PaceWrites && msg.Cmd != "PING" && msg.Cmd != "QUIT" {
		now := time.Now()
		if c.paceLast.IsZero() {
			c.paceTokens = 10
			c.paceLast = now
		} else {
			c.paceTokens = min(10.0, c.paceTokens+now.Sub(c.paceLast).Seconds()*4.0)
			c.paceLast = now
		}
		if c.paceTokens < 1.0 {
			wait := time.Duration((1.0 - c.paceTokens) / 4.0 * float64(time.Second))
			time.Sleep(wait)
			c.paceTokens = 0
			c.paceLast = time.Now()
		} else {
			c.paceTokens -= 1.0
		}
	}
	_ = c.Conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(c.Conn, msg.encode())
	return err
}

func (c *chatClient) readLoop(br *bufio.Reader) error {
	readTimeout := 2*c.pingEvery + 10*time.Second
	for {
		_ = c.Conn.SetReadDeadline(time.Now().Add(readTimeout))
		line, oversized, err := readBoundedLine(br, maxLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if oversized {
			continue
		}
		if msg, ok := parseLine(line); ok {
			c.handleServerMessage(msg)
		}
	}
}

func (c *chatClient) handleServerMessage(msg ircMsg) {
	switch msg.Cmd {
	case "WELCOME":
		c.mu.Lock()
		if len(msg.Params) >= 1 {
			c.nick = msg.Params[0]
		}
		nick := c.nick
		c.mu.Unlock()
		fp := ""
		if len(msg.Params) >= 2 {
			fp = " (key: " + msg.Params[1] + ")"
		}
		c.printf("* connected as %s%s — encryption: %s", nick, fp, cipherDesc)

	case "JOIN":
		if len(msg.Params) >= 2 {
			ch, nick := msg.Params[0], msg.Params[1]
			fp := ""
			if len(msg.Params) >= 3 {
				fp = " (" + msg.Params[2] + ")"
			}
			c.mu.Lock()
			if nick == c.nick {
				c.joinedChans[ch] = true
				c.currentChan = ch
			}
			c.mu.Unlock()
			c.updatePrompt()
			c.printf("* %s%s joined %s", nick, fp, ch)
		}

	case "PART":
		if len(msg.Params) >= 2 {
			ch, nick := msg.Params[0], msg.Params[1]
			c.mu.Lock()
			if nick == c.nick {
				delete(c.joinedChans, ch)
				if c.currentChan == ch {
					c.currentChan = defaultChannel
					for other := range c.joinedChans {
						c.currentChan = other
						break
					}
				}
			}
			c.mu.Unlock()
			c.updatePrompt()
			c.printf("* %s left %s", nick, ch)
		}

	case "QUIT":
		if len(msg.Params) >= 1 {
			c.printf("* %s disconnected", msg.Params[0])
		}

	case "NICK":
		if len(msg.Params) >= 2 {
			oldNick, newNick := msg.Params[0], msg.Params[1]
			c.mu.Lock()
			if oldNick == c.nick {
				c.nick = newNick
			}
			c.mu.Unlock()
			c.printf("* %s is now known as %s", oldNick, newNick)
		}

	case "MSG":
		if len(msg.Params) >= 2 {
			target, from := msg.Params[0], msg.Params[1]
			if strings.HasPrefix(target, "#") {
				formatted := fmt.Sprintf("[%s] <%s> %s", target, from, msg.Trailing)
				c.recordMemoryLine(formatted)
				c.printf("%s", formatted)
			} else {
				c.mu.Lock()
				me := c.nick
				c.mu.Unlock()
				if from == me {
					c.printf("[DM -> %s] %s", target, msg.Trailing)
				} else {
					c.printf("[DM <- %s] %s", from, msg.Trailing)
				}
			}
		}

	case "ME":
		if len(msg.Params) >= 2 {
			formatted := fmt.Sprintf("[%s] * %s %s", msg.Params[0], msg.Params[1], msg.Trailing)
			c.recordMemoryLine(formatted)
			c.printf("%s", formatted)
		}

	case "HIST":
		if len(msg.Params) >= 4 {
			ch, tsStr, kind, nick := msg.Params[0], msg.Params[1], msg.Params[2], msg.Params[3]
			tsLabel := "history"
			if ts, err := strconv.ParseInt(tsStr, 10, 64); err == nil && ts > 0 {
				tsLabel = "history " + time.Unix(ts, 0).Format("2006-01-02 15:04")
			}
			var formatted string
			if kind == "ME" {
				formatted = fmt.Sprintf("[%s] (%s) * %s %s", ch, tsLabel, nick, msg.Trailing)
			} else {
				formatted = fmt.Sprintf("[%s] (%s) <%s> %s", ch, tsLabel, nick, msg.Trailing)
			}
			c.recordMemoryLine(formatted)
			c.printf("%s", formatted)
		}

	case "TOPIC":
		if len(msg.Params) >= 2 {
			ch, by := msg.Params[0], msg.Params[1]
			if by == "*" {
				c.printf("[%s] topic: %s", ch, msg.Trailing)
			} else {
				c.printf("[%s] topic set by %s: %s", ch, by, msg.Trailing)
			}
		}

	case "NAMES":
		if len(msg.Params) >= 1 {
			c.printf("[%s] users: %s", msg.Params[0], msg.Trailing)
		}

	case "LIST":
		c.printf("* channels: %s", msg.Trailing)

	case "ERR":
		c.printf("! %s", msg.Trailing)
	}
}

func (c *chatClient) inputLoop() error {
	if c.terminal != nil {
		for {
			line, err := c.terminal.ReadLine()
			if err != nil && !errors.Is(err, term.ErrPasteIndicator) {
				return nil
			}
			if c.handleInput(line) {
				return nil
			}
		}
	}
	br := bufio.NewReaderSize(c.In, maxLineBytes)
	for {
		line, oversized, err := readBoundedLine(br, maxLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if oversized {
			c.printf("! input line too long (max %d bytes)", maxTextBytes)
			continue
		}
		if c.handleInput(line) {
			return nil
		}
	}
}

func (c *chatClient) handleInput(raw string) (quit bool) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return false
	}
	if !strings.HasPrefix(line, "/") {
		c.mu.Lock()
		ch := c.currentChan
		c.mu.Unlock()
		_ = c.send(ircMsg{Cmd: "MSG", Params: []string{ch}, Trailing: clipUTF8(line, maxTextBytes)})
		return false
	}

	parts := strings.SplitN(line[1:], " ", 2)
	cmd := strings.ToLower(parts[0])
	arg := ""
	if len(parts) == 2 {
		arg = strings.TrimSpace(parts[1])
	}

	switch cmd {
	case "quit", "exit", "q":
		return true

	case "help", "h":
		help := "commands: /nick <name> | /join <#chan> | /part [#chan] | /channels | /names | /msg <nick> <text> | /me <action> | /topic [text] | /history | /peers | /quit"
		if c.Invite != "" {
			help += " | /invite | /kick <nick> | /ban <nick>"
		}
		c.printf("%s", help)

	case "history":
		c.mu.Lock()
		lines := append([]string(nil), c.memHistory...)
		c.mu.Unlock()
		if len(lines) == 0 {
			c.printf("* no in-memory public history yet")
			return false
		}
		for _, hl := range lines {
			c.printf("%s", hl)
		}

	case "nick":
		if arg == "" {
			c.printf("! usage: /nick <name>")
			return false
		}
		_ = c.send(ircMsg{Cmd: "NICK", Params: []string{strings.Fields(arg)[0]}})

	case "join", "j":
		if arg == "" {
			c.printf("! usage: /join <#channel>")
			return false
		}
		ch, err := normalizeChannel(strings.Fields(arg)[0])
		if err != nil {
			c.printf("! %v", err)
			return false
		}
		c.mu.Lock()
		already := c.joinedChans[ch]
		if already {
			c.currentChan = ch
		}
		c.mu.Unlock()
		if already {
			c.updatePrompt()
			c.printf("* switched active channel to %s", ch)
			return false
		}
		_ = c.send(ircMsg{Cmd: "JOIN", Params: []string{ch}})

	case "part", "leave":
		c.mu.Lock()
		ch := c.currentChan
		c.mu.Unlock()
		if arg != "" {
			var err error
			ch, err = normalizeChannel(strings.Fields(arg)[0])
			if err != nil {
				c.printf("! %v", err)
				return false
			}
		}
		_ = c.send(ircMsg{Cmd: "PART", Params: []string{ch}})

	case "names", "who", "users":
		c.mu.Lock()
		ch := c.currentChan
		c.mu.Unlock()
		if arg != "" {
			var err error
			ch, err = normalizeChannel(strings.Fields(arg)[0])
			if err != nil {
				c.printf("! %v", err)
				return false
			}
		}
		_ = c.send(ircMsg{Cmd: "NAMES", Params: []string{ch}})

	case "channels", "list":
		_ = c.send(ircMsg{Cmd: "LIST"})

	case "msg", "dm", "w":
		dm := strings.SplitN(arg, " ", 2)
		if len(dm) < 2 || strings.TrimSpace(dm[1]) == "" {
			c.printf("! usage: /msg <nick> <message>")
			return false
		}
		_ = c.send(ircMsg{Cmd: "MSG", Params: []string{dm[0]}, Trailing: clipUTF8(dm[1], maxTextBytes)})

	case "me":
		if arg == "" {
			c.printf("! usage: /me <action>")
			return false
		}
		c.mu.Lock()
		ch := c.currentChan
		c.mu.Unlock()
		_ = c.send(ircMsg{Cmd: "ME", Params: []string{ch}, Trailing: clipUTF8(arg, maxTextBytes)})

	case "topic":
		c.mu.Lock()
		ch := c.currentChan
		c.mu.Unlock()
		_ = c.send(ircMsg{Cmd: "TOPIC", Params: []string{ch}, Trailing: clipUTF8(arg, maxTopicBytes)})

	case "invite":
		if c.Invite == "" {
			c.printf("! only the room host has the invite address")
			return false
		}
		c.printf("invite: %s", c.Invite)

	case "kick", "ban":
		if c.KickFn == nil {
			c.printf("! only the room host can %s users", cmd)
			return false
		}
		if arg == "" {
			c.printf("! usage: /%s <nick>", cmd)
			return false
		}
		target := strings.Fields(arg)[0]
		if err := c.KickFn(target, cmd == "ban"); err != nil {
			c.printf("! %v", err)
			return false
		}
		if cmd == "ban" {
			c.printf("* banned %s's current session key (restart room to rotate the shared invite PSK)", target)
		} else {
			c.printf("* kicked %s", target)
		}

	case "peers", "status":
		if c.StatusFn == nil {
			c.printf("* status unavailable")
			return false
		}
		peers := c.StatusFn()
		if len(peers) == 0 {
			c.printf("* no handshaked remote peers yet")
			return false
		}
		for _, p := range peers {
			path := "connecting..."
			if p.DirectAddr != "" {
				path = "direct UDP P2P (" + p.DirectAddr + ")"
			} else if p.Relay != "" {
				path = "DERP relay (" + p.Relay + ")"
			}
			c.printf("* peer %s — %s — %s (last handshake %s ago)",
				keyFingerprint(p.Key), path, cipherDesc, time.Since(p.LastHandshake).Truncate(time.Second))
		}

	default:
		c.printf("! unknown command /%s (type /help)", cmd)
	}
	return false
}
