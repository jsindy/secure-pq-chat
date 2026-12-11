package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

const relayHistoryNamespace = "relay-v3"

func relaySameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if sameCleanPath(a, b) {
		return true
	}
	sa, ea := os.Stat(a)
	sb, eb := os.Stat(b)
	return ea == nil && eb == nil && os.SameFile(sa, sb)
}

func relayReadPassword(ctx context.Context, path, prompt, label string, minLen int) ([]byte, error) {
	if path != "" {
		pw, err := readProtectedSecretFile(path, maxPasswordBytes)
		if err != nil {
			return nil, err
		}
		if err := validateSecretBytes(pw, label, minLen); err != nil {
			zeroBytes(pw)
			return nil, err
		}
		return pw, nil
	}
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		pw, err := readHiddenTTY(ctx, prompt, maxPasswordBytes, false)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil, err
			}
			lastErr = err
		} else if verr := validateSecretBytes(pw, label, minLen); verr != nil {
			zeroBytes(pw)
			lastErr = verr
		} else {
			return pw, nil
		}
		if attempt < 3 {
			fmt.Fprintf(os.Stderr, "invalid password (%v) - try again (%d left)\n", lastErr, 3-attempt)
		}
	}
	return nil, lastErr
}

func relayReadInvite(ctx context.Context, path string) (relayInvite, error) {
	if path != "" {
		raw, err := readProtectedSecretFile(path, 512)
		if err != nil {
			return relayInvite{}, err
		}
		clean := stripAllWhitespace(raw)
		zeroBytes(raw)
		inv, err := parseRelayInvite(string(clean), time.Now())
		zeroBytes(clean)
		return inv, err
	}
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		raw, err := readHiddenTTY(ctx, "Private relay invite (hidden): ", relayInviteChars, true)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return relayInvite{}, err
			}
			lastErr = err
		} else {
			inv, perr := parseRelayInvite(string(raw), time.Now())
			zeroBytes(raw)
			if perr == nil {
				return inv, nil
			}
			lastErr = perr
		}
		if attempt < 3 {
			fmt.Fprintf(os.Stderr, "invalid or expired invite (expected tc3. token) - try again (%d left)\n", 3-attempt)
		}
	}
	return relayInvite{}, lastErr
}

func relayReadCA(path string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if path == "" {
		return cfg, nil
	}
	data, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("invalid relay CA PEM")
	}
	cfg.RootCAs = roots
	return cfg, nil
}

func runRelayCommand(args []string) error {
	host := args[0] == "host"
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	passwordPath := fs.String("password-file", "", "private file containing room join password (default: hidden prompt)")
	relayMap := fs.String("relay-map", defaultDERPMapURL, "trusted HTTPS relay map")
	relayCA := fs.String("relay-ca-file", "", "optional relay/map trusted CA PEM")
	region := fs.Uint("region", 301, "host relay region from trusted map")
	invitePath := fs.String("invite-file", "", "client invite copied to private file (default: hidden prompt)")
	nick := fs.String("nick", defaultNick(), "client display nickname")
	archive := fs.String("history-file", "", "host encrypted history archive")
	owner := fs.String("history-key-file", "", "host private history key in separate directory")
	unlockPath := fs.String("history-passphrase-file", "", "host history unlock passphrase file (default: hidden prompt)")
	retentionStr := fs.String("retention", "7d", "host history retention (e.g. 7d, 24h, 0 to disable)")
	if e := fs.Parse(args[1:]); e != nil {
		return e
	}
	retentionSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "retention" {
			retentionSet = true
		}
	})
	if fs.NArg() != 0 || *region < 1 || *region > 65535 || host && *invitePath != "" ||
		!host && (*archive != "" || *owner != "" || *unlockPath != "" || retentionSet) {
		return errors.New("invalid relay command arguments")
	}
	var retention time.Duration
	if host {
		var retErr error
		retention, retErr = parseRetention(*retentionStr)
		if retErr != nil {
			return retErr
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	now := time.Now()
	var inv relayInvite
	var outer, inner *tls.Config
	var e error
	if host {
		inv.Region = uint16(*region)
		inv.Expires = uint64(now.Add(7 * 24 * time.Hour).Unix())
		if _, e = rand.Read(inv.AdmissionSecret[:]); e != nil {
			return e
		}
		inner, inv.HostCertPin, e = newRelayTLSHost(now)
	} else {
		inv, e = relayReadInvite(ctx, *invitePath)
		if e == nil {
			inner = relayTLSJoin(inv.HostCertPin)
		}
	}
	if e != nil {
		return e
	}
	defer zeroBytes(inv.AdmissionSecret[:])
	pw, e := relayReadPassword(ctx, *passwordPath, "Room join password (hidden): ", "room join password", minJoinPasswordBytes)
	if e != nil {
		return e
	}
	defer zeroBytes(pw)
	var room *relayRoom
	if host {
		if (*archive == "") != (*owner == "") || *unlockPath != "" && *archive == "" {
			return errors.New("history archive and owner key must be configured together")
		}
		var unlock []byte
		if *archive != "" {
			if relaySameFile(*archive, *passwordPath) || sameCleanPath(*owner, *passwordPath) || sameCleanPath(*unlockPath, *passwordPath) || sameCleanPath(*unlockPath, *owner) ||
				*unlockPath != "" && validateKeyPathSeparation(*archive, *unlockPath) != nil {
				return errors.New("history credentials must be separate")
			}
			unlock, e = relayReadPassword(ctx, *unlockPath, "History unlock passphrase (hidden): ", "history unlock passphrase", minJoinPasswordBytes)
			if e != nil {
				return e
			}
			defer zeroBytes(unlock)
		}
		hist, err := openHistoryStore(historyConfig{ArchivePath: *archive, KeyFilePath: *owner, ServerName: relayHistoryNamespace,
			UnlockPassphrase: unlock, JoinPassword: pw, Limit: 100})
		if err != nil {
			return err
		}
		defer hist.Close()
		if err := hist.SetRetention(retention); err != nil {
			return err
		}
		if retention == 0 {
			fmt.Fprintln(os.Stderr, "history retention: disabled")
		} else {
			fmt.Fprintf(os.Stderr, "history retention: %s\n", *retentionStr)
		}
		room, e = newRelayRoom(pw, hist)
		if e != nil {
			return e
		}
	}
	outer, e = relayReadCA(*relayCA)
	if e != nil {
		return e
	}
	endpoint, e := relayEndpointForRegion(ctx, *relayMap, inv.Region, outer)
	if e != nil {
		return e
	}
	link, e := openRelayDERP(ctx, endpoint.derpURL, outer)
	if e != nil {
		return e
	}
	defer link.Close()
	if host {
		inv.HostKey = link.LocalKey()
	}
	p2p := newRelayP2PLink(link, inv.AdmissionSecret, host, endpoint)
	defer p2p.Close()
	mux, e := newRelayMux(ctx, p2p, inv, host)
	if e != nil {
		return e
	}
	defer mux.Close()
	fmt.Fprintf(os.Stderr, "DERP relay region %d at %s\n", inv.Region, endpoint.host)
	if host {
		p2p.SetOnStatus(func(peer [32]byte, isP2P bool, addr string) {
			name := room.nickForPeer(peer)
			if name == "" {
				name = "peer"
			}
			if isP2P {
				fmt.Fprintf(os.Stderr, "peer %s: P2P (%s)\n", name, addr)
			} else {
				fmt.Fprintf(os.Stderr, "peer %s: DERP (fallback)\n", name)
			}
		})
		token, err := inv.encode(time.Now())
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintln(os.Stdout, token); err != nil {
			return err
		}
		// Bound simultaneous TLS negotiations before entering the room layer.
		slots := make(chan struct{}, 16)
		var handlers sync.WaitGroup
		defer func() {
			_ = mux.Close() // Break all pipe I/O before waiting and closing the archive.
			handlers.Wait()
		}()
		for {
			pipe, peerPub, err := mux.Accept(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			select {
			case slots <- struct{}{}:
				handlers.Add(1)
				go func() {
					defer handlers.Done()
					defer func() { <-slots }()
					defer pipe.Close()
					tlsConn := tls.Server(pipe, inner)
					d, cancel := context.WithTimeout(ctx, 20*time.Second)
					e := tlsConn.HandshakeContext(d)
					cancel()
					if e == nil && checkRelayTLS(tlsConn) == nil {
						room.servePeer(ctx, tlsConn, peerPub, p2p)
					}
				}()
			default:
				pipe.Close()
			}
		}
	}
	dial, cancel := context.WithTimeout(ctx, 20*time.Second)
	pipe, _, e := mux.Accept(dial)
	if e != nil {
		cancel()
		return e
	}
	defer pipe.Close()
	c := tls.Client(pipe, inner)
	e = c.HandshakeContext(dial)
	cancel()
	if e != nil {
		return errors.New("relay invite host identity or handshake failed")
	}
	if e = checkRelayTLS(c); e != nil {
		return e
	}
	fmt.Fprintln(os.Stderr, "invite host verified via DERP; hybrid TLS ready")
	err := runRelayRoomClientWithP2P(ctx, c, *nick, pw, os.Stdin, os.Stdout, p2p, inv.HostKey)
	_ = c.Close()
	mux.waitForClientClose(ctx)
	return err
}
