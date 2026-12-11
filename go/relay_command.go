package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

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
			fmt.Fprintf(os.Stderr, "invalid or expired invite (expected tc4. token) - try again (%d left)\n", 3-attempt)
		}
	}
	return relayInvite{}, lastErr
}

func relayReadCA(path string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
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
	passwordPath := fs.String("password-file", "", "private 0600 file containing room join password (default: hidden prompt)")
	relayMap := fs.String("relay-map", defaultDERPMapURL, "trusted HTTPS relay map")
	relayCA := fs.String("relay-ca-file", "", "optional relay/map trusted CA PEM")
	region := fs.Uint("region", 301, "host relay region from trusted map")
	relayOnly := fs.Bool("relay-only", false, "disable direct UDP P2P and stay on encrypted DERP relay")
	p2pLAN := fs.Bool("p2p-lan", false, "opt-in: advertise local LAN/interface IPs for P2P punching")
	invitePath := fs.String("invite-file", "", "client invite copied to private 0600 file (default: hidden prompt)")
	nickFlag := fs.String("nick", "", "client display nickname (required; never derived from OS username)")
	identityPath := fs.String("identity-file", "", "optional 0600 Ed25519 identity seed file (default: ephemeral in memory)")
	trustedPath := fs.String("trusted-peers", "", "optional 0600 file of preverified Ed25519 peer public keys")

	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *region < 1 || *region > 65535 ||
		host && (*invitePath != "" || *nickFlag != "" || *identityPath != "" || *trustedPath != "") {
		return errors.New("invalid relay command arguments")
	}

	var nick string
	var idPriv ed25519.PrivateKey
	var trustedPeers [][32]byte
	if !host {
		if *nickFlag != "" {
			if !validNick([]byte(*nickFlag)) {
				return errors.New("invalid --nick (must be 1-20 printable ASCII chars, no spaces, cannot start with #, @, or *)")
			}
			nick = *nickFlag
		} else {
			var err error
			nick, err = promptVisibleNick()
			if err != nil {
				return err
			}
		}
		if *identityPath != "" {
			var err error
			idPriv, err = loadIdentityFile(*identityPath)
			if err != nil {
				return err
			}
			defer zeroBytes(idPriv)
		}
		if *trustedPath != "" {
			var err error
			trustedPeers, err = loadTrustedPeersFile(*trustedPath)
			if err != nil {
				return err
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	now := time.Now()
	var inv relayInvite
	var outer, inner *tls.Config
	var err error
	if host {
		inv.Region = uint16(*region)
		inv.Expires = uint64(now.Add(7 * 24 * time.Hour).Unix())
		if _, err = rand.Read(inv.AdmissionSecret[:]); err != nil {
			return err
		}
		inner, inv.HostCertPin, err = newRelayTLSHost(now)
	} else {
		inv, err = relayReadInvite(ctx, *invitePath)
		if err == nil {
			inner = relayTLSJoin(inv.HostCertPin)
		}
	}
	if err != nil {
		return err
	}
	defer zeroBytes(inv.AdmissionSecret[:])

	pw, err := relayReadPassword(ctx, *passwordPath, "Room join password (hidden): ", "room join password", minJoinPasswordBytes)
	if err != nil {
		return err
	}
	defer zeroBytes(pw)

	var room *relayRoom
	if host {
		room, err = newRelayRoom(pw)
		if err != nil {
			return err
		}
	}

	outer, err = relayReadCA(*relayCA)
	if err != nil {
		return err
	}
	endpoint, err := relayEndpointForRegion(ctx, *relayMap, inv.Region, outer)
	if err != nil {
		return err
	}
	link, err := openRelayDERP(ctx, endpoint.derpURL, outer)
	if err != nil {
		return err
	}
	defer link.Close()
	if host {
		inv.HostKey = link.LocalKey()
	}

	p2p := newRelayP2PLink(link, host, endpoint, *relayOnly, *p2pLAN)
	defer p2p.Close()
	mux, err := newRelayMux(ctx, p2p, inv, host)
	if err != nil {
		return err
	}
	defer mux.Close()
	fmt.Fprintf(os.Stderr, "DERP relay region %d at %s\n", inv.Region, endpoint.host)

	if host {
		p2p.SetOnStatus(func(peer [32]byte, isP2P bool) {
			label := room.peerLabelForDERP(peer)
			if label == "" {
				label = "peer"
			}
			if isP2P {
				fmt.Fprintf(os.Stderr, "peer %s: P2P\n", label)
			} else {
				fmt.Fprintf(os.Stderr, "peer %s: DERP (fallback)\n", label)
			}
		})
		p2p.SetOnLocalCands(func(payload []byte) {
			room.broadcastP2PCands(payload)
		})
		token, err := inv.encode(time.Now())
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintln(os.Stdout, token); err != nil {
			return err
		}
		slots := make(chan struct{}, 16)
		var handlers sync.WaitGroup
		defer func() {
			_ = mux.Close()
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

	localID, err := newLocalIdentity(idPriv)
	if err != nil {
		return err
	}
	defer localID.Clear()
	fmt.Fprintf(os.Stderr, "local identity key: %s\n", hex.EncodeToString(localID.idPub[:]))

	dial, cancel := context.WithTimeout(ctx, 20*time.Second)
	pipe, _, err := mux.Accept(dial)
	if err != nil {
		cancel()
		return err
	}
	defer pipe.Close()
	c := tls.Client(pipe, inner)
	err = c.HandshakeContext(dial)
	cancel()
	if err != nil {
		return errors.New("relay invite host identity or handshake failed")
	}
	if err = checkRelayTLS(c); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "invite host verified via DERP; hybrid TLS ready")
	err = runRelayRoomClientWithP2P(ctx, c, nick, pw, localID, trustedPeers, os.Stdin, os.Stdout, p2p, inv.HostKey)
	_ = c.Close()
	mux.waitForClientClose(ctx)
	return err
}
