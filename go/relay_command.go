package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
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

func relayReadInvite(ctx context.Context, path string) (relayInvite, []byte, [relayRoomKeyBytes]byte, bool, error) {
	if path != "" {
		raw, err := readProtectedSecretFile(path, 512)
		if err != nil {
			return relayInvite{}, nil, [relayRoomKeyBytes]byte{}, false, err
		}
		clean := stripAllWhitespace(raw)
		zeroBytes(raw)
		inv, rk, hasRK, err := parseRelayInviteWithRoomKey(string(clean), time.Now())
		var bare []byte
		if err == nil && len(clean) >= relayInviteChars {
			bare = append([]byte(nil), clean[:relayInviteChars]...)
		}
		zeroBytes(clean)
		return inv, bare, rk, hasRK, err
	}
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		raw, err := readHiddenTTY(ctx, "Private relay invite (hidden): ", relayInviteInputMaxChars, true)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return relayInvite{}, nil, [relayRoomKeyBytes]byte{}, false, err
			}
			lastErr = err
		} else {
			inv, rk, hasRK, perr := parseRelayInviteWithRoomKey(string(raw), time.Now())
			var bare []byte
			if perr == nil && len(raw) >= relayInviteChars {
				bare = append([]byte(nil), raw[:relayInviteChars]...)
			}
			zeroBytes(raw)
			if perr == nil {
				return inv, bare, rk, hasRK, nil
			}
			lastErr = perr
		}
		if attempt < 3 {
			fmt.Fprintf(os.Stderr, "invalid or expired invite (expected tc4. token or tc4.<invite>#<server_key>) - try again (%d left)\n", 3-attempt)
		}
	}
	return relayInvite{}, nil, [relayRoomKeyBytes]byte{}, false, lastErr
}

func relayPromptRoomKey(ctx context.Context) ([relayRoomKeyBytes]byte, bool, bool, error) {
	var rk [relayRoomKeyBytes]byte
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return rk, false, false, nil
	}
	for attempt := 1; attempt <= 3; attempt++ {
		if ctx.Err() != nil {
			return rk, false, false, ctx.Err()
		}
		fmt.Fprint(os.Stderr, "Server key? [Enter = generate new, 'none' = manual /verify]: ")
		var line [128]byte
		n := 0
		overflow := false
		var b [1]byte
		for {
			rn, err := os.Stdin.Read(b[:])
			if err != nil || rn != 1 {
				if ctx.Err() != nil {
					zeroBytes(line[:])
					return rk, false, false, ctx.Err()
				}
				break
			}
			if b[0] == '\n' {
				break
			}
			if n < len(line) {
				line[n] = b[0]
				n++
			} else {
				overflow = true
			}
		}
		trimmed := strings.TrimSpace(string(line[:n]))
		zeroBytes(line[:])
		if overflow {
			if attempt < 3 {
				fmt.Fprintf(os.Stderr, "invalid choice (press Enter for new server key, or type 'none') - try again (%d left)\n", 3-attempt)
			}
			continue
		}
		if trimmed == "" {
			if _, err := rand.Read(rk[:]); err != nil {
				return [relayRoomKeyBytes]byte{}, false, false, err
			}
			return rk, true, true, nil
		}
		if strings.EqualFold(trimmed, "none") {
			return [relayRoomKeyBytes]byte{}, false, false, nil
		}
		cand := strings.TrimPrefix(trimmed, "#")
		if parsed, err := parseRoomKey(cand); err == nil {
			return parsed, true, false, nil
		}
		if attempt < 3 {
			fmt.Fprintf(os.Stderr, "invalid choice (press Enter for new server key, or type 'none') - try again (%d left)\n", 3-attempt)
		}
	}
	return [relayRoomKeyBytes]byte{}, false, false, errors.New("invalid server key selection")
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
	passwordPath := fs.String("password-file", "", "optional 0600 file containing server password (host: enables password; join: used if the server requires one)")
	requirePassword := fs.Bool("require-password", false, "host: require a server password in addition to the tc4. invite")
	relayMap := fs.String("relay-map", defaultDERPMapURL, "trusted HTTPS relay map")
	relayCA := fs.String("relay-ca-file", "", "optional relay/map trusted CA PEM")
	region := fs.Uint("region", 301, "host relay region from trusted map")
	relayOnly := fs.Bool("relay-only", false, "disable direct UDP P2P and stay on encrypted DERP relay")
	p2pLAN := fs.Bool("p2p-lan", false, "opt-in: advertise local LAN/interface IPs for P2P punching")
	invitePath := fs.String("invite-file", "", "client invite copied to private 0600 file (default: hidden prompt)")
	nickFlag := fs.String("nick", "", "client display nickname (required; never derived from OS username)")
	channelFlag := fs.String("channel", "", "client channel to open on startup, with or without '#' (#general stays open)")
	channelPwPath := fs.String("channel-password-file", "", "optional 0600 file containing the password for --channel")
	identityPath := fs.String("identity-file", "", "optional 0600 Ed25519 identity seed file (default: ephemeral in memory)")
	trustedPath := fs.String("trusted-peers", "", "optional 0600 file of preverified Ed25519 peer public keys")
	sessionFile := fs.String("session-file", "", "optional 0600 file to save/resume client join settings (never saves password)")
	stateFile := fs.String("state-file", "", "optional 0600 file to save/resume host identity & invite (never saves password)")
	persistent := fs.Bool("persistent", false, "host: never-expiring server whose tc4. invite is reused on every start (requires --state-file)")
	noSave := fs.Bool("no-save", false, "do not load or save session/host state files")

	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *region < 1 || *region > 65535 ||
		host && (*invitePath != "" || *nickFlag != "" || *identityPath != "" || *trustedPath != "" || *sessionFile != "" || *channelFlag != "" || *channelPwPath != "") ||
		!host && (*stateFile != "" || *requirePassword || *persistent) {
		return errors.New("invalid relay command arguments")
	}
	if *persistent && (*stateFile == "" || *noSave) {
		return errors.New("--persistent requires --state-file and cannot be combined with --no-save")
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	startChannel := ""
	if setFlags["channel"] {
		startChannel = "#" + strings.TrimPrefix(*channelFlag, "#")
		if !validChannelName(startChannel) {
			return errors.New("invalid --channel (use #name, 2-32 chars [a-z0-9._-])")
		}
	}
	var channelPassword []byte
	defer func() { zeroBytes(channelPassword) }()
	if *channelPwPath != "" {
		if startChannel == "" {
			return errors.New("--channel-password-file requires --channel")
		}
		var perr error
		if channelPassword, perr = readProtectedSecretFile(*channelPwPath, maxPasswordBytes); perr != nil {
			return perr
		}
		if perr = checkChannelPassword(startChannel, channelPassword); perr != nil {
			return perr
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	isTTY := term.IsTerminal(int(os.Stdin.Fd()))
	now := time.Now()

	var nick string
	var idPriv ed25519.PrivateKey
	var trustedPeers [][32]byte
	var inv relayInvite
	var bareInvite []byte
	var roomKey [relayRoomKeyBytes]byte
	var hasRoomKey bool
	var generatedRoomKey bool
	var derpPriv [32]byte
	var outer, inner *tls.Config
	var err error
	defer zeroBytes(derpPriv[:])
	defer zeroBytes(roomKey[:])
	defer func() { zeroBytes(bareInvite) }()
	defer zeroBytes(inv.AdmissionSecret[:])

	var clientSessionPath string
	var clientSessionsDir string
	var hostStatePath string
	var hostSessionsDir string
	var pendingHostState *savedHostState
	var hostRequirePassword bool
	defer func() {
		if pendingHostState != nil {
			pendingHostState.Clear()
		}
		if inner != nil {
			for i := range inner.Certificates {
				if pk, ok := inner.Certificates[i].PrivateKey.(ed25519.PrivateKey); ok {
					zeroBytes(pk)
				}
			}
		}
	}()

	if host {
		if !*noSave {
			if *stateFile != "" {
				hostStatePath = *stateFile
			} else if isTTY {
				hostSessionsDir, _ = defaultSessionPath("host-sessions")
			}
		}
		resumed := false
		var hostEntries []*savedHostEntry
		if hostStatePath != "" {
			if saved, serr := loadHostStateFile(hostStatePath, now); serr == nil {
				hostEntries = []*savedHostEntry{{
					Path:  hostStatePath,
					State: saved,
					Pin:   sha256.Sum256(saved.TLSCertDER),
				}}
			} else if *persistent {
				// Never replace an unusable persistent identity with a new invite.
				if _, lerr := os.Lstat(hostStatePath); !errors.Is(lerr, os.ErrNotExist) {
					return fmt.Errorf("cannot resume persistent server from existing --state-file: %w", serr)
				}
			}
			if *persistent && len(hostEntries) > 0 && !hostEntries[0].State.Persistent {
				hostEntries[0].Clear()
				return errors.New("--state-file holds an expiring server; use a new path for --persistent")
			}
		} else if hostSessionsDir != "" {
			legacy, _ := defaultSessionPath("host-session")
			hostEntries = listHostStates(hostSessionsDir, legacy, now)
		}
		if len(hostEntries) > 0 {
			picked := 0
			if isTTY && !*persistent {
				lines := make([]string, len(hostEntries))
				for i, e := range hostEntries {
					lines[i] = formatHostSessionLine(e, now)
				}
				picked, err = promptSavedSessionPicker(ctx, true, lines, func(idx int) {
					deletePrivateFile(hostEntries[idx].Path)
					hostEntries[idx].Clear()
					hostEntries = append(hostEntries[:idx], hostEntries[idx+1:]...)
				})
				if err != nil {
					for _, e := range hostEntries {
						e.Clear()
					}
					return err
				}
			}
			if picked >= 0 && picked < len(hostEntries) {
				chosen := hostEntries[picked]
				saved := chosen.State
				if !saved.RequirePassword && (*requirePassword || *passwordPath != "") {
					for _, e := range hostEntries {
						e.Clear()
					}
					return errors.New("cannot add a server password to a passwordless saved host session (start a new server instead)")
				}
				cfg, pin, lerr := loadRelayTLSHost(saved.TLSEd25519Seed, saved.TLSCertDER, now)
				if lerr != nil && *persistent {
					saved.Clear()
					return fmt.Errorf("cannot resume persistent server: %w", lerr)
				} else if lerr != nil {
					fmt.Fprintf(os.Stderr, "warning: could not resume saved host TLS state (%v); starting new server\n", lerr)
				} else {
					inv.Region = saved.Region
					inv.Expires = saved.Expires
					inv.AdmissionSecret = saved.AdmissionSecret
					inv.HostCertPin = pin
					if saved.RequirePassword {
						inv.Flags |= relayInviteFlagRequirePassword
						hostRequirePassword = true
					}
					if saved.Persistent {
						inv.Flags |= relayInviteFlagPersistent
					}
					derpPriv = saved.DERPPriv
					inner = cfg
					if !setFlags["relay-map"] && saved.RelayMap != "" {
						*relayMap = saved.RelayMap
					}
					if !setFlags["relay-ca-file"] && saved.RelayCA != "" {
						*relayCA = saved.RelayCA
					}
					if !setFlags["relay-only"] {
						*relayOnly = saved.RelayOnly
					}
					if !setFlags["p2p-lan"] {
						*p2pLAN = saved.P2PLAN
					}
					hostStatePath = chosen.Path
					resumed = true
					// Update saved_at so resumed room moves to #1 next time.
					saved.SavedAt = uint64(now.Unix())
					_ = saveHostStateFile(hostStatePath, saved)
					fmt.Fprintf(os.Stderr, "resuming saved host session (server %s, region %d, %s)\n",
						roomTagFromPin(pin), inv.Region, formatExpiry(inv.Expires, now))
				}
			}
			for _, e := range hostEntries {
				e.Clear()
			}
		}
		if !resumed {
			hostRequirePassword = *requirePassword || *passwordPath != ""
			inv.Region = uint16(*region)
			if *persistent {
				inv.Flags |= relayInviteFlagPersistent
			} else {
				inv.Expires = uint64(now.Add(7 * 24 * time.Hour).Unix())
			}
			if hostRequirePassword {
				inv.Flags |= relayInviteFlagRequirePassword
			}
			if _, err = rand.Read(inv.AdmissionSecret[:]); err != nil {
				return err
			}
			if _, err = rand.Read(derpPriv[:]); err != nil {
				return err
			}
			var tlsSeed [32]byte
			var certDER []byte
			inner, inv.HostCertPin, tlsSeed, certDER, err = newRelayTLSHostWithState(now, *persistent)
			if err != nil {
				return err
			}
			if hostStatePath == "" && hostSessionsDir != "" {
				hostStatePath = sessionFilePathInDir(hostSessionsDir, inv.HostCertPin)
			}
			if hostStatePath != "" {
				pendingHostState = &savedHostState{
					Region:          inv.Region,
					Expires:         inv.Expires,
					Persistent:      *persistent,
					AdmissionSecret: inv.AdmissionSecret,
					DERPPriv:        derpPriv,
					TLSEd25519Seed:  tlsSeed,
					TLSCertDER:      certDER,
					RelayMap:        *relayMap,
					RelayCA:         *relayCA,
					RelayOnly:       *relayOnly,
					P2PLAN:          *p2pLAN,
					RequirePassword: hostRequirePassword,
					SavedAt:         uint64(now.Unix()),
				}
			} else {
				zeroBytes(certDER)
			}
			zeroBytes(tlsSeed[:])
		}
		if inv.Persistent() && !hostRequirePassword {
			fmt.Fprintln(os.Stderr, "warning: persistent server without a password - anyone who obtains this invite can join until you replace the server")
		}
	} else {
		if !*noSave {
			if *sessionFile != "" {
				clientSessionPath = *sessionFile
			} else if isTTY {
				clientSessionsDir, _ = defaultSessionPath("sessions")
			}
		}
		resumedClient := false
		if *invitePath == "" && (clientSessionPath != "" || clientSessionsDir != "") {
			var cliEntries []*savedClientEntry
			if clientSessionPath != "" {
				if saved, sInv, sRK, sHasRK, serr := loadClientSessionFile(clientSessionPath, now); serr == nil {
					cliEntries = []*savedClientEntry{{
						Path:       clientSessionPath,
						Session:    saved,
						Inv:        sInv,
						RoomKey:    sRK,
						HasRoomKey: sHasRK,
					}}
				}
			} else if clientSessionsDir != "" {
				legacy, _ := defaultSessionPath("client-session")
				cliEntries = listClientSessions(clientSessionsDir, legacy, now)
			}
			if len(cliEntries) > 0 {
				picked := 0
				if isTTY {
					lines := make([]string, len(cliEntries))
					for i, e := range cliEntries {
						lines[i] = formatClientSessionLine(e, now)
					}
					picked, err = promptSavedSessionPicker(ctx, false, lines, func(idx int) {
						deletePrivateFile(cliEntries[idx].Path)
						cliEntries[idx].Clear()
						cliEntries = append(cliEntries[:idx], cliEntries[idx+1:]...)
					})
					if err != nil {
						for _, e := range cliEntries {
							e.Clear()
						}
						return err
					}
				}
				if picked >= 0 && picked < len(cliEntries) {
					chosen := cliEntries[picked]
					inv = chosen.Inv
					roomKey = chosen.RoomKey
					hasRoomKey = chosen.HasRoomKey
					if len(chosen.Session.Invite) >= relayInviteChars {
						bareInvite = append([]byte(nil), chosen.Session.Invite[:relayInviteChars]...)
					}
					if !setFlags["nick"] {
						nick = chosen.Session.Nick
					}
					if !setFlags["relay-map"] && chosen.Session.RelayMap != "" {
						*relayMap = chosen.Session.RelayMap
					}
					if !setFlags["relay-ca-file"] && chosen.Session.RelayCA != "" {
						*relayCA = chosen.Session.RelayCA
					}
					if !setFlags["identity-file"] && chosen.Session.IdentityFile != "" {
						*identityPath = chosen.Session.IdentityFile
					}
					if !setFlags["trusted-peers"] && chosen.Session.TrustedPeers != "" {
						*trustedPath = chosen.Session.TrustedPeers
					}
					if !setFlags["relay-only"] {
						*relayOnly = chosen.Session.RelayOnly
					}
					if !setFlags["p2p-lan"] {
						*p2pLAN = chosen.Session.P2PLAN
					}
					resumedClient = true
				}
				for _, e := range cliEntries {
					e.Clear()
				}
			}
		}

		if *nickFlag != "" {
			if !validNick([]byte(*nickFlag)) {
				return errors.New("invalid --nick (must be 1-20 printable ASCII chars, no spaces, cannot start with #, @, or *)")
			}
			nick = *nickFlag
		} else if nick == "" {
			nick, err = promptVisibleNick()
			if err != nil {
				return err
			}
		}
		if *identityPath != "" {
			idPriv, err = loadIdentityFile(*identityPath)
			if err != nil {
				return err
			}
			defer zeroBytes(idPriv)
		}
		if *trustedPath != "" {
			trustedPeers, err = loadTrustedPeersFile(*trustedPath)
			if err != nil {
				return err
			}
		}
		if !resumedClient {
			inv, bareInvite, roomKey, hasRoomKey, err = relayReadInvite(ctx, *invitePath)
			if err == nil && !hasRoomKey {
				roomKey, hasRoomKey, generatedRoomKey, err = relayPromptRoomKey(ctx)
			}
			if err != nil {
				return err
			}
		}
		inner = relayTLSJoin(inv.HostCertPin)
	}

	var pw []byte
	needPassword := (host && hostRequirePassword) || (!host && inv.RequirePassword())
	if needPassword {
		pw, err = relayReadPassword(ctx, *passwordPath, "Server password (hidden): ", "server password", minJoinPasswordBytes)
		if err != nil {
			return err
		}
		defer zeroBytes(pw)
	} else if !host && *passwordPath != "" {
		fmt.Fprintln(os.Stderr, "note: server does not require a password; ignoring --password-file")
	}

	outer, err = relayReadCA(*relayCA)
	if err != nil {
		return err
	}

	if host {
		room, err := newRelayRoom(pw)
		if err != nil {
			return err
		}
		defer room.Clear()
		printedInvite := false
		backoff := 500 * time.Millisecond
		for ctx.Err() == nil {
			if !inv.Persistent() && time.Now().Unix() >= int64(inv.Expires) {
				fmt.Fprintln(os.Stderr, "host invite expired; shutting down")
				return nil
			}
			endpoint, eerr := relayEndpointForRegion(ctx, *relayMap, inv.Region, outer)
			if eerr != nil {
				if !printedInvite {
					return eerr
				}
			} else {
				link, derr := openRelayDERPWithKey(ctx, endpoint.derpURL, outer, &derpPriv)
				if derr != nil {
					if !printedInvite {
						return derr
					}
				} else {
					inv.HostKey = link.LocalKey()
					p2p := newRelayP2PLink(link, true, endpoint, *relayOnly, *p2pLAN)
					muxCtx, cancelMux := context.WithCancel(context.Background())
					mux, merr := newRelayMux(muxCtx, p2p, inv, true)
					if merr != nil {
						cancelMux()
						_ = p2p.Close()
						_ = link.Close()
						if !printedInvite {
							return merr
						}
					} else {
						backoff = 500 * time.Millisecond
						if !printedInvite {
							fmt.Fprintf(os.Stderr, "DERP relay region %d at %s\n", inv.Region, endpoint.host)
							token, terr := inv.encode(time.Now())
							if terr != nil {
								_ = mux.Close()
								cancelMux()
								_ = p2p.Close()
								_ = link.Close()
								return terr
							}
							if pendingHostState != nil && hostStatePath != "" {
								serr := saveHostStateFile(hostStatePath, pendingHostState)
								pendingHostState.Clear()
								pendingHostState = nil
								if serr != nil && *persistent {
									_ = mux.Close()
									cancelMux()
									_ = p2p.Close()
									_ = link.Close()
									return fmt.Errorf("could not save persistent --state-file: %w", serr)
								}
							}
							if _, terr = fmt.Fprintln(os.Stdout, token); terr != nil {
								_ = mux.Close()
								cancelMux()
								_ = p2p.Close()
								_ = link.Close()
								return terr
							}
							printedInvite = true
						} else {
							fmt.Fprintf(os.Stderr, "DERP reconnected region %d at %s (same tc4. invite active)\n", inv.Region, endpoint.host)
						}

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

						slots := make(chan struct{}, relayRoomMaxClients)
						var handlers sync.WaitGroup
						connCtx, cancelConn := context.WithCancel(ctx)
						for {
							pipe, peerPub, aerr := mux.Accept(connCtx)
							if aerr != nil {
								break
							}
							select {
							case slots <- struct{}{}:
								handlers.Add(1)
								go func() {
									defer handlers.Done()
									defer func() { <-slots }()
									defer pipe.Close()
									tlsConn := tls.Server(pipe, inner)
									d, cancel := context.WithTimeout(connCtx, 20*time.Second)
									e := tlsConn.HandshakeContext(d)
									cancel()
									if e == nil && checkRelayTLS(tlsConn) == nil {
										room.servePeer(connCtx, tlsConn, peerPub, p2p)
									}
								}()
							default:
								pipe.Close()
							}
						}
						cancelConn()
						handlers.Wait()
						if ctx.Err() != nil {
							time.Sleep(100 * time.Millisecond)
						}
						_ = mux.Close()
						cancelMux()
						_ = p2p.Close()
						_ = link.Close()
						if ctx.Err() != nil {
							return nil
						}
					}
				}
			}

			fmt.Fprintf(os.Stderr, "DERP connection lost — reconnecting in %s...\n", backoff)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			backoff *= 2
			if backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
		}
		return nil
	}

	localID, err := newLocalIdentity(idPriv)
	if err != nil {
		return err
	}
	defer localID.Clear()
	fmt.Fprintf(os.Stderr, "local identity key: %s\n", hex.EncodeToString(localID.idPub[:]))

	dialClient := func(dctx context.Context) (*relayClientConn, error) {
		endpoint, eerr := relayEndpointForRegion(dctx, *relayMap, inv.Region, outer)
		if eerr != nil {
			return nil, eerr
		}
		link, lerr := openRelayDERP(dctx, endpoint.derpURL, outer)
		if lerr != nil {
			return nil, lerr
		}
		p2p := newRelayP2PLink(link, false, endpoint, *relayOnly, *p2pLAN)
		mux, merr := newRelayMux(ctx, p2p, inv, false)
		if merr != nil {
			_ = p2p.Close()
			_ = link.Close()
			return nil, merr
		}
		pipe, _, aerr := mux.Accept(dctx)
		if aerr != nil {
			_ = mux.Close()
			_ = p2p.Close()
			_ = link.Close()
			return nil, aerr
		}
		c := tls.Client(pipe, inner)
		if herr := c.HandshakeContext(dctx); herr != nil {
			_ = c.Close()
			_ = pipe.Close()
			_ = mux.Close()
			_ = p2p.Close()
			_ = link.Close()
			return nil, errors.New("relay invite host identity or handshake failed")
		}
		if cerr := checkRelayTLS(c); cerr != nil {
			_ = c.Close()
			_ = pipe.Close()
			_ = mux.Close()
			_ = p2p.Close()
			_ = link.Close()
			return nil, cerr
		}
		return &relayClientConn{
			conn: c,
			p2p:  p2p,
			cleanup: func() {
				_ = c.Close()
				_ = pipe.Close()
				mux.waitForClientClose(ctx)
				_ = mux.Close()
				_ = p2p.Close()
				_ = link.Close()
			},
		}, nil
	}

	initDialCtx, initCancel := context.WithTimeout(ctx, 20*time.Second)
	initialConn, err := dialClient(initDialCtx)
	initCancel()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "DERP relay region %d connected; hybrid TLS ready\n", inv.Region)

	onAuthed := func() {
		if *noSave || len(bareInvite) != relayInviteChars {
			return
		}
		savePath := clientSessionPath
		if savePath == "" && clientSessionsDir != "" {
			savePath = sessionFilePathInDir(clientSessionsDir, inv.HostCertPin)
		}
		if savePath == "" {
			return
		}
		var saveInv []byte
		if hasRoomKey {
			saveInv = formatRelayInviteWithRoomKey(bareInvite, roomKey)
		} else {
			saveInv = append([]byte(nil), bareInvite...)
		}
		cs := &savedClientSession{
			Nick:         nick,
			Invite:       saveInv,
			RelayMap:     *relayMap,
			RelayCA:      *relayCA,
			IdentityFile: *identityPath,
			TrustedPeers: *trustedPath,
			RelayOnly:    *relayOnly,
			P2PLAN:       *p2pLAN,
			SavedAt:      uint64(time.Now().Unix()),
		}
		_ = saveClientSessionFile(savePath, cs)
		cs.Clear()
	}

	var rkPtr *[relayRoomKeyBytes]byte
	if hasRoomKey {
		rkPtr = &roomKey
	}
	return runRelayRoomClientWithP2P(ctx, initialConn, dialClient, inv.Expires, nick, pw, localID, trustedPeers, rkPtr, bareInvite, generatedRoomKey, startChannel, channelPassword, onAuthed, os.Stdin, os.Stdout, inv.HostKey)
}
