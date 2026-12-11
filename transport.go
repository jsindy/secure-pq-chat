// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"cmp"
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/tailscale/wireguard-go/device"
	go4mem "go4.org/mem"
	"go4.org/netipx"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"tailscale.com/disco"
	_ "tailscale.com/feature/derpwebsocket"
	_ "tailscale.com/feature/useproxy"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/dns"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/nettype"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/mak"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/netstack"
	"tailscale.com/wgengine/router"
	"tailscale.com/wgengine/wgcfg"
)

const (
	defaultDERPMapURL = "https://tailcat.dev/derpmap.json"
	cipherDesc        = "WireGuard Hybrid (ML-KEM-768 + X25519 + 256-bit PSK)"
	maxInviteChars    = 2048
	maxTunnelPeers    = 256
	unauthedPeerTTL   = 30 * time.Second
	stalePeerTTL      = 5 * time.Minute // > WireGuard REJECT_AFTER_TIME (180s)
)

// allowInsecureDERPForTest is enabled only in unit tests for loopback DERP relays.
var allowInsecureDERPForTest bool

var strictCBORMode = mustCBORDecMode()

func mustCBORDecMode() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxArrayElements:  16,
		MaxMapPairs:       16,
		MaxNestedLevels:   4,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}

// inviteAddr is a compact, URL-safe room invite ("tc" + base64url CBOR).
type inviteAddr string

// presharedKey is a 256-bit WireGuard pre-shared key mixed into the hybrid
// post-quantum (ML-KEM-768 + X25519) Noise IKhfs+psk2 handshake and used to
// authenticate pre-WireGuard meow bootstrap packets.
type presharedKey device.NoisePresharedKey

func newPresharedKey() (ret presharedKey) {
	cryptorand.Read(ret[:])
	return ret
}

func (p presharedKey) isZero() bool {
	var zero presharedKey
	return subtle.ConstantTimeCompare(p[:], zero[:]) == 1
}

type connInfo struct {
	ServerPublic      key.NodePublic
	ServerDiscoPublic key.DiscoPublic
	PresharedKey      presharedKey
	Region            *tailcfg.DERPRegion
	RegionID          tailcfg.DERPRegionID
}

type wireConnInfo struct {
	ProtoVersion      uint8       `cbor:"v"`
	ServerPublic      []byte      `cbor:"p"`
	ServerDiscoPublic []byte      `cbor:"k"`
	PresharedKey      []byte      `cbor:"q"`
	Hybrid            bool        `cbor:"y"`
	Region            *wireRegion `cbor:"r,omitempty"`
	RegionID          int64       `cbor:"i,omitempty"`
}

type wireRegion struct {
	Nodes []*wireNode `cbor:"N,omitempty"`
}

type wireNode struct {
	Name             string `cbor:"n,omitempty"`
	HostName         string `cbor:"h,omitempty"`
	CertName         string `cbor:"t,omitempty"`
	IPv4             string `cbor:"4,omitempty"`
	IPv6             string `cbor:"6,omitempty"`
	STUNPort         int    `cbor:"s,omitempty"`
	DERPPort         int    `cbor:"d,omitempty"`
	InsecureForTests bool   `cbor:"x,omitempty"`
}

func (ci *connInfo) encode() inviteAddr {
	w := &wireConnInfo{
		ProtoVersion:      inviteProtocolVersion,
		ServerPublic:      ci.ServerPublic.AppendTo(nil),
		ServerDiscoPublic: ci.ServerDiscoPublic.AppendTo(nil),
		PresharedKey:      ci.PresharedKey[:],
		Hybrid:            true,
		RegionID:          ci.RegionID.Int64(),
	}
	if ci.Region != nil {
		wr := &wireRegion{}
		for _, n := range ci.Region.Nodes {
			if n == nil || n.STUNOnly {
				continue
			}
			name := n.Name
			if n.HostName != "" {
				name = ""
			}
			wr.Nodes = append(wr.Nodes, &wireNode{
				Name:             name,
				HostName:         n.HostName,
				CertName:         n.CertName,
				IPv4:             n.IPv4,
				IPv6:             n.IPv6,
				STUNPort:         n.STUNPort,
				DERPPort:         n.DERPPort,
				InsecureForTests: n.InsecureForTests,
			})
			if len(wr.Nodes) == 2 {
				break
			}
		}
		w.Region = wr
		w.RegionID = 0
	}
	x, err := cbor.Marshal(w)
	if err != nil {
		panic(err)
	}
	return "tc" + inviteAddr(base64.RawURLEncoding.EncodeToString(x))
}

// parseInvite decodes an invite address with strict CBOR validation and
// enforces mandatory post-quantum hybrid mode plus a non-zero 256-bit PSK.
func parseInvite(addr inviteAddr) (connInfo, error) {
	var zero connInfo
	s := strings.TrimSpace(string(addr))
	if len(s) > maxInviteChars {
		return zero, errors.New("invite address too long")
	}
	rest, ok := strings.CutPrefix(s, "tc")
	if !ok {
		return zero, errors.New("invite address must start with \"tc\"")
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return zero, fmt.Errorf("decoding invite: %w", err)
	}
	w := new(wireConnInfo)
	if err := strictCBORMode.Unmarshal(raw, w); err != nil {
		return zero, fmt.Errorf("parsing invite: %w", err)
	}
	if w.ProtoVersion != inviteProtocolVersion {
		return zero, fmt.Errorf("invite protocol version %d unsupported; require v%d", w.ProtoVersion, inviteProtocolVersion)
	}
	if len(w.ServerPublic) != key.NodePublicRawLen {
		return zero, errors.New("invite has invalid server public key")
	}
	serverPub := key.NodePublicFromRaw32(go4mem.B(w.ServerPublic))
	if serverPub.IsZero() {
		return zero, errors.New("invite has zero server public key")
	}
	if len(w.ServerDiscoPublic) != key.DiscoPublicRawLen {
		return zero, errors.New("invite has invalid server disco key")
	}
	discoPub := key.DiscoPublicFromRaw32(go4mem.B(w.ServerDiscoPublic))
	if discoPub.IsZero() {
		return zero, errors.New("invite has zero server disco key")
	}
	if !w.Hybrid {
		return zero, errors.New("invite does not require post-quantum hybrid encryption")
	}
	if len(w.PresharedKey) != device.NoisePresharedKeySize {
		return zero, fmt.Errorf("invite has %d-byte PSK, require %d bytes", len(w.PresharedKey), device.NoisePresharedKeySize)
	}
	var psk presharedKey
	copy(psk[:], w.PresharedKey)
	if psk.isZero() {
		return zero, errors.New("invite has zero pre-shared key")
	}

	ci := connInfo{
		ServerPublic:      serverPub,
		ServerDiscoPublic: discoPub,
		PresharedKey:      psk,
		RegionID:          tailcfg.DERPRegionID(w.RegionID),
	}
	if w.Region != nil {
		if len(w.Region.Nodes) == 0 {
			return zero, errors.New("invite DERP region has no nodes")
		}
		reg := &tailcfg.DERPRegion{RegionID: 1, RegionCode: "1"}
		for _, n := range w.Region.Nodes {
			if n == nil {
				return zero, errors.New("invite has null DERP node")
			}
			if n.HostName == "" && n.IPv4 == "" && n.IPv6 == "" {
				return zero, errors.New("invite DERP node missing host/IP")
			}
			if n.DERPPort < 0 || n.DERPPort > 65535 || n.STUNPort < -1 || n.STUNPort > 65535 {
				return zero, errors.New("invite DERP node has invalid port")
			}
			if n.InsecureForTests && !allowInsecureDERPForTest {
				return zero, errors.New("invite requests insecure DERP TLS")
			}
			reg.Nodes = append(reg.Nodes, &tailcfg.DERPNode{
				Name:             cmp.Or(n.Name, n.HostName, n.IPv4, n.IPv6),
				RegionID:         reg.RegionID,
				HostName:         n.HostName,
				CertName:         n.CertName,
				IPv4:             n.IPv4,
				IPv6:             n.IPv6,
				STUNPort:         n.STUNPort,
				DERPPort:         n.DERPPort,
				InsecureForTests: n.InsecureForTests,
			})
		}
		ci.Region = reg
		ci.RegionID = 0
	} else if ci.RegionID <= 0 || ci.RegionID > 65535 {
		return zero, errors.New("invite has invalid DERP region ID")
	}
	return ci, nil
}

// peerInfo summarizes a connected peer that has completed a WireGuard handshake.
type peerInfo struct {
	Key           key.NodePublic
	DirectAddr    string    // non-empty once upgraded to direct P2P UDP
	Relay         string    // DERP region code while relayed
	LastHandshake time.Time // zero if no handshake has completed
}

// tunnelServer listens for post-quantum encrypted peer connections via DERP
// and automatically upgrades each peer to direct UDP P2P via magicsock.
type tunnelServer struct {
	Region              *tailcfg.DERPRegion // optional; auto-selects nearest DERP if nil
	DERPMapURL          string              // optional; defaults to defaultDERPMapURL
	Logf                logger.Logf         // optional; defaults to logger.Discard
	forceClassicForTest bool                // test-only negative check for PQ enforcement

	lb          *tunnelBackend
	region      *tailcfg.DERPRegion
	embedRegion bool
	ln          *tcpListener
}

func (s *tunnelServer) Listen(ctx context.Context, port uint16) (net.Listener, error) {
	logf := s.Logf
	if logf == nil {
		logf = logger.Discard
	}
	reg := s.Region
	embedRegion := reg != nil || s.DERPMapURL != ""
	if reg == nil {
		dm, err := fetchDERPMap(ctx, cmp.Or(s.DERPMapURL, defaultDERPMapURL))
		if err != nil {
			return nil, fmt.Errorf("fetching DERP map: %w", err)
		}
		reg = pickRegion(ctx, dm, logf)
	}
	if reg.RegionID <= 0 {
		return nil, errors.New("DERP region missing valid RegionID")
	}

	lb := newTunnelBackend(key.NewNode(), newPresharedKey(), reg, logf)
	lb.isServer = true
	lb.hybrid = !s.forceClassicForTest
	lb.meowCh = make(chan meowReq, 64)
	lb.onDERPRecv = func(regionID tailcfg.DERPRegionID, src key.NodePublic, pkt []byte) bool {
		if !isMeowPacket(pkt) {
			return false
		}
		// Authenticate with PSK-derived HMAC before enqueuing or touching state.
		discoPub, ok := parseAndVerifyMeowPing(lb.presharedKey, src, lb.pub, pkt)
		if !ok {
			return true
		}
		select {
		case lb.meowCh <- meowReq{regionID: regionID, src: src, discoPub: discoPub}:
		default:
			// Drop under flood; legitimate clients retry every second.
		}
		return true
	}

	if err := initBackendSystem(lb); err != nil {
		lb.Close()
		return nil, err
	}

	ln := &tcpListener{
		addr:    &net.TCPAddr{IP: net.IP(lb.addr.AsSlice()), Port: int(port)},
		conns:   make(chan net.Conn, 16),
		closedc: make(chan struct{}),
	}
	lb.ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		if dst.Addr() == lb.addr && dst.Port() == port {
			return ln.handle, true
		}
		return nil, true
	}

	var localNets netipx.IPSetBuilder
	localNets.AddPrefix(lb.addrPrefix)
	local, _ := localNets.IPSet()
	matches := []filter.Match{{
		IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}),
		Srcs:    []netip.Prefix{allIPv6},
		Dsts:    []filter.NetPortRange{{Net: lb.addrPrefix, Ports: filter.PortRange{First: port, Last: port}}},
	}}
	lb.sys.Engine.Get().SetFilter(filter.New(matches, nil, local, tailcatULASet(), nil, logf))

	if err := lb.Start(); err != nil {
		lb.Close()
		return nil, err
	}
	go lb.runMeowWorker()

	s.lb = lb
	s.region = reg
	s.embedRegion = embedRegion
	s.ln = ln
	return ln, nil
}

func (s *tunnelServer) Invite() inviteAddr {
	ci := connInfo{
		ServerPublic:      s.lb.pub,
		ServerDiscoPublic: s.lb.discoPub,
		PresharedKey:      s.lb.presharedKey,
	}
	if s.embedRegion {
		ci.Region = s.region
	} else {
		ci.RegionID = s.region.RegionID
	}
	return ci.encode()
}

func (s *tunnelServer) RegionName() string {
	if s.region == nil {
		return "unknown"
	}
	if s.region.RegionName != "" {
		return fmt.Sprintf("%s (region %d)", s.region.RegionName, s.region.RegionID)
	}
	return fmt.Sprintf("region %d", s.region.RegionID)
}

func (s *tunnelServer) PublicKey() key.NodePublic { return s.lb.pub }

func (s *tunnelServer) PeerKey(remote net.Addr) (key.NodePublic, bool) {
	ta, ok := remote.(*net.TCPAddr)
	if !ok {
		return key.NodePublic{}, false
	}
	return s.lb.peerByIP(ta.AddrPort().Addr().Unmap())
}

func (s *tunnelServer) BanPeer(k key.NodePublic) {
	if s.lb != nil {
		s.lb.banClient(k)
	}
}

func (s *tunnelServer) PeerStatus() []peerInfo {
	if s.lb == nil {
		return nil
	}
	return s.lb.peerStatus()
}

func (s *tunnelServer) Close() error {
	if s.ln != nil {
		s.ln.Close()
	}
	if s.lb != nil {
		return s.lb.Close()
	}
	return nil
}

type tcpListener struct {
	addr      net.Addr
	conns     chan net.Conn
	closedc   chan struct{}
	closeOnce sync.Once
}

func (ln *tcpListener) handle(c net.Conn) {
	select {
	case <-ln.closedc:
		c.Close()
		return
	default:
	}
	select {
	case ln.conns <- c:
	case <-ln.closedc:
		c.Close()
	}
}

func (ln *tcpListener) Accept() (net.Conn, error) {
	select {
	case c := <-ln.conns:
		return c, nil
	case <-ln.closedc:
		return nil, net.ErrClosed
	}
}

func (ln *tcpListener) Addr() net.Addr { return ln.addr }

func (ln *tcpListener) Close() error {
	ln.closeOnce.Do(func() {
		close(ln.closedc)
		for {
			select {
			case c := <-ln.conns:
				c.Close()
			default:
				return
			}
		}
	})
	return nil
}

// tunnelClient connects to a tunnelServer over a mandatory post-quantum
// WireGuard tunnel (ML-KEM-768 + X25519 + 256-bit PSK).
type tunnelClient struct {
	Invite              inviteAddr
	DERPMapURL          string
	Logf                logger.Logf
	forceClassicForTest bool // test-only negative check for PQ enforcement

	mu       sync.Mutex
	lb       *tunnelBackend
	meowWait chan struct{}
	upDone   atomic.Bool
}

func (c *tunnelClient) Dial(ctx context.Context, port uint16) (net.Conn, error) {
	if err := c.ensureStarted(ctx); err != nil {
		return nil, err
	}
	if !c.upDone.Load() {
		if err := c.meowPing(ctx); err != nil {
			return nil, err
		}
		c.upDone.Store(true)
	}
	dst := net.JoinHostPort(tcAddrForKey(c.lb.serverPub).String(), fmt.Sprint(port))
	return c.lb.sys.Dialer.Get().UserDial(ctx, "tcp", dst)
}

func (c *tunnelClient) PublicKey() key.NodePublic {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lb == nil {
		return key.NodePublic{}
	}
	return c.lb.pub
}

func (c *tunnelClient) PeerStatus() []peerInfo {
	c.mu.Lock()
	lb := c.lb
	c.mu.Unlock()
	if lb == nil {
		return nil
	}
	return lb.peerStatus()
}

func (c *tunnelClient) Close() error {
	c.mu.Lock()
	lb := c.lb
	c.mu.Unlock()
	if lb == nil {
		return nil
	}
	return lb.Close()
}

func (c *tunnelClient) ensureStarted(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lb != nil {
		return nil
	}
	logf := c.Logf
	if logf == nil {
		logf = logger.Discard
	}
	ci, err := parseInvite(c.Invite)
	if err != nil {
		return err
	}
	reg := ci.Region
	if reg == nil {
		dm, err := fetchDERPMap(ctx, cmp.Or(c.DERPMapURL, defaultDERPMapURL))
		if err != nil {
			return fmt.Errorf("fetching DERP map: %w", err)
		}
		var ok bool
		reg, ok = dm.Regions[ci.RegionID]
		if !ok || reg == nil {
			return fmt.Errorf("DERP region %d not found", ci.RegionID)
		}
	}

	lb := newTunnelBackend(key.NewNode(), ci.PresharedKey, reg, logf)
	lb.hybrid = !c.forceClassicForTest
	lb.serverPub = ci.ServerPublic
	lb.serverDiscoPub = ci.ServerDiscoPublic

	meowWait := make(chan struct{})
	var meowedOnce atomic.Bool
	lb.onDERPRecv = func(regionID tailcfg.DERPRegionID, src key.NodePublic, pkt []byte) bool {
		if !isMeowPacket(pkt) {
			return false
		}
		if src == lb.serverPub && verifyMeowed(lb.presharedKey, lb.pub, lb.serverPub, pkt) {
			if meowedOnce.CompareAndSwap(false, true) {
				close(meowWait)
				go lb.advertiseEndpoints(key.NodePublic{})
			}
		}
		return true
	}

	if err := initBackendSystem(lb); err != nil {
		lb.Close()
		return err
	}
	lb.ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		return nil, true
	}
	var localNets netipx.IPSetBuilder
	localNets.AddPrefix(lb.addrPrefix)
	local, _ := localNets.IPSet()
	lb.sys.Engine.Get().SetFilter(filter.New(nil, nil, local, tailcatULASet(), nil, logf))

	if err := lb.Start(); err != nil {
		lb.Close()
		return err
	}
	c.lb = lb
	c.meowWait = meowWait
	return nil
}

func (c *tunnelClient) meowPing(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	mc := c.lb.sys.MagicSock.Get()
	pkt := encodeMeowPing(c.lb.presharedKey, c.lb.pub, c.lb.serverPub, c.lb.discoPub)

	send := func() error {
		sent, err := mc.SendDERPPacketTo(c.lb.serverPub, c.lb.regionID, pkt)
		if err != nil {
			return err
		}
		if !sent {
			return errors.New("DERP packet not sent")
		}
		return nil
	}
	lastErr := send()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.meowWait:
			return nil
		case <-c.lb.closedc:
			return net.ErrClosed
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("connecting to room host: %w (last relay error: %v)", ctx.Err(), lastErr)
			}
			return fmt.Errorf("connecting to room host: %w", ctx.Err())
		case <-ticker.C:
			lastErr = send()
		}
	}
}

// --- Userspace WireGuard + magicsock + gVisor netstack backend ---

var allIPv6 = netip.MustParsePrefix("::/0")

type meowReq struct {
	regionID tailcfg.DERPRegionID
	src      key.NodePublic
	discoPub key.DiscoPublic
}

type clientEntry struct {
	node    *tailcfg.Node
	addedAt time.Time
}

type tunnelBackend struct {
	sys            tsd.System
	priv           key.NodePrivate
	pub            key.NodePublic
	discoPriv      key.DiscoPrivate
	discoPub       key.DiscoPublic
	addr           netip.Addr
	addrPrefix     netip.Prefix
	ns             *netstack.Impl
	dm             *tailcfg.DERPMap
	regionID       tailcfg.DERPRegionID
	logf           logger.Logf
	serverPub      key.NodePublic
	serverDiscoPub key.DiscoPublic
	presharedKey   presharedKey
	hybrid         bool
	isServer       bool
	onDERPRecv     func(regionID tailcfg.DERPRegionID, src key.NodePublic, pkt []byte) bool
	meowCh         chan meowReq

	mu           sync.Mutex
	applyMu      sync.Mutex
	clients      map[key.NodePublic]*clientEntry
	banned       map[key.NodePublic]bool
	byIP         map[netip.Addr]key.NodePublic
	nextClientID tailcfg.NodeID
	nm           *netmap.NetworkMap
	eps          []netip.AddrPort
	maxPeers     int
	unauthedTTL  time.Duration
	staleTTL     time.Duration
	closed       atomic.Bool
	closedc      chan struct{}
	closeOnce    sync.Once
}

func newTunnelBackend(priv key.NodePrivate, psk presharedKey, reg *tailcfg.DERPRegion, logf logger.Logf) *tunnelBackend {
	pub := priv.Public()
	addr := tcAddrForKey(pub)
	dp := discoPrivateForNode(priv)
	dm := &tailcfg.DERPMap{}
	mak.Set(&dm.Regions, reg.RegionID, reg)
	return &tunnelBackend{
		logf:         logf,
		priv:         priv,
		pub:          pub,
		discoPriv:    dp,
		discoPub:     dp.Public(),
		addr:         addr,
		addrPrefix:   netip.PrefixFrom(addr, addr.BitLen()),
		dm:           dm,
		regionID:     reg.RegionID,
		presharedKey: psk,
		hybrid:       true,
		maxPeers:     maxTunnelPeers,
		unauthedTTL:  unauthedPeerTTL,
		staleTTL:     stalePeerTTL,
		closedc:      make(chan struct{}),
	}
}

func (b *tunnelBackend) selfNodeView() tailcfg.NodeView {
	id := tailcfg.NodeID(2)
	name := "peer.pqchat."
	var allowed []netip.Prefix
	if b.isServer {
		id = 1
		name = "host.pqchat."
		allowed = []netip.Prefix{b.addrPrefix}
	}
	return (&tailcfg.Node{
		ID:         id,
		StableID:   tailcfg.StableNodeID(fmt.Sprint(id)),
		Name:       name,
		User:       100,
		Key:        b.pub,
		DiscoKey:   b.discoPub,
		Addresses:  []netip.Prefix{b.addrPrefix},
		AllowedIPs: allowed,
		HomeDERP:   b.regionID,
	}).View()
}

func initBackendSystem(lb *tunnelBackend) error {
	sys := &lb.sys
	bus := eventbus.New()
	sys.Set(bus)
	sys.Set(health.NewTracker(bus))
	if m, err := netmon.New(bus, lb.logf); err == nil {
		sys.Set(m)
	} else {
		sys.Set(netmon.NewStatic())
	}

	dialer := &tsdial.Dialer{Logf: lb.logf}
	sys.Set(dialer)
	sys.Set(ipn.StateStore(new(mem.Store)))

	netns.SetEnabled(false)
	conf := wgengine.Config{
		ListenPort:    0,
		NetMon:        sys.NetMon.Get(),
		Dialer:        dialer,
		SetSubsystem:  sys.Set,
		Metrics:       sys.UserMetricsRegistry(),
		HealthTracker: sys.HealthTracker.Get(),
		EventBus:      bus,
		OnDERPRecv:    lb.onDERPRecv,
		ForceDiscoKey: lb.discoPriv,
		DERPAppName:   "tailcat",
	}
	e, err := wgengine.NewUserspaceEngine(lb.logf, conf)
	if err != nil {
		return fmt.Errorf("creating WireGuard engine: %w", err)
	}
	sys.Set(e)
	sys.NetstackRouter.Set(true)

	ns, err := netstack.Create(lb.logf, sys.Tun.Get(), e, sys.MagicSock.Get(), dialer, sys.DNSManager.Get(), sys.ProxyMapper())
	if err != nil {
		return fmt.Errorf("creating netstack: %w", err)
	}
	opt := tcpip.TCPTimeWaitTimeoutOption(5 * time.Second)
	if err := ns.SetTransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
		ns.Close()
		return fmt.Errorf("configuring netstack TIME-WAIT: %v", err)
	}
	ns.ProcessLocalIPs = true
	// Explicitly reject all inbound UDP flows as defense in depth.
	ns.GetUDPHandlerForFlow = func(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
		return nil, true
	}
	lb.ns = ns
	sys.Set(ns)

	dialer.UseNetstackForIP = func(ip netip.Addr) bool {
		_, ok := lb.peerByIP(ip)
		return ok
	}
	dialer.NetstackDialTCP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		return ns.DialContextTCP(ctx, dst)
	}
	dialer.NetstackDialUDP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("UDP dialing disabled")
	}
	sys.Tun.Get().Start()
	return nil
}

func (b *tunnelBackend) Start() error {
	if err := b.ns.Start(nil); err != nil {
		return fmt.Errorf("starting netstack: %w", err)
	}
	e := b.sys.Engine.Get()
	mc := b.sys.MagicSock.Get()
	mc.SetNetworkUp(true)
	mc.SetPrivateKey(b.priv)
	mc.SetDERPMap(b.dm)

	nm := &netmap.NetworkMap{NodeKey: b.pub, SelfNode: b.selfNodeView()}
	if !b.isServer {
		serverPrefix := pfxOf(tcAddrForKey(b.serverPub))
		nm.Peers = append(nm.Peers, (&tailcfg.Node{
			ID: 1, StableID: "1", Name: "host.pqchat.", User: 100,
			Key: b.serverPub, DiscoKey: b.serverDiscoPub,
			Addresses: []netip.Prefix{serverPrefix}, AllowedIPs: []netip.Prefix{serverPrefix},
			HomeDERP: b.regionID,
		}).View())
	}

	b.mu.Lock()
	b.nm = nm
	b.mu.Unlock()

	mc.SetNetworkMap(nm.SelfNode, nm.Peers)
	e.SetSelfNode(nm.SelfNode)
	b.ns.UpdateNetstackIPs(nm)

	e.SetPeerConfigFunc(b.peerConfig)
	e.SetPeerByIPPacketFunc(b.peerByIP)
	e.SetPeerForIPFunc(b.peerForIP)
	e.SetStatusCallback(b.onEngineStatus)

	wgConf := &wgcfg.Config{PrivateKey: b.priv, Addresses: []netip.Prefix{b.addrPrefix}}
	routerConf := &router.Config{LocalAddrs: []netip.Prefix{b.addrPrefix}}
	if err := e.Reconfig(wgConf, routerConf, &dns.Config{}); err != nil {
		return fmt.Errorf("configuring WireGuard: %w", err)
	}
	b.sys.NetMon.Get().Start()
	return nil
}

func (b *tunnelBackend) Close() error {
	b.closeOnce.Do(func() {
		b.closed.Store(true)
		close(b.closedc)
		// Drain any in-flight netmap/peer sync before tearing down netstack & engine.
		b.applyMu.Lock()
		b.applyMu.Unlock()
		if b.ns != nil {
			b.ns.Close()
		}
		if e, ok := b.sys.Engine.GetOK(); ok {
			e.Close()
		}
		if m, ok := b.sys.NetMon.GetOK(); ok {
			m.Close()
		}
		if d, ok := b.sys.Dialer.GetOK(); ok {
			d.Close()
		}
		if bus, ok := b.sys.Bus.GetOK(); ok {
			bus.Close()
		}
	})
	return nil
}

// peerConfig configures every WireGuard peer with Hybrid ML-KEM-768 + X25519
// and the room's 256-bit pre-shared key.
func (b *tunnelBackend) peerConfig(k key.NodePublic) (wgcfg.PeerConfig, bool) {
	if !b.isServer {
		if k == b.serverPub {
			return wgcfg.PeerConfig{
				AllowedIPs:   []netip.Prefix{pfxOf(tcAddrForKey(k))},
				PresharedKey: device.NoisePresharedKey(b.presharedKey),
				Hybrid:       b.hybrid,
			}, true
		}
		return wgcfg.PeerConfig{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.clients[k]
	if !ok {
		return wgcfg.PeerConfig{}, false
	}
	return wgcfg.PeerConfig{
		AllowedIPs:   e.node.AllowedIPs,
		PresharedKey: device.NoisePresharedKey(b.presharedKey),
		Hybrid:       b.hybrid,
	}, true
}

func (b *tunnelBackend) peerByIP(dst netip.Addr) (key.NodePublic, bool) {
	if !b.isServer {
		if tcAddrForKey(b.serverPub) == dst {
			return b.serverPub, true
		}
		return key.NodePublic{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	k, ok := b.byIP[dst]
	return k, ok
}

func (b *tunnelBackend) peerForIP(ip netip.Addr) (wgengine.PeerForIP, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nm == nil {
		return wgengine.PeerForIP{}, false
	}
	if nodeHasAddr(b.nm.SelfNode, ip) {
		return wgengine.PeerForIP{Node: b.nm.SelfNode, IsSelf: true}, true
	}
	for _, p := range b.nm.Peers {
		if nodeHasAddr(p, ip) {
			return wgengine.PeerForIP{Node: p}, true
		}
	}
	return wgengine.PeerForIP{}, false
}

// runMeowWorker serializes authenticated meow pings and periodically evicts
// peers that never completed a WireGuard handshake.
func (b *tunnelBackend) runMeowWorker() {
	evictTicker := time.NewTicker(15 * time.Second)
	defer evictTicker.Stop()
	for {
		select {
		case <-b.closedc:
			return
		case req := <-b.meowCh:
			if b.closed.Load() {
				return
			}
			if b.registerClient(req.src, req.discoPub) {
				b.sys.MagicSock.Get().SendDERPPacketTo(req.src, req.regionID, encodeMeowed(b.presharedKey, req.src, b.pub))
			}
		case <-evictTicker.C:
			b.evictStalePeers()
		}
	}
}

func (b *tunnelBackend) registerClient(src key.NodePublic, discoPub key.DiscoPublic) bool {
	if b.closed.Load() || src == b.pub {
		return false
	}
	b.mu.Lock()
	if b.banned[src] {
		b.mu.Unlock()
		return false
	}
	if _, exists := b.clients[src]; exists {
		b.mu.Unlock()
		return true
	}
	if len(b.clients) >= b.maxPeers {
		b.mu.Unlock()
		b.evictStalePeers()
		b.mu.Lock()
		if b.banned[src] || len(b.clients) >= b.maxPeers {
			b.mu.Unlock()
			return false
		}
	}
	ip := tcAddrForKey(src)
	if existing, ok := b.byIP[ip]; ok && existing != src {
		b.mu.Unlock()
		return false
	}
	if b.nextClientID < 2 {
		b.nextClientID = 2
	}
	id := b.nextClientID
	b.nextClientID++
	pfx := pfxOf(ip)
	mak.Set(&b.clients, src, &clientEntry{
		addedAt: time.Now(),
		node: &tailcfg.Node{
			ID: id, StableID: tailcfg.StableNodeID(fmt.Sprint(id)),
			Name: fmt.Sprintf("peer%d.pqchat.", id), User: 100,
			Key: src, DiscoKey: discoPub,
			Addresses: []netip.Prefix{pfx}, AllowedIPs: []netip.Prefix{pfx},
			HomeDERP: b.regionID,
		},
	})
	mak.Set(&b.byIP, ip, src)
	b.rebuildNetmapLocked()
	b.mu.Unlock()

	b.applyNetmap(nil)
	b.advertiseEndpoints(src)
	return true
}

func (b *tunnelBackend) banClient(k key.NodePublic) {
	if b.closed.Load() {
		return
	}
	b.mu.Lock()
	mak.Set(&b.banned, k, true)
	if _, ok := b.clients[k]; !ok {
		b.mu.Unlock()
		return
	}
	delete(b.clients, k)
	delete(b.byIP, tcAddrForKey(k))
	b.rebuildNetmapLocked()
	b.mu.Unlock()

	b.applyNetmap([]key.NodePublic{k})
}

func (b *tunnelBackend) evictStalePeers() {
	if b.closed.Load() {
		return
	}
	sb := ipnstate.StatusBuilder{WantPeers: true}
	b.sys.Engine.Get().UpdateStatus(&sb)
	st := sb.Status()
	now := time.Now()

	b.mu.Lock()
	var evicted []key.NodePublic
	for k, e := range b.clients {
		ps := st.Peer[k]
		stale := false
		if ps == nil || ps.LastHandshake.IsZero() {
			stale = now.Sub(e.addedAt) >= b.unauthedTTL
		} else {
			stale = now.Sub(ps.LastHandshake) > b.staleTTL
		}
		if stale {
			delete(b.clients, k)
			delete(b.byIP, tcAddrForKey(k))
			evicted = append(evicted, k)
		}
	}
	if len(evicted) > 0 {
		b.rebuildNetmapLocked()
	}
	b.mu.Unlock()

	if len(evicted) > 0 {
		b.applyNetmap(evicted)
	}
}

// applyNetmap pushes the latest network map to magicsock and immediately
// removes any banned/evicted peers from wireguard-go via SyncDevicePeer.
func (b *tunnelBackend) applyNetmap(removed []key.NodePublic) {
	b.applyMu.Lock()
	defer b.applyMu.Unlock()
	if b.closed.Load() {
		return
	}
	b.mu.Lock()
	nm := b.nm
	b.mu.Unlock()
	if nm == nil {
		return
	}
	b.sys.MagicSock.Get().SetNetworkMap(nm.SelfNode, nm.Peers)
	eng := b.sys.Engine.Get()
	for _, k := range removed {
		eng.SyncDevicePeer(k)
	}
}

func (b *tunnelBackend) rebuildNetmapLocked() {
	nm := &netmap.NetworkMap{NodeKey: b.pub, SelfNode: b.selfNodeView()}
	for _, e := range b.clients {
		nm.Peers = append(nm.Peers, e.node.View())
	}
	slices.SortFunc(nm.Peers, func(a, b tailcfg.NodeView) int { return cmp.Compare(a.ID(), b.ID()) })
	b.nm = nm
}

func (b *tunnelBackend) onEngineStatus(st *wgengine.Status, err error) {
	if err != nil || st == nil || b.closed.Load() {
		return
	}
	var eps []netip.AddrPort
	for _, ep := range st.LocalAddrs {
		eps = append(eps, ep.Addr)
	}
	slices.SortFunc(eps, func(a, b netip.AddrPort) int { return a.Compare(b) })
	eps = slices.Compact(eps)
	b.mu.Lock()
	changed := !slices.Equal(eps, b.eps)
	if changed {
		b.eps = eps
	}
	b.mu.Unlock()
	if changed && len(eps) > 0 {
		go b.advertiseEndpoints(key.NodePublic{})
	}
}

// advertiseEndpoints sends our STUN/local UDP endpoints over DERP via a sealed
// disco CallMeMaybe so magicsock punches through NATs for direct UDP P2P.
// If onlyPeer is non-zero, only that peer is notified.
func (b *tunnelBackend) advertiseEndpoints(onlyPeer key.NodePublic) {
	if b.closed.Load() {
		return
	}
	b.mu.Lock()
	eps := slices.Clone(b.eps)
	var peers []tailcfg.NodeView
	if b.nm != nil {
		for _, p := range b.nm.Peers {
			if onlyPeer.IsZero() || p.Key() == onlyPeer {
				peers = append(peers, p)
			}
		}
	}
	b.mu.Unlock()
	if len(eps) == 0 || len(peers) == 0 || b.closed.Load() {
		return
	}
	payload := (&disco.CallMeMaybe{MyNumber: eps}).AppendMarshal(nil)
	mc := b.sys.MagicSock.Get()
	for _, p := range peers {
		if b.closed.Load() {
			return
		}
		pkt := make([]byte, 0, 512)
		pkt = append(pkt, disco.Magic...)
		pkt = b.discoPub.AppendTo(pkt)
		pkt = append(pkt, b.discoPriv.Shared(p.DiscoKey()).Seal(payload)...)
		_, _ = mc.SendDERPPacketTo(p.Key(), b.regionID, pkt)
	}
}

func (b *tunnelBackend) peerStatus() []peerInfo {
	if b.closed.Load() {
		return nil
	}
	sb := ipnstate.StatusBuilder{WantPeers: true}
	b.sys.Engine.Get().UpdateStatus(&sb)
	st := sb.Status()
	out := make([]peerInfo, 0, len(st.Peer))
	for k, p := range st.Peer {
		if p.LastHandshake.IsZero() {
			continue
		}
		out = append(out, peerInfo{
			Key:           k,
			DirectAddr:    p.CurAddr,
			Relay:         p.Relay,
			LastHandshake: p.LastHandshake,
		})
	}
	slices.SortFunc(out, func(a, b peerInfo) int { return cmp.Compare(a.Key.ShortString(), b.Key.ShortString()) })
	return out
}

// --- PSK-authenticated meow DERP bootstrap packets ---

var meowMagic = [4]byte{'m', 'e', 'o', 'w'}

const (
	meowTypePing = 0x01
	meowTypePong = 0x02
	meowMACLen   = sha256.Size
)

func isMeowPacket(pkt []byte) bool {
	return len(pkt) >= 5 && [4]byte(pkt[:4]) == meowMagic
}

func meowMACKey(psk presharedKey) []byte {
	m := hmac.New(sha256.New, psk[:])
	m.Write([]byte("tailcat meow key v2"))
	return m.Sum(nil)
}

func computeMeowPingMAC(psk presharedKey, clientPub, serverPub key.NodePublic, discoPub key.DiscoPublic) []byte {
	m := hmac.New(sha256.New, meowMACKey(psk))
	m.Write([]byte{meowTypePing})
	m.Write(clientPub.AppendTo(nil))
	m.Write(serverPub.AppendTo(nil))
	m.Write(discoPub.AppendTo(nil))
	return m.Sum(nil)
}

func computeMeowPongMAC(psk presharedKey, clientPub, serverPub key.NodePublic) []byte {
	m := hmac.New(sha256.New, meowMACKey(psk))
	m.Write([]byte{meowTypePong})
	m.Write(clientPub.AppendTo(nil))
	m.Write(serverPub.AppendTo(nil))
	return m.Sum(nil)
}

func encodeMeowPing(psk presharedKey, clientPub, serverPub key.NodePublic, discoPub key.DiscoPublic) []byte {
	b := make([]byte, 0, 5+key.DiscoPublicRawLen+meowMACLen)
	b = append(b, meowMagic[:]...)
	b = append(b, meowTypePing)
	b = discoPub.AppendTo(b)
	return append(b, computeMeowPingMAC(psk, clientPub, serverPub, discoPub)...)
}

func parseAndVerifyMeowPing(psk presharedKey, src, serverPub key.NodePublic, pkt []byte) (key.DiscoPublic, bool) {
	const wantLen = 5 + key.DiscoPublicRawLen + meowMACLen
	if len(pkt) != wantLen || !isMeowPacket(pkt) || pkt[4] != meowTypePing {
		return key.DiscoPublic{}, false
	}
	discoPub := key.DiscoPublicFromRaw32(go4mem.B(pkt[5 : 5+key.DiscoPublicRawLen]))
	if discoPub.IsZero() {
		return key.DiscoPublic{}, false
	}
	wantMAC := computeMeowPingMAC(psk, src, serverPub, discoPub)
	if !hmac.Equal(pkt[5+key.DiscoPublicRawLen:], wantMAC) {
		return key.DiscoPublic{}, false
	}
	return discoPub, true
}

func encodeMeowed(psk presharedKey, clientPub, serverPub key.NodePublic) []byte {
	b := make([]byte, 0, 5+meowMACLen)
	b = append(b, meowMagic[:]...)
	b = append(b, meowTypePong)
	return append(b, computeMeowPongMAC(psk, clientPub, serverPub)...)
}

func verifyMeowed(psk presharedKey, clientPub, serverPub key.NodePublic, pkt []byte) bool {
	if len(pkt) != 5+meowMACLen || !isMeowPacket(pkt) || pkt[4] != meowTypePong {
		return false
	}
	wantMAC := computeMeowPongMAC(psk, clientPub, serverPub)
	return hmac.Equal(pkt[5:], wantMAC)
}

// --- DERP map discovery & lowest-latency region selection ---

func fetchDERPMap(ctx context.Context, fetchURL string) (*tailcfg.DERPMap, error) {
	u, err := url.Parse(fetchURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid DERP map URL %q", fetchURL)
	}
	if u.Scheme != "https" && !(allowInsecureDERPForTest && u.Scheme == "http") {
		return nil, fmt.Errorf("DERP map URL must use https://")
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", fetchURL, nil)
	if err != nil {
		return nil, err
	}
	httpClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" && !(allowInsecureDERPForTest && req.URL.Scheme == "http") {
				return errors.New("DERP map redirect must use https://")
			}
			return nil
		},
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", fetchURL, res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var raw tailcfg.DERPMap
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decoding DERP map: %w", err)
	}
	cleaned := make(map[tailcfg.DERPRegionID]*tailcfg.DERPRegion, len(raw.Regions))
	for rid, r := range raw.Regions {
		if r == nil || rid <= 0 || rid > 65535 {
			continue
		}
		c := *r
		c.RegionID = rid
		c.Nodes = nil
		for _, n := range r.Nodes {
			if n == nil || n.STUNOnly {
				continue
			}
			nc := *n
			nc.RegionID = rid
			if !allowInsecureDERPForTest {
				nc.InsecureForTests = false
			}
			c.Nodes = append(c.Nodes, &nc)
		}
		if len(c.Nodes) > 0 {
			cleaned[rid] = &c
		}
	}
	if len(cleaned) == 0 {
		return nil, errors.New("DERP map contained no usable regions")
	}
	return &tailcfg.DERPMap{Regions: cleaned}, nil
}

func pickRegion(ctx context.Context, dm *tailcfg.DERPMap, logf logger.Logf) *tailcfg.DERPRegion {
	for _, r := range dm.Regions {
		rand.Shuffle(len(r.Nodes), func(i, j int) { r.Nodes[i], r.Nodes[j] = r.Nodes[j], r.Nodes[i] })
	}
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	nc := &netcheck.Client{NetMon: netmon.NewStatic(), Logf: logf}
	if err := nc.Standalone(probeCtx, ":0"); err == nil {
		if nr, err := nc.GetReport(probeCtx, dm, &netcheck.GetReportOpts{}); err == nil {
			var bestID tailcfg.DERPRegionID
			bestLatency := time.Hour
			for rid, d := range nr.RegionLatency {
				if _, ok := dm.Regions[rid]; ok && d < bestLatency {
					bestLatency = d
					bestID = rid
				}
			}
			if bestID != 0 {
				return dm.Regions[bestID]
			}
		}
	}
	ids := slices.Sorted(maps.Keys(dm.Regions))
	return dm.Regions[ids[rand.IntN(len(ids))]]
}

var tailcatULASet = sync.OnceValue(func() *netipx.IPSet {
	var b netipx.IPSetBuilder
	b.AddPrefix(tsaddr.TailscaleULARange())
	s, err := b.IPSet()
	if err != nil {
		panic(err)
	}
	return s
})

func tcAddrForKey(k key.NodePublic) netip.Addr {
	var a [16]byte
	r := k.Raw32()
	a[0], a[1], a[2], a[3], a[4], a[5] = 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0
	copy(a[6:], r[:10])
	return netip.AddrFrom16(a)
}

func pfxOf(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

func nodeHasAddr(n tailcfg.NodeView, ip netip.Addr) bool {
	if !n.Valid() {
		return false
	}
	for _, pfx := range n.Addresses().All() {
		if pfx.Addr() == ip {
			return true
		}
	}
	return false
}

func discoPrivateForNode(k key.NodePrivate) key.DiscoPrivate {
	raw := k.Raw32()
	mac := hmac.New(sha256.New, raw[:])
	mac.Write([]byte("github.com/tailscale/tailcat disco key v1"))
	d := mac.Sum(nil)
	d[0] &= 248
	d[31] &= 127
	d[31] |= 64
	return key.DiscoPrivateFromRaw32(go4mem.B(d))
}
