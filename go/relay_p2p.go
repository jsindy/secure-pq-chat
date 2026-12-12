package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	p2pMaxAdvCands = 8
	p2pMaxCands    = 16
	p2pProbeLen    = 88
	p2pDataHdrLen  = 37
	p2pDataTagLen  = 16
	p2pCandEntry   = 19

	p2pKindProbe byte = 0x02
	p2pKindData  byte = 0x03
	p2pKindPong  byte = 0x04

	p2pProbeInterval = 300 * time.Millisecond
	p2pProbeWindow   = 5 * time.Second
	p2pKeepaliveInt  = 10 * time.Second
	p2pDeadTimeout   = 25 * time.Second
	p2pSTUNRetry     = 500 * time.Millisecond
)

var (
	p2pMagic      = [4]byte{'T', 'C', 'P', '2'}
	p2pDomain     = []byte("tailcat-v4-p2p")
	p2pDataDomain = []byte("tailcat-v4-udp-data")
	stunCookie    = [4]byte{0x21, 0x12, 0xA4, 0x42}
)

type p2pAddr struct {
	family byte // 4 or 6
	ip     [16]byte
	port   uint16
}

func (a p2pAddr) valid() bool {
	if a.port == 0 {
		return false
	}
	if a.family == 4 {
		for i := 4; i < 16; i++ {
			if a.ip[i] != 0 {
				return false
			}
		}
		if a.ip[0] == 0 && a.ip[1] == 0 && a.ip[2] == 0 && a.ip[3] == 0 {
			return false
		}
		if (a.ip[0] & 0xf0) == 0xe0 {
			return false
		}
		if a.ip[0] == 255 && a.ip[1] == 255 && a.ip[2] == 255 && a.ip[3] == 255 {
			return false
		}
		return true
	}
	if a.family == 6 {
		allZero := true
		for i := 0; i < 16; i++ {
			if a.ip[i] != 0 {
				allZero = false
				break
			}
		}
		if allZero || a.ip[0] == 0xff {
			return false
		}
		if a.ip[0] == 0xfe && (a.ip[1]&0xc0) == 0x80 {
			return false
		}
		v4Mapped := true
		for i := 0; i < 10; i++ {
			if a.ip[i] != 0 {
				v4Mapped = false
				break
			}
		}
		if v4Mapped && a.ip[10] == 0xff && a.ip[11] == 0xff {
			return false
		}
		return true
	}
	return false
}

func (a p2pAddr) isPrivateOrLocal() bool {
	if a.family == 4 {
		if a.ip[0] == 10 {
			return true
		}
		if a.ip[0] == 172 && (a.ip[1]&0xf0) == 16 {
			return true
		}
		if a.ip[0] == 192 && a.ip[1] == 168 {
			return true
		}
		if a.ip[0] == 169 && a.ip[1] == 254 {
			return true
		}
		if a.ip[0] == 100 && (a.ip[1]&0xc0) == 64 {
			return true
		}
		return false
	}
	if a.family == 6 {
		return (a.ip[0] & 0xfe) == 0xfc
	}
	return false
}

func (l *relayP2PLink) acceptRemoteCand(a p2pAddr) bool {
	if !a.valid() {
		return false
	}
	if a.isLoopback() {
		return l.allowLoopback
	}
	if a.isPrivateOrLocal() {
		return l.allowLAN
	}
	return true
}

func hasP2PCand(list []p2pAddr, a p2pAddr) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}

func (a p2pAddr) isLoopback() bool {
	if a.family == 4 {
		return a.ip[0] == 127
	}
	if a.family == 6 {
		for i := 0; i < 15; i++ {
			if a.ip[i] != 0 {
				return false
			}
		}
		return a.ip[15] == 1
	}
	return false
}

func (a p2pAddr) isGlobalV6() bool {
	return a.family == 6 && (a.ip[0]&0xe0) == 0x20
}

func (a p2pAddr) toUDPAddr() *net.UDPAddr {
	if a.family == 4 {
		ip := make(net.IP, 4)
		copy(ip, a.ip[:4])
		return &net.UDPAddr{IP: ip, Port: int(a.port)}
	}
	ip := make(net.IP, 16)
	copy(ip, a.ip[:16])
	return &net.UDPAddr{IP: ip, Port: int(a.port)}
}

func p2pAddrFromUDP(ua *net.UDPAddr) (p2pAddr, bool) {
	if ua == nil || ua.Port < 1 || ua.Port > 65535 {
		return p2pAddr{}, false
	}
	var a p2pAddr
	a.port = uint16(ua.Port)
	if ip4 := ua.IP.To4(); ip4 != nil {
		a.family = 4
		copy(a.ip[:4], ip4)
	} else if ip16 := ua.IP.To16(); ip16 != nil {
		a.family = 6
		copy(a.ip[:16], ip16)
	} else {
		return p2pAddr{}, false
	}
	return a, a.valid()
}

type p2pPeerState struct {
	pub         [32]byte
	authKey     [32]byte // Per-peer TLS 1.3 exporter key
	enabled     bool
	p2pActive   bool
	cands       []p2pAddr
	activeAddr  p2pAddr
	probeNonce  [8]byte
	probeUntil  time.Time
	lastProbe   time.Time
	lastPong    time.Time
	lastTxKind  byte
	lastTxSeq   uint32
	sameTxCount int
}

type p2pInbound struct {
	from [32]byte
	data []byte
}

// relayP2PLink wraps a DERP relayPacketLink to punch direct IPv4/IPv6 UDP
// connections using per-peer TLS exporter keys and in-TLS candidate exchange.
// Candidates are never sent over DERP, local LAN/VPN interfaces are not scraped
// unless allowLAN is set, and peer IP addresses are never surfaced to UI/logs.
type relayP2PLink struct {
	inner         relayPacketLink
	localKey      [32]byte
	host          bool
	allowLAN      bool
	allowLoopback bool

	conn4 *net.UDPConn
	conn6 *net.UDPConn
	port4 uint16
	port6 uint16

	stunSrv4  *net.UDPAddr
	stunSrv6  *net.UDPAddr
	stunTx4   [12]byte
	stunTx6   [12]byte
	stunSent  time.Time
	stunRetry bool

	mu           sync.Mutex
	stunGot4     bool
	stunGot6     bool
	stunAddr4    p2pAddr
	stunAddr6    p2pAddr
	peers        map[[32]byte]*p2pPeerState
	onStatus     func(peer [32]byte, isP2P bool)
	onLocalCands func(payload []byte)

	rxCh       chan p2pInbound
	errCh      chan error
	done       chan struct{}
	derpSendMu sync.Mutex
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func newRelayP2PLink(inner relayPacketLink, host bool, ep relayMapEndpoint, disableP2P, allowLAN bool) *relayP2PLink {
	l := &relayP2PLink{
		inner:         inner,
		localKey:      inner.LocalKey(),
		host:          host,
		allowLAN:      allowLAN,
		allowLoopback: isLoopbackHost(ep.host),
		peers:         make(map[[32]byte]*p2pPeerState),
		rxCh:          make(chan p2pInbound, 64),
		errCh:         make(chan error, 1),
		done:          make(chan struct{}),
	}

	if !disableP2P && os.Getenv("TAILCAT_DISABLE_P2P") != "1" {
		if c4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}); err == nil {
			if ua, ok := c4.LocalAddr().(*net.UDPAddr); ok && ua.Port > 0 && ua.Port <= 65535 {
				l.conn4 = c4
				l.port4 = uint16(ua.Port)
			} else {
				_ = c4.Close()
			}
		}
		if c6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: 0}); err == nil {
			if ua, ok := c6.LocalAddr().(*net.UDPAddr); ok && ua.Port > 0 && ua.Port <= 65535 {
				l.conn6 = c6
				l.port6 = uint16(ua.Port)
			} else {
				_ = c6.Close()
			}
		}
		_, _ = rand.Read(l.stunTx4[:])
		_, _ = rand.Read(l.stunTx6[:])
		l.resolveSTUN(ep)
		l.sendSTUN()
		l.stunSent = time.Now()
	}

	l.wg.Add(1)
	go l.derpReadLoop()
	if l.conn4 != nil {
		l.wg.Add(1)
		go l.udpReadLoop(l.conn4, false)
	}
	if l.conn6 != nil {
		l.wg.Add(1)
		go l.udpReadLoop(l.conn6, true)
	}
	if l.conn4 != nil || l.conn6 != nil {
		l.wg.Add(1)
		go l.tickLoop()
	}
	return l
}

func (l *relayP2PLink) LocalKey() [32]byte { return l.localKey }

func (l *relayP2PLink) SetOnStatus(fn func(peer [32]byte, isP2P bool)) {
	l.mu.Lock()
	l.onStatus = fn
	l.mu.Unlock()
}

func (l *relayP2PLink) SetOnLocalCands(fn func(payload []byte)) {
	l.mu.Lock()
	l.onLocalCands = fn
	l.mu.Unlock()
}

func (l *relayP2PLink) EnablePeer(peerPub [32]byte, p2pKey [32]byte) {
	if l.conn4 == nil && l.conn6 == nil {
		return
	}
	now := time.Now()
	var probeAddrs []p2pAddr
	var nonce [8]byte
	var authKey [32]byte

	l.mu.Lock()
	peer := l.getPeerLocked(peerPub, true)
	if peer != nil {
		peer.authKey = p2pKey
		peer.enabled = true
		peer.probeUntil = now.Add(p2pProbeWindow)
		nonce = peer.probeNonce
		authKey = peer.authKey
		if len(peer.cands) > 0 && !peer.p2pActive {
			probeAddrs = append([]p2pAddr(nil), peer.cands...)
			peer.lastProbe = now
		}
	}
	l.mu.Unlock()

	for _, dst := range probeAddrs {
		l.sendProbeOrPong(peerPub, authKey, dst, p2pKindProbe, nonce)
	}
}

func (l *relayP2PLink) RemovePeer(peerPub [32]byte) {
	l.mu.Lock()
	if p := l.peers[peerPub]; p != nil {
		zeroBytes(p.authKey[:])
		delete(l.peers, peerPub)
	}
	l.mu.Unlock()
}

// BuildLocalCands encodes local P2P candidates for transmission inside inner TLS ('X' frame).
func (l *relayP2PLink) BuildLocalCands() []byte {
	if l.conn4 == nil && l.conn6 == nil {
		return nil
	}
	l.mu.Lock()
	cands := l.gatherLocalCandsLocked()
	l.mu.Unlock()
	if len(cands) == 0 {
		return nil
	}
	out := make([]byte, 1+len(cands)*p2pCandEntry)
	out[0] = byte(len(cands))
	off := 1
	for _, c := range cands {
		out[off] = c.family
		copy(out[off+1:off+17], c.ip[:])
		binary.BigEndian.PutUint16(out[off+17:off+19], c.port)
		off += p2pCandEntry
	}
	return out
}

// AddPeerCands ingests candidate addresses received inside an authenticated inner TLS ('X') frame.
func (l *relayP2PLink) AddPeerCands(peerPub [32]byte, payload []byte) {
	if (l.conn4 == nil && l.conn6 == nil) || len(payload) < 1+p2pCandEntry {
		return
	}
	count := int(payload[0])
	if count < 1 || count > p2pMaxAdvCands || len(payload) != 1+count*p2pCandEntry {
		return
	}
	now := time.Now()
	var probeAddrs []p2pAddr
	var nonce [8]byte
	var authKey [32]byte

	l.mu.Lock()
	peer := l.peers[peerPub]
	if peer != nil && peer.enabled {
		prevLen := len(peer.cands)
		off := 1
		for i := 0; i < count; i++ {
			var a p2pAddr
			a.family = payload[off]
			copy(a.ip[:], payload[off+1:off+17])
			a.port = binary.BigEndian.Uint16(payload[off+17 : off+19])
			off += p2pCandEntry
			if !l.acceptRemoteCand(a) {
				continue
			}
			peer.cands = addUniqueP2PAddr(peer.cands, p2pMaxCands, a)
		}
		if len(peer.cands) > prevLen && !peer.p2pActive {
			_, _ = rand.Read(peer.probeNonce[:])
			peer.probeUntil = now.Add(p2pProbeWindow)
			probeAddrs = append([]p2pAddr(nil), peer.cands...)
			nonce = peer.probeNonce
			authKey = peer.authKey
			peer.lastProbe = now
		}
	}
	l.mu.Unlock()

	for _, dst := range probeAddrs {
		l.sendProbeOrPong(peerPub, authKey, dst, p2pKindProbe, nonce)
	}
}

func (l *relayP2PLink) Send(ctx context.Context, dst [32]byte, data []byte) error {
	if (l.conn4 != nil || l.conn6 != nil) && len(data) >= relayMinPacketLen && len(data) <= relayMaxPacketLen {
		var useUDP bool
		var target p2pAddr
		var authKey [32]byte
		var fellBack bool
		var cb func([32]byte, bool)

		l.mu.Lock()
		peer := l.peers[dst]
		if peer != nil && peer.enabled && peer.p2pActive {
			kind := data[4]
			seq := binary.BigEndian.Uint32(data[16:20])
			if kind == relayKindDATA || kind == relayKindPing {
				if kind == peer.lastTxKind && seq == peer.lastTxSeq {
					peer.sameTxCount++
					if peer.sameTxCount >= 2 {
						peer.p2pActive = false
						peer.sameTxCount = 0
						peer.lastTxKind = 0
						peer.lastTxSeq = 0
						peer.probeUntil = time.Time{}
						_, _ = rand.Read(peer.probeNonce[:])
						fellBack = true
						cb = l.onStatus
					}
				} else {
					peer.lastTxKind = kind
					peer.lastTxSeq = seq
					peer.sameTxCount = 0
				}
			}
			if !fellBack {
				useUDP = true
				target = peer.activeAddr
				authKey = peer.authKey
			}
		}
		l.mu.Unlock()

		if fellBack && cb != nil {
			cb(dst, false)
		}
		if useUDP {
			buf := make([]byte, p2pDataHdrLen+len(data)+p2pDataTagLen)
			copy(buf[0:4], p2pMagic[:])
			buf[4] = p2pKindData
			copy(buf[5:37], l.localKey[:])
			copy(buf[37:37+len(data)], data)
			tag := computeP2PDataTag(authKey, l.localKey, dst, data)
			copy(buf[37+len(data):], tag[:])
			zeroBytes(authKey[:])
			if err := l.writeUDP(target, buf); err == nil {
				return nil
			}
			l.demotePeer(dst)
		}
	}
	l.derpSendMu.Lock()
	err := l.inner.Send(ctx, dst, data)
	l.derpSendMu.Unlock()
	return err
}

func (l *relayP2PLink) Receive(ctx context.Context) ([32]byte, []byte, error) {
	select {
	case <-ctx.Done():
		return [32]byte{}, nil, ctx.Err()
	case err := <-l.errCh:
		return [32]byte{}, nil, err
	case pkt := <-l.rxCh:
		return pkt.from, pkt.data, nil
	case <-l.done:
		return [32]byte{}, nil, errors.New("p2p link closed")
	}
}

func (l *relayP2PLink) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		if l.conn4 != nil {
			_ = l.conn4.Close()
		}
		if l.conn6 != nil {
			_ = l.conn6.Close()
		}
		err = l.inner.Close()
		l.wg.Wait()
		l.mu.Lock()
		for _, p := range l.peers {
			zeroBytes(p.authKey[:])
		}
		l.peers = nil
		l.mu.Unlock()
	})
	return err
}

func (l *relayP2PLink) resolveSTUN(ep relayMapEndpoint) {
	if ep.stunPort == 0 || l.allowLoopback {
		return
	}
	portStr := strconv.Itoa(int(ep.stunPort))
	if ep.ipv4 != "" {
		if ip := net.ParseIP(ep.ipv4); ip != nil && ip.To4() != nil {
			l.stunSrv4 = &net.UDPAddr{IP: ip.To4(), Port: int(ep.stunPort)}
		}
	}
	if ep.ipv6 != "" {
		if ip := net.ParseIP(ep.ipv6); ip != nil && ip.To4() == nil {
			l.stunSrv6 = &net.UDPAddr{IP: ip, Port: int(ep.stunPort)}
		}
	}
	if (l.stunSrv4 == nil || l.stunSrv6 == nil) && ep.host != "" {
		if l.stunSrv4 == nil && l.conn4 != nil {
			if ua, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(ep.host, portStr)); err == nil {
				l.stunSrv4 = ua
			}
		}
		if l.stunSrv6 == nil && l.conn6 != nil {
			if ua, err := net.ResolveUDPAddr("udp6", net.JoinHostPort(ep.host, portStr)); err == nil {
				l.stunSrv6 = ua
			}
		}
	}
}

func (l *relayP2PLink) sendSTUN() {
	l.mu.Lock()
	got4, got6 := l.stunGot4, l.stunGot6
	l.mu.Unlock()
	if l.conn4 != nil && l.stunSrv4 != nil && !got4 {
		var req [20]byte
		req[0], req[1] = 0x00, 0x01
		copy(req[4:8], stunCookie[:])
		copy(req[8:20], l.stunTx4[:])
		_, _ = l.conn4.WriteToUDP(req[:], l.stunSrv4)
	}
	if l.conn6 != nil && l.stunSrv6 != nil && !got6 {
		var req [20]byte
		req[0], req[1] = 0x00, 0x01
		copy(req[4:8], stunCookie[:])
		copy(req[8:20], l.stunTx6[:])
		_, _ = l.conn6.WriteToUDP(req[:], l.stunSrv6)
	}
}

func parseSTUNResponse(buf []byte, txid [12]byte) (p2pAddr, bool) {
	if len(buf) < 20 || buf[0] != 0x01 || buf[1] != 0x01 {
		return p2pAddr{}, false
	}
	if !bytes.Equal(buf[4:8], stunCookie[:]) || !bytes.Equal(buf[8:20], txid[:]) {
		return p2pAddr{}, false
	}
	msgLen := int(binary.BigEndian.Uint16(buf[2:4]))
	if 20+msgLen > len(buf) {
		return p2pAddr{}, false
	}
	off := 20
	var mapped p2pAddr
	gotMapped := false
	for off+4 <= 20+msgLen {
		atype := binary.BigEndian.Uint16(buf[off : off+2])
		alen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
		off += 4
		if off+alen > 20+msgLen {
			break
		}
		if (atype == 0x0020 || atype == 0x0001) && alen >= 8 {
			fam := buf[off+1]
			port := binary.BigEndian.Uint16(buf[off+2 : off+4])
			isXor := atype == 0x0020
			if isXor {
				port ^= 0x2112
			}
			var cand p2pAddr
			cand.port = port
			if fam == 0x01 && alen >= 8 {
				cand.family = 4
				for i := 0; i < 4; i++ {
					b := buf[off+4+i]
					if isXor {
						b ^= stunCookie[i]
					}
					cand.ip[i] = b
				}
			} else if fam == 0x02 && alen >= 20 {
				cand.family = 6
				var xmask [16]byte
				copy(xmask[0:4], stunCookie[:])
				copy(xmask[4:16], txid[:])
				for i := 0; i < 16; i++ {
					b := buf[off+4+i]
					if isXor {
						b ^= xmask[i]
					}
					cand.ip[i] = b
				}
			}
			if cand.valid() {
				if isXor {
					return cand, true
				}
				mapped = cand
				gotMapped = true
			}
		}
		off += (alen + 3) &^ 3
	}
	return mapped, gotMapped
}

func addUniqueP2PAddr(list []p2pAddr, max int, a p2pAddr) []p2pAddr {
	if len(list) >= max || !a.valid() {
		return list
	}
	for _, x := range list {
		if x == a {
			return list
		}
	}
	return append(list, a)
}

func (l *relayP2PLink) gatherLocalCandsLocked() []p2pAddr {
	var out []p2pAddr
	if l.stunGot6 {
		out = addUniqueP2PAddr(out, p2pMaxAdvCands, l.stunAddr6)
	}
	if l.stunGot4 {
		out = addUniqueP2PAddr(out, p2pMaxAdvCands, l.stunAddr4)
	}
	if l.allowLoopback {
		if l.conn4 != nil && l.port4 > 0 {
			var a p2pAddr
			a.family = 4
			a.ip[0], a.ip[1], a.ip[2], a.ip[3] = 127, 0, 0, 1
			a.port = l.port4
			out = addUniqueP2PAddr(out, p2pMaxAdvCands, a)
		}
		if l.conn6 != nil && l.port6 > 0 {
			var a p2pAddr
			a.family = 6
			a.ip[15] = 1
			a.port = l.port6
			out = addUniqueP2PAddr(out, p2pMaxAdvCands, a)
		}
	}
	if !l.allowLAN {
		return out
	}
	var globals, locals []p2pAddr
	if ifas, err := net.Interfaces(); err == nil {
		for _, ifa := range ifas {
			if (ifa.Flags & net.FlagUp) == 0 {
				continue
			}
			addrs, err := ifa.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				var a p2pAddr
				if ip4 := ipNet.IP.To4(); ip4 != nil && l.conn4 != nil {
					a.family = 4
					copy(a.ip[:4], ip4)
					a.port = l.port4
				} else if ip4 == nil && len(ipNet.IP) == net.IPv6len && l.conn6 != nil {
					a.family = 6
					copy(a.ip[:16], ipNet.IP)
					a.port = l.port6
				} else {
					continue
				}
				if !a.valid() || a.isLoopback() {
					continue
				}
				if a.isGlobalV6() {
					globals = addUniqueP2PAddr(globals, 16, a)
				} else {
					locals = addUniqueP2PAddr(locals, 16, a)
				}
			}
		}
	}
	for _, a := range globals {
		out = addUniqueP2PAddr(out, p2pMaxAdvCands, a)
	}
	for _, a := range locals {
		out = addUniqueP2PAddr(out, p2pMaxAdvCands, a)
	}
	return out
}

func computeP2PMAC(authKey, sender, receiver [32]byte, body []byte) [32]byte {
	h := hmac.New(sha256.New, authKey[:])
	_, _ = h.Write(p2pDomain)
	_, _ = h.Write(sender[:])
	_, _ = h.Write(receiver[:])
	_, _ = h.Write(body)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func computeP2PDataTag(authKey, sender, receiver [32]byte, tcr3 []byte) [p2pDataTagLen]byte {
	h := hmac.New(sha256.New, authKey[:])
	_, _ = h.Write(p2pDataDomain)
	_, _ = h.Write(sender[:])
	_, _ = h.Write(receiver[:])
	_, _ = h.Write(tcr3)
	var full [32]byte
	h.Sum(full[:0])
	var tag [p2pDataTagLen]byte
	copy(tag[:], full[:p2pDataTagLen])
	zeroBytes(full[:])
	return tag
}

func (l *relayP2PLink) getPeerLocked(pub [32]byte, create bool) *p2pPeerState {
	if l.peers == nil {
		return nil
	}
	if p := l.peers[pub]; p != nil {
		return p
	}
	if !create || len(l.peers) >= relayMuxMaxPeers {
		return nil
	}
	p := &p2pPeerState{pub: pub}
	_, _ = rand.Read(p.probeNonce[:])
	l.peers[pub] = p
	return p
}

func (l *relayP2PLink) writeUDP(dst p2pAddr, pkt []byte) error {
	if dst.family == 4 {
		if l.conn4 == nil {
			return errors.New("no udp4 socket")
		}
		_, err := l.conn4.WriteToUDP(pkt, dst.toUDPAddr())
		return err
	}
	if dst.family == 6 {
		if l.conn6 == nil {
			return errors.New("no udp6 socket")
		}
		_, err := l.conn6.WriteToUDP(pkt, dst.toUDPAddr())
		return err
	}
	return errors.New("invalid family")
}

func (l *relayP2PLink) sendProbeOrPong(dstPub, authKey [32]byte, dst p2pAddr, kind byte, nonce [8]byte) {
	var pkt [p2pProbeLen]byte
	copy(pkt[0:4], p2pMagic[:])
	pkt[4] = kind
	copy(pkt[8:40], l.localKey[:])
	copy(pkt[40:48], nonce[:])
	tag := computeP2PMAC(authKey, l.localKey, dstPub, pkt[:56])
	copy(pkt[56:88], tag[:])
	_ = l.writeUDP(dst, pkt[:])
}

func (l *relayP2PLink) demotePeer(pub [32]byte) {
	var cb func([32]byte, bool)
	l.mu.Lock()
	if peer := l.peers[pub]; peer != nil && peer.p2pActive {
		peer.p2pActive = false
		peer.sameTxCount = 0
		peer.lastTxKind = 0
		peer.lastTxSeq = 0
		peer.probeUntil = time.Time{}
		_, _ = rand.Read(peer.probeNonce[:])
		cb = l.onStatus
	}
	l.mu.Unlock()
	if cb != nil {
		cb(pub, false)
	}
}

func (l *relayP2PLink) derpReadLoop() {
	defer l.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	defer close(loopDone)
	defer cancel()
	go func() {
		select {
		case <-l.done:
			cancel()
		case <-loopDone:
		}
	}()
	for {
		from, pkt, err := l.inner.Receive(ctx)
		if err != nil {
			select {
			case l.errCh <- err:
			case <-l.done:
			}
			return
		}
		// Never process plaintext TCP2 candidate packets over DERP.
		if len(pkt) >= 4 && bytes.Equal(pkt[:4], p2pMagic[:]) {
			continue
		}
		select {
		case l.rxCh <- p2pInbound{from: from, data: pkt}:
		case <-l.done:
			return
		}
	}
}

func (l *relayP2PLink) udpReadLoop(conn *net.UDPConn, isV6 bool) {
	defer l.wg.Done()
	buf := make([]byte, p2pDataHdrLen+relayMaxPacketLen+p2pDataTagLen+64)
	for {
		n, srcUDP, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-l.done:
				return
			default:
				continue
			}
		}
		pkt := buf[:n]
		if n >= 20 && pkt[0] == 0x01 && pkt[1] == 0x01 && bytes.Equal(pkt[4:8], stunCookie[:]) {
			tx := l.stunTx4
			if isV6 {
				tx = l.stunTx6
			}
			if refl, ok := parseSTUNResponse(pkt, tx); ok {
				l.onSTUNAddr(isV6, refl)
			}
			continue
		}
		src, ok := p2pAddrFromUDP(srcUDP)
		if !ok || n < 5 || !bytes.Equal(pkt[:4], p2pMagic[:]) {
			continue
		}
		switch pkt[4] {
		case p2pKindProbe, p2pKindPong:
			if n == p2pProbeLen {
				l.handleUDPProbeOrPong(pkt, src)
			}
		case p2pKindData:
			if n >= p2pDataHdrLen+relayMinPacketLen+p2pDataTagLen && n <= p2pDataHdrLen+relayMaxPacketLen+p2pDataTagLen {
				var sender [32]byte
				copy(sender[:], pkt[5:37])
				tcr3 := pkt[37 : n-p2pDataTagLen]
				tag := pkt[n-p2pDataTagLen : n]
				if string(tcr3[:4]) != relayPacketMagic {
					continue
				}
				var authKey [32]byte
				l.mu.Lock()
				peer := l.peers[sender]
				allowed := peer != nil && peer.enabled && hasP2PCand(peer.cands, src)
				if allowed {
					authKey = peer.authKey
				}
				l.mu.Unlock()
				if !allowed {
					continue
				}
				expected := computeP2PDataTag(authKey, sender, l.localKey, tcr3)
				zeroBytes(authKey[:])
				if subtle.ConstantTimeCompare(expected[:], tag) != 1 {
					continue
				}
				cp := make([]byte, len(tcr3))
				copy(cp, tcr3)
				select {
				case l.rxCh <- p2pInbound{from: sender, data: cp}:
				case <-l.done:
					return
				}
			}
		}
	}
}

func (l *relayP2PLink) onSTUNAddr(isV6 bool, refl p2pAddr) {
	var cb func([]byte)
	var payload []byte
	l.mu.Lock()
	updated := false
	if isV6 && !l.stunGot6 {
		l.stunAddr6 = refl
		l.stunGot6 = true
		updated = true
	} else if !isV6 && !l.stunGot4 {
		l.stunAddr4 = refl
		l.stunGot4 = true
		updated = true
	}
	if updated && l.onLocalCands != nil {
		cands := l.gatherLocalCandsLocked()
		if len(cands) > 0 {
			payload = make([]byte, 1+len(cands)*p2pCandEntry)
			payload[0] = byte(len(cands))
			off := 1
			for _, c := range cands {
				payload[off] = c.family
				copy(payload[off+1:off+17], c.ip[:])
				binary.BigEndian.PutUint16(payload[off+17:off+19], c.port)
				off += p2pCandEntry
			}
			cb = l.onLocalCands
		}
	}
	l.mu.Unlock()
	if cb != nil && len(payload) > 0 {
		cb(payload)
	}
}

func (l *relayP2PLink) handleUDPProbeOrPong(pkt []byte, src p2pAddr) {
	var sender [32]byte
	copy(sender[:], pkt[8:40])
	var authKey [32]byte
	l.mu.Lock()
	peer := l.peers[sender]
	enabled := peer != nil && peer.enabled
	if enabled {
		authKey = peer.authKey
	}
	l.mu.Unlock()
	if !enabled {
		return
	}
	expected := computeP2PMAC(authKey, sender, l.localKey, pkt[:56])
	if !hmac.Equal(expected[:], pkt[56:88]) {
		return
	}
	var nonce [8]byte
	copy(nonce[:], pkt[40:48])

	kind := pkt[4]
	if kind == p2pKindProbe {
		var sendBack bool
		var myNonce [8]byte
		l.mu.Lock()
		peer = l.peers[sender]
		allowed := peer != nil && peer.enabled && l.acceptRemoteCand(src) && hasP2PCand(peer.cands, src)
		if allowed && !peer.p2pActive {
			sendBack = true
			myNonce = peer.probeNonce
		}
		l.mu.Unlock()
		if !allowed {
			return
		}
		l.sendProbeOrPong(sender, authKey, src, p2pKindPong, nonce)
		if sendBack {
			l.sendProbeOrPong(sender, authKey, src, p2pKindProbe, myNonce)
		}
		return
	}

	var notify bool
	var cb func([32]byte, bool)
	now := time.Now()
	l.mu.Lock()
	peer = l.peers[sender]
	if peer != nil && peer.enabled && subtle.ConstantTimeCompare(nonce[:], peer.probeNonce[:]) == 1 {
		if !peer.p2pActive {
			if l.acceptRemoteCand(src) && hasP2PCand(peer.cands, src) {
				peer.lastPong = now
				peer.sameTxCount = 0
				peer.p2pActive = true
				peer.activeAddr = src
				notify = true
				cb = l.onStatus
			}
		} else if peer.activeAddr == src {
			peer.lastPong = now
			peer.sameTxCount = 0
		}
	}
	l.mu.Unlock()
	if notify && cb != nil {
		cb(sender, true)
	}
}

func (l *relayP2PLink) tickLoop() {
	defer l.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-l.done:
			return
		case now := <-t.C:
			if !l.stunRetry && now.Sub(l.stunSent) >= p2pSTUNRetry {
				l.stunRetry = true
				l.sendSTUN()
			}
			type probeJob struct {
				pub     [32]byte
				authKey [32]byte
				dst     p2pAddr
				nonce   [8]byte
			}
			var probes []probeJob
			var demoted [][32]byte
			var cb func([32]byte, bool)

			l.mu.Lock()
			cb = l.onStatus
			for pub, peer := range l.peers {
				if !peer.enabled {
					continue
				}
				if !peer.p2pActive {
					if len(peer.cands) > 0 && now.Before(peer.probeUntil) &&
						now.Sub(peer.lastProbe) >= p2pProbeInterval {
						peer.lastProbe = now
						for _, dst := range peer.cands {
							probes = append(probes, probeJob{pub: pub, authKey: peer.authKey, dst: dst, nonce: peer.probeNonce})
						}
					}
				} else {
					if now.Sub(peer.lastPong) >= p2pDeadTimeout {
						peer.p2pActive = false
						peer.sameTxCount = 0
						peer.lastTxKind = 0
						peer.lastTxSeq = 0
						peer.probeUntil = time.Time{}
						_, _ = rand.Read(peer.probeNonce[:])
						demoted = append(demoted, pub)
					} else if now.Sub(peer.lastProbe) >= p2pKeepaliveInt {
						peer.lastProbe = now
						probes = append(probes, probeJob{pub: pub, authKey: peer.authKey, dst: peer.activeAddr, nonce: peer.probeNonce})
					}
				}
			}
			l.mu.Unlock()

			for _, j := range probes {
				l.sendProbeOrPong(j.pub, j.authKey, j.dst, p2pKindProbe, j.nonce)
			}
			if cb != nil {
				for _, pub := range demoted {
					cb(pub, false)
				}
			}
		}
	}
}
