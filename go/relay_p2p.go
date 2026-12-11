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
	p2pCandEntry   = 19

	p2pKindCand  byte = 0x01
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
	p2pMagic   = [4]byte{'T', 'C', 'P', '2'}
	p2pDomain  = []byte("tailcat-v3-p2p")
	stunCookie = [4]byte{0x21, 0x12, 0xA4, 0x42}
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
			return false // link-local
		}
		return true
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

func (a p2pAddr) String() string {
	return a.toUDPAddr().String()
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
	enabled     bool
	candSent    bool
	p2pActive   bool
	cands       []p2pAddr
	activeAddr  p2pAddr
	probeNonce  [8]byte
	enabledAt   time.Time
	probeUntil  time.Time
	lastProbe   time.Time
	lastCand    time.Time
	lastPong    time.Time
	lastTxKind  byte
	lastTxSeq   uint32
	sameTxCount int
}

type p2pInbound struct {
	from [32]byte
	data []byte
}

// relayP2PLink wraps a DERP relayPacketLink to opportunistically punch direct
// IPv4/IPv6 UDP connections for authenticated peers while keeping DERP as an
// automatic fallback.
type relayP2PLink struct {
	inner    relayPacketLink
	localKey [32]byte
	authKey  [32]byte
	host     bool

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

	mu        sync.Mutex
	stunGot4  bool
	stunGot6  bool
	stunAddr4 p2pAddr
	stunAddr6 p2pAddr
	peers     map[[32]byte]*p2pPeerState
	onStatus  func(peer [32]byte, isP2P bool, addr string)

	rxCh       chan p2pInbound
	errCh      chan error
	done       chan struct{}
	derpSendMu sync.Mutex
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

func newRelayP2PLink(inner relayPacketLink, authKey [32]byte, host bool, ep relayMapEndpoint) *relayP2PLink {
	l := &relayP2PLink{
		inner:    inner,
		localKey: inner.LocalKey(),
		authKey:  authKey,
		host:     host,
		peers:    make(map[[32]byte]*p2pPeerState),
		rxCh:     make(chan p2pInbound, 64),
		errCh:    make(chan error, 1),
		done:     make(chan struct{}),
	}

	if os.Getenv("TAILCAT_DISABLE_P2P") != "1" {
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

func (l *relayP2PLink) SetOnStatus(fn func(peer [32]byte, isP2P bool, addr string)) {
	l.mu.Lock()
	l.onStatus = fn
	l.mu.Unlock()
}

func (l *relayP2PLink) EnablePeer(peerPub [32]byte) {
	if l.conn4 == nil && l.conn6 == nil {
		return
	}
	now := time.Now()
	l.mu.Lock()
	peer := l.getPeerLocked(peerPub, true)
	peer.enabled = true
	peer.enabledAt = now
	peer.probeUntil = now.Add(p2pProbeWindow)
	candPkt := l.buildCandPacketLocked(peerPub)
	peer.candSent = len(candPkt) > 0
	peer.lastCand = now
	var probeAddrs []p2pAddr
	nonce := peer.probeNonce
	if len(peer.cands) > 0 && !peer.p2pActive {
		probeAddrs = append([]p2pAddr(nil), peer.cands...)
		peer.lastProbe = now
	}
	l.mu.Unlock()

	if len(candPkt) > 0 {
		l.sendDERPBestEffort(peerPub, candPkt)
	}
	for _, dst := range probeAddrs {
		l.sendProbeOrPong(peerPub, dst, p2pKindProbe, nonce)
	}
}

func (l *relayP2PLink) RemovePeer(peerPub [32]byte) {
	l.mu.Lock()
	delete(l.peers, peerPub)
	l.mu.Unlock()
}

func (l *relayP2PLink) Send(ctx context.Context, dst [32]byte, data []byte) error {
	if (l.conn4 != nil || l.conn6 != nil) && len(data) >= relayMinPacketLen && len(data) <= relayMaxPacketLen {
		var useUDP bool
		var target p2pAddr
		var fellBack bool
		var cb func([32]byte, bool, string)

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
			}
		}
		l.mu.Unlock()

		if fellBack && cb != nil {
			cb(dst, false, "")
		}
		if useUDP {
			buf := make([]byte, p2pDataHdrLen+len(data))
			copy(buf[0:4], p2pMagic[:])
			buf[4] = p2pKindData
			copy(buf[5:37], l.localKey[:])
			copy(buf[37:], data)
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
		zeroBytes(l.authKey[:])
	})
	return err
}

func (l *relayP2PLink) resolveSTUN(ep relayMapEndpoint) {
	if ep.stunPort == 0 {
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
	var globals, locals, loops []p2pAddr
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
				if !a.valid() {
					continue
				}
				switch {
				case a.isLoopback():
					loops = addUniqueP2PAddr(loops, 4, a)
				case a.isGlobalV6():
					globals = addUniqueP2PAddr(globals, 16, a)
				default:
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
	for _, a := range loops {
		out = addUniqueP2PAddr(out, p2pMaxAdvCands, a)
	}
	return out
}

func (l *relayP2PLink) computeMAC(sender, receiver [32]byte, body []byte) [32]byte {
	h := hmac.New(sha256.New, l.authKey[:])
	_, _ = h.Write(p2pDomain)
	_, _ = h.Write(sender[:])
	_, _ = h.Write(receiver[:])
	_, _ = h.Write(body)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (l *relayP2PLink) getPeerLocked(pub [32]byte, create bool) *p2pPeerState {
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

func (l *relayP2PLink) buildCandPacketLocked(dst [32]byte) []byte {
	cands := l.gatherLocalCandsLocked()
	if len(cands) == 0 {
		return nil
	}
	bodyLen := 24 + len(cands)*p2pCandEntry
	pkt := make([]byte, bodyLen+32)
	copy(pkt[0:4], p2pMagic[:])
	pkt[4] = p2pKindCand
	pkt[5] = byte(len(cands))
	_, _ = rand.Read(pkt[8:16])
	off := 24
	for _, c := range cands {
		pkt[off] = c.family
		copy(pkt[off+1:off+17], c.ip[:])
		binary.BigEndian.PutUint16(pkt[off+17:off+19], c.port)
		off += p2pCandEntry
	}
	tag := l.computeMAC(l.localKey, dst, pkt[:bodyLen])
	copy(pkt[bodyLen:], tag[:])
	return pkt
}

func (l *relayP2PLink) sendDERPBestEffort(dst [32]byte, pkt []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	l.derpSendMu.Lock()
	_ = l.inner.Send(ctx, dst, pkt)
	l.derpSendMu.Unlock()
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

func (l *relayP2PLink) sendProbeOrPong(dstPub [32]byte, dst p2pAddr, kind byte, nonce [8]byte) {
	var pkt [p2pProbeLen]byte
	copy(pkt[0:4], p2pMagic[:])
	pkt[4] = kind
	copy(pkt[8:40], l.localKey[:])
	copy(pkt[40:48], nonce[:])
	tag := l.computeMAC(l.localKey, dstPub, pkt[:56])
	copy(pkt[56:88], tag[:])
	_ = l.writeUDP(dst, pkt[:])
}

func (l *relayP2PLink) demotePeer(pub [32]byte) {
	var cb func([32]byte, bool, string)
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
		cb(pub, false, "")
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
		if len(pkt) >= 4 && bytes.Equal(pkt[:4], p2pMagic[:]) {
			l.handleDERPCand(from, pkt)
			continue
		}
		select {
		case l.rxCh <- p2pInbound{from: from, data: pkt}:
		case <-l.done:
			return
		}
	}
}

func (l *relayP2PLink) handleDERPCand(from [32]byte, pkt []byte) {
	if l.conn4 == nil && l.conn6 == nil {
		return
	}
	if len(pkt) < 24+p2pCandEntry+32 || pkt[4] != p2pKindCand {
		return
	}
	count := int(pkt[5])
	if count < 1 || count > p2pMaxAdvCands {
		return
	}
	bodyLen := 24 + count*p2pCandEntry
	if len(pkt) != bodyLen+32 {
		return
	}
	expected := l.computeMAC(from, l.localKey, pkt[:bodyLen])
	if !hmac.Equal(expected[:], pkt[bodyLen:]) {
		return
	}

	now := time.Now()
	var replyCand []byte
	var probeAddrs []p2pAddr
	var nonce [8]byte

	l.mu.Lock()
	peer := l.getPeerLocked(from, !l.host)
	if peer != nil && (!l.host || peer.enabled) {
		off := 24
		for i := 0; i < count; i++ {
			var a p2pAddr
			a.family = pkt[off]
			copy(a.ip[:], pkt[off+1:off+17])
			a.port = binary.BigEndian.Uint16(pkt[off+17 : off+19])
			off += p2pCandEntry
			peer.cands = addUniqueP2PAddr(peer.cands, p2pMaxCands, a)
		}
		if peer.enabled && !peer.p2pActive {
			peer.probeUntil = now.Add(p2pProbeWindow)
			if !peer.candSent {
				replyCand = l.buildCandPacketLocked(from)
				peer.candSent = len(replyCand) > 0
				peer.lastCand = now
			}
			probeAddrs = append([]p2pAddr(nil), peer.cands...)
			nonce = peer.probeNonce
			peer.lastProbe = now
		}
	}
	l.mu.Unlock()

	if len(replyCand) > 0 {
		l.sendDERPBestEffort(from, replyCand)
	}
	for _, dst := range probeAddrs {
		l.sendProbeOrPong(from, dst, p2pKindProbe, nonce)
	}
}

func (l *relayP2PLink) udpReadLoop(conn *net.UDPConn, isV6 bool) {
	defer l.wg.Done()
	buf := make([]byte, p2pDataHdrLen+relayMaxPacketLen+64)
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
			if n >= p2pDataHdrLen+relayMinPacketLen && n <= p2pDataHdrLen+relayMaxPacketLen {
				var sender [32]byte
				copy(sender[:], pkt[5:37])
				tcr3 := pkt[37:]
				if string(tcr3[:4]) != relayPacketMagic {
					continue
				}
				l.mu.Lock()
				peer := l.peers[sender]
				allowed := peer != nil && peer.enabled
				l.mu.Unlock()
				if !allowed {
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
	type candJob struct {
		pub [32]byte
		pkt []byte
	}
	var jobs []candJob
	now := time.Now()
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
	if updated {
		for pub, peer := range l.peers {
			if peer.enabled && !peer.p2pActive {
				if pkt := l.buildCandPacketLocked(pub); len(pkt) > 0 {
					peer.candSent = true
					peer.lastCand = now
					jobs = append(jobs, candJob{pub: pub, pkt: pkt})
				}
			}
		}
	}
	l.mu.Unlock()
	for _, j := range jobs {
		l.sendDERPBestEffort(j.pub, j.pkt)
	}
}

func (l *relayP2PLink) handleUDPProbeOrPong(pkt []byte, src p2pAddr) {
	var sender [32]byte
	copy(sender[:], pkt[8:40])
	expected := l.computeMAC(sender, l.localKey, pkt[:56])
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
		peer := l.peers[sender]
		allowed := peer != nil && peer.enabled
		if allowed {
			peer.cands = addUniqueP2PAddr(peer.cands, p2pMaxCands, src)
			if !peer.p2pActive {
				sendBack = true
				myNonce = peer.probeNonce
			}
		}
		l.mu.Unlock()
		if !allowed {
			return
		}
		l.sendProbeOrPong(sender, src, p2pKindPong, nonce)
		if sendBack {
			l.sendProbeOrPong(sender, src, p2pKindProbe, myNonce)
		}
		return
	}

	var notify bool
	var cb func([32]byte, bool, string)
	now := time.Now()
	l.mu.Lock()
	peer := l.peers[sender]
	if peer != nil && peer.enabled && subtle.ConstantTimeCompare(nonce[:], peer.probeNonce[:]) == 1 {
		if !peer.p2pActive {
			peer.lastPong = now
			peer.sameTxCount = 0
			peer.p2pActive = true
			peer.activeAddr = src
			notify = true
			cb = l.onStatus
		} else if peer.activeAddr == src {
			peer.lastPong = now
			peer.sameTxCount = 0
		}
	}
	l.mu.Unlock()
	if notify && cb != nil {
		cb(sender, true, src.String())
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
			type candJob struct {
				pub [32]byte
				pkt []byte
			}
			type probeJob struct {
				pub   [32]byte
				dst   p2pAddr
				nonce [8]byte
			}
			var cands []candJob
			var probes []probeJob
			var demoted [][32]byte
			var cb func([32]byte, bool, string)

			l.mu.Lock()
			cb = l.onStatus
			for pub, peer := range l.peers {
				if !peer.enabled {
					continue
				}
				if !peer.p2pActive {
					if len(peer.cands) == 0 && peer.candSent &&
						now.Sub(peer.lastCand) >= time.Second &&
						now.Sub(peer.enabledAt) <= 3*time.Second {
						if pkt := l.buildCandPacketLocked(pub); len(pkt) > 0 {
							peer.lastCand = now
							cands = append(cands, candJob{pub: pub, pkt: pkt})
						}
					}
					if len(peer.cands) > 0 && now.Before(peer.probeUntil) &&
						now.Sub(peer.lastProbe) >= p2pProbeInterval {
						peer.lastProbe = now
						for _, dst := range peer.cands {
							probes = append(probes, probeJob{pub: pub, dst: dst, nonce: peer.probeNonce})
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
						probes = append(probes, probeJob{pub: pub, dst: peer.activeAddr, nonce: peer.probeNonce})
					}
				}
			}
			l.mu.Unlock()

			for _, j := range cands {
				l.sendDERPBestEffort(j.pub, j.pkt)
			}
			for _, j := range probes {
				l.sendProbeOrPong(j.pub, j.dst, p2pKindProbe, j.nonce)
			}
			if cb != nil {
				for _, pub := range demoted {
					cb(pub, false, "")
				}
			}
		}
	}
}
