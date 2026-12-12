package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	relayMuxMaxPeers      = 32
	relayMuxMaxTombstones = 256
	relayMuxSendTimeout   = 2 * time.Second
	relayMuxInboundQueue  = 256
	relayMuxEventQueue    = 256
)

var (
	errRelayMuxNilLink          = errors.New("relay mux: nil packet link")
	errRelayMuxEmptyLocalKey    = errors.New("relay mux: empty local key")
	errRelayMuxInvalidInvite    = errors.New("relay mux: invalid or expired invite")
	errRelayMuxHostKeyMismatch  = errors.New("relay mux: local key does not match invite host key")
	errRelayMuxSelfDial         = errors.New("relay mux: client local key matches invite host key")
	errRelayMuxClosed           = errors.New("relay mux: closed")
	errRelayMuxHandshakeTimeout = errors.New("relay mux: handshake timed out")
	errRelayMuxPeerHandshakeFIN = errors.New("relay mux: peer closed during handshake")
	errRelayMuxInflightTimeout  = errors.New("relay mux: inflight timeout")
)

type relayPacketLink interface {
	LocalKey() [32]byte
	Receive(ctx context.Context) ([32]byte, []byte, error)
	Send(ctx context.Context, dst [32]byte, p []byte) error
	Close() error
}

type relayInboundPacket struct {
	from [32]byte
	data []byte
}

type relayPeerEventKind uint8

const (
	peerEvtAppData relayPeerEventKind = iota + 1
	peerEvtAppEOF
	peerEvtPipeErr
	peerEvtSendErr
	peerEvtRXDone
)

type relayPeerEvent struct {
	peer *relayPeer
	kind relayPeerEventKind
	data []byte
	err  error
}

type relayAcceptedConn struct {
	peer    *relayPeer
	conn    net.Conn
	peerPub [32]byte
}

type relayTombstoneKey struct {
	peerPub [32]byte
	connID  uint64
}

type relayTombstones struct {
	ring  [relayMuxMaxTombstones]relayTombstoneKey
	head  int
	count int
	set   map[relayTombstoneKey]struct{}
}

func (t *relayTombstones) add(peerPub [32]byte, connID uint64) {
	if connID == 0 {
		return
	}
	key := relayTombstoneKey{peerPub: peerPub, connID: connID}
	if t.set == nil {
		t.set = make(map[relayTombstoneKey]struct{})
	}
	if _, exists := t.set[key]; exists {
		return
	}
	if t.count == len(t.ring) {
		delete(t.set, t.ring[t.head])
	} else {
		t.count++
	}
	t.ring[t.head] = key
	t.head = (t.head + 1) % len(t.ring)
	t.set[key] = struct{}{}
}

func (t *relayTombstones) has(peerPub [32]byte, connID uint64) bool {
	if t.set == nil {
		return false
	}
	_, ok := t.set[relayTombstoneKey{peerPub: peerPub, connID: connID}]
	return ok
}

type relayPeer struct {
	peerPub [32]byte
	connID  uint64
	stream  *relayStream

	appConn   net.Conn
	relayConn net.Conn

	txCh        chan []byte
	rxCh        chan []byte
	sendReadyCh chan struct{}
	readDoneCh  chan struct{}

	txDone   chan struct{}
	txCtx    context.Context
	txCancel context.CancelFunc

	// Event-loop-owned lifecycle flags.
	opened      bool
	closed      bool
	txClosed    bool
	rxClosed    bool
	rxDone      bool
	readStopped bool

	// Set on ungraceful/relay-failure teardown so Accept never yields an aborted conn.
	aborted atomic.Bool
}

func (p *relayPeer) signalSendReady() {
	if p.sendReadyCh == nil {
		return
	}
	select {
	case p.sendReadyCh <- struct{}{}:
	default:
	}
}

func (p *relayPeer) closeTXChannel() {
	if !p.txClosed && p.txCh != nil {
		p.txClosed = true
		close(p.txCh)
	}
}

func (p *relayPeer) cancelTX() {
	if p.txCancel != nil {
		p.txCancel()
	}
	p.closeTXChannel()
}

func (p *relayPeer) closeRXChannel() {
	if !p.rxClosed && p.rxCh != nil {
		p.rxClosed = true
		close(p.rxCh)
	}
}

func (p *relayPeer) stopRead() {
	if !p.readStopped && p.readDoneCh != nil {
		p.readStopped = true
		close(p.readDoneCh)
	}
}

type relayMux struct {
	clientTXDone <-chan struct{}
	link         relayPacketLink
	localKey     [32]byte
	invite       relayInvite
	host         bool

	ctx    context.Context
	cancel context.CancelFunc

	startTime time.Time

	inCh          chan relayInboundPacket
	peerEvtCh     chan relayPeerEvent
	recvErrCh     chan error
	acceptCh      chan relayAcceptedConn
	acceptStopped chan struct{}
	done          chan struct{}

	// Event-loop-owned state.
	peers               map[[32]byte]*relayPeer
	draining            []*relayPeer
	tombstones          relayTombstones
	failed              bool
	acceptStoppedClosed bool

	wg            sync.WaitGroup
	closeOnce     sync.Once
	linkCloseOnce sync.Once
	linkCloseErr  error

	errMu     sync.Mutex
	err       error
	acceptErr error
}

func newRelayMux(ctx context.Context, link relayPacketLink, invite relayInvite, host bool) (*relayMux, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if link == nil {
		return nil, errRelayMuxNilLink
	}
	localKey := link.LocalKey()
	if localKey == [32]byte{} {
		return nil, errRelayMuxEmptyLocalKey
	}
	if !invite.valid(time.Now()) {
		return nil, errRelayMuxInvalidInvite
	}
	if host {
		if localKey != invite.HostKey {
			return nil, errRelayMuxHostKeyMismatch
		}
	} else {
		if localKey == invite.HostKey {
			return nil, errRelayMuxSelfDial
		}
	}

	muxCtx, cancel := context.WithCancel(ctx)
	acceptCap := 1
	if host {
		acceptCap = relayMuxMaxPeers
	}

	m := &relayMux{
		link:          link,
		localKey:      localKey,
		invite:        invite,
		host:          host,
		ctx:           muxCtx,
		cancel:        cancel,
		startTime:     time.Now(),
		inCh:          make(chan relayInboundPacket, relayMuxInboundQueue),
		peerEvtCh:     make(chan relayPeerEvent, relayMuxEventQueue),
		recvErrCh:     make(chan error, 1),
		acceptCh:      make(chan relayAcceptedConn, acceptCap),
		acceptStopped: make(chan struct{}),
		done:          make(chan struct{}),
		peers:         make(map[[32]byte]*relayPeer),
	}

	if !host {
		connID, err := newRelayConnID()
		if err != nil {
			cancel()
			return nil, err
		}
		txCtx, txCancel := context.WithCancel(m.ctx)
		peer := &relayPeer{
			peerPub:  invite.HostKey,
			connID:   connID,
			txCh:     make(chan []byte, 1),
			txDone:   make(chan struct{}),
			txCtx:    txCtx,
			txCancel: txCancel,
		}
		cfg := relayStreamConfig{
			localPub: m.localKey,
			peerPub:  invite.HostKey,
			authKey:  m.invite.AdmissionSecret,
			emit: func(pkt []byte) {
				m.enqueuePeerTX(peer, pkt)
			},
			deliver: func(data []byte) bool {
				return m.enqueuePeerRX(peer, data)
			},
			onClose: func(reason relayCloseReason) {
				m.onPeerStreamCloseLocked(peer, reason)
			},
		}
		s, err := newRelayStreamInitiator(cfg, connID, m.nowMs())
		if err != nil {
			txCancel()
			cancel()
			return nil, err
		}
		peer.stream = s
		m.peers[invite.HostKey] = peer
		m.clientTXDone = peer.txDone

		m.wg.Add(3)
		go m.peerTXLoop(peer)
		go m.receiveLoop()
		go m.eventLoop()
		return m, nil
	}

	m.wg.Add(2)
	go m.receiveLoop()
	go m.eventLoop()
	return m, nil
}

func (m *relayMux) Accept(ctx context.Context) (net.Conn, [32]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, [32]byte{}, err
	}

	for {
		select {
		case <-m.done:
			return nil, [32]byte{}, m.getErr()
		default:
		}

		select {
		case <-ctx.Done():
			return nil, [32]byte{}, ctx.Err()
		case <-m.done:
			return nil, [32]byte{}, m.getErr()
		case <-m.acceptStopped:
			select {
			case item := <-m.acceptCh:
				select {
				case <-m.done:
					_ = item.conn.Close()
					return nil, [32]byte{}, m.getErr()
				default:
				}
				if item.peer.aborted.Load() {
					_ = item.conn.Close()
					continue
				}
				return item.conn, item.peerPub, nil
			default:
				return nil, [32]byte{}, m.getAcceptErr()
			}
		case item := <-m.acceptCh:
			select {
			case <-m.done:
				_ = item.conn.Close()
				return nil, [32]byte{}, m.getErr()
			default:
			}
			if item.peer.aborted.Load() {
				_ = item.conn.Close()
				continue
			}
			return item.conn, item.peerPub, nil
		}
	}
}

// Linger only on a normal join exit. The context still cancels the
// wait on process shutdown or relay loss.
func (m *relayMux) waitForClientClose(ctx context.Context) {
	if m.clientTXDone == nil {
		return
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-m.clientTXDone:
	case <-m.done:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func (m *relayMux) Close() error {
	var first bool
	m.closeOnce.Do(func() {
		first = true
		m.setErr(errRelayMuxClosed)
		m.cancel()
		m.closeLink()
	})
	m.wg.Wait()
	if first {
		return m.linkCloseErr
	}
	return nil
}

func (m *relayMux) closeLink() {
	m.linkCloseOnce.Do(func() {
		m.linkCloseErr = m.link.Close()
	})
}

func (m *relayMux) nowMs() int64 {
	ms := time.Since(m.startTime).Milliseconds()
	if ms < 0 {
		return 0
	}
	return ms
}

func (m *relayMux) setErr(err error) {
	if err == nil {
		return
	}
	m.errMu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.errMu.Unlock()
}

func (m *relayMux) getErr() error {
	m.errMu.Lock()
	defer m.errMu.Unlock()
	if m.err != nil {
		return m.err
	}
	return errRelayMuxClosed
}

func (m *relayMux) getAcceptErr() error {
	m.errMu.Lock()
	defer m.errMu.Unlock()
	if m.err != nil {
		return m.err
	}
	if m.acceptErr != nil {
		return m.acceptErr
	}
	return errRelayMuxClosed
}

func (m *relayMux) stopAcceptLocked(err error) {
	if m.acceptStoppedClosed {
		return
	}
	m.acceptStoppedClosed = true
	m.errMu.Lock()
	if m.acceptErr == nil {
		m.acceptErr = err
	}
	m.errMu.Unlock()
	close(m.acceptStopped)
}

func (m *relayMux) failLocked(err error) {
	m.setErr(err)
	m.failed = true
	m.cancel()
}

func (m *relayMux) receiveLoop() {
	defer m.wg.Done()
	for {
		if m.ctx.Err() != nil {
			return
		}
		from, pkt, err := m.link.Receive(m.ctx)
		if err != nil {
			select {
			case m.recvErrCh <- err:
			case <-m.done:
			}
			return
		}
		if len(pkt) < relayMinPacketLen || len(pkt) > relayMaxPacketLen {
			continue
		}
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		select {
		case m.inCh <- relayInboundPacket{from: from, data: cp}:
		case <-m.done:
			return
		}
	}
}

func (m *relayMux) eventLoop() {
	defer m.wg.Done()

	var timer *time.Timer
	var timerCh <-chan time.Time
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timerCh = nil
	}
	armTimer := func(d time.Duration) {
		if d < 0 {
			d = 0
		}
		if timer == nil {
			timer = time.NewTimer(d)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(d)
		}
		timerCh = timer.C
	}

	defer func() {
		stopTimer()
		m.shutdownAllLocked()
		m.invite.AdmissionSecret = [32]byte{}
		close(m.done)
		m.closeLink()
	}()

	for {
		if m.failed {
			return
		}

		nowMs := m.nowMs()
		earliest, hasDeadline := m.nextDeadlineLocked()
		if hasDeadline {
			waitMs := earliest - nowMs
			if waitMs < 0 {
				waitMs = 0
			}
			armTimer(time.Duration(waitMs) * time.Millisecond)
		} else {
			stopTimer()
		}

		select {
		case <-m.ctx.Done():
			m.setErr(m.ctx.Err())
			return

		case err := <-m.recvErrCh:
			if m.ctx.Err() != nil {
				m.setErr(m.ctx.Err())
			} else {
				m.setErr(err)
			}
			m.cancel()
			return

		case pkt := <-m.inCh:
			m.handleInboundLocked(pkt.from, pkt.data, m.nowMs())

		case evt := <-m.peerEvtCh:
			m.handlePeerEventLocked(evt, m.nowMs())

		case <-timerCh:
			timerCh = nil
			m.tickPeersLocked(m.nowMs())
		}
	}
}

func (m *relayMux) nextDeadlineLocked() (int64, bool) {
	var earliest int64
	found := false
	for _, p := range m.peers {
		if p.closed || p.stream == nil {
			continue
		}
		d, ok := p.stream.nextDeadlineMs()
		if !ok {
			continue
		}
		if !found || d < earliest {
			earliest = d
			found = true
		}
	}
	return earliest, found
}

func (m *relayMux) tickPeersLocked(nowMs int64) {
	var active [relayMuxMaxPeers]*relayPeer
	n := 0
	for _, p := range m.peers {
		active[n] = p
		n++
	}
	for i := 0; i < n; i++ {
		p := active[i]
		if p.closed || p.stream == nil {
			continue
		}
		p.stream.tick(nowMs)
	}
}

func (m *relayMux) handleInboundLocked(fromPeer [32]byte, data []byte, nowMs int64) {
	if !m.host {
		if fromPeer != m.invite.HostKey {
			return
		}
		p, ok := m.peers[fromPeer]
		if !ok || p.closed {
			return
		}
		wasOpen := p.opened
		wasInflight := p.stream.hasInflight()
		p.stream.handlePacket(fromPeer, data, nowMs)
		if p.closed {
			return
		}
		if !wasOpen && p.stream.isOpen() {
			m.openClientPeerLocked(p)
			return
		}
		if wasInflight && !p.stream.hasInflight() && p.stream.canSend() {
			p.signalSendReady()
		}
		return
	}

	// Host mode: existing active peer handles packets strictly for its active connID.
	if p, ok := m.peers[fromPeer]; ok {
		if p.closed {
			return
		}
		wasInflight := p.stream.hasInflight()
		p.stream.handlePacket(fromPeer, data, nowMs)
		if !p.closed && wasInflight && !p.stream.hasInflight() && p.stream.canSend() {
			p.signalSendReady()
		}
		return
	}

	// New host-side session: validate preconditions before allocating any resources.
	if fromPeer == [32]byte{} || fromPeer == m.localKey {
		return
	}
	if len(m.peers) >= relayMuxMaxPeers || len(m.acceptCh) >= cap(m.acceptCh) {
		return
	}
	if m.localKey != m.invite.HostKey || m.link.LocalKey() != m.invite.HostKey {
		return
	}
	if !m.invite.valid(time.Now()) {
		return
	}

	var peer *relayPeer
	var firstEmit [relayMaxPacketLen]byte
	firstEmitLen := 0

	cfg := relayStreamConfig{
		localPub: m.localKey,
		peerPub:  fromPeer,
		authKey:  m.invite.AdmissionSecret,
		emit: func(pkt []byte) {
			if peer == nil {
				// Buffer SYNACK emitted synchronously inside acceptRelayStream
				// until tombstone check passes and pipe/goroutines are installed.
				firstEmitLen = copy(firstEmit[:], pkt)
				return
			}
			m.enqueuePeerTX(peer, pkt)
		},
		deliver: func(payload []byte) bool {
			if peer == nil {
				return false
			}
			return m.enqueuePeerRX(peer, payload)
		},
		onClose: func(reason relayCloseReason) {
			if peer == nil {
				return
			}
			m.onPeerStreamCloseLocked(peer, reason)
		},
	}

	s, accepted := acceptRelayStream(cfg, fromPeer, data, nowMs)
	if !accepted {
		return
	}
	if m.tombstones.has(fromPeer, s.connID()) {
		return
	}

	appConn, relayConn := net.Pipe()
	txCtx, txCancel := context.WithCancel(m.ctx)
	peer = &relayPeer{
		peerPub:     fromPeer,
		connID:      s.connID(),
		stream:      s,
		appConn:     appConn,
		relayConn:   relayConn,
		txCh:        make(chan []byte, 1),
		rxCh:        make(chan []byte, 1),
		sendReadyCh: make(chan struct{}, 1),
		readDoneCh:  make(chan struct{}),
		txCtx:       txCtx,
		txCancel:    txCancel,
		opened:      true,
	}
	peer.sendReadyCh <- struct{}{}
	m.peers[fromPeer] = peer

	if firstEmitLen > 0 {
		m.enqueuePeerTX(peer, firstEmit[:firstEmitLen])
	}

	m.wg.Add(3)
	go m.peerTXLoop(peer)
	go m.peerRXLoop(peer)
	go m.peerPipeReadLoop(peer)

	select {
	case m.acceptCh <- relayAcceptedConn{peer: peer, conn: appConn, peerPub: fromPeer}:
	default:
		m.forceClosePeerLocked(peer)
	}
}

func (m *relayMux) openClientPeerLocked(p *relayPeer) {
	appConn, relayConn := net.Pipe()
	p.appConn = appConn
	p.relayConn = relayConn
	p.rxCh = make(chan []byte, 1)
	p.sendReadyCh = make(chan struct{}, 1)
	p.readDoneCh = make(chan struct{})
	p.opened = true
	p.sendReadyCh <- struct{}{}

	m.wg.Add(2)
	go m.peerRXLoop(p)
	go m.peerPipeReadLoop(p)

	select {
	case m.acceptCh <- relayAcceptedConn{peer: p, conn: appConn, peerPub: p.peerPub}:
	default:
		m.forceClosePeerLocked(p)
	}
}

func (m *relayMux) handlePeerEventLocked(evt relayPeerEvent, nowMs int64) {
	p := evt.peer
	if p == nil {
		return
	}

	switch evt.kind {
	case peerEvtAppData:
		if p.closed || !p.opened {
			return
		}
		if err := p.stream.send(evt.data, nowMs); err != nil {
			m.forceClosePeerLocked(p)
			if !m.host {
				m.stopAcceptLocked(err)
			}
		}

	case peerEvtAppEOF, peerEvtPipeErr:
		if p.closed {
			return
		}
		p.stream.close()

	case peerEvtSendErr:
		if p.closed {
			return
		}
		wasOpen := p.opened
		m.forceClosePeerLocked(p)
		if !m.host {
			if !wasOpen {
				m.failLocked(evt.err)
			} else {
				m.stopAcceptLocked(evt.err)
			}
		}

	case peerEvtRXDone:
		p.rxDone = true
		m.removeDrainingLocked(p)
	}
}

func (m *relayMux) onPeerStreamCloseLocked(p *relayPeer, reason relayCloseReason) {
	if p.closed {
		return
	}
	p.closed = true
	m.removeActivePeerLocked(p)

	switch reason {
	case relayCloseLocal:
		// FIN was already emitted into p.txCh before onClose; close p.txCh
		// without cancelling txCtx so peerTXLoop delivers FIN then exits.
		p.closeTXChannel()
		p.stopRead()
		p.closeRXChannel()
		if p.relayConn != nil {
			_ = p.relayConn.Close()
		}
		if p.appConn != nil {
			_ = p.appConn.Close()
		}
		if !m.host {
			m.stopAcceptLocked(errRelayMuxClosed)
		}

	case relayClosePeerFIN:
		p.cancelTX()
		p.stopRead()
		if !p.opened {
			if !m.host {
				m.failLocked(errRelayMuxPeerHandshakeFIN)
			}
			return
		}
		// Close rxCh so peerRXLoop flushes any already-ACKed inbound chunk
		// to relayConn and then closes relayConn for clean io.EOF.
		p.closeRXChannel()
		if p.rxDone {
			if p.relayConn != nil {
				_ = p.relayConn.Close()
			}
		} else {
			m.addDrainingLocked(p)
		}
		if !m.host {
			m.stopAcceptLocked(errRelayMuxClosed)
		}

	case relayCloseHandshakeTimeout:
		p.aborted.Store(true)
		p.cancelTX()
		p.stopRead()
		p.closeRXChannel()
		if p.relayConn != nil {
			_ = p.relayConn.Close()
		}
		if p.appConn != nil {
			_ = p.appConn.Close()
		}
		if !m.host {
			m.failLocked(errRelayMuxHandshakeTimeout)
		}

	default:
		// Relay/inflight timeout or other failure: close both ends immediately.
		p.aborted.Store(true)
		p.cancelTX()
		p.stopRead()
		p.closeRXChannel()
		if p.relayConn != nil {
			_ = p.relayConn.Close()
		}
		if p.appConn != nil {
			_ = p.appConn.Close()
		}
		if !m.host {
			if reason == relayCloseInflightTimeout {
				m.stopAcceptLocked(errRelayMuxInflightTimeout)
			} else {
				m.stopAcceptLocked(errRelayMuxClosed)
			}
		}
	}
}

func (m *relayMux) forceClosePeerLocked(p *relayPeer) {
	if p == nil {
		return
	}
	p.aborted.Store(true)
	p.closed = true
	p.cancelTX()
	p.stopRead()
	p.closeRXChannel()
	if p.relayConn != nil {
		_ = p.relayConn.Close()
	}
	if p.appConn != nil {
		_ = p.appConn.Close()
	}
	m.removeActivePeerLocked(p)
	m.removeDrainingLocked(p)
	if p.stream != nil && !p.stream.isClosed() {
		p.stream.close()
	}
}

func (m *relayMux) removeActivePeerLocked(p *relayPeer) {
	if cur, ok := m.peers[p.peerPub]; ok && cur == p {
		delete(m.peers, p.peerPub)
	}
	m.tombstones.add(p.peerPub, p.connID)
}

func (m *relayMux) addDrainingLocked(p *relayPeer) {
	for len(m.draining) >= relayMuxMaxPeers {
		oldest := m.draining[0]
		m.draining = m.draining[1:]
		m.forceClosePeerLocked(oldest)
	}
	m.draining = append(m.draining, p)
}

func (m *relayMux) removeDrainingLocked(p *relayPeer) {
	for i, dp := range m.draining {
		if dp == p {
			m.draining = append(m.draining[:i], m.draining[i+1:]...)
			return
		}
	}
}

func (m *relayMux) shutdownAllLocked() {
	for _, p := range m.peers {
		m.forceClosePeerLocked(p)
	}
	for len(m.draining) > 0 {
		m.forceClosePeerLocked(m.draining[0])
	}
	for {
		select {
		case item := <-m.acceptCh:
			m.forceClosePeerLocked(item.peer)
			_ = item.conn.Close()
		default:
			return
		}
	}
}

func (m *relayMux) enqueuePeerTX(p *relayPeer, pkt []byte) {
	if p.txClosed || p.txCh == nil {
		return
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case p.txCh <- cp:
	default:
		// 1-slot channel full: evict stale pending packet so newest control/retransmit wins.
		select {
		case <-p.txCh:
		default:
		}
		select {
		case p.txCh <- cp:
		default:
		}
	}
}

func (m *relayMux) enqueuePeerRX(p *relayPeer, data []byte) bool {
	if p.rxClosed || p.rxCh == nil {
		return false
	}
	if len(p.rxCh) >= cap(p.rxCh) {
		return false
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case p.rxCh <- cp:
		return true
	default:
		return false
	}
}

func (m *relayMux) peerTXLoop(p *relayPeer) {
	defer m.wg.Done()
	if p.txDone != nil {
		defer close(p.txDone)
	}
	defer p.txCancel()
	for {
		select {
		case <-p.txCtx.Done():
			return
		case pkt, ok := <-p.txCh:
			if !ok {
				return
			}
			if p.txCtx.Err() != nil {
				return
			}
			sendCtx, cancel := context.WithTimeout(p.txCtx, relayMuxSendTimeout)
			err := m.link.Send(sendCtx, p.peerPub, pkt)
			cancel()
			if err != nil {
				select {
				case m.peerEvtCh <- relayPeerEvent{peer: p, kind: peerEvtSendErr, err: err}:
				case <-m.done:
				}
				return
			}
		}
	}
}

func (m *relayMux) peerRXLoop(p *relayPeer) {
	defer m.wg.Done()
	defer func() {
		select {
		case m.peerEvtCh <- relayPeerEvent{peer: p, kind: peerEvtRXDone}:
		case <-m.done:
		}
	}()
	for data := range p.rxCh {
		if _, err := p.relayConn.Write(data); err != nil {
			select {
			case m.peerEvtCh <- relayPeerEvent{peer: p, kind: peerEvtPipeErr, err: err}:
			case <-m.done:
			}
			return
		}
	}
	_ = p.relayConn.Close()
}

func (m *relayMux) peerPipeReadLoop(p *relayPeer) {
	defer m.wg.Done()
	var buf [relayMaxPayloadLen]byte
	for {
		select {
		case <-p.sendReadyCh:
		case <-p.readDoneCh:
			return
		case <-m.done:
			return
		}

		n, err := p.relayConn.Read(buf[:])
		if n > 0 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			select {
			case m.peerEvtCh <- relayPeerEvent{peer: p, kind: peerEvtAppData, data: cp}:
			case <-p.readDoneCh:
				return
			case <-m.done:
				return
			}
		}
		if err != nil {
			if n > 0 {
				select {
				case <-p.sendReadyCh:
				case <-p.readDoneCh:
					return
				case <-m.done:
					return
				}
			}
			select {
			case m.peerEvtCh <- relayPeerEvent{peer: p, kind: peerEvtAppEOF, err: err}:
			case <-p.readDoneCh:
				return
			case <-m.done:
				return
			}
			return
		}
	}
}
