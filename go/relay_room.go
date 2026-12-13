package main

import (
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	relayRoomFrameHeaderLen = 3
	relayRoomMaxPayload     = 2048
	relayRoomMaxMsg         = 1024
	relayRoomMaxPass        = 256
	relayRoomMaxClients     = 32
	relayRoomMaxChannels    = 16
	relayRoomRateLimitPerS  = 512

	relayRoomOutQueueFrames = 512
	relayRoomOutQueueBytes  = 524288

	relayRoomAuthTimeout        = 5 * time.Second
	relayRoomIOTimeout          = 10 * time.Second
	relayRoomErrFlushTime       = 250 * time.Millisecond
	relayRoomEOFFlushGrace      = 250 * time.Millisecond
	relayRoomAuthFailWindow    = time.Minute
	relayRoomAuthFailPeerLimit = 5
	relayRoomMaxTrackedAuth    = 1024

	relayFrameAuth     byte = 'A'
	relayFrameAuthOK   byte = 'O'
	relayFramePeerJoin byte = 'J'
	relayFramePeerPart byte = 'L'
	relayFramePairHS   byte = 'K'
	relayFramePairMsg  byte = 'P'
	relayFrameChanJoin byte = '+'
	relayFrameChanPart byte = '-'
	relayFrameChanMsg  byte = 'C'
	relayFrameP2PCand  byte = 'X'
	relayFrameError    byte = 'E'
)

type authFailBucket struct {
	window time.Time
	count  int
}

// relayRoom is a headless, blind v4 room router. It verifies room admission
// passwords and routes opaque peer_id / chan_id frames without ever seeing
// nicknames, channel names, or message plaintext, and writes nothing to disk.
type relayRoom struct {
	hasPassword bool
	authKey     [32]byte
	authTag     [sha256.Size]byte

	mu         sync.Mutex
	clients    map[*relayRoomClient]struct{}
	byPeerID   map[[e2eePeerIDLen]byte]*relayRoomClient
	derpLabels map[[32]byte]string
	authPeers  map[[32]byte]authFailBucket
}

func (r *relayRoom) Clear() {
	if r == nil {
		return
	}
	zeroBytes(r.authKey[:])
	zeroBytes(r.authTag[:])
}

type relayRoomClient struct {
	conn      net.Conn
	out       *relayRoomOutQueue
	peerID    [e2eePeerIDLen]byte
	derpPub   [32]byte
	bundle    [e2eePrekeyBundleLen]byte
	channels  map[[e2eeChanIDLen]byte]struct{}
	msgWindow time.Time
	msgCount  int
	closeOnce sync.Once
}

type relayRoomOutQueue struct {
	mu          sync.Mutex
	cond        *sync.Cond
	frames      [][]byte
	queuedBytes int
	closed      bool
	drainClose  bool
}

func newRelayRoomOutQueue() *relayRoomOutQueue {
	q := &relayRoomOutQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *relayRoomOutQueue) enqueue(frame []byte) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.drainClose {
		return false
	}
	if len(q.frames) >= relayRoomOutQueueFrames || q.queuedBytes+len(frame) > relayRoomOutQueueBytes {
		return false
	}
	q.frames = append(q.frames, frame)
	q.queuedBytes += len(frame)
	q.cond.Signal()
	return true
}

func (q *relayRoomOutQueue) enqueueAndDrainClose(frame []byte) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.drainClose {
		return
	}
	q.drainClose = true
	q.frames = [][]byte{frame}
	q.queuedBytes = len(frame)
	q.cond.Signal()
}

func (q *relayRoomOutQueue) pop() (frame []byte, isFinalDrain bool, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.frames) == 0 && !q.closed && !q.drainClose {
		q.cond.Wait()
	}
	if q.closed || len(q.frames) == 0 {
		return nil, false, false
	}
	frame = q.frames[0]
	q.frames[0] = nil
	q.frames = q.frames[1:]
	if len(q.frames) == 0 {
		q.frames = nil
	}
	q.queuedBytes -= len(frame)
	return frame, q.drainClose && len(q.frames) == 0, true
}

func (q *relayRoomOutQueue) close() {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		q.frames = nil
		q.queuedBytes = 0
		q.cond.Broadcast()
	}
	q.mu.Unlock()
}

func (cl *relayRoomClient) close() {
	cl.closeOnce.Do(func() {
		cl.out.close()
		_ = cl.conn.Close()
	})
}

func (cl *relayRoomClient) writeLoop(done chan<- struct{}) {
	defer close(done)
	for {
		frame, isFinalDrain, ok := cl.out.pop()
		if !ok {
			return
		}
		timeout := relayRoomIOTimeout
		if isFinalDrain {
			timeout = relayRoomErrFlushTime
		}
		if err := relayRoomWriteAll(cl.conn, frame, timeout); err != nil {
			cl.close()
			return
		}
		if isFinalDrain {
			cl.close()
			return
		}
	}
}

func newRelayRoom(password []byte) (*relayRoom, error) {
	r := &relayRoom{
		hasPassword: len(password) > 0,
		clients:     make(map[*relayRoomClient]struct{}, relayRoomMaxClients),
		byPeerID:    make(map[[e2eePeerIDLen]byte]*relayRoomClient, relayRoomMaxClients),
		derpLabels:  make(map[[32]byte]string, relayRoomMaxClients),
		authPeers:   make(map[[32]byte]authFailBucket),
	}
	if !r.hasPassword {
		return r, nil
	}
	if len(password) < minJoinPasswordBytes || len(password) > relayRoomMaxPass {
		return nil, errors.New("invalid server password length")
	}
	if _, err := cryptorand.Read(r.authKey[:]); err != nil {
		return nil, fmt.Errorf("initializing server auth key: %w", err)
	}
	mac := hmac.New(sha256.New, r.authKey[:])
	_, _ = mac.Write(password)
	mac.Sum(r.authTag[:0])
	return r, nil
}

func (r *relayRoom) verifyPassword(pw []byte) bool {
	if !r.hasPassword {
		return len(pw) == 0
	}
	mac := hmac.New(sha256.New, r.authKey[:])
	_, _ = mac.Write(pw)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	ok := subtle.ConstantTimeCompare(sum[:], r.authTag[:]) == 1
	zeroBytes(sum[:])
	return ok && len(pw) >= minJoinPasswordBytes && len(pw) <= relayRoomMaxPass
}

func (r *relayRoom) peerLabelForDERP(peerPub [32]byte) string {
	r.mu.Lock()
	lbl := r.derpLabels[peerPub]
	r.mu.Unlock()
	return lbl
}

func (r *relayRoom) broadcastP2PCands(payload []byte) {
	if len(payload) == 0 || len(payload) > relayRoomMaxPayload {
		return
	}
	frame := encodeRelayFrame(relayFrameP2PCand, payload)
	r.mu.Lock()
	for cl := range r.clients {
		_ = cl.out.enqueue(frame)
	}
	r.mu.Unlock()
}

func (r *relayRoom) checkAuthAllowedLocked(derpPub [32]byte, now time.Time) bool {
	if b, ok := r.authPeers[derpPub]; ok {
		if now.Sub(b.window) >= relayRoomAuthFailWindow {
			delete(r.authPeers, derpPub)
		} else if b.count >= relayRoomAuthFailPeerLimit {
			return false
		}
	}
	return true
}

func (r *relayRoom) recordAuthFailLocked(derpPub [32]byte, now time.Time) {
	if len(r.authPeers) >= relayRoomMaxTrackedAuth {
		for k, v := range r.authPeers {
			if now.Sub(v.window) >= relayRoomAuthFailWindow {
				delete(r.authPeers, k)
			}
		}
		if len(r.authPeers) >= relayRoomMaxTrackedAuth {
			for k := range r.authPeers {
				delete(r.authPeers, k)
				break
			}
		}
	}
	b := r.authPeers[derpPub]
	if b.window.IsZero() || now.Sub(b.window) >= relayRoomAuthFailWindow {
		b = authFailBucket{window: now, count: 1}
	} else {
		b.count++
	}
	r.authPeers[derpPub] = b
}

func (r *relayRoom) allocPeerIDLocked() ([e2eePeerIDLen]byte, bool) {
	var id [e2eePeerIDLen]byte
	for i := 0; i < 16; i++ {
		if _, err := cryptorand.Read(id[:]); err != nil {
			return id, false
		}
		if id == [e2eePeerIDLen]byte{} {
			continue
		}
		if _, exists := r.byPeerID[id]; !exists {
			return id, true
		}
	}
	return [e2eePeerIDLen]byte{}, false
}

func encodePeerJoinFrame(peerID [e2eePeerIDLen]byte, bundle [e2eePrekeyBundleLen]byte) []byte {
	body := make([]byte, e2eePeerIDLen+e2eePrekeyBundleLen)
	copy(body[:e2eePeerIDLen], peerID[:])
	copy(body[e2eePeerIDLen:], bundle[:])
	return encodeRelayFrame(relayFramePeerJoin, body)
}

func (r *relayRoom) admitClient(cl *relayRoomClient, derpPub [32]byte, bundle [e2eePrekeyBundleLen]byte, authOK bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if !r.checkAuthAllowedLocked(derpPub, now) {
		return false
	}
	if !authOK {
		r.recordAuthFailLocked(derpPub, now)
		return false
	}
	delete(r.authPeers, derpPub)

	if len(r.clients) >= relayRoomMaxClients {
		return false
	}
	peerID, ok := r.allocPeerIDLocked()
	if !ok {
		return false
	}
	cl.peerID = peerID
	cl.derpPub = derpPub
	cl.bundle = bundle
	cl.channels = make(map[[e2eeChanIDLen]byte]struct{}, 4)

	if !cl.out.enqueue(encodeRelayFrame(relayFrameAuthOK, peerID[:])) {
		return false
	}
	for other := range r.clients {
		if !cl.out.enqueue(encodePeerJoinFrame(other.peerID, other.bundle)) {
			return false
		}
	}

	joinFrame := encodePeerJoinFrame(cl.peerID, cl.bundle)
	for other := range r.clients {
		if !other.out.enqueue(joinFrame) {
			r.dropPeerLocked(other)
		}
	}

	r.clients[cl] = struct{}{}
	r.byPeerID[peerID] = cl
	if derpPub != [32]byte{} {
		r.derpLabels[derpPub] = formatPeerIDShort(peerID)
	}
	fmt.Fprintf(os.Stderr, "* peer %s admitted (blind router)\n", formatPeerIDShort(peerID))
	return true
}

func (r *relayRoom) dropPeerLocked(cl *relayRoomClient) {
	queue := []*relayRoomClient{cl}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if _, ok := r.clients[cur]; !ok {
			continue
		}
		delete(r.clients, cur)
		delete(r.byPeerID, cur.peerID)
		if cur.derpPub != [32]byte{} {
			delete(r.derpLabels, cur.derpPub)
		}
		cur.close()
		fmt.Fprintf(os.Stderr, "* peer %s left\n", formatPeerIDShort(cur.peerID))
		leaveFrame := encodeRelayFrame(relayFramePeerPart, cur.peerID[:])
		for peer := range r.clients {
			if !peer.out.enqueue(leaveFrame) {
				queue = append(queue, peer)
			}
		}
	}
}

func (r *relayRoom) removeClient(cl *relayRoomClient) {
	r.mu.Lock()
	r.dropPeerLocked(cl)
	r.mu.Unlock()
}

func (cl *relayRoomClient) allowFrameLocked(now time.Time) bool {
	if cl.msgWindow.IsZero() || now.Sub(cl.msgWindow) >= time.Second {
		cl.msgWindow = now
		cl.msgCount = 0
	}
	cl.msgCount++
	return cl.msgCount <= relayRoomRateLimitPerS
}

func (r *relayRoom) servePeer(ctx context.Context, c net.Conn, peerPub [32]byte, p2p *relayP2PLink) {
	if c == nil || r == nil {
		if c != nil {
			_ = c.Close()
		}
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		_ = c.Close()
		return
	}

	cl := &relayRoomClient{
		conn: c,
		out:  newRelayRoomOutQueue(),
	}
	serveDone := make(chan struct{})
	defer close(serveDone)
	go func() {
		select {
		case <-ctx.Done():
			cl.close()
		case <-serveDone:
		}
	}()
	defer cl.close()

	authDeadline := time.Now().Add(relayRoomAuthTimeout)
	ft, payload, err := readRelayFrame(c, authDeadline, 0)
	if err != nil {
		return
	}
	r.mu.Lock()
	authAllowed := r.checkAuthAllowedLocked(peerPub, time.Now())
	r.mu.Unlock()
	if !authAllowed {
		zeroBytes(payload)
		writeRelayErrorBestEffort(c)
		return
	}
	if ft != relayFrameAuth || len(payload) < 2+e2eePrekeyBundleLen {
		zeroBytes(payload)
		r.mu.Lock()
		r.recordAuthFailLocked(peerPub, time.Now())
		r.mu.Unlock()
		writeRelayErrorBestEffort(c)
		return
	}
	passLen := int(binary.BigEndian.Uint16(payload[0:2]))
	validPassLen := (!r.hasPassword && passLen == 0) ||
		(r.hasPassword && passLen >= minJoinPasswordBytes && passLen <= relayRoomMaxPass)
	if !validPassLen || 2+passLen+e2eePrekeyBundleLen != len(payload) {
		zeroBytes(payload)
		r.mu.Lock()
		r.recordAuthFailLocked(peerPub, time.Now())
		r.mu.Unlock()
		writeRelayErrorBestEffort(c)
		return
	}
	passBytes := payload[2 : 2+passLen]
	bundleBytes := payload[2+passLen:]
	passOK := r.verifyPassword(passBytes)
	_, bundleErr := parseAndVerifyPrekeyBundle(bundleBytes)
	var bundle [e2eePrekeyBundleLen]byte
	if bundleErr == nil {
		copy(bundle[:], bundleBytes)
	}
	zeroBytes(payload)

	if !r.admitClient(cl, peerPub, bundle, passOK && bundleErr == nil) {
		writeRelayErrorBestEffort(c)
		return
	}

	if p2p != nil && peerPub != [32]byte{} {
		if tc, ok := c.(*tls.Conn); ok {
			if p2pKey, kerr := exportRelayP2PKey(tc); kerr == nil {
				p2p.EnablePeer(peerPub, p2pKey)
				zeroBytes(p2pKey[:])
				if cands := p2p.BuildLocalCands(); len(cands) > 0 {
					_ = cl.out.enqueue(encodeRelayFrame(relayFrameP2PCand, cands))
				}
				defer p2p.RemovePeer(peerPub)
			}
		}
	}

	writerDone := make(chan struct{})
	go cl.writeLoop(writerDone)
	defer func() {
		r.removeClient(cl)
		cl.close()
		<-writerDone
	}()

	for {
		frameType, body, readErr := readRelayFrame(c, time.Time{}, relayRoomIOTimeout)
		if readErr != nil {
			return
		}
		if !r.handlePeerFrame(cl, frameType, body, p2p) {
			zeroBytes(body)
			return
		}
		zeroBytes(body)
	}
}

func (r *relayRoom) handlePeerFrame(cl *relayRoomClient, ft byte, body []byte, p2p *relayP2PLink) bool {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.clients[cl]; !ok {
		return false
	}
	if !cl.allowFrameLocked(now) {
		return false
	}

	switch ft {
	case relayFrameP2PCand:
		if p2p != nil && cl.derpPub != [32]byte{} {
			cp := append([]byte(nil), body...)
			go p2p.AddPeerCands(cl.derpPub, cp)
		}
		return true

	case relayFramePairHS, relayFramePairMsg:
		if len(body) <= e2eePeerIDLen {
			return false
		}
		var dstID [e2eePeerIDLen]byte
		copy(dstID[:], body[:e2eePeerIDLen])
		if dstID == cl.peerID {
			return true
		}
		target := r.byPeerID[dstID]
		if target == nil {
			return true
		}
		fwd := make([]byte, len(body))
		copy(fwd[:e2eePeerIDLen], cl.peerID[:])
		copy(fwd[e2eePeerIDLen:], body[e2eePeerIDLen:])
		frame := encodeRelayFrame(ft, fwd)
		zeroBytes(fwd)
		_ = target.out.enqueue(frame)
		return true

	case relayFrameChanJoin:
		if len(body) != e2eeChanIDLen {
			return false
		}
		var chanID [e2eeChanIDLen]byte
		copy(chanID[:], body)
		if _, already := cl.channels[chanID]; already {
			return true
		}
		if len(cl.channels) >= relayRoomMaxChannels {
			return true
		}
		cl.channels[chanID] = struct{}{}
		notifyJoiner := make([]byte, e2eeChanIDLen+e2eePeerIDLen)
		copy(notifyJoiner[:e2eeChanIDLen], chanID[:])
		notifyOthers := make([]byte, e2eeChanIDLen+e2eePeerIDLen)
		copy(notifyOthers[:e2eeChanIDLen], chanID[:])
		copy(notifyOthers[e2eeChanIDLen:], cl.peerID[:])
		otherFrame := encodeRelayFrame(relayFrameChanJoin, notifyOthers)

		for peer := range r.clients {
			if peer == cl {
				continue
			}
			if _, in := peer.channels[chanID]; !in {
				continue
			}
			copy(notifyJoiner[e2eeChanIDLen:], peer.peerID[:])
			if !cl.out.enqueue(encodeRelayFrame(relayFrameChanJoin, notifyJoiner)) {
				return false
			}
			if !peer.out.enqueue(otherFrame) {
				r.dropPeerLocked(peer)
			}
		}
		return true

	case relayFrameChanPart:
		if len(body) != e2eeChanIDLen {
			return false
		}
		var chanID [e2eeChanIDLen]byte
		copy(chanID[:], body)
		if _, in := cl.channels[chanID]; !in {
			return true
		}
		delete(cl.channels, chanID)
		note := make([]byte, e2eeChanIDLen+e2eePeerIDLen)
		copy(note[:e2eeChanIDLen], chanID[:])
		copy(note[e2eeChanIDLen:], cl.peerID[:])
		partFrame := encodeRelayFrame(relayFrameChanPart, note)
		for peer := range r.clients {
			if _, in := peer.channels[chanID]; !in {
				continue
			}
			if !peer.out.enqueue(partFrame) {
				r.dropPeerLocked(peer)
			}
		}
		return true

	case relayFrameChanMsg:
		// C->H: chan_id(16) || key_id(4) || seq(8) || ct
		if len(body) <= e2eeChanIDLen+4+8+e2eeGCMTagLen || len(body)+e2eePeerIDLen > relayRoomMaxPayload {
			return false
		}
		var chanID [e2eeChanIDLen]byte
		copy(chanID[:], body[:e2eeChanIDLen])
		if _, in := cl.channels[chanID]; !in {
			return true
		}
		// H->C: chan_id(16) || src_peer_id(8) || key_id(4) || seq(8) || ct
		fwd := make([]byte, len(body)+e2eePeerIDLen)
		copy(fwd[:e2eeChanIDLen], chanID[:])
		copy(fwd[e2eeChanIDLen:e2eeChanIDLen+e2eePeerIDLen], cl.peerID[:])
		copy(fwd[e2eeChanIDLen+e2eePeerIDLen:], body[e2eeChanIDLen:])
		frame := encodeRelayFrame(relayFrameChanMsg, fwd)
		zeroBytes(fwd)
		for peer := range r.clients {
			if peer == cl {
				continue
			}
			if _, in := peer.channels[chanID]; !in {
				continue
			}
			_ = peer.out.enqueue(frame)
		}
		return true

	default:
		return false
	}
}

var errRelayServerError = errors.New("server error")

type relayClientConn struct {
	conn    net.Conn
	p2p     *relayP2PLink
	cleanup func()
}

type relayClientDialer func(ctx context.Context) (*relayClientConn, error)

func authenticateRelayClient(ctx context.Context, c net.Conn, password []byte, localID *localIdentity) ([e2eePeerIDLen]byte, bool, error) {
	var myPeerID [e2eePeerIDLen]byte
	// Send 'A' AUTH frame: pass_len(2) || password || prekey_bundle(1312) — NO nickname!
	bundle := localID.EncodePrekeyBundle()
	authBody := make([]byte, 2+len(password)+len(bundle))
	binary.BigEndian.PutUint16(authBody[0:2], uint16(len(password)))
	copy(authBody[2:], password)
	copy(authBody[2+len(password):], bundle)
	authFrame := encodeRelayFrame(relayFrameAuth, authBody)
	zeroBytes(authBody)
	err := relayRoomWriteAll(c, authFrame, relayRoomAuthTimeout)
	zeroBytes(authFrame)
	if err != nil {
		if ctx.Err() != nil {
			return myPeerID, false, ctx.Err()
		}
		return myPeerID, false, errors.New("authentication failed")
	}

	ft, payload, err := readRelayFrame(c, time.Now().Add(relayRoomAuthTimeout), 0)
	if err != nil {
		if ctx.Err() != nil {
			return myPeerID, false, ctx.Err()
		}
		return myPeerID, false, errors.New("authentication failed")
	}
	if ft == relayFrameError {
		return myPeerID, true, errors.New("authentication failed")
	}
	if ft != relayFrameAuthOK || len(payload) != e2eePeerIDLen {
		return myPeerID, false, errors.New("authentication failed")
	}
	copy(myPeerID[:], payload)
	return myPeerID, false, nil
}

// runRelayRoomClientWithP2P authenticates with the blind host and runs the
// multi-channel E2EE & verified DM client with automatic reconnection.
func runRelayRoomClientWithP2P(
	ctx context.Context,
	initial *relayClientConn,
	dialer relayClientDialer,
	inviteExpires uint64,
	nick string,
	password []byte,
	localID *localIdentity,
	trustedPeers [][32]byte,
	roomKey *[relayRoomKeyBytes]byte,
	bareInvite []byte,
	generatedRoomKey bool,
	startChannel string,
	startPassword []byte,
	onAuthed func(),
	in io.Reader,
	out io.Writer,
	hostKey [32]byte,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if initial == nil || initial.conn == nil || localID == nil {
		return errors.New("nil connection or identity")
	}
	if out == nil {
		out = io.Discard
	}
	if !validNick([]byte(nick)) {
		return errors.New("invalid nick")
	}
	if len(password) > 0 && (len(password) < minJoinPasswordBytes || len(password) > relayRoomMaxPass) {
		return errors.New("invalid password length")
	}

	cur := initial
	closeCur := func() {
		if cur == nil {
			return
		}
		if cur.p2p != nil {
			cur.p2p.SetOnStatus(nil)
			cur.p2p.SetOnLocalCands(nil)
		}
		if cur.conn != nil {
			_ = cur.conn.Close()
		}
		if cur.cleanup != nil {
			cur.cleanup()
		}
		cur = nil
	}
	defer closeCur()

	myPeerID, _, err := authenticateRelayClient(ctx, cur.conn, password, localID)
	if err != nil {
		return err
	}
	if onAuthed != nil {
		onAuthed()
	}

	makeWriteFrame := func(conn net.Conn) func(byte, []byte) error {
		var writeMu sync.Mutex
		return func(frameType byte, body []byte) error {
			writeMu.Lock()
			defer writeMu.Unlock()
			werr := relayRoomWriteAll(conn, encodeRelayFrame(frameType, body), relayRoomIOTimeout)
			if werr != nil && dialer != nil {
				_ = conn.Close()
			}
			return werr
		}
	}

	writeFrame := makeWriteFrame(cur.conn)
	ui := newClientUI(in, out, nick, myPeerID, localID, trustedPeers, roomKey, bareInvite, writeFrame)
	defer ui.Close()

	setupP2P := func(rc *relayClientConn, wf func(byte, []byte) error) {
		if rc == nil || rc.p2p == nil || hostKey == [32]byte{} {
			return
		}
		if tc, ok := rc.conn.(*tls.Conn); ok {
			if p2pKey, kerr := exportRelayP2PKey(tc); kerr == nil {
				rc.p2p.SetOnStatus(func(_ [32]byte, isP2P bool) {
					if ui.IsTTY() {
						ui.SetTransport(isP2P)
					} else if isP2P {
						fmt.Fprintln(os.Stderr, "transport: P2P")
					} else {
						fmt.Fprintln(os.Stderr, "transport: DERP (fallback)")
					}
				})
				rc.p2p.SetOnLocalCands(func(candPayload []byte) {
					_ = wf(relayFrameP2PCand, candPayload)
				})
				rc.p2p.EnablePeer(hostKey, p2pKey)
				zeroBytes(p2pKey[:])
				if cands := rc.p2p.BuildLocalCands(); len(cands) > 0 {
					_ = wf(relayFrameP2PCand, cands)
				}
			}
		}
	}

	setupP2P(cur, writeFrame)
	if err := ui.JoinChannel("#general", nil); err != nil {
		return err
	}
	if startChannel != "" {
		if err := ui.JoinChannel(startChannel, startPassword); err != nil {
			return err
		}
	}
	if ui.IsTTY() {
		if roomKey != nil {
			ui.PrintSys(fmt.Sprintf("connected as %s (%s) — blind host, hybrid PQ TLS + E2EE [server-key mode] (type /invite or /help)", nick, formatPeerIDShort(myPeerID)))
		} else {
			ui.PrintSys(fmt.Sprintf("connected as %s (%s) — blind host, hybrid PQ TLS + E2EE ready (type /help)", nick, formatPeerIDShort(myPeerID)))
		}
	}
	showInvite := generatedRoomKey
	if ui.IsTTY() {
		showInvite = startChannel == "" // otherwise already shown when startChannel opened
	}
	if showInvite {
		if share := ui.ShareInvite(); share != "" {
			ui.PrintSys("Share server invite: " + share)
		}
	}

	var inputDone chan error
	if in != nil {
		inputDone = make(chan error, 1)
		go func() {
			handleSubmitErr := func(err error) error {
				if err == nil {
					return nil
				}
				if dialer != nil {
					// Transient socket write error during disconnect/reconnect:
					// makeWriteFrame has already closed the broken conn so the
					// main loop enters reconnect without killing ReadInput.
					return nil
				}
				return err
			}
			if ui.IsTTY() {
				inputDone <- ui.ReadInput(in, func(ln tuiSubmittedLine) error {
					return handleSubmitErr(ui.SubmitLineTarget(ln))
				})
			} else {
				inputDone <- readRelayClientInput(in, func(line []byte) error {
					return handleSubmitErr(ui.SubmitLine(line))
				})
			}
		}()
	}

	for {
		activeConn := cur.conn
		activeP2P := cur.p2p
		connDone := make(chan struct{})
		go func(conn net.Conn) {
			select {
			case <-ctx.Done():
				_ = conn.Close()
			case <-connDone:
			}
		}(activeConn)

		remoteDone := make(chan error, 1)
		go func(conn net.Conn, p2pLink *relayP2PLink) {
			for {
				frameType, body, readErr := readRelayFrame(conn, time.Time{}, relayRoomIOTimeout)
				if readErr != nil {
					if errors.Is(readErr, io.EOF) {
						remoteDone <- nil
						return
					}
					remoteDone <- readErr
					return
				}
				switch frameType {
				case relayFrameP2PCand:
					if p2pLink != nil && hostKey != [32]byte{} {
						p2pLink.AddPeerCands(hostKey, body)
					}
				case relayFramePeerJoin:
					ui.HandlePeerJoin(body)
				case relayFramePeerPart:
					ui.HandlePeerLeave(body)
				case relayFramePairHS:
					ui.HandlePairHS(body)
				case relayFramePairMsg:
					ui.HandlePairMsg(body)
				case relayFrameChanJoin:
					ui.HandleChanPeerJoin(body)
				case relayFrameChanPart:
					ui.HandleChanPeerPart(body)
				case relayFrameChanMsg:
					ui.HandleChanMsg(body)
				case relayFrameError:
					remoteDone <- errRelayServerError
					return
				default:
					remoteDone <- errors.New("unexpected frame type")
					return
				}
				zeroBytes(body)
			}
		}(activeConn, activeP2P)

		var remErr error
		var disconnected bool
		select {
		case <-ctx.Done():
			_ = activeConn.Close()
			<-remoteDone
			close(connDone)
			return nil
		case inErr := <-inputDone:
			if errors.Is(inErr, errTUIInt) {
				_ = activeConn.Close()
				<-remoteDone
				close(connDone)
				return nil
			}
			if inErr != nil {
				_ = activeConn.Close()
				<-remoteDone
				close(connDone)
				return inErr
			}
			timer := time.NewTimer(relayRoomEOFFlushGrace)
			select {
			case <-timer.C:
			case err := <-remoteDone:
				timer.Stop()
				close(connDone)
				return err
			case <-ctx.Done():
				timer.Stop()
			}
			_ = activeConn.Close()
			<-remoteDone
			close(connDone)
			return nil
		case remErr = <-remoteDone:
			close(connDone)
			disconnected = true
		}

		if !disconnected {
			return nil
		}
		closeCur()
		if errors.Is(remErr, errRelayServerError) || dialer == nil || ctx.Err() != nil {
			return remErr
		}
		if inviteExpires > 0 && time.Now().Unix() >= int64(inviteExpires) {
			ui.PrintSysTab(0, "invite expired — disconnecting")
			return nil
		}

		ui.OnDisconnect()

		// Automatic reconnect with exponential backoff (500ms -> 1s -> 2s -> 4s -> 8s -> 15s).
		delay := 500 * time.Millisecond
		for {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case inErr := <-inputDone:
				timer.Stop()
				if errors.Is(inErr, errTUIInt) {
					return nil
				}
				return inErr
			case <-timer.C:
			}
			if inviteExpires > 0 && time.Now().Unix() >= int64(inviteExpires) {
				ui.PrintSysTab(0, "invite expired — disconnecting")
				return nil
			}
			dialCtx, cancelDial := context.WithTimeout(ctx, 10*time.Second)
			nextRC, derr := dialer(dialCtx)
			cancelDial()
			if derr == nil && nextRC != nil {
				nextPeerID, srvErr, aerr := authenticateRelayClient(ctx, nextRC.conn, password, localID)
				if aerr == nil {
					cur = nextRC
					writeFrame = makeWriteFrame(cur.conn)
					setupP2P(cur, writeFrame)
					if rerr := ui.OnReconnect(nextPeerID, writeFrame); rerr == nil {
						break
					}
					closeCur()
					ui.OnDisconnect()
				} else {
					if nextRC.conn != nil {
						_ = nextRC.conn.Close()
					}
					if nextRC.cleanup != nil {
						nextRC.cleanup()
					}
					if srvErr {
						ui.PrintSysTab(0, "reconnection rejected by host (authentication failed)")
						return errors.New("reconnection rejected by host")
					}
				}
			}
			delay *= 2
			if delay > 15*time.Second {
				delay = 15 * time.Second
			}
		}
	}
}

func readRelayClientInput(in io.Reader, sendMsg func(line []byte) error) error {
	var tmp [512]byte
	var lineBuf [relayRoomMaxMsg]byte
	lineLen := 0
	dropLine := false

	flushLine := func() error {
		for lineLen > 0 && lineBuf[lineLen-1] == '\r' {
			lineLen--
		}
		var err error
		if !dropLine && lineLen > 0 {
			err = sendMsg(lineBuf[:lineLen])
		}
		zeroBytes(lineBuf[:lineLen])
		lineLen = 0
		dropLine = false
		return err
	}
	defer zeroBytes(tmp[:])
	defer zeroBytes(lineBuf[:])

	for {
		n, err := in.Read(tmp[:])
		for i := 0; i < n; i++ {
			b := tmp[i]
			if b == '\n' {
				if sendErr := flushLine(); sendErr != nil {
					return sendErr
				}
			} else if !dropLine {
				if lineLen < relayRoomMaxMsg {
					lineBuf[lineLen] = b
					lineLen++
				} else {
					dropLine = true
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return flushLine()
			}
			return err
		}
	}
}

func encodeRelayFrame(frameType byte, payload []byte) []byte {
	frame := make([]byte, relayRoomFrameHeaderLen+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(payload)))
	frame[2] = frameType
	if len(payload) > 0 {
		copy(frame[relayRoomFrameHeaderLen:], payload)
	}
	return frame
}

func readRelayFrame(c net.Conn, hdrDeadline time.Time, bodyTimeout time.Duration) (byte, []byte, error) {
	if err := c.SetReadDeadline(hdrDeadline); err != nil {
		return 0, nil, err
	}
	var hdr [relayRoomFrameHeaderLen]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return 0, nil, err
	}
	payloadLen := int(binary.BigEndian.Uint16(hdr[0:2]))
	frameType := hdr[2]
	if payloadLen > relayRoomMaxPayload {
		return 0, nil, errors.New("frame payload exceeds maximum size")
	}
	if payloadLen == 0 {
		return frameType, nil, nil
	}
	if bodyTimeout > 0 {
		bodyDeadline := time.Now().Add(bodyTimeout)
		if !hdrDeadline.IsZero() && bodyDeadline.After(hdrDeadline) {
			bodyDeadline = hdrDeadline
		}
		if err := c.SetReadDeadline(bodyDeadline); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(c, payload); err != nil {
		zeroBytes(payload)
		return 0, nil, err
	}
	return frameType, payload, nil
}

func relayRoomWriteAll(c net.Conn, data []byte, timeout time.Duration) error {
	if err := c.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	for len(data) > 0 {
		n, err := c.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func writeRelayErrorBestEffort(c net.Conn) {
	_ = relayRoomWriteAll(c, encodeRelayFrame(relayFrameError, []byte("error")), relayRoomErrFlushTime)
}
