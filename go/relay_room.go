package main

import (
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	relayRoomWireName       = "relay-v3"
	relayRoomHistoryChannel = "#general"

	relayRoomFrameHeaderLen = 3
	relayRoomMaxPayload     = 1536
	relayRoomMaxMsg         = 1024
	relayRoomMaxNick        = 20
	relayRoomMaxWireNick    = 32
	relayRoomMaxPass        = 256
	relayRoomMaxClients     = 16
	relayRoomHistoryLimit   = 100
	relayRoomMaxUnixSec     = 253402300799 // 9999-12-31T23:59:59Z

	relayRoomOutQueueFrames = 160    // fits 'O' + 100 'H' + 'D' + live headroom
	relayRoomOutQueueBytes  = 163840 // 160 KiB bounded output buffer per peer

	relayRoomAuthTimeout    = 5 * time.Second
	relayRoomIOTimeout      = 5 * time.Second
	relayRoomErrFlushTime   = 250 * time.Millisecond
	relayRoomEOFEchoGrace   = 8 * time.Second
	relayRoomAuthFailWindow = time.Minute
	relayRoomAuthFailLimit  = 64

	relayFrameAuth        byte = 'A'
	relayFrameAuthOK      byte = 'O'
	relayFrameHistory     byte = 'H'
	relayFrameHistoryDone byte = 'D'
	relayFrameUserMsg     byte = 'M'
	relayFrameLiveChat    byte = 'C'
	relayFrameDM          byte = 'P'
	relayFrameUsers       byte = 'U'
	relayFrameError       byte = 'E'
)

// relayRoom hosts a single shared relay chat room using the v3 binary wire
// framing over already-authenticated hybrid TLS connections provided by the
// caller.
type relayRoom struct {
	authKey [32]byte
	authTag [sha256.Size]byte
	hist    *historyStore

	mu         sync.Mutex
	clients    map[*relayRoomClient]struct{}
	nicks      map[string]*relayRoomClient // lowercase nick -> active client
	peerNicks  map[[32]byte]string         // DERP peer key -> display nick
	authWindow time.Time
	authFails  int
}

type relayRoomClient struct {
	conn      net.Conn
	out       *relayRoomOutQueue
	nick      string
	nickLower string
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

// newRelayRoom constructs a host-side single shared room using a per-room
// random HMAC-SHA256 commitment for constant-time join passphrase verification.
func newRelayRoom(password []byte, hist *historyStore) (*relayRoom, error) {
	if len(password) == 0 || len(password) > relayRoomMaxPass {
		return nil, errors.New("invalid room password length")
	}
	r := &relayRoom{
		hist:      hist,
		clients:   make(map[*relayRoomClient]struct{}, relayRoomMaxClients),
		nicks:     make(map[string]*relayRoomClient, relayRoomMaxClients),
		peerNicks: make(map[[32]byte]string, relayRoomMaxClients),
	}
	if _, err := cryptorand.Read(r.authKey[:]); err != nil {
		return nil, fmt.Errorf("initializing room auth key: %w", err)
	}
	mac := hmac.New(sha256.New, r.authKey[:])
	_, _ = mac.Write(password)
	mac.Sum(r.authTag[:0])
	return r, nil
}

func (r *relayRoom) verifyPassword(pw []byte) bool {
	mac := hmac.New(sha256.New, r.authKey[:])
	_, _ = mac.Write(pw)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	ok := subtle.ConstantTimeCompare(sum[:], r.authTag[:]) == 1
	zeroBytes(sum[:])
	return ok && len(pw) > 0 && len(pw) <= relayRoomMaxPass
}

func (r *relayRoom) nickForPeer(peerPub [32]byte) string {
	r.mu.Lock()
	nick := r.peerNicks[peerPub]
	r.mu.Unlock()
	return nick
}

// serve authenticates and handles one already-verified TLS client connection
// until the peer disconnects, stalls, violates the wire protocol, or ctx ends.
func (r *relayRoom) serve(ctx context.Context, c net.Conn) {
	r.servePeer(ctx, c, [32]byte{}, nil)
}

func (r *relayRoom) servePeer(ctx context.Context, c net.Conn, peerPub [32]byte, p2p *relayP2PLink) {
	if c == nil {
		return
	}
	if r == nil {
		_ = c.Close()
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

	// Auth phase: bounded deadline, validate framing/length/room/nick/password
	// and room capacity before sending any accept or history frames.
	authDeadline := time.Now().Add(relayRoomAuthTimeout)
	frameType, payload, err := readRelayFrame(c, authDeadline, 0)
	if err != nil {
		return
	}
	if frameType != relayFrameAuth || len(payload) < 4 {
		zeroBytes(payload)
		writeRelayErrorBestEffort(c)
		return
	}
	roomLen := int(payload[0])
	nickLen := int(payload[1])
	passLen := int(binary.BigEndian.Uint16(payload[2:4]))
	if 4+roomLen+nickLen+passLen != len(payload) {
		zeroBytes(payload)
		writeRelayErrorBestEffort(c)
		return
	}

	roomBytes := payload[4 : 4+roomLen]
	nickBytes := payload[4+roomLen : 4+roomLen+nickLen]
	passBytes := payload[4+roomLen+nickLen:]

	roomOK := len(roomBytes) == len(relayRoomWireName) &&
		subtle.ConstantTimeCompare(roomBytes, []byte(relayRoomWireName)) == 1
	nickOK := validRelayRoomNick(nickBytes)
	passOK := r.verifyPassword(passBytes)

	var nick string
	if nickOK {
		nick = string(nickBytes)
	}
	zeroBytes(payload)

	if !r.admitClient(cl, nick, roomOK && nickOK && passOK) {
		writeRelayErrorBestEffort(c)
		return
	}

	if p2p != nil && peerPub != [32]byte{} {
		r.mu.Lock()
		r.peerNicks[peerPub] = nick
		r.mu.Unlock()
		fmt.Fprintf(os.Stderr, "peer %s: connected via DERP\n", nick)
		p2p.EnablePeer(peerPub)
		defer func() {
			r.mu.Lock()
			delete(r.peerNicks, peerPub)
			r.mu.Unlock()
			p2p.RemovePeer(peerPub)
		}()
	}

	writerDone := make(chan struct{})
	go cl.writeLoop(writerDone)
	defer func() {
		r.removeClient(cl)
		cl.close()
		<-writerDone
	}()

	for {
		ft, msgPayload, err := readRelayFrame(c, time.Time{}, relayRoomIOTimeout)
		if err != nil {
			return
		}
		if ft == relayFrameUsers && len(msgPayload) == 0 {
			if !r.handleUsersRequest(cl) {
				return
			}
			continue
		}
		if ft == relayFrameDM && len(msgPayload) >= 2 && len(msgPayload) <= relayRoomMaxPayload {
			if !r.handleDMRelay(cl, msgPayload) {
				zeroBytes(msgPayload)
				return
			}
			zeroBytes(msgPayload)
			continue
		}
		if ft != relayFrameUserMsg || len(msgPayload) == 0 || len(msgPayload) > relayRoomMaxMsg {
			r.removeClient(cl)
			cl.out.enqueueAndDrainClose(encodeRelayFrame(relayFrameError, []byte("error")))
			relayRoomWaitDrain(cl, writerDone)
			return
		}
		cleanText := relayRoomSanitizeText(string(msgPayload))
		if cleanText == "" {
			continue
		}
		keep, drainErr := r.handleMessage(cl, cleanText)
		if drainErr {
			relayRoomWaitDrain(cl, writerDone)
			return
		}
		if !keep {
			return
		}
	}
}

func relayRoomWaitDrain(cl *relayRoomClient, writerDone <-chan struct{}) {
	timer := time.NewTimer(relayRoomErrFlushTime)
	defer timer.Stop()
	select {
	case <-writerDone:
	case <-timer.C:
		cl.close()
		<-writerDone
	}
}

func (r *relayRoom) admitClient(cl *relayRoomClient, nick string, authOK bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if r.authWindow.IsZero() || now.Sub(r.authWindow) >= relayRoomAuthFailWindow {
		r.authWindow = now
		r.authFails = 0
	}
	if r.authFails >= relayRoomAuthFailLimit {
		return false
	}
	if !authOK {
		r.authFails++
		return false
	}
	if len(r.clients) >= relayRoomMaxClients {
		return false
	}
	nickLower := strings.ToLower(nick)
	if _, exists := r.nicks[nickLower]; exists {
		return false
	}

	// Queue 'O', latest up to 100 'H' frames, and 'D' atomically before
	// inserting cl into r.clients so live broadcasts always follow 'D'.
	if !cl.out.enqueue(encodeRelayFrame(relayFrameAuthOK, nil)) {
		return false
	}
	if r.hist != nil {
		recs := r.hist.Replay(relayRoomHistoryChannel)
		if len(recs) > relayRoomHistoryLimit {
			recs = recs[len(recs)-relayRoomHistoryLimit:]
		}
		for _, rec := range recs {
			text := rec.Text
			if rec.Kind == "ME" {
				text = "* " + text
			}
			cleanNick := relayRoomSanitizeNickForWire(rec.Nick)
			cleanText := relayRoomSanitizeText(text)
			if cleanNick == "" || cleanText == "" {
				continue
			}
			hFrame, ok := encodeRelayChatFrame(relayFrameHistory, rec.Timestamp, cleanNick, cleanText)
			if !ok {
				continue
			}
			if !cl.out.enqueue(hFrame) {
				return false
			}
		}
	}
	if !cl.out.enqueue(encodeRelayFrame(relayFrameHistoryDone, nil)) {
		return false
	}

	cl.nick = nick
	cl.nickLower = nickLower
	r.clients[cl] = struct{}{}
	r.nicks[nickLower] = cl
	r.broadcastNoticeLocked(cl, nick+" joined")
	return true
}

func (r *relayRoom) removeClient(cl *relayRoomClient) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.clients[cl]; ok {
		delete(r.clients, cl)
		if r.nicks[cl.nickLower] == cl {
			delete(r.nicks, cl.nickLower)
		}
		if cl.nick != "" {
			r.broadcastNoticeLocked(nil, cl.nick+" left")
		}
	}
}

func (r *relayRoom) broadcastNoticeLocked(exclude *relayRoomClient, text string) {
	fmt.Fprintf(os.Stderr, "* %s\n", text)
	ts := time.Now().Unix()
	if ts < 0 {
		ts = 0
	}
	frame, ok := encodeRelayChatFrame(relayFrameLiveChat, ts, "*", text)
	if !ok {
		return
	}
	for peer := range r.clients {
		if peer == exclude {
			continue
		}
		if !peer.out.enqueue(frame) {
			delete(r.clients, peer)
			if r.nicks[peer.nickLower] == peer {
				delete(r.nicks, peer.nickLower)
			}
			peer.close()
		}
	}
}

func (r *relayRoom) handleUsersRequest(cl *relayRoomClient) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.clients[cl]; !ok {
		return false
	}
	now := time.Now()
	if cl.msgWindow.IsZero() || now.Sub(cl.msgWindow) >= time.Second {
		cl.msgWindow = now
		cl.msgCount = 0
	}
	cl.msgCount++
	if cl.msgCount > 12 {
		return false
	}
	nicks := make([]string, 0, len(r.clients))
	for peer := range r.clients {
		if peer.nick != "" {
			nicks = append(nicks, peer.nick)
		}
	}
	sort.Slice(nicks, func(i, j int) bool {
		return strings.ToLower(nicks[i]) < strings.ToLower(nicks[j])
	})
	body := fmt.Sprintf("online (%d): %s", len(nicks), strings.Join(nicks, ", "))
	if len(body) > relayRoomMaxMsg {
		body = body[:relayRoomMaxMsg]
	}
	return cl.out.enqueue(encodeRelayFrame(relayFrameUsers, []byte(body)))
}

func (r *relayRoom) handleDMRelay(cl *relayRoomClient, payload []byte) bool {
	if len(payload) < 2 {
		return true
	}
	tnLen := int(payload[0])
	if tnLen == 0 || tnLen > relayRoomMaxNick || 1+tnLen >= len(payload) {
		return true
	}
	targetNick := payload[1 : 1+tnLen]
	if !validRelayRoomNick(targetNick) {
		return true
	}
	targetLower := strings.ToLower(string(targetNick))
	if targetLower == cl.nickLower {
		return true
	}
	body := payload[1+tnLen:]

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.clients[cl]; !ok {
		return false
	}
	now := time.Now()
	if cl.msgWindow.IsZero() || now.Sub(cl.msgWindow) >= time.Second {
		cl.msgWindow = now
		cl.msgCount = 0
	}
	cl.msgCount++
	if cl.msgCount > 12 {
		return false
	}
	target := r.nicks[targetLower]
	if target == nil {
		off := make([]byte, 2+tnLen)
		off[0] = byte(tnLen)
		copy(off[1:1+tnLen], targetNick)
		off[1+tnLen] = 0x06 // DM_OFFLINE
		return cl.out.enqueue(encodeRelayFrame(relayFrameDM, off))
	}
	if 1+len(cl.nick)+len(body) > relayRoomMaxPayload {
		return true
	}
	fwd := make([]byte, 1+len(cl.nick)+len(body))
	fwd[0] = byte(len(cl.nick))
	copy(fwd[1:1+len(cl.nick)], cl.nick)
	copy(fwd[1+len(cl.nick):], body)
	frame := encodeRelayFrame(relayFrameDM, fwd)
	zeroBytes(fwd)
	if !target.out.enqueue(frame) {
		delete(r.clients, target)
		if r.nicks[target.nickLower] == target {
			delete(r.nicks, target.nickLower)
		}
		target.close()
	}
	return true
}

func (r *relayRoom) handleMessage(cl *relayRoomClient, cleanText string) (keepSender bool, drainErr bool) {
	ts := time.Now().Unix()
	if ts < 0 {
		ts = 0
	}
	chatFrame, ok := encodeRelayChatFrame(relayFrameLiveChat, ts, cl.nick, cleanText)
	if !ok {
		return false, false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, active := r.clients[cl]; !active {
		return false, false
	}

	if r.hist != nil {
		histText := clipUTF8(cleanText, maxTextBytes)
		if histText != "" {
			rec := historyRecord{
				Channel:   relayRoomHistoryChannel,
				Kind:      "MSG",
				Nick:      cl.nick,
				Text:      histText,
				Timestamp: ts,
			}
			if err := r.hist.Append(rec); err != nil {
				delete(r.clients, cl)
				if r.nicks[cl.nickLower] == cl {
					delete(r.nicks, cl.nickLower)
				}
				r.broadcastNoticeLocked(nil, cl.nick+" left")
				cl.out.enqueueAndDrainClose(encodeRelayFrame(relayFrameError, []byte("error")))
				return false, true
			}
		}
	}

	keepSender = true
	for peer := range r.clients {
		if !peer.out.enqueue(chatFrame) {
			delete(r.clients, peer)
			if r.nicks[peer.nickLower] == peer {
				delete(r.nicks, peer.nickLower)
			}
			if peer == cl {
				keepSender = false
			}
			peer.close()
		}
	}
	return keepSender, false
}

// runRelayRoomClient authenticates and runs a single-room relay client over an
// already-verified hybrid TLS connection. It never writes room data to disk.
func runRelayRoomClient(ctx context.Context, c net.Conn, nick string, password []byte, in io.Reader, out io.Writer) error {
	return runRelayRoomClientWithP2P(ctx, c, nick, password, in, out, nil, [32]byte{})
}

func runRelayRoomClientWithP2P(ctx context.Context, c net.Conn, nick string, password []byte, in io.Reader, out io.Writer, p2p *relayP2PLink, hostKey [32]byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil {
		return errors.New("nil connection")
	}
	defer c.Close()

	if out == nil {
		out = io.Discard
	}
	if !validRelayRoomNick([]byte(nick)) {
		return errors.New("invalid nick")
	}
	if len(password) == 0 || len(password) > relayRoomMaxPass {
		return errors.New("invalid password length")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-done:
		}
	}()

	// Send 'A' auth frame with internal constant room bytes, nick, and passphrase.
	authBody := make([]byte, 4+len(relayRoomWireName)+len(nick)+len(password))
	authBody[0] = byte(len(relayRoomWireName))
	authBody[1] = byte(len(nick))
	binary.BigEndian.PutUint16(authBody[2:4], uint16(len(password)))
	off := 4
	off += copy(authBody[off:], relayRoomWireName)
	off += copy(authBody[off:], nick)
	copy(authBody[off:], password)

	authFrame := encodeRelayFrame(relayFrameAuth, authBody)
	zeroBytes(authBody)
	err := relayRoomWriteAll(c, authFrame, relayRoomAuthTimeout)
	zeroBytes(authFrame)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("authentication failed")
	}

	// Wait for empty 'O' accept frame before accepting history or sending messages.
	ft, payload, err := readRelayFrame(c, time.Now().Add(relayRoomAuthTimeout), 0)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("authentication failed")
	}
	if ft == relayFrameError {
		return errors.New("authentication failed")
	}
	if ft != relayFrameAuthOK || len(payload) != 0 {
		return errors.New("unexpected server response")
	}

	ui := newClientUI(in, out, nick)
	defer ui.Close()
	if p2p != nil && hostKey != [32]byte{} {
		p2p.SetOnStatus(func(_ [32]byte, isP2P bool, addr string) {
			if ui.IsTTY() {
				ui.SetTransport(isP2P, addr)
			} else if isP2P {
				fmt.Fprintf(os.Stderr, "transport: P2P (%s)\n", addr)
			} else {
				fmt.Fprintln(os.Stderr, "transport: DERP (fallback)")
			}
		})
		defer p2p.SetOnStatus(nil)
		p2p.EnablePeer(hostKey)
	}

	histDoneCh := make(chan struct{})
	remoteDone := make(chan error, 1)

	var writeMu sync.Mutex
	writeFrame := func(frameType byte, body []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return relayRoomWriteAll(c, encodeRelayFrame(frameType, body), relayRoomIOTimeout)
	}

	var echoMu sync.Mutex
	pendingEcho := 0
	echoZeroCh := make(chan struct{}, 1)

	writeChat := func(body []byte) (string, error) {
		ts, rawNick, rawText, ok := decodeRelayChatPayload(body)
		if !ok {
			return "", errors.New("malformed chat frame")
		}
		if err := ui.PrintGeneralChat(ts, relayRoomSanitizeText(rawNick), relayRoomSanitizeText(rawText)); err != nil {
			return "", err
		}
		return rawNick, nil
	}

	go func() {
		histDone := false
		for {
			var hdrDeadline time.Time
			if !histDone {
				hdrDeadline = time.Now().Add(relayRoomAuthTimeout)
			}
			frameType, body, readErr := readRelayFrame(c, hdrDeadline, relayRoomIOTimeout)
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					remoteDone <- nil
					return
				}
				remoteDone <- readErr
				return
			}
			switch frameType {
			case relayFrameHistory:
				if histDone {
					remoteDone <- errors.New("unexpected history frame")
					return
				}
				if _, err := writeChat(body); err != nil {
					remoteDone <- err
					return
				}
			case relayFrameHistoryDone:
				if histDone || len(body) != 0 {
					remoteDone <- errors.New("invalid history complete frame")
					return
				}
				histDone = true
				if ui.IsTTY() {
					ui.PrintSysTab(0, "connected via DERP - hybrid TLS (X25519MLKEM768) ready (type /help for DM & tab shortcuts)")
				}
				close(histDoneCh)
			case relayFrameLiveChat:
				msgNick, err := writeChat(body)
				if err != nil {
					remoteDone <- err
					return
				}
				if strings.EqualFold(msgNick, nick) {
					echoMu.Lock()
					if pendingEcho > 0 {
						pendingEcho--
						if pendingEcho == 0 {
							select {
							case echoZeroCh <- struct{}{}:
							default:
							}
						}
					}
					echoMu.Unlock()
				}
			case relayFrameDM:
				ui.HandleDMFrame(body)
				zeroBytes(body)
			case relayFrameUsers:
				if len(body) > 0 && len(body) <= relayRoomMaxMsg {
					ui.PrintSys(relayRoomSanitizeText(string(body)))
				}
			case relayFrameError:
				remoteDone <- errors.New("server error")
				return
			default:
				remoteDone <- errors.New("unexpected frame type")
				return
			}
		}
	}()

	if in == nil {
		select {
		case <-ctx.Done():
			_ = c.Close()
			<-remoteDone
			return nil
		case err := <-remoteDone:
			return err
		}
	}

	inputDone := make(chan error, 1)
	go func() {
		sendRoom := func(line []byte) error {
			echoMu.Lock()
			pendingEcho++
			echoMu.Unlock()
			return writeFrame(relayFrameUserMsg, line)
		}
		sendDM := func(target string, body []byte) error {
			env, ok := encodeDMEnvelope(target, body)
			if !ok {
				return nil
			}
			err := writeFrame(relayFrameDM, env)
			zeroBytes(env)
			return err
		}
		sendUsers := func() error {
			return writeFrame(relayFrameUsers, nil)
		}
		onLine := func(line []byte) error {
			return ui.SubmitLine(line, sendRoom, sendDM, sendUsers)
		}
		if ui.IsTTY() {
			inputDone <- ui.ReadInput(in, onLine)
		} else {
			inputDone <- readRelayClientInput(in, onLine)
		}
	}()

	select {
	case <-ctx.Done():
		_ = c.Close()
		<-remoteDone
		return nil
	case err := <-remoteDone:
		_ = c.Close()
		return err
	case inErr := <-inputDone:
		if errors.Is(inErr, errTUIInt) {
			_ = c.Close()
			<-remoteDone
			return nil
		}
		if inErr != nil {
			_ = c.Close()
			<-remoteDone
			return inErr
		}
		// Input reached EOF cleanly: wait for history replay and pending echoes
		// (up to a bounded grace interval) before closing.
		select {
		case <-histDoneCh:
		case err := <-remoteDone:
			_ = c.Close()
			return err
		case <-ctx.Done():
			_ = c.Close()
			<-remoteDone
			return nil
		}

		echoMu.Lock()
		remaining := pendingEcho
		echoMu.Unlock()
		if remaining > 0 {
			timer := time.NewTimer(relayRoomEOFEchoGrace)
			defer timer.Stop()
			for remaining > 0 {
				select {
				case <-echoZeroCh:
					echoMu.Lock()
					remaining = pendingEcho
					echoMu.Unlock()
				case err := <-remoteDone:
					_ = c.Close()
					return err
				case <-ctx.Done():
					_ = c.Close()
					<-remoteDone
					return nil
				case <-timer.C:
					remaining = 0
				}
			}
		}
		_ = c.Close()
		<-remoteDone
		return nil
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
		lineLen = 0
		dropLine = false
		return err
	}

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

func encodeRelayChatFrame(frameType byte, ts int64, nick, text string) ([]byte, bool) {
	if len(nick) == 0 || len(nick) > relayRoomMaxWireNick || len(text) == 0 || len(text) > relayRoomMaxMsg {
		return nil, false
	}
	payloadLen := 11 + len(nick) + len(text)
	if payloadLen > relayRoomMaxPayload {
		return nil, false
	}
	frame := make([]byte, relayRoomFrameHeaderLen+payloadLen)
	binary.BigEndian.PutUint16(frame[0:2], uint16(payloadLen))
	frame[2] = frameType
	var uTS uint64
	if ts > 0 {
		uTS = uint64(ts)
	}
	binary.BigEndian.PutUint64(frame[3:11], uTS)
	frame[11] = byte(len(nick))
	binary.BigEndian.PutUint16(frame[12:14], uint16(len(text)))
	off := 14
	off += copy(frame[off:], nick)
	copy(frame[off:], text)
	return frame, true
}

func decodeRelayChatPayload(p []byte) (ts int64, nick string, text string, ok bool) {
	if len(p) < 11 {
		return 0, "", "", false
	}
	rawTS := binary.BigEndian.Uint64(p[0:8])
	nickLen := int(p[8])
	textLen := int(binary.BigEndian.Uint16(p[9:11]))
	if nickLen == 0 || nickLen > relayRoomMaxWireNick || textLen == 0 || textLen > relayRoomMaxMsg {
		return 0, "", "", false
	}
	if 11+nickLen+textLen != len(p) {
		return 0, "", "", false
	}
	if rawTS <= relayRoomMaxUnixSec {
		ts = int64(rawTS)
	}
	nick = string(p[11 : 11+nickLen])
	text = string(p[11+nickLen : 11+nickLen+textLen])
	return ts, nick, text, true
}

func writeRelayChatToOut(out io.Writer, payload []byte) (string, error) {
	ts, rawNick, rawText, ok := decodeRelayChatPayload(payload)
	if !ok {
		return "", errors.New("malformed chat frame")
	}
	cleanNick := relayRoomSanitizeText(rawNick)
	cleanText := relayRoomSanitizeText(rawText)
	stamp := time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05Z")
	if _, err := fmt.Fprintf(out, "[%s] %s: %s\n", stamp, cleanNick, cleanText); err != nil {
		return "", err
	}
	return rawNick, nil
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

func validRelayRoomNick(b []byte) bool {
	if len(b) == 0 || len(b) > relayRoomMaxNick {
		return false
	}
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func relayRoomSanitizeText(s string) string {
	cleaned := sanitizeText(s)
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	return clipUTF8(b.String(), relayRoomMaxMsg)
}

func relayRoomSanitizeNickForWire(nick string) string {
	clean := relayRoomSanitizeText(nick)
	clean = strings.Map(func(r rune) rune {
		if r < 0x21 || r > 0x7e {
			return -1
		}
		return r
	}, clean)
	if len(clean) > relayRoomMaxNick {
		clean = clean[:relayRoomMaxNick]
	}
	return clean
}
