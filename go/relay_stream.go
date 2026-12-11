package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
)

const (
	relayPacketMagic   = "TCR3"
	relayHMACDomain    = "tailcat-v3-packet"
	relayHeaderLen     = 24
	relayMACLen        = 32
	relayMaxPayloadLen = 1024
	relayMinPacketLen  = relayHeaderLen + relayMACLen                      // 56
	relayMaxPacketLen  = relayHeaderLen + relayMaxPayloadLen + relayMACLen // 1080

	relayInitialRTOMs = 300
	relayMaxRTOMs     = 2000
	relayBudgetMs     = 15000
	relayKeepaliveMs  = 20000
	relayKeepRetryMs  = 5000
	relayKeepBudgetMs = 45000

	relayMaxSeq = uint64(^uint32(0)) // 0xFFFFFFFF
)

const (
	relayKindSYN    byte = 1
	relayKindSYNACK byte = 2
	relayKindDATA   byte = 3
	relayKindACK    byte = 4
	relayKindFIN    byte = 5
	relayKindPing   byte = 6
	relayKindPong   byte = 7
)

type relayStreamState uint8

const (
	relayStateSynSent relayStreamState = iota + 1
	relayStateOpen
	relayStateClosed
)

type relayCloseReason uint8

const (
	relayCloseNone relayCloseReason = iota
	relayCloseLocal
	relayClosePeerFIN
	relayCloseHandshakeTimeout
	relayCloseInflightTimeout
)

func (r relayCloseReason) String() string {
	switch r {
	case relayCloseNone:
		return "none"
	case relayCloseLocal:
		return "local"
	case relayClosePeerFIN:
		return "peer-fin"
	case relayCloseHandshakeTimeout:
		return "handshake-timeout"
	case relayCloseInflightTimeout:
		return "inflight-timeout"
	default:
		return "unknown"
	}
}

var (
	errRelayInvalidConfig = errors.New("relay stream: invalid configuration")
	errRelayZeroConnID    = errors.New("relay stream: connection ID must be nonzero")
	errRelayNotOpen       = errors.New("relay stream: not open")
	errRelayClosed        = errors.New("relay stream: closed")
	errRelayInflightBusy  = errors.New("relay stream: outbound frame already inflight")
	errRelayBadPayloadLen = errors.New("relay stream: payload length must be 1..1024")
	errRelaySeqExhausted  = errors.New("relay stream: sequence space exhausted")
	errRelayInvalidPacket = errors.New("relay stream: invalid packet")

	relayHMACDomainBytes = [...]byte{
		't', 'a', 'i', 'l', 'c', 'a', 't', '-',
		'v', '3', '-', 'p', 'a', 'c', 'k', 'e', 't',
	}
)

type relayPacketHeader struct {
	kind       byte
	connID     uint64
	seq        uint32
	payloadLen uint16
}

// relayStreamConfig configures a single peer/connection relayStream.
type relayStreamConfig struct {
	localPub [32]byte
	peerPub  [32]byte
	authKey  [32]byte

	// emit sends one DERP packet payload to peerPub.
	// Implementations must NOT retain pkt after emit returns.
	emit func(pkt []byte)

	// deliver accepts one inbound DATA payload in stream order.
	// Implementations must NOT retain data after deliver returns.
	// Returning false signals backpressure/busy: no ACK is emitted so the
	// peer will retransmit.
	deliver func(data []byte) bool

	// onClose is invoked at most once when the stream transitions to closed.
	onClose func(reason relayCloseReason)
}

// relayStream is a bounded-memory, stop-and-wait reliable byte-stream
// transport primitive over DERP packets for a single registered peer and
// connection ID.
//
// Thread safety: relayStream is NOT safe for concurrent use. Callers must
// serialize all method invocations on a relayStream instance externally.
type relayStream struct {
	localPub [32]byte
	peerPub  [32]byte
	authKey  [32]byte

	emit    func(pkt []byte)
	deliver func(data []byte) bool
	onClose func(reason relayCloseReason)

	mac hash.Hash

	id          uint64
	isInitiator bool
	st          relayStreamState
	closeWhy    relayCloseReason

	// 64-bit counters prevent 32-bit wire sequence wraparound.
	sendSeq       uint64 // next outbound DATA seq (starts at 1; > relayMaxSeq when exhausted)
	recvSeq       uint64 // next expected inbound DATA seq (starts at 1)
	lastAckedRecv uint64 // immediately previous accepted DATA seq (0 until seq 1 accepted)

	keepID      uint32
	keepNextMs  int64
	keepStartMs int64
	keepPending bool
	inflight    bool
	inflightSeq uint32
	inflightLen uint16
	inflightBuf [relayMaxPayloadLen]byte

	// Active retry/budget timer (for SynSent handshake or Open inflight DATA).
	timerStartMs    int64
	timerLastEmitMs int64
	timerRTOMs      int64

	// Fixed scratch buffers for packet encoding; emit must not retain slices.
	txBuf     [relayMaxPacketLen]byte
	ctrlTxBuf [relayMinPacketLen]byte
}

// newRelayConnID returns a cryptographically random nonzero connection ID.
func newRelayConnID() (uint64, error) {
	var buf [8]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return 0, err
		}
		if id := binary.BigEndian.Uint64(buf[:]); id != 0 {
			return id, nil
		}
	}
}

// newRelayStreamInitiator creates an initiator relayStream for the given
// nonzero connID, arms the handshake retry/budget timer at nowMs, and emits
// the initial SYN packet.
func newRelayStreamInitiator(cfg relayStreamConfig, connID uint64, nowMs int64) (*relayStream, error) {
	if cfg.emit == nil {
		return nil, errRelayInvalidConfig
	}
	if connID == 0 {
		return nil, errRelayZeroConnID
	}

	s := &relayStream{
		localPub:        cfg.localPub,
		peerPub:         cfg.peerPub,
		authKey:         cfg.authKey,
		emit:            cfg.emit,
		deliver:         cfg.deliver,
		onClose:         cfg.onClose,
		mac:             hmac.New(sha256.New, cfg.authKey[:]),
		id:              connID,
		isInitiator:     true,
		st:              relayStateSynSent,
		sendSeq:         1,
		recvSeq:         1,
		timerStartMs:    nowMs,
		timerLastEmitMs: nowMs,
		timerRTOMs:      relayInitialRTOMs,
	}
	s.emitControl(relayKindSYN, 0)
	return s, nil
}

// acceptRelayStream validates an inbound packet from fromPeer as an
// authenticated SYN for cfg.peerPub. Host state is created ONLY if the packet
// is a valid authenticated SYN; otherwise (nil, false) is returned with no
// output or state. On acceptance, the host stream enters Open and emits SYNACK.
func acceptRelayStream(cfg relayStreamConfig, fromPeer [32]byte, pkt []byte, nowMs int64) (*relayStream, bool) {
	if cfg.emit == nil {
		return nil, false
	}
	if fromPeer != cfg.peerPub {
		return nil, false
	}

	mac := hmac.New(sha256.New, cfg.authKey[:])
	hdr, _, ok := relayDecodePacketWithMAC(mac, cfg.peerPub, cfg.localPub, pkt)
	if !ok || hdr.kind != relayKindSYN {
		return nil, false
	}

	s := &relayStream{
		localPub:    cfg.localPub,
		peerPub:     cfg.peerPub,
		authKey:     cfg.authKey,
		emit:        cfg.emit,
		deliver:     cfg.deliver,
		onClose:     cfg.onClose,
		mac:         mac,
		id:          hdr.connID,
		isInitiator: false,
		st:          relayStateOpen,
		keepNextMs:  relaySafeAddInt64(nowMs, relayKeepaliveMs),
		sendSeq:     1,
		recvSeq:     1,
	}
	s.emitControl(relayKindSYNACK, 0)
	return s, true
}

// handlePacket authenticates and processes one inbound DERP packet from
// fromPeer. Invalid, unauthenticated, wrong-peer, wrong-connID, or
// out-of-state packets are dropped with no output or state change.
// Returns true if the packet was accepted/handled by this stream.
func (s *relayStream) handlePacket(fromPeer [32]byte, pkt []byte, nowMs int64) bool {
	if s.st == relayStateClosed {
		return false
	}
	if fromPeer != s.peerPub {
		return false
	}

	hdr, payload, ok := relayDecodePacketWithMAC(s.mac, s.peerPub, s.localPub, pkt)
	if !ok || hdr.connID != s.id {
		return false
	}

	switch hdr.kind {
	case relayKindSYN:
		if !s.isInitiator && s.st == relayStateOpen {
			// Repeated authenticated SYN on host is idempotent: re-emit SYNACK.
			s.emitControl(relayKindSYNACK, 0)
			return true
		}
		return false

	case relayKindSYNACK:
		if !s.isInitiator {
			return false
		}
		if s.st == relayStateSynSent {
			s.st = relayStateOpen
			s.markRelayProgress(nowMs)
			s.clearTimer()
			return true
		}
		if s.st == relayStateOpen {
			// Duplicate SYNACK after opening is an idempotent no-op.
			return true
		}
		return false

	case relayKindDATA:
		if s.st != relayStateOpen {
			return false
		}
		seq64 := uint64(hdr.seq)
		if seq64 == s.recvSeq {
			if s.deliver == nil || !s.deliver(payload) {
				// Busy / backpressure: do not advance recvSeq or send ACK.
				return false
			}
			if s.st != relayStateOpen {
				// Guard against re-entrant close() inside deliver.
				return true
			}
			s.lastAckedRecv = seq64
			s.recvSeq = seq64 + 1
			s.markRelayProgress(nowMs)
			s.emitControl(relayKindACK, hdr.seq)
			return true
		}
		if s.lastAckedRecv != 0 && seq64 == s.lastAckedRecv {
			// Duplicate of immediately previous accepted frame: ACK without delivering.
			s.emitControl(relayKindACK, hdr.seq)
			return true
		}
		return false

	case relayKindACK:
		if s.st != relayStateOpen || !s.inflight || hdr.seq != s.inflightSeq {
			return false
		}
		s.clearInflight()
		s.clearTimer()
		s.sendSeq++
		s.markRelayProgress(nowMs)
		return true

	case relayKindPing:
		if s.st != relayStateOpen {
			return false
		}
		s.emitControl(relayKindPong, hdr.seq)
		return true
	case relayKindPong:
		if s.st != relayStateOpen || !s.keepPending || hdr.seq != s.keepID {
			return false
		}
		s.markRelayProgress(nowMs)
		return true
	case relayKindFIN:
		s.closeInternal(relayClosePeerFIN, false)
		return true

	default:
		return false
	}
}

// send copies payload (1..1024 bytes) into the single outbound inflight slot,
// arms the retransmission/budget timer at nowMs, and emits one DATA packet.
func (s *relayStream) send(payload []byte, nowMs int64) error {
	if s.st == relayStateClosed {
		return errRelayClosed
	}
	if s.st != relayStateOpen {
		return errRelayNotOpen
	}
	if s.inflight {
		return errRelayInflightBusy
	}
	if len(payload) == 0 || len(payload) > relayMaxPayloadLen {
		return errRelayBadPayloadLen
	}
	if s.sendSeq > relayMaxSeq {
		return errRelaySeqExhausted
	}

	seq := uint32(s.sendSeq)
	copy(s.inflightBuf[:], payload)
	s.inflightLen = uint16(len(payload))
	s.inflightSeq = seq
	s.inflight = true

	s.timerStartMs = nowMs
	s.timerLastEmitMs = nowMs
	s.timerRTOMs = relayInitialRTOMs

	s.emitData(seq, s.inflightBuf[:s.inflightLen])
	return nil
}

// tick advances retransmission and 15-second budget timers using caller-supplied
// monotonic milliseconds. No retries occur after closure, exhaustion, or
// backwards/wrapped timestamps.
func (s *relayStream) tick(nowMs int64) {
	if s.st == relayStateClosed {
		return
	}

	if s.st == relayStateOpen {
		if s.keepPending && nowMs >= relaySafeAddInt64(s.keepStartMs, relayKeepBudgetMs) {
			s.closeInternal(relayCloseInflightTimeout, false)
			return
		}
		if !s.inflight && nowMs >= s.keepNextMs {
			if !s.keepPending {
				if s.keepID == ^uint32(0) {
					s.closeInternal(relayCloseLocal, true)
					return
				}
				s.keepID++
				s.keepStartMs = nowMs
				s.keepPending = true
			}
			s.emitControl(relayKindPing, s.keepID)
			s.keepNextMs = relaySafeAddInt64(nowMs, relayKeepRetryMs)
		}
	}

	synPending := s.st == relayStateSynSent
	dataPending := s.st == relayStateOpen && s.inflight
	if !synPending && !dataPending {
		return
	}

	if nowMs < s.timerStartMs || nowMs < s.timerLastEmitMs {
		return
	}

	totalElapsed := uint64(nowMs) - uint64(s.timerStartMs)
	if totalElapsed >= relayBudgetMs {
		if synPending {
			s.closeInternal(relayCloseHandshakeTimeout, false)
		} else {
			s.closeInternal(relayCloseInflightTimeout, false)
		}
		return
	}

	sinceEmit := uint64(nowMs) - uint64(s.timerLastEmitMs)
	if sinceEmit < uint64(s.timerRTOMs) {
		return
	}

	s.timerLastEmitMs = nowMs
	s.timerRTOMs *= 2
	if s.timerRTOMs > relayMaxRTOMs {
		s.timerRTOMs = relayMaxRTOMs
	}

	if synPending {
		s.emitControl(relayKindSYN, 0)
	} else {
		s.emitData(s.inflightSeq, s.inflightBuf[:s.inflightLen])
	}
}

// close transitions the stream to Closed, emits one best-effort FIN packet,
// releases the inflight buffer, and fires onClose once. Subsequent calls are
// no-ops and never resurrect state.
func (s *relayStream) close() {
	s.closeInternal(relayCloseLocal, true)
}

func (s *relayStream) connID() uint64                { return s.id }
func (s *relayStream) state() relayStreamState       { return s.st }
func (s *relayStream) closeReason() relayCloseReason { return s.closeWhy }
func (s *relayStream) isOpen() bool                  { return s.st == relayStateOpen }
func (s *relayStream) isClosed() bool                { return s.st == relayStateClosed }
func (s *relayStream) hasInflight() bool             { return s.inflight }
func (s *relayStream) nextSendSeq() uint64           { return s.sendSeq }
func (s *relayStream) nextRecvSeq() uint64           { return s.recvSeq }

func (s *relayStream) canSend() bool {
	return s.st == relayStateOpen && !s.inflight && s.sendSeq <= relayMaxSeq
}

// nextDeadlineMs reports the next monotonic millisecond at which tick should
// be called, or (0, false) if no handshake/inflight timer is active.
func (s *relayStream) nextDeadlineMs() (int64, bool) {
	if s.st == relayStateClosed {
		return 0, false
	}
	if s.st == relayStateOpen {
		next := s.keepNextMs
		if s.inflight {
			next = min(relaySafeAddInt64(s.timerStartMs, relayBudgetMs), relaySafeAddInt64(s.timerLastEmitMs, s.timerRTOMs))
		}
		if s.keepPending {
			next = min(next, relaySafeAddInt64(s.keepStartMs, relayKeepBudgetMs))
		}
		return next, true
	}
	if s.st != relayStateSynSent {
		return 0, false
	}
	budgetAt := relaySafeAddInt64(s.timerStartMs, relayBudgetMs)
	retryAt := relaySafeAddInt64(s.timerLastEmitMs, s.timerRTOMs)
	if retryAt < budgetAt {
		return retryAt, true
	}
	return budgetAt, true
}

func (s *relayStream) closeInternal(reason relayCloseReason, sendFIN bool) {
	if s.st == relayStateClosed {
		return
	}
	s.st = relayStateClosed
	s.closeWhy = reason
	s.clearInflight()
	s.clearTimer()

	if sendFIN {
		s.emitControl(relayKindFIN, 0)
	}
	if s.onClose != nil {
		s.onClose(reason)
	}
}

func (s *relayStream) clearInflight() {
	for i := 0; i < int(s.inflightLen); i++ {
		s.inflightBuf[i] = 0
	}
	s.inflight = false
	s.inflightSeq = 0
	s.inflightLen = 0
}

// Fresh data accepted in order or a matching ACK proves useful peer
// progress; old duplicate frames do not reset liveness.
func (s *relayStream) markRelayProgress(nowMs int64) {
	s.keepPending = false
	s.keepNextMs = relaySafeAddInt64(nowMs, relayKeepaliveMs)
}

func (s *relayStream) clearTimer() {
	s.timerStartMs = 0
	s.timerLastEmitMs = 0
	s.timerRTOMs = 0
}

func (s *relayStream) emitControl(kind byte, seq uint32) {
	if s.emit == nil {
		return
	}
	n, err := relayEncodePacketWithMAC(s.mac, s.ctrlTxBuf[:], s.localPub, s.peerPub, kind, s.id, seq, nil)
	if err != nil {
		return
	}
	s.emit(s.ctrlTxBuf[:n])
}

func (s *relayStream) emitData(seq uint32, payload []byte) {
	if s.emit == nil {
		return
	}
	n, err := relayEncodePacketWithMAC(s.mac, s.txBuf[:], s.localPub, s.peerPub, relayKindDATA, s.id, seq, payload)
	if err != nil {
		return
	}
	s.emit(s.txBuf[:n])
}

func relayValidateHeader(kind byte, connID uint64, seq uint32, payloadLen int) bool {
	if connID == 0 {
		return false
	}
	switch kind {
	case relayKindSYN, relayKindSYNACK, relayKindFIN:
		return seq == 0 && payloadLen == 0
	case relayKindDATA:
		return seq >= 1 && payloadLen >= 1 && payloadLen <= relayMaxPayloadLen
	case relayKindACK, relayKindPing, relayKindPong:
		return seq >= 1 && payloadLen == 0
	default:
		return false
	}
}

func relayComputeMAC(mac hash.Hash, senderPub, receiverPub [32]byte, headerAndBody []byte, out *[relayMACLen]byte) {
	mac.Reset()
	_, _ = mac.Write(relayHMACDomainBytes[:])
	_, _ = mac.Write(senderPub[:])
	_, _ = mac.Write(receiverPub[:])
	_, _ = mac.Write(headerAndBody)
	mac.Sum(out[:0])
}

// relayEncodePacket encodes and authenticates one TCR3 packet into dst.
func relayEncodePacket(dst []byte, authKey, senderPub, receiverPub [32]byte, kind byte, connID uint64, seq uint32, payload []byte) (int, error) {
	mac := hmac.New(sha256.New, authKey[:])
	return relayEncodePacketWithMAC(mac, dst, senderPub, receiverPub, kind, connID, seq, payload)
}

func relayEncodePacketWithMAC(mac hash.Hash, dst []byte, senderPub, receiverPub [32]byte, kind byte, connID uint64, seq uint32, payload []byte) (int, error) {
	if !relayValidateHeader(kind, connID, seq, len(payload)) {
		return 0, errRelayInvalidPacket
	}
	totalLen := relayHeaderLen + len(payload) + relayMACLen
	if len(dst) < totalLen {
		return 0, errRelayInvalidPacket
	}

	dst[0] = relayPacketMagic[0]
	dst[1] = relayPacketMagic[1]
	dst[2] = relayPacketMagic[2]
	dst[3] = relayPacketMagic[3]
	dst[4] = kind
	dst[5] = 0
	dst[6] = 0
	dst[7] = 0
	binary.BigEndian.PutUint64(dst[8:16], connID)
	binary.BigEndian.PutUint32(dst[16:20], seq)
	binary.BigEndian.PutUint16(dst[20:22], uint16(len(payload)))
	dst[22] = 0
	dst[23] = 0

	bodyEnd := relayHeaderLen + len(payload)
	if len(payload) > 0 {
		copy(dst[relayHeaderLen:bodyEnd], payload)
	}

	var tag [relayMACLen]byte
	relayComputeMAC(mac, senderPub, receiverPub, dst[:bodyEnd], &tag)
	copy(dst[bodyEnd:totalLen], tag[:])
	return totalLen, nil
}

// relayDecodePacket verifies MAC and wire invariants on pkt for the expected
// sender and receiver transport public keys.
func relayDecodePacket(authKey, expectedSenderPub, expectedReceiverPub [32]byte, pkt []byte) (relayPacketHeader, []byte, bool) {
	mac := hmac.New(sha256.New, authKey[:])
	return relayDecodePacketWithMAC(mac, expectedSenderPub, expectedReceiverPub, pkt)
}

func relayDecodePacketWithMAC(mac hash.Hash, expectedSenderPub, expectedReceiverPub [32]byte, pkt []byte) (relayPacketHeader, []byte, bool) {
	if len(pkt) < relayMinPacketLen || len(pkt) > relayMaxPacketLen {
		return relayPacketHeader{}, nil, false
	}

	bodyEnd := len(pkt) - relayMACLen
	var expectedTag [relayMACLen]byte
	relayComputeMAC(mac, expectedSenderPub, expectedReceiverPub, pkt[:bodyEnd], &expectedTag)
	if !hmac.Equal(expectedTag[:], pkt[bodyEnd:]) {
		return relayPacketHeader{}, nil, false
	}

	if pkt[0] != relayPacketMagic[0] ||
		pkt[1] != relayPacketMagic[1] ||
		pkt[2] != relayPacketMagic[2] ||
		pkt[3] != relayPacketMagic[3] {
		return relayPacketHeader{}, nil, false
	}
	if pkt[5] != 0 || pkt[6] != 0 || pkt[7] != 0 || pkt[22] != 0 || pkt[23] != 0 {
		return relayPacketHeader{}, nil, false
	}

	kind := pkt[4]
	connID := binary.BigEndian.Uint64(pkt[8:16])
	seq := binary.BigEndian.Uint32(pkt[16:20])
	payloadLen := binary.BigEndian.Uint16(pkt[20:22])
	if int(payloadLen) != bodyEnd-relayHeaderLen {
		return relayPacketHeader{}, nil, false
	}
	if !relayValidateHeader(kind, connID, seq, int(payloadLen)) {
		return relayPacketHeader{}, nil, false
	}

	hdr := relayPacketHeader{
		kind:       kind,
		connID:     connID,
		seq:        seq,
		payloadLen: payloadLen,
	}
	if payloadLen == 0 {
		return hdr, nil, true
	}
	return hdr, pkt[relayHeaderLen:bodyEnd], true
}

func relaySafeAddInt64(a, b int64) int64 {
	const maxInt64 = int64(^uint64(0) >> 1)
	if b > 0 && a > maxInt64-b {
		return maxInt64
	}
	return a + b
}
