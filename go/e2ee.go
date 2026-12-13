package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	e2eePeerIDLen       = 8
	e2eeChanIDLen       = 16
	e2eeEd25519PubLen   = 32
	e2eeEd25519SigLen   = 64
	e2eeX25519PubLen    = 32
	e2eeMLKEMEKLen      = 1184
	e2eeMLKEMCTLen      = 1088
	e2eePairNonceLen    = 32
	e2eePrekeyBundleLen = e2eeEd25519PubLen + e2eeX25519PubLen + e2eeMLKEMEKLen + e2eeEd25519SigLen // 1312
	e2eePairInitLen      = e2eeX25519PubLen + e2eeMLKEMCTLen + e2eePairNonceLen + e2eeEd25519SigLen // 1216
	e2eePairAckLen       = e2eePairNonceLen + e2eeEd25519SigLen                                     // 96
	e2eePairAckRKLen     = e2eePairAckLen + 32                                                      // 128
	e2eePairConfirmLen   = e2eePairNonceLen                                                         // 32
	e2eePairConfirmRKLen = e2eePairConfirmLen + 32                                                  // 64
	e2eeGCMTagLen        = 16
	e2eeMaxBucket        = 1536
	e2eeMaxRatchetSkip   = 64
	e2eeMaxSeenTH        = 1024

	pairSubInit      byte = 0x01
	pairSubAck       byte = 0x02
	pairSubConfirm   byte = 0x03
	pairSubInitRK    byte = 0x11
	pairSubAckRK     byte = 0x12
	pairSubConfirmRK byte = 0x13

	innerHello     byte = 0x01
	innerSyncReq   byte = 0x02
	innerSenderKey byte = 0x03
	innerDMOffer   byte = 0x04
	innerDMAccept  byte = 0x05
	innerDMDecline byte = 0x06
	innerDMText    byte = 0x07
	innerDMClose   byte = 0x08
)

var (
	e2eeBuckets     = [...]int{128, 256, 512, 1024, 1536}
	domPrekey       = []byte("tc4-prekey-v1\x00")
	domSASCommit    = []byte("tc4-sas-commit\x00")
	domPairTH         = []byte("tc4-pair-v1\x00")
	domPairAckTH      = []byte("tc4-pair-ack-v1\x00")
	domPairRKTH       = []byte("tc4-pair-rk-v1\x00")
	domPairRKAckTH    = []byte("tc4-pair-rk-ack-v1\x00")
	domRoomCtx        = []byte("tc4-room-ctx\x01")
	domRKAckProof     = []byte("tc4-rk-ack\x01")
	domRKConfirmProof = []byte("tc4-rk-confirm\x01")
	domPairInitSig    = []byte("tc4-pair-init-v1\x00")
	domPairRespSig    = []byte("tc4-pair-resp-v1\x00")
	domPairI2R        = []byte("tc4-i2r\x01")
	domPairR2I        = []byte("tc4-r2i\x01")
	domPairSAS        = []byte("tc4-sas\x01")
	domRatchetMsg     = []byte("tc4-msg\x01")
	domRatchetChain   = []byte("tc4-chain\x01")
	domPairMsgAAD     = []byte("tc4-pair-msg\x00")
	domChanMsgAAD     = []byte("tc4-chan-msg\x00")
	domChanIDPrefix   = []byte("tc4-chan\x00")
	domChanKey        = []byte("tc4-chan-key\x01")
	domChanPwID       = []byte("tc4-chan-pw-id\x01")
	domChanPwMsg      = []byte("tc4-chan-pw-msg\x01")
)

func computeChannelIDWithKey(name string, roomKey *[32]byte) [e2eeChanIDLen]byte {
	low := strings.ToLower(name)
	var sum [32]byte
	if roomKey != nil {
		chanKey := e2eeHMAC(*roomKey, domChanKey)
		h := hmac.New(sha256.New, chanKey[:])
		_, _ = h.Write(domChanIDPrefix)
		_, _ = h.Write([]byte(low))
		h.Sum(sum[:0])
		zeroBytes(chanKey[:])
	} else {
		h := sha256.New()
		_, _ = h.Write(domChanIDPrefix)
		_, _ = h.Write([]byte(low))
		h.Sum(sum[:0])
	}
	var out [e2eeChanIDLen]byte
	copy(out[:], sum[:e2eeChanIDLen])
	zeroBytes(sum[:])
	return out
}

// deriveChannelPassword maps a channel password to its own channel ID and a key
// that is mixed into every message key. The host relays opaque IDs and cannot
// check passwords, so knowing the ID (or receiving Sender Keys) must not be
// enough to read or post. The slow KDF limits offline guessing by server members.
func deriveChannelPassword(name string, password []byte, roomKey *[32]byte) (cid [e2eeChanIDLen]byte, pwKey [32]byte) {
	salt := computeChannelIDWithKey(name, roomKey)
	raw := argon2.IDKey(password, salt[:], 3, 64*1024, 1, 32)
	var root [32]byte
	copy(root[:], raw)
	zeroBytes(raw)
	// Bind the ID to the server key so the blind host cannot test guesses against it.
	idMsg := make([]byte, len(domChanPwID)+32)
	copy(idMsg, domChanPwID)
	if roomKey != nil {
		copy(idMsg[len(domChanPwID):], roomKey[:])
	}
	sum := e2eeHMAC(root, idMsg)
	copy(cid[:], sum[:])
	pwKey = e2eeHMAC(root, domChanPwMsg)
	zeroBytes(idMsg)
	zeroBytes(sum[:])
	zeroBytes(root[:])
	return cid, pwKey
}

// mixChannelPassword replaces msgKey with HMAC(pwKey, msgKey) in password channels.
func mixChannelPassword(msgKey, pwKey *[32]byte) {
	if pwKey != nil {
		mixed := e2eeHMAC(*pwKey, msgKey[:])
		*msgKey = mixed
		zeroBytes(mixed[:])
	}
}

func computeChannelID(name string) [e2eeChanIDLen]byte {
	return computeChannelIDWithKey(name, nil)
}

func e2eeHMAC(key [32]byte, msg []byte) [32]byte {
	h := hmac.New(sha256.New, key[:])
	_, _ = h.Write(msg)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func ratchetStep(chain [32]byte) (msgKey [32]byte, nextChain [32]byte) {
	msgKey = e2eeHMAC(chain, domRatchetMsg)
	nextChain = e2eeHMAC(chain, domRatchetChain)
	return msgKey, nextChain
}

func e2eePad(pt []byte) ([]byte, error) {
	if len(pt) == 0 || len(pt)+2 > e2eeMaxBucket {
		return nil, errors.New("plaintext size out of bounds for padding")
	}
	bucket := 0
	for _, b := range e2eeBuckets {
		if len(pt)+2 <= b {
			bucket = b
			break
		}
	}
	if bucket == 0 {
		return nil, errors.New("plaintext exceeds max bucket")
	}
	out := make([]byte, bucket)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(pt)))
	copy(out[2:], pt)
	return out, nil
}

func e2eeUnpad(padded []byte) ([]byte, error) {
	validBucket := false
	for _, b := range e2eeBuckets {
		if len(padded) == b {
			validBucket = true
			break
		}
	}
	if !validBucket {
		return nil, errors.New("invalid padded bucket size")
	}
	ptLen := int(binary.BigEndian.Uint16(padded[0:2]))
	if ptLen == 0 || 2+ptLen > len(padded) {
		return nil, errors.New("invalid padded plaintext length")
	}
	var nonZero byte
	for i := 2 + ptLen; i < len(padded); i++ {
		nonZero |= padded[i]
	}
	if nonZero != 0 {
		return nil, errors.New("non-zero padding byte")
	}
	out := make([]byte, ptLen)
	copy(out, padded[2:2+ptLen])
	return out, nil
}

func e2eeSealGCM(key [32]byte, seq uint64, aad, pt []byte) ([]byte, error) {
	padded, err := e2eePad(pt)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(padded)
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	return aead.Seal(nil, nonce[:], padded, aad), nil
}

func e2eeOpenGCM(key [32]byte, seq uint64, aad, ct []byte) ([]byte, error) {
	if len(ct) <= e2eeGCMTagLen || len(ct)-e2eeGCMTagLen > e2eeMaxBucket {
		return nil, errors.New("invalid ciphertext size")
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	padded, err := aead.Open(nil, nonce[:], ct, aad)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(padded)
	return e2eeUnpad(padded)
}

func formatPeerIDShort(id [e2eePeerIDLen]byte) string {
	return "#" + hex.EncodeToString(id[:2])
}

func formatSASCode(sas [8]byte) string {
	return fmt.Sprintf("%02X%02X-%02X%02X-%02X%02X-%02X%02X",
		sas[0], sas[1], sas[2], sas[3], sas[4], sas[5], sas[6], sas[7])
}

func verifySASInput(expected [8]byte, userInput string) bool {
	var clean [16]byte
	n := 0
	for i := 0; i < len(userInput); i++ {
		c := userInput[i]
		if c == '-' || c == ' ' || c == '\t' {
			continue
		}
		if n >= 16 {
			return false
		}
		if c >= 'a' && c <= 'f' {
			c = c - 'a' + 'A'
		}
		clean[n] = c
		n++
	}
	if n != 16 {
		return false
	}
	var want [16]byte
	hexStr := strings.ToUpper(hex.EncodeToString(expected[:]))
	copy(want[:], hexStr)
	return subtle.ConstantTimeCompare(clean[:], want[:]) == 1
}

// localIdentity holds this client's Ed25519 identity keypair and ephemeral
// X25519 + ML-KEM-768 prekey bundle advertised at room admission.
type localIdentity struct {
	idPriv     ed25519.PrivateKey
	idPub      [e2eeEd25519PubLen]byte
	x25519Priv *ecdh.PrivateKey
	x25519Pub  [e2eeX25519PubLen]byte
	mlkemDK    *mlkem.DecapsulationKey768
	mlkemEK    [e2eeMLKEMEKLen]byte
	prekeySig   [e2eeEd25519SigLen]byte
	seenTH      map[[32]byte]struct{}
	seenTHRing  [e2eeMaxSeenTH][32]byte
	seenTHCount int
	seenTHNext  int
}

func newLocalIdentity(idPriv ed25519.PrivateKey) (*localIdentity, error) {
	if idPriv == nil {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		idPriv = priv
	} else if len(idPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key length")
	}

	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}

	li := &localIdentity{
		idPriv:     idPriv,
		x25519Priv: xPriv,
		mlkemDK:    dk,
		seenTH:     make(map[[32]byte]struct{}),
	}
	copy(li.idPub[:], idPriv.Public().(ed25519.PublicKey))
	copy(li.x25519Pub[:], xPriv.PublicKey().Bytes())
	copy(li.mlkemEK[:], dk.EncapsulationKey().Bytes())

	msg := buildPrekeySigInput(li.idPub, li.x25519Pub, li.mlkemEK)
	sig := ed25519.Sign(li.idPriv, msg)
	copy(li.prekeySig[:], sig)
	return li, nil
}

func (li *localIdentity) Clear() {
	if li == nil {
		return
	}
	zeroBytes(li.idPriv)
	li.idPriv = nil
	li.x25519Priv = nil
	li.mlkemDK = nil
	zeroBytes(li.idPub[:])
	zeroBytes(li.x25519Pub[:])
	zeroBytes(li.mlkemEK[:])
	zeroBytes(li.prekeySig[:])
	clear(li.seenTH)
	for i := range li.seenTHRing {
		zeroBytes(li.seenTHRing[i][:])
	}
	li.seenTHCount = 0
	li.seenTHNext = 0
}

func (li *localIdentity) recordTH(th [32]byte) error {
	if li.seenTH == nil {
		li.seenTH = make(map[[32]byte]struct{})
	}
	if _, exists := li.seenTH[th]; exists {
		return errors.New("replayed pairwise handshake transcript")
	}
	if li.seenTHCount >= e2eeMaxSeenTH {
		delete(li.seenTH, li.seenTHRing[li.seenTHNext])
	} else {
		li.seenTHCount++
	}
	li.seenTHRing[li.seenTHNext] = th
	li.seenTHNext = (li.seenTHNext + 1) % e2eeMaxSeenTH
	li.seenTH[th] = struct{}{}
	return nil
}

func (li *localIdentity) EncodePrekeyBundle() []byte {
	out := make([]byte, e2eePrekeyBundleLen)
	off := 0
	off += copy(out[off:], li.idPub[:])
	off += copy(out[off:], li.x25519Pub[:])
	off += copy(out[off:], li.mlkemEK[:])
	copy(out[off:], li.prekeySig[:])
	return out
}

func buildPrekeySigInput(idPub [32]byte, xPub [32]byte, mlkemEK [e2eeMLKEMEKLen]byte) []byte {
	buf := make([]byte, len(domPrekey)+32+32+e2eeMLKEMEKLen)
	off := 0
	off += copy(buf[off:], domPrekey)
	off += copy(buf[off:], idPub[:])
	off += copy(buf[off:], xPub[:])
	copy(buf[off:], mlkemEK[:])
	return buf
}

type peerPrekeyBundle struct {
	idPub     [e2eeEd25519PubLen]byte
	x25519Pub [e2eeX25519PubLen]byte
	mlkemEK   [e2eeMLKEMEKLen]byte
	prekeySig [e2eeEd25519SigLen]byte
}

func parseAndVerifyPrekeyBundle(raw []byte) (peerPrekeyBundle, error) {
	var b peerPrekeyBundle
	if len(raw) != e2eePrekeyBundleLen {
		return b, errors.New("invalid prekey bundle size")
	}
	off := 0
	copy(b.idPub[:], raw[off:off+32])
	off += 32
	copy(b.x25519Pub[:], raw[off:off+32])
	off += 32
	copy(b.mlkemEK[:], raw[off:off+e2eeMLKEMEKLen])
	off += e2eeMLKEMEKLen
	copy(b.prekeySig[:], raw[off:off+64])

	var zero32 [32]byte
	if subtle.ConstantTimeCompare(b.idPub[:], zero32[:]) == 1 ||
		subtle.ConstantTimeCompare(b.x25519Pub[:], zero32[:]) == 1 {
		return peerPrekeyBundle{}, errors.New("zero key in prekey bundle")
	}
	if _, err := ecdh.X25519().NewPublicKey(b.x25519Pub[:]); err != nil {
		return peerPrekeyBundle{}, errors.New("invalid X25519 prekey")
	}
	if _, err := mlkem.NewEncapsulationKey768(b.mlkemEK[:]); err != nil {
		return peerPrekeyBundle{}, errors.New("invalid ML-KEM-768 prekey")
	}
	msg := buildPrekeySigInput(b.idPub, b.x25519Pub, b.mlkemEK)
	if !ed25519.Verify(ed25519.PublicKey(b.idPub[:]), msg, b.prekeySig[:]) {
		return peerPrekeyBundle{}, errors.New("invalid prekey signature")
	}
	return b, nil
}

func computeSASCommit(nonce [e2eePairNonceLen]byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(domSASCommit)
	_, _ = h.Write(nonce[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func computePairTranscriptHash(
	initPeerID, respPeerID [e2eePeerIDLen]byte,
	initIDPub, respIDPub [32]byte,
	initXPub, respXPub [32]byte,
	respMLKEMEK [e2eeMLKEMEKLen]byte,
	mlkemCT [e2eeMLKEMCTLen]byte,
	commitInit [32]byte,
	roomKey *[32]byte,
) [32]byte {
	h := sha256.New()
	if roomKey != nil {
		roomCtx := e2eeHMAC(*roomKey, domRoomCtx)
		_, _ = h.Write(domPairRKTH)
		_, _ = h.Write(roomCtx[:])
		zeroBytes(roomCtx[:])
	} else {
		_, _ = h.Write(domPairTH)
	}
	_, _ = h.Write(initPeerID[:])
	_, _ = h.Write(respPeerID[:])
	_, _ = h.Write(initIDPub[:])
	_, _ = h.Write(respIDPub[:])
	_, _ = h.Write(initXPub[:])
	_, _ = h.Write(respXPub[:])
	_, _ = h.Write(respMLKEMEK[:])
	_, _ = h.Write(mlkemCT[:])
	_, _ = h.Write(commitInit[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func computePairAckHash(th1 [32]byte, respNonce [e2eePairNonceLen]byte, useRoomKey bool) [32]byte {
	h := sha256.New()
	if useRoomKey {
		_, _ = h.Write(domPairRKAckTH)
	} else {
		_, _ = h.Write(domPairAckTH)
	}
	_, _ = h.Write(th1[:])
	_, _ = h.Write(respNonce[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func computeRKAckProof(prk [32]byte, initPeerID, respPeerID [e2eePeerIDLen]byte, th2 [32]byte) [32]byte {
	var msg [11 + e2eePeerIDLen + e2eePeerIDLen + 32]byte
	off := copy(msg[:], domRKAckProof)
	off += copy(msg[off:], initPeerID[:])
	off += copy(msg[off:], respPeerID[:])
	copy(msg[off:], th2[:])
	out := e2eeHMAC(prk, msg[:])
	zeroBytes(msg[:])
	return out
}

func computeRKConfirmProof(prk [32]byte, initPeerID, respPeerID [e2eePeerIDLen]byte, th2 [32]byte, initNonce [e2eePairNonceLen]byte) [32]byte {
	var msg [15 + e2eePeerIDLen + e2eePeerIDLen + 32 + e2eePairNonceLen]byte
	off := copy(msg[:], domRKConfirmProof)
	off += copy(msg[off:], initPeerID[:])
	off += copy(msg[off:], respPeerID[:])
	off += copy(msg[off:], th2[:])
	copy(msg[off:], initNonce[:])
	out := e2eeHMAC(prk, msg[:])
	zeroBytes(msg[:])
	return out
}

func signPairTH(priv ed25519.PrivateKey, domain []byte, th [32]byte) [64]byte {
	msg := make([]byte, len(domain)+32)
	copy(msg, domain)
	copy(msg[len(domain):], th[:])
	var sig [64]byte
	copy(sig[:], ed25519.Sign(priv, msg))
	return sig
}

func verifyPairTH(pub [32]byte, domain []byte, th [32]byte, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	msg := make([]byte, len(domain)+32)
	copy(msg, domain)
	copy(msg[len(domain):], th[:])
	return ed25519.Verify(ed25519.PublicKey(pub[:]), msg, sig)
}

const (
	pairStateNone = iota
	pairStateWaitAck
	pairStateWaitConfirm
	pairStateReady
)

// pairSession holds one peer's pairwise PQ handshake state, ratcheting chains,
// transcript-bound verification code, and hard verification gates.
type pairSession struct {
	state        int
	isInitiator  bool
	useRoomKey   bool
	roomVerified bool // Unlocks channel Sender Keys & nick exchange (room-key HMAC proofs verified)
	idVerified   bool // Unlocks /dm (out-of-band /verify SAS or --trusted-peers)

	localPeerID [e2eePeerIDLen]byte
	peerID      [e2eePeerIDLen]byte
	peerBundle  peerPrekeyBundle

	// Pending handshake state (cleared once handshake reaches pairStateReady)
	pendingTH1       [32]byte
	pendingTH2       [32]byte
	pendingInitNonce [e2eePairNonceLen]byte
	pendingSSX       [32]byte
	pendingSSM       [32]byte
	pendingPRK       [32]byte
	pendingCommit    [32]byte
	pendingRespNonce [e2eePairNonceLen]byte
	pendingTX        [32]byte
	pendingRX        [32]byte

	txChain [32]byte
	rxChain [32]byte
	txSeq   uint64
	rxSeq   uint64
	sas     [8]byte
}

func (p *pairSession) canChannel() bool {
	return p != nil && p.state == pairStateReady && (p.roomVerified || p.idVerified)
}

func (p *pairSession) canDM() bool {
	return p != nil && p.state == pairStateReady && p.idVerified
}

func (p *pairSession) Clear() {
	if p == nil {
		return
	}
	zeroBytes(p.pendingTH1[:])
	zeroBytes(p.pendingTH2[:])
	zeroBytes(p.pendingInitNonce[:])
	zeroBytes(p.pendingSSX[:])
	zeroBytes(p.pendingSSM[:])
	zeroBytes(p.pendingPRK[:])
	zeroBytes(p.pendingCommit[:])
	zeroBytes(p.pendingRespNonce[:])
	zeroBytes(p.pendingTX[:])
	zeroBytes(p.pendingRX[:])
	zeroBytes(p.txChain[:])
	zeroBytes(p.rxChain[:])
	zeroBytes(p.sas[:])
	p.state = pairStateNone
	p.isInitiator = false
	p.useRoomKey = false
	p.roomVerified = false
	p.idVerified = false
	p.txSeq = 0
	p.rxSeq = 0
}

func derivePairPRKAndChains(th2 [32]byte, ssX, ssM []byte, roomKey *[32]byte, isInitiator bool) (prk, txChain, rxChain [32]byte) {
	if roomKey != nil {
		var ikm [96]byte
		copy(ikm[:32], ssX)
		copy(ikm[32:64], ssM)
		copy(ikm[64:96], roomKey[:])
		prk = e2eeHMAC(th2, ikm[:])
		zeroBytes(ikm[:])
	} else {
		var ikm [64]byte
		copy(ikm[:32], ssX)
		copy(ikm[32:], ssM)
		prk = e2eeHMAC(th2, ikm[:])
		zeroBytes(ikm[:])
	}

	i2r := e2eeHMAC(prk, domPairI2R)
	r2i := e2eeHMAC(prk, domPairR2I)
	if isInitiator {
		txChain = i2r
		rxChain = r2i
	} else {
		txChain = r2i
		rxChain = i2r
	}
	zeroBytes(i2r[:])
	zeroBytes(r2i[:])
	return prk, txChain, rxChain
}

func derivePairSAS(prk [32]byte, initNonce, respNonce [e2eePairNonceLen]byte) [8]byte {
	var msg [8 + e2eePairNonceLen + e2eePairNonceLen]byte
	copy(msg[0:8], domPairSAS)
	copy(msg[8:8+e2eePairNonceLen], initNonce[:])
	copy(msg[8+e2eePairNonceLen:], respNonce[:])
	full := e2eeHMAC(prk, msg[:])
	zeroBytes(msg[:])
	var sas [8]byte
	copy(sas[:], full[:8])
	zeroBytes(full[:])
	return sas
}

// initiate creates PAIR_INIT (or PAIR_INIT_RK when roomKey != nil) for peerBundle (caller must be higher peerID).
func (p *pairSession) initiate(local *localIdentity, localPeerID, peerID [e2eePeerIDLen]byte, bundle peerPrekeyBundle, roomKey *[32]byte) ([]byte, error) {
	p.Clear()
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	respXPub, err := ecdh.X25519().NewPublicKey(bundle.x25519Pub[:])
	if err != nil {
		return nil, err
	}
	ssX, err := xPriv.ECDH(respXPub)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(ssX)
	var zero32 [32]byte
	if subtle.ConstantTimeCompare(ssX, zero32[:]) == 1 {
		return nil, errors.New("degenerate X25519 shared secret")
	}

	ek, err := mlkem.NewEncapsulationKey768(bundle.mlkemEK[:])
	if err != nil {
		return nil, err
	}
	ssM, ct := ek.Encapsulate()
	defer zeroBytes(ssM)

	var initNonce [e2eePairNonceLen]byte
	if _, err := rand.Read(initNonce[:]); err != nil {
		return nil, err
	}
	commitInit := computeSASCommit(initNonce)

	var initXPub [32]byte
	copy(initXPub[:], xPriv.PublicKey().Bytes())
	var mlkemCT [e2eeMLKEMCTLen]byte
	copy(mlkemCT[:], ct)

	th1 := computePairTranscriptHash(localPeerID, peerID, local.idPub, bundle.idPub, initXPub, bundle.x25519Pub, bundle.mlkemEK, mlkemCT, commitInit, roomKey)
	sigInit := signPairTH(local.idPriv, domPairInitSig, th1)

	p.localPeerID = localPeerID
	p.peerID = peerID
	p.peerBundle = bundle
	p.isInitiator = true
	p.useRoomKey = roomKey != nil
	p.pendingTH1 = th1
	p.pendingInitNonce = initNonce
	copy(p.pendingSSX[:], ssX)
	copy(p.pendingSSM[:], ssM)
	p.state = pairStateWaitAck

	out := make([]byte, e2eePairInitLen)
	off := 0
	off += copy(out[off:], initXPub[:])
	off += copy(out[off:], mlkemCT[:])
	off += copy(out[off:], commitInit[:])
	copy(out[off:], sigInit[:])
	return out, nil
}

// respond verifies PAIR_INIT (or PAIR_INIT_RK), commits a fresh responder nonce, and returns PAIR_ACK (or PAIR_ACK_RK).
func (p *pairSession) respond(local *localIdentity, localPeerID, peerID [e2eePeerIDLen]byte, bundle peerPrekeyBundle, body []byte, roomKey *[32]byte) ([]byte, error) {
	if p.state != pairStateNone {
		return nil, errors.New("pairwise handshake already started or complete")
	}
	if len(body) != e2eePairInitLen {
		return nil, errors.New("invalid PAIR_INIT length")
	}
	var initXPub [32]byte
	var mlkemCT [e2eeMLKEMCTLen]byte
	var commitInit [32]byte
	copy(initXPub[:], body[:32])
	copy(mlkemCT[:], body[32:32+e2eeMLKEMCTLen])
	copy(commitInit[:], body[32+e2eeMLKEMCTLen:32+e2eeMLKEMCTLen+32])
	sigInit := body[32+e2eeMLKEMCTLen+32:]

	th1 := computePairTranscriptHash(peerID, localPeerID, bundle.idPub, local.idPub, initXPub, local.x25519Pub, local.mlkemEK, mlkemCT, commitInit, roomKey)
	if !verifyPairTH(bundle.idPub, domPairInitSig, th1, sigInit) {
		return nil, errors.New("PAIR_INIT signature verification failed")
	}
	if err := local.recordTH(th1); err != nil {
		return nil, err
	}

	ixPub, err := ecdh.X25519().NewPublicKey(initXPub[:])
	if err != nil {
		return nil, err
	}
	ssX, err := local.x25519Priv.ECDH(ixPub)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(ssX)
	var zero32 [32]byte
	if subtle.ConstantTimeCompare(ssX, zero32[:]) == 1 {
		return nil, errors.New("degenerate X25519 shared secret")
	}

	ssM, err := local.mlkemDK.Decapsulate(mlkemCT[:])
	if err != nil {
		return nil, err
	}
	defer zeroBytes(ssM)

	var respNonce [e2eePairNonceLen]byte
	if _, err := rand.Read(respNonce[:]); err != nil {
		return nil, err
	}
	useRK := roomKey != nil
	th2 := computePairAckHash(th1, respNonce, useRK)
	prk, tx, rx := derivePairPRKAndChains(th2, ssX, ssM, roomKey, false)
	sigResp := signPairTH(local.idPriv, domPairRespSig, th2)

	var out []byte
	if useRK {
		proofResp := computeRKAckProof(prk, peerID, localPeerID, th2)
		out = make([]byte, e2eePairAckRKLen)
		copy(out[:e2eePairNonceLen], respNonce[:])
		copy(out[e2eePairNonceLen:e2eePairAckLen], sigResp[:])
		copy(out[e2eePairAckLen:], proofResp[:])
		zeroBytes(proofResp[:])
	} else {
		out = make([]byte, e2eePairAckLen)
		copy(out[:e2eePairNonceLen], respNonce[:])
		copy(out[e2eePairNonceLen:], sigResp[:])
	}

	p.Clear()
	p.localPeerID = localPeerID
	p.peerID = peerID
	p.peerBundle = bundle
	p.isInitiator = false
	p.useRoomKey = useRK
	p.pendingTH2 = th2
	p.pendingPRK = prk
	p.pendingCommit = commitInit
	p.pendingRespNonce = respNonce
	p.pendingTX = tx
	p.pendingRX = rx
	p.state = pairStateWaitConfirm
	zeroBytes(prk[:])
	zeroBytes(tx[:])
	zeroBytes(rx[:])
	zeroBytes(th1[:])
	zeroBytes(th2[:])

	return out, nil
}

// finishAck verifies PAIR_ACK (or PAIR_ACK_RK) from responder, activates the pairwise session,
// and returns PAIR_CONFIRM (or PAIR_CONFIRM_RK) carrying the revealed initiator nonce.
func (p *pairSession) finishAck(body []byte, roomKey *[32]byte) ([]byte, error) {
	useRK := roomKey != nil
	wantLen := e2eePairAckLen
	if useRK {
		wantLen = e2eePairAckRKLen
	}
	if p.state != pairStateWaitAck || p.useRoomKey != useRK || len(body) != wantLen {
		return nil, errors.New("unexpected PAIR_ACK")
	}
	var respNonce [e2eePairNonceLen]byte
	copy(respNonce[:], body[:e2eePairNonceLen])
	sigResp := body[e2eePairNonceLen:e2eePairAckLen]

	th2 := computePairAckHash(p.pendingTH1, respNonce, useRK)
	if !verifyPairTH(p.peerBundle.idPub, domPairRespSig, th2, sigResp) {
		zeroBytes(th2[:])
		p.Clear()
		return nil, errors.New("PAIR_ACK signature verification failed")
	}

	prk, tx, rx := derivePairPRKAndChains(th2, p.pendingSSX[:], p.pendingSSM[:], roomKey, true)
	var confirm []byte
	if useRK {
		wantProof := computeRKAckProof(prk, p.localPeerID, p.peerID, th2)
		gotProof := body[e2eePairAckLen:]
		match := subtle.ConstantTimeCompare(wantProof[:], gotProof) == 1
		zeroBytes(wantProof[:])
		if !match {
			zeroBytes(prk[:])
			zeroBytes(tx[:])
			zeroBytes(rx[:])
			zeroBytes(th2[:])
			p.Clear()
			return nil, errors.New("PAIR_ACK server-key proof mismatch")
		}
		proofInit := computeRKConfirmProof(prk, p.localPeerID, p.peerID, th2, p.pendingInitNonce)
		confirm = make([]byte, e2eePairConfirmRKLen)
		copy(confirm[:e2eePairConfirmLen], p.pendingInitNonce[:])
		copy(confirm[e2eePairConfirmLen:], proofInit[:])
		zeroBytes(proofInit[:])
	} else {
		confirm = make([]byte, e2eePairConfirmLen)
		copy(confirm, p.pendingInitNonce[:])
	}

	sas := derivePairSAS(prk, p.pendingInitNonce, respNonce)
	zeroBytes(prk[:])

	p.txChain = tx
	p.rxChain = rx
	p.sas = sas
	zeroBytes(tx[:])
	zeroBytes(rx[:])
	zeroBytes(sas[:])
	zeroBytes(th2[:])
	p.txSeq = 1
	p.rxSeq = 1
	p.state = pairStateReady
	zeroBytes(p.pendingTH1[:])
	zeroBytes(p.pendingTH2[:])
	zeroBytes(p.pendingInitNonce[:])
	zeroBytes(p.pendingSSX[:])
	zeroBytes(p.pendingSSM[:])
	return confirm, nil
}

// finishConfirm verifies PAIR_CONFIRM (or PAIR_CONFIRM_RK) from initiator against its committed nonce
// and room-key proof, then activates the responder's pairwise session.
func (p *pairSession) finishConfirm(body []byte, roomKey *[32]byte) error {
	useRK := roomKey != nil
	wantLen := e2eePairConfirmLen
	if useRK {
		wantLen = e2eePairConfirmRKLen
	}
	if p.state != pairStateWaitConfirm || p.useRoomKey != useRK || len(body) != wantLen {
		return errors.New("unexpected PAIR_CONFIRM")
	}
	var initNonce [e2eePairNonceLen]byte
	copy(initNonce[:], body[:e2eePairNonceLen])
	commit := computeSASCommit(initNonce)
	if subtle.ConstantTimeCompare(commit[:], p.pendingCommit[:]) != 1 {
		p.Clear()
		return errors.New("PAIR_CONFIRM commitment mismatch")
	}
	if useRK {
		wantProof := computeRKConfirmProof(p.pendingPRK, p.peerID, p.localPeerID, p.pendingTH2, initNonce)
		gotProof := body[e2eePairConfirmLen:]
		match := subtle.ConstantTimeCompare(wantProof[:], gotProof) == 1
		zeroBytes(wantProof[:])
		if !match {
			p.Clear()
			return errors.New("PAIR_CONFIRM server-key proof mismatch")
		}
	}
	p.txChain = p.pendingTX
	p.rxChain = p.pendingRX
	p.sas = derivePairSAS(p.pendingPRK, initNonce, p.pendingRespNonce)
	p.txSeq = 1
	p.rxSeq = 1
	p.state = pairStateReady
	zeroBytes(p.pendingTH2[:])
	zeroBytes(p.pendingPRK[:])
	zeroBytes(p.pendingCommit[:])
	zeroBytes(p.pendingRespNonce[:])
	zeroBytes(p.pendingTX[:])
	zeroBytes(p.pendingRX[:])
	return nil
}

func buildPairMsgAAD(srcID, dstID [e2eePeerIDLen]byte, seq uint64) [37]byte {
	var aad [37]byte
	copy(aad[0:13], domPairMsgAAD)
	copy(aad[13:21], srcID[:])
	copy(aad[21:29], dstID[:])
	binary.BigEndian.PutUint64(aad[29:37], seq)
	return aad
}

// encryptPair seals a pairwise inner message. Hard gate: refuses if !canChannel().
func (p *pairSession) encryptPair(inner []byte) (seq uint64, ct []byte, err error) {
	if !p.canChannel() {
		return 0, nil, errors.New("pairwise session not verified")
	}
	if p.txSeq == 0 || p.txSeq == math.MaxUint64 {
		return 0, nil, errors.New("pairwise sequence exhausted")
	}
	seq = p.txSeq
	msgKey, nextChain := ratchetStep(p.txChain)
	defer zeroBytes(msgKey[:])
	aad := buildPairMsgAAD(p.localPeerID, p.peerID, seq)
	ct, err = e2eeSealGCM(msgKey, seq, aad[:], inner)
	if err != nil {
		zeroBytes(nextChain[:])
		return 0, nil, err
	}
	zeroBytes(p.txChain[:])
	p.txChain = nextChain
	p.txSeq++
	return seq, ct, nil
}

// decryptPair opens a pairwise inner message. Hard gate: refuses if !canChannel().
func (p *pairSession) decryptPair(seq uint64, ct []byte) ([]byte, error) {
	if !p.canChannel() {
		return nil, errors.New("pairwise session not verified")
	}
	if p.rxSeq == 0 || p.rxSeq == math.MaxUint64 || seq == 0 || seq == math.MaxUint64 || seq < p.rxSeq || seq-p.rxSeq > e2eeMaxRatchetSkip {
		return nil, errors.New("invalid or replayed pairwise sequence")
	}
	chain := p.rxChain
	var msgKey [32]byte
	for s := p.rxSeq; s <= seq; s++ {
		mk, next := ratchetStep(chain)
		zeroBytes(chain[:])
		chain = next
		if s == seq {
			msgKey = mk
		} else {
			zeroBytes(mk[:])
		}
	}
	defer zeroBytes(msgKey[:])
	aad := buildPairMsgAAD(p.peerID, p.localPeerID, seq)
	pt, err := e2eeOpenGCM(msgKey, seq, aad[:], ct)
	if err != nil {
		zeroBytes(chain[:])
		return nil, err
	}
	zeroBytes(p.rxChain[:])
	p.rxChain = chain
	p.rxSeq = seq + 1
	return pt, nil
}

// senderChain holds a ratcheting Sender Key for one peer in one channel.
type senderChain struct {
	active bool
	keyID  uint32
	seq    uint64
	chain  [32]byte
}

func (sc *senderChain) Clear() {
	zeroBytes(sc.chain[:])
	sc.active = false
	sc.keyID = 0
	sc.seq = 0
}

func (sc *senderChain) Rotate() error {
	var fresh [32]byte
	if _, err := rand.Read(fresh[:]); err != nil {
		return err
	}
	zeroBytes(sc.chain[:])
	sc.chain = fresh
	sc.keyID++
	if sc.keyID == 0 {
		sc.keyID = 1
	}
	sc.seq = 1
	sc.active = true
	return nil
}

func buildChanMsgAAD(chanID [e2eeChanIDLen]byte, srcID [e2eePeerIDLen]byte, keyID uint32, seq uint64) [49]byte {
	var aad [49]byte
	copy(aad[0:13], domChanMsgAAD)
	copy(aad[13:29], chanID[:])
	copy(aad[29:37], srcID[:])
	binary.BigEndian.PutUint32(aad[37:41], keyID)
	binary.BigEndian.PutUint64(aad[41:49], seq)
	return aad
}

func (sc *senderChain) Encrypt(chanID [e2eeChanIDLen]byte, srcID [e2eePeerIDLen]byte, nick, text string, pwKey *[32]byte) (keyID uint32, seq uint64, ct []byte, err error) {
	if !sc.active || sc.seq == 0 || sc.seq == math.MaxUint64 {
		return 0, 0, nil, errors.New("sender chain inactive")
	}
	if len(nick) == 0 || len(nick) > maxNickBytes || len(text) == 0 || len(text) > 1024 {
		return 0, 0, nil, errors.New("invalid channel message fields")
	}
	pt := make([]byte, 1+len(nick)+len(text))
	pt[0] = byte(len(nick))
	copy(pt[1:], nick)
	copy(pt[1+len(nick):], text)
	defer zeroBytes(pt)

	seq = sc.seq
	keyID = sc.keyID
	msgKey, nextChain := ratchetStep(sc.chain)
	defer zeroBytes(msgKey[:])
	mixChannelPassword(&msgKey, pwKey)
	aad := buildChanMsgAAD(chanID, srcID, keyID, seq)
	ct, err = e2eeSealGCM(msgKey, seq, aad[:], pt)
	if err != nil {
		zeroBytes(nextChain[:])
		return 0, 0, nil, err
	}
	zeroBytes(sc.chain[:])
	sc.chain = nextChain
	sc.seq++
	return keyID, seq, ct, nil
}

func (sc *senderChain) Decrypt(chanID [e2eeChanIDLen]byte, srcID [e2eePeerIDLen]byte, keyID uint32, seq uint64, ct []byte, pwKey *[32]byte) (nick, text string, err error) {
	if !sc.active || keyID != sc.keyID {
		return "", "", errors.New("unknown sender key ID")
	}
	if sc.seq == 0 || sc.seq == math.MaxUint64 || seq == 0 || seq == math.MaxUint64 || seq < sc.seq || seq-sc.seq > e2eeMaxRatchetSkip {
		return "", "", errors.New("replayed or out-of-window channel sequence")
	}
	chain := sc.chain
	var msgKey [32]byte
	for s := sc.seq; s <= seq; s++ {
		mk, next := ratchetStep(chain)
		zeroBytes(chain[:])
		chain = next
		if s == seq {
			msgKey = mk
		} else {
			zeroBytes(mk[:])
		}
	}
	defer zeroBytes(msgKey[:])
	mixChannelPassword(&msgKey, pwKey)
	aad := buildChanMsgAAD(chanID, srcID, keyID, seq)
	pt, err := e2eeOpenGCM(msgKey, seq, aad[:], ct)
	if err != nil {
		zeroBytes(chain[:])
		return "", "", err
	}
	defer zeroBytes(pt)
	if len(pt) < 2 {
		zeroBytes(chain[:])
		return "", "", errors.New("truncated channel plaintext")
	}
	nlen := int(pt[0])
	if nlen == 0 || nlen > maxNickBytes || 1+nlen >= len(pt) {
		zeroBytes(chain[:])
		return "", "", errors.New("malformed channel plaintext")
	}
	nickBytes := pt[1 : 1+nlen]
	if !validNick(nickBytes) {
		zeroBytes(chain[:])
		return "", "", errors.New("invalid nick in channel plaintext")
	}
	zeroBytes(sc.chain[:])
	sc.chain = chain
	sc.seq = seq + 1
	return string(nickBytes), string(pt[1+nlen:]), nil
}
