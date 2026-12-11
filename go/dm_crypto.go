package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
)

const (
	dmX25519PubLen = 32
	dmMLKEMEKLlen  = 1184
	dmMLKEMCTLen   = 1088
	dmSIDLen       = 8
	dmGCMTagLen    = 16

	dmOfferLen    = 1 + dmSIDLen + dmX25519PubLen + dmMLKEMEKLlen // 1225
	dmAcceptLen   = 1 + dmSIDLen + dmX25519PubLen + dmMLKEMCTLen  // 1129
	dmCtrlLen     = 1 + dmSIDLen                                  // 9
	dmMsgOverhead = 1 + dmSIDLen + 8 + dmGCMTagLen                // 33

	dmSubOffer   byte = 0x01
	dmSubAccept  byte = 0x02
	dmSubDecline byte = 0x03
	dmSubMsg     byte = 0x04
	dmSubClose   byte = 0x05
	dmSubOffline byte = 0x06
)

const (
	dmStateNone = iota
	dmStateOutgoing
	dmStateIncoming
	dmStateActive
)

type dmSession struct {
	state         int
	isInitiator   bool
	sid           [dmSIDLen]byte
	x25519Priv    *ecdh.PrivateKey
	mlkemDK       *mlkem.DecapsulationKey768
	initX25519Pub [dmX25519PubLen]byte
	initMLKEMEK   [dmMLKEMEKLlen]byte

	txAEAD  cipher.AEAD
	rxAEAD  cipher.AEAD
	txKey   [32]byte
	rxKey   [32]byte
	sendSeq uint64
	recvSeq uint64
	sas     string
}

func (s *dmSession) clear() {
	if s == nil {
		return
	}
	s.x25519Priv = nil
	s.mlkemDK = nil
	s.txAEAD = nil
	s.rxAEAD = nil
	zeroBytes(s.txKey[:])
	zeroBytes(s.rxKey[:])
	zeroBytes(s.sid[:])
	zeroBytes(s.initX25519Pub[:])
	zeroBytes(s.initMLKEMEK[:])
	s.state = dmStateNone
	s.isInitiator = false
	s.sendSeq = 0
	s.recvSeq = 0
	s.sas = ""
}

func dmHMAC(key [32]byte, msg []byte) [32]byte {
	h := hmac.New(sha256.New, key[:])
	_, _ = h.Write(msg)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (s *dmSession) deriveKeys(initNick, respNick string, respX25519Pub, mlkemCT, ssX, ssM []byte) error {
	inLow := strings.ToLower(initNick)
	reLow := strings.ToLower(respNick)
	if len(inLow) == 0 || len(inLow) > 255 || len(reLow) == 0 || len(reLow) > 255 {
		return errors.New("invalid nick length for DM KDF")
	}

	h := sha256.New()
	_, _ = h.Write([]byte("tailcat-dm-v1"))
	_, _ = h.Write(s.sid[:])
	_, _ = h.Write([]byte{byte(len(inLow))})
	_, _ = h.Write([]byte(inLow))
	_, _ = h.Write([]byte{byte(len(reLow))})
	_, _ = h.Write([]byte(reLow))
	_, _ = h.Write(s.initX25519Pub[:])
	_, _ = h.Write(s.initMLKEMEK[:])
	_, _ = h.Write(respX25519Pub)
	_, _ = h.Write(mlkemCT)
	var th [32]byte
	h.Sum(th[:0])

	var ikm [64]byte
	copy(ikm[:32], ssX)
	copy(ikm[32:], ssM)
	prk := dmHMAC(th, ikm[:])
	zeroBytes(ikm[:])
	zeroBytes(th[:])

	kI2R := dmHMAC(prk, []byte("init->resp\x01"))
	kR2I := dmHMAC(prk, []byte("resp->init\x01"))
	sasRaw := dmHMAC(prk, []byte("sas-code\x01"))
	zeroBytes(prk[:])

	if s.isInitiator {
		s.txKey = kI2R
		s.rxKey = kR2I
	} else {
		s.txKey = kR2I
		s.rxKey = kI2R
	}
	zeroBytes(kI2R[:])
	zeroBytes(kR2I[:])

	txBlk, err := aes.NewCipher(s.txKey[:])
	if err != nil {
		return err
	}
	rxBlk, err := aes.NewCipher(s.rxKey[:])
	if err != nil {
		return err
	}
	txAEAD, err := cipher.NewGCM(txBlk)
	if err != nil {
		return err
	}
	rxAEAD, err := cipher.NewGCM(rxBlk)
	if err != nil {
		return err
	}

	s.txAEAD = txAEAD
	s.rxAEAD = rxAEAD
	s.sendSeq = 1
	s.recvSeq = 0
	s.sas = fmt.Sprintf("%02X%02X-%02X%02X", sasRaw[0], sasRaw[1], sasRaw[2], sasRaw[3])
	zeroBytes(sasRaw[:])
	s.state = dmStateActive
	return nil
}

func (s *dmSession) createOffer() ([]byte, error) {
	s.clear()
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	if _, err := rand.Read(s.sid[:]); err != nil {
		return nil, err
	}
	xPub := xPriv.PublicKey().Bytes()
	ek := dk.EncapsulationKey().Bytes()
	if len(xPub) != dmX25519PubLen || len(ek) != dmMLKEMEKLlen {
		return nil, errors.New("unexpected PQ key size")
	}

	s.x25519Priv = xPriv
	s.mlkemDK = dk
	copy(s.initX25519Pub[:], xPub)
	copy(s.initMLKEMEK[:], ek)
	s.isInitiator = true
	s.state = dmStateOutgoing

	out := make([]byte, dmOfferLen)
	out[0] = dmSubOffer
	copy(out[1:1+dmSIDLen], s.sid[:])
	copy(out[1+dmSIDLen:1+dmSIDLen+dmX25519PubLen], xPub)
	copy(out[1+dmSIDLen+dmX25519PubLen:], ek)
	return out, nil
}

func (s *dmSession) storeOffer(body []byte) error {
	if len(body) != dmOfferLen || body[0] != dmSubOffer {
		return errors.New("invalid DM offer")
	}
	s.clear()
	copy(s.sid[:], body[1:1+dmSIDLen])
	copy(s.initX25519Pub[:], body[1+dmSIDLen:1+dmSIDLen+dmX25519PubLen])
	copy(s.initMLKEMEK[:], body[1+dmSIDLen+dmX25519PubLen:])
	s.isInitiator = false
	s.state = dmStateIncoming
	return nil
}

func (s *dmSession) acceptOffer(initNick, respNick string) ([]byte, error) {
	if s.state != dmStateIncoming {
		return nil, errors.New("no pending incoming DM offer")
	}
	rxPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ixPub, err := ecdh.X25519().NewPublicKey(s.initX25519Pub[:])
	if err != nil {
		return nil, err
	}
	ssX, err := rxPriv.ECDH(ixPub)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(ssX)

	ek, err := mlkem.NewEncapsulationKey768(s.initMLKEMEK[:])
	if err != nil {
		return nil, err
	}
	ssM, ct := ek.Encapsulate()
	defer zeroBytes(ssM)

	rxPub := rxPriv.PublicKey().Bytes()
	if len(rxPub) != dmX25519PubLen || len(ct) != dmMLKEMCTLen {
		return nil, errors.New("unexpected accept key/ciphertext size")
	}
	if err := s.deriveKeys(initNick, respNick, rxPub, ct, ssX, ssM); err != nil {
		return nil, err
	}

	out := make([]byte, dmAcceptLen)
	out[0] = dmSubAccept
	copy(out[1:1+dmSIDLen], s.sid[:])
	copy(out[1+dmSIDLen:1+dmSIDLen+dmX25519PubLen], rxPub)
	copy(out[1+dmSIDLen+dmX25519PubLen:], ct)
	return out, nil
}

func (s *dmSession) finishAccept(initNick, respNick string, body []byte) error {
	if s.state != dmStateOutgoing || s.x25519Priv == nil || s.mlkemDK == nil {
		return errors.New("no pending outgoing DM offer")
	}
	if len(body) != dmAcceptLen || body[0] != dmSubAccept {
		return errors.New("invalid DM accept")
	}
	if subtle.ConstantTimeCompare(body[1:1+dmSIDLen], s.sid[:]) != 1 {
		return errors.New("DM session ID mismatch")
	}
	defer func() {
		s.x25519Priv = nil
		s.mlkemDK = nil
	}()

	rxPubBytes := body[1+dmSIDLen : 1+dmSIDLen+dmX25519PubLen]
	ct := body[1+dmSIDLen+dmX25519PubLen:]

	rxPub, err := ecdh.X25519().NewPublicKey(rxPubBytes)
	if err != nil {
		return err
	}
	ssX, err := s.x25519Priv.ECDH(rxPub)
	if err != nil {
		return err
	}
	defer zeroBytes(ssX)

	ssM, err := s.mlkemDK.Decapsulate(ct)
	if err != nil {
		return err
	}
	defer zeroBytes(ssM)

	return s.deriveKeys(initNick, respNick, rxPubBytes, ct, ssX, ssM)
}

func (s *dmSession) encrypt(pt []byte) ([]byte, error) {
	if s.state != dmStateActive || s.txAEAD == nil || len(pt) == 0 || len(pt) > relayRoomMaxMsg {
		return nil, errors.New("DM session not ready for send")
	}
	if s.sendSeq == 0 || s.sendSeq == math.MaxUint64 {
		return nil, errors.New("DM sequence exhausted")
	}
	seq := s.sendSeq
	out := make([]byte, 17, dmMsgOverhead+len(pt))
	out[0] = dmSubMsg
	copy(out[1:9], s.sid[:])
	binary.BigEndian.PutUint64(out[9:17], seq)

	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	out = s.txAEAD.Seal(out, nonce[:], pt, out[:17])
	s.sendSeq++
	return out, nil
}

func (s *dmSession) decrypt(body []byte) ([]byte, error) {
	if s.state != dmStateActive || s.rxAEAD == nil || len(body) <= dmMsgOverhead {
		return nil, errors.New("DM session not active")
	}
	if body[0] != dmSubMsg || subtle.ConstantTimeCompare(body[1:9], s.sid[:]) != 1 {
		return nil, errors.New("DM frame mismatch")
	}
	seq := binary.BigEndian.Uint64(body[9:17])
	if seq == 0 || seq <= s.recvSeq {
		return nil, errors.New("replayed or invalid DM sequence")
	}
	ctLen := len(body) - dmMsgOverhead
	if ctLen == 0 || ctLen > relayRoomMaxMsg {
		return nil, errors.New("invalid DM message size")
	}

	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	pt, err := s.rxAEAD.Open(nil, nonce[:], body[17:], body[:17])
	if err != nil {
		return nil, err
	}
	s.recvSeq = seq
	return pt, nil
}

func encodeDMEnvelope(targetNick string, body []byte) ([]byte, bool) {
	if len(targetNick) == 0 || len(targetNick) > relayRoomMaxNick || len(body) == 0 {
		return nil, false
	}
	if 1+len(targetNick)+len(body) > relayRoomMaxPayload {
		return nil, false
	}
	out := make([]byte, 1+len(targetNick)+len(body))
	out[0] = byte(len(targetNick))
	copy(out[1:1+len(targetNick)], targetNick)
	copy(out[1+len(targetNick):], body)
	return out, true
}
