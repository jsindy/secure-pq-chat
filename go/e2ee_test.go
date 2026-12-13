package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestPrekeyBundleAndPairwiseHardGate(t *testing.T) {
	idA, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idA.Clear()
	idB, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idB.Clear()

	rawA := idA.EncodePrekeyBundle()
	rawB := idB.EncodePrekeyBundle()

	bA, err := parseAndVerifyPrekeyBundle(rawA)
	if err != nil {
		t.Fatalf("valid bundle A rejected: %v", err)
	}
	bB, err := parseAndVerifyPrekeyBundle(rawB)
	if err != nil {
		t.Fatalf("valid bundle B rejected: %v", err)
	}

	// Tampered signature must fail closed.
	bad := append([]byte(nil), rawB...)
	bad[len(bad)-1] ^= 0x01
	if _, err := parseAndVerifyPrekeyBundle(bad); err == nil {
		t.Fatal("tampered prekey bundle accepted")
	}

	peerA := [e2eePeerIDLen]byte{0x99, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	peerB := [e2eePeerIDLen]byte{0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}

	var sessA, sessB pairSession
	defer sessA.Clear()
	defer sessB.Clear()

	initMsg, err := sessA.initiate(idA, peerA, peerB, bB, nil)
	if err != nil {
		t.Fatalf("initiate failed: %v", err)
	}
	ackMsg, err := sessB.respond(idB, peerB, peerA, bA, initMsg, nil)
	if err != nil {
		t.Fatalf("respond failed: %v", err)
	}
	confirmMsg, err := sessA.finishAck(ackMsg, nil)
	if err != nil {
		t.Fatalf("finishAck failed: %v", err)
	}
	// Tampered PAIR_CONFIRM must fail commitment check and clear responder session.
	var sessBad pairSession
	idBad, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idBad.Clear()
	rawBad := idBad.EncodePrekeyBundle()
	bBad, err := parseAndVerifyPrekeyBundle(rawBad)
	if err != nil {
		t.Fatal(err)
	}
	var sessA2 pairSession
	init2, err := sessA2.initiate(idA, peerA, peerB, bBad, nil)
	if err != nil {
		t.Fatal(err)
	}
	ack2, err := sessBad.respond(idBad, peerB, peerA, bA, init2, nil)
	if err != nil {
		t.Fatal(err)
	}
	confirm2, err := sessA2.finishAck(ack2, nil)
	if err != nil {
		t.Fatal(err)
	}
	badConfirm := append([]byte(nil), confirm2...)
	badConfirm[0] ^= 0x01
	if err := sessBad.finishConfirm(badConfirm, nil); err == nil {
		t.Fatal("tampered PAIR_CONFIRM commitment accepted")
	}
	sessA2.Clear()
	sessBad.Clear()

	if err := sessB.finishConfirm(confirmMsg, nil); err != nil {
		t.Fatalf("finishConfirm failed: %v", err)
	}

	if sessA.sas != sessB.sas {
		t.Fatalf("SAS mismatch: %x vs %x", sessA.sas, sessB.sas)
	}
	sasStr := formatSASCode(sessA.sas)
	if !verifySASInput(sessB.sas, sasStr) {
		t.Fatalf("valid SAS %q rejected", sasStr)
	}
	if verifySASInput(sessB.sas, "0000-0000-0000-0000") && sasStr != "0000-0000-0000-0000" {
		t.Fatal("mismatched SAS accepted")
	}

	// Replay of PAIR_INIT on active session OR on a fresh session sharing localIdentity must fail closed.
	if _, err := sessB.respond(idB, peerB, peerA, bA, initMsg, nil); err == nil {
		t.Fatal("replayed PAIR_INIT accepted on active session")
	}
	var sessB2 pairSession
	if _, err := sessB2.respond(idB, peerB, peerA, bA, initMsg, nil); err == nil {
		t.Fatal("replayed PAIR_INIT accepted on fresh session with same localIdentity")
	}

	// UINT64_MAX sequence must fail closed immediately (no wraparound loop).
	sessA.idVerified = true
	sessB.idVerified = true
	if _, err := sessB.decryptPair(math.MaxUint64, make([]byte, 128+e2eeGCMTagLen)); err == nil {
		t.Fatal("UINT64_MAX pairwise seq accepted")
	}
	sessA.idVerified = false
	sessB.idVerified = false

	// Hard gate: unverified sessions MUST refuse encrypt and decrypt.
	if _, _, err := sessA.encryptPair([]byte{innerHello, 3, 'b', 'o', 'b'}); err == nil {
		t.Fatal("unverified session allowed encryptPair")
	}
	if _, err := sessB.decryptPair(1, make([]byte, 128+e2eeGCMTagLen)); err == nil {
		t.Fatal("unverified session allowed decryptPair")
	}

	// After independent verification, ratcheted encrypt/decrypt works and replays fail closed.
	sessA.idVerified = true
	sessB.idVerified = true

	seq1, ct1, err := sessA.encryptPair([]byte{innerDMText, 'h', 'i'})
	if err != nil {
		t.Fatalf("encryptPair failed: %v", err)
	}
	if len(ct1) != 128+e2eeGCMTagLen {
		t.Fatalf("expected 128B padded bucket, got ct len %d", len(ct1))
	}
	pt1, err := sessB.decryptPair(seq1, ct1)
	if err != nil || !bytes.Equal(pt1, []byte{innerDMText, 'h', 'i'}) {
		t.Fatalf("decryptPair failed: %v %x", err, pt1)
	}
	// Replay must fail closed.
	if _, err := sessB.decryptPair(seq1, ct1); err == nil {
		t.Fatal("replayed pairwise frame accepted")
	}

	// Corrupted frame must fail closed without advancing ratchet state.
	seq2, ct2, err := sessA.encryptPair([]byte{innerDMText, 'o', 'k'})
	if err != nil {
		t.Fatalf("second encryptPair failed: %v", err)
	}
	badCT := append([]byte(nil), ct2...)
	badCT[0] ^= 0xff
	if _, err := sessB.decryptPair(seq2, badCT); err == nil {
		t.Fatal("corrupted pairwise frame accepted")
	}
	pt2, err := sessB.decryptPair(seq2, ct2)
	if err != nil || !bytes.Equal(pt2, []byte{innerDMText, 'o', 'k'}) {
		t.Fatalf("valid frame after rejected corruption failed: %v", err)
	}
}

func TestSenderChainForwardSecrecyAndRotation(t *testing.T) {
	cid := computeChannelID("#ops")
	src := [e2eePeerIDLen]byte{1, 2, 3, 4, 5, 6, 7, 8}

	var tx, rx senderChain
	if err := tx.Rotate(); err != nil {
		t.Fatal(err)
	}
	rx = tx // copy initial epoch key to verified peer

	kid, seq, ct, err := tx.Encrypt(cid, src, "alice", "hello #ops", nil)
	if err != nil {
		t.Fatal(err)
	}
	nick, text, err := rx.Decrypt(cid, src, kid, seq, ct, nil)
	if err != nil || nick != "alice" || text != "hello #ops" {
		t.Fatalf("channel decrypt failed: %v %q %q", err, nick, text)
	}
	if _, _, err := rx.Decrypt(cid, src, kid, seq, ct, nil); err == nil {
		t.Fatal("replayed channel message accepted")
	}

	// Rotate on peer leave: old rx cannot decrypt new epoch.
	if err := tx.Rotate(); err != nil {
		t.Fatal(err)
	}
	kid2, seq2, ct2, err := tx.Encrypt(cid, src, "alice", "post-leave secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := rx.Decrypt(cid, src, kid2, seq2, ct2, nil); err == nil {
		t.Fatal("departed peer decrypted post-rotation channel message")
	}
}

func TestIdentityAndTrustedPeersFiles(t *testing.T) {
	dir := t.TempDir()
	idPath := filepath.Join(dir, "id.key")
	pub, err := generateIdentityFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := generateIdentityFile(idPath); err == nil {
		t.Fatal("overwrote existing identity file")
	}
	priv, err := loadIdentityFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(priv)
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub[:]) {
		t.Fatal("loaded identity public key mismatch")
	}

	tpPath := filepath.Join(dir, "trusted.peers")
	content := "# preverified peers\n" + hex.EncodeToString(pub[:]) + " alice\n"
	if err := os.WriteFile(tpPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	peers, err := loadTrustedPeersFile(tpPath)
	if err != nil {
		t.Fatal(err)
	}
	if !isTrustedPeerKey(peers, pub) {
		t.Fatal("preverified key not recognized")
	}
	other := pub
	other[0] ^= 1
	if isTrustedPeerKey(peers, other) {
		t.Fatal("unknown key wrongly recognized as trusted")
	}

	// Insecure file permissions must be rejected fail-closed.
	if err := os.Chmod(tpPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTrustedPeersFile(tpPath); err == nil {
		t.Fatal("world-readable trusted peers file accepted")
	}

	// Raw 32-byte seed ending in 0x0A ('\n') must load without truncation.
	rawSeed := make([]byte, 32)
	for i := range rawSeed {
		rawSeed[i] = byte(i + 1)
	}
	rawSeed[31] = '\n'
	rawPath := filepath.Join(dir, "raw-lf.key")
	if err := os.WriteFile(rawPath, rawSeed, 0o600); err != nil {
		t.Fatal(err)
	}
	rawPriv, err := loadIdentityFile(rawPath)
	if err != nil {
		t.Fatalf("raw 32-byte seed ending in 0x0A failed to load: %v", err)
	}
	defer zeroBytes(rawPriv)
	if !bytes.Equal(rawPriv.Seed(), rawSeed) {
		t.Fatal("loaded raw seed mismatch")
	}
}

func TestSeenTHRingEviction(t *testing.T) {
	id, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer id.Clear()
	var first [32]byte
	for i := 0; i < e2eeMaxSeenTH+16; i++ {
		var th [32]byte
		th[0] = byte(i)
		th[1] = byte(i >> 8)
		if i == 0 {
			first = th
		}
		if err := id.recordTH(th); err != nil {
			t.Fatalf("recordTH(%d) failed: %v", i, err)
		}
	}
	// Duplicate of a recent entry must still be rejected.
	var recent [32]byte
	recent[0] = byte((e2eeMaxSeenTH + 10) & 0xff)
	recent[1] = byte((e2eeMaxSeenTH + 10) >> 8)
	if err := id.recordTH(recent); err == nil {
		t.Fatal("recent transcript replay accepted")
	}
	// Oldest evicted entry can be re-inserted cleanly without permanent lockout.
	if err := id.recordTH(first); err != nil {
		t.Fatalf("evicted transcript not cleared from ring: %v", err)
	}
}

func TestRoomKeyHandshakeProofsAndKeyedChannelID(t *testing.T) {
	idA, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idA.Clear()
	idB, err := newLocalIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idB.Clear()

	bA, err := parseAndVerifyPrekeyBundle(idA.EncodePrekeyBundle())
	if err != nil {
		t.Fatal(err)
	}
	bB, err := parseAndVerifyPrekeyBundle(idB.EncodePrekeyBundle())
	if err != nil {
		t.Fatal(err)
	}

	peerA := [e2eePeerIDLen]byte{0x99, 1, 2, 3, 4, 5, 6, 7}
	peerB := [e2eePeerIDLen]byte{0x11, 1, 2, 3, 4, 5, 6, 7}

	var rk, wrongRK [32]byte
	for i := range rk {
		rk[i] = byte(i + 1)
		wrongRK[i] = byte(i + 2)
	}

	// Keyed channel IDs differ from unkeyed and across different keys, and are case-insensitive.
	cidUnkeyed := computeChannelID("#general")
	cidRK := computeChannelIDWithKey("#general", &rk)
	cidRKUpper := computeChannelIDWithKey("#General", &rk)
	cidWrongRK := computeChannelIDWithKey("#general", &wrongRK)
	if cidRK == cidUnkeyed || cidRK == cidWrongRK || cidRK != cidRKUpper {
		t.Fatal("keyed channel ID derivation mismatch")
	}

	// Happy path with matching room key.
	var sessA, sessB pairSession
	defer sessA.Clear()
	defer sessB.Clear()
	initMsg, err := sessA.initiate(idA, peerA, peerB, bB, &rk)
	if err != nil || len(initMsg) != e2eePairInitLen {
		t.Fatalf("server-key initiate failed: err=%v len=%d", err, len(initMsg))
	}
	// Wrong room key on responder must fail closed.
	var sessWrong pairSession
	if _, err := sessWrong.respond(idB, peerB, peerA, bA, initMsg, &wrongRK); err == nil {
		t.Fatal("responder accepted PAIR_INIT_RK with wrong server key")
	}
	// Downgrade (nil roomKey on responder) must fail closed.
	if _, err := sessWrong.respond(idB, peerB, peerA, bA, initMsg, nil); err == nil {
		t.Fatal("classic responder accepted PAIR_INIT_RK")
	}
	ackMsg, err := sessB.respond(idB, peerB, peerA, bA, initMsg, &rk)
	if err != nil || len(ackMsg) != e2eePairAckRKLen {
		t.Fatalf("server-key respond failed: err=%v len=%d", err, len(ackMsg))
	}
	// Replay of PAIR_INIT_RK must fail closed.
	var sessReplay pairSession
	if _, err := sessReplay.respond(idB, peerB, peerA, bA, initMsg, &rk); err == nil {
		t.Fatal("replayed PAIR_INIT_RK accepted")
	}
	// Downgrade / mode mismatch on finishAck must fail closed.
	if _, err := sessA.finishAck(ackMsg[:e2eePairAckLen], &rk); err == nil {
		t.Fatal("truncated classic PAIR_ACK accepted in server-key mode")
	}
	if _, err := sessA.finishAck(ackMsg, nil); err == nil {
		t.Fatal("nil server key accepted on server-key initiator")
	}

	// Tampered proof_resp must fail closed and clear initiator session.
	var sessATamp, sessBTamp pairSession
	initT, err := sessATamp.initiate(idA, peerA, peerB, bB, &rk)
	if err != nil {
		t.Fatal(err)
	}
	ackT, err := sessBTamp.respond(idB, peerB, peerA, bA, initT, &rk)
	if err != nil {
		t.Fatal(err)
	}
	badAck := append([]byte(nil), ackT...)
	badAck[len(badAck)-1] ^= 0x80
	if _, err := sessATamp.finishAck(badAck, &rk); err == nil {
		t.Fatal("tampered proof_resp accepted")
	}
	if sessATamp.state != pairStateNone {
		t.Fatal("initiator session not cleared on proof_resp failure")
	}
	sessBTamp.Clear()

	confirmMsg, err := sessA.finishAck(ackMsg, &rk)
	if err != nil || len(confirmMsg) != e2eePairConfirmRKLen {
		t.Fatalf("server-key finishAck failed: err=%v len=%d", err, len(confirmMsg))
	}

	// Tampered proof_init must fail closed and clear responder session.
	var sessATamp2, sessBTamp2 pairSession
	initT2, err := sessATamp2.initiate(idA, peerA, peerB, bB, &rk)
	if err != nil {
		t.Fatal(err)
	}
	ackT2, err := sessBTamp2.respond(idB, peerB, peerA, bA, initT2, &rk)
	if err != nil {
		t.Fatal(err)
	}
	confT2, err := sessATamp2.finishAck(ackT2, &rk)
	if err != nil {
		t.Fatal(err)
	}
	badConf := append([]byte(nil), confT2...)
	badConf[len(badConf)-1] ^= 0x01
	if err := sessBTamp2.finishConfirm(badConf, &rk); err == nil {
		t.Fatal("tampered proof_init accepted")
	}
	if sessBTamp2.state != pairStateNone {
		t.Fatal("responder session not cleared on proof_init failure")
	}
	sessATamp2.Clear()

	if err := sessB.finishConfirm(confirmMsg, &rk); err != nil {
		t.Fatalf("server-key finishConfirm failed: %v", err)
	}
	if sessA.sas != sessB.sas {
		t.Fatalf("server-key SAS mismatch: %x vs %x", sessA.sas, sessB.sas)
	}

	// Room-member trust unlocks channels/pairwise messaging, while DM remains gated until idVerified.
	sessA.roomVerified = true
	sessB.roomVerified = true
	if !sessA.canChannel() || sessA.canDM() {
		t.Fatal("expected canChannel=true and canDM=false for roomVerified peer")
	}
	seq, ct, err := sessA.encryptPair([]byte{innerHello, 5, 'a', 'l', 'i', 'c', 'e'})
	if err != nil {
		t.Fatalf("encryptPair failed for roomVerified peer: %v", err)
	}
	pt, err := sessB.decryptPair(seq, ct)
	if err != nil || !bytes.Equal(pt, []byte{innerHello, 5, 'a', 'l', 'i', 'c', 'e'}) {
		t.Fatalf("decryptPair failed for roomVerified peer: %v %x", err, pt)
	}
}

// Argon2id(t=3, m=64MiB, p=1) over "correct horse battery staple" for #agent, server key 01..20.
const channelPasswordVector = "f62109b7dd645c6f755be58c514561d2ebac2639a4b2bc7bfda5265167f8d20676eb06ded4411fff7170ee62b2a26d4c"

func TestChannelPassword(t *testing.T) {
	var rk [32]byte
	for i := range rk {
		rk[i] = byte(i + 1)
	}
	pw := []byte("correct horse battery staple")
	cid, key := deriveChannelPassword("#Agent", pw, &rk)
	// Shared Go/C vector.
	if got := hex.EncodeToString(cid[:]) + hex.EncodeToString(key[:]); got != channelPasswordVector {
		t.Fatalf("channel password vector mismatch: %s", got)
	}
	openCID := computeChannelIDWithKey("#agent", &rk)
	otherCID, otherKey := deriveChannelPassword("#agent", []byte("correct horse battery stapler"), &rk)
	var rk2 [32]byte
	rkCID, _ := deriveChannelPassword("#agent", pw, &rk2)
	nameCID, _ := deriveChannelPassword("#agent2", pw, &rk)
	if cid == openCID || cid == otherCID || cid == rkCID || cid == nameCID {
		t.Fatal("channel password did not separate channel IDs")
	}

	// A member without the password may subscribe to the ID and receive the Sender Key.
	src := [e2eePeerIDLen]byte{1}
	var tx senderChain
	if err := tx.Rotate(); err != nil {
		t.Fatal(err)
	}
	snoop, wrong, rx := tx, tx, tx
	kid, seq, ct, err := tx.Encrypt(cid, src, "alice", "secret", &key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := snoop.Decrypt(cid, src, kid, seq, ct, nil); err == nil {
		t.Fatal("member without the channel password decrypted a message")
	}
	if _, _, err := wrong.Decrypt(cid, src, kid, seq, ct, &otherKey); err == nil {
		t.Fatal("member with the wrong channel password decrypted a message")
	}
	if _, text, err := rx.Decrypt(cid, src, kid, seq, ct, &key); err != nil || text != "secret" {
		t.Fatalf("member with the channel password could not decrypt: %v", err)
	}
	// ...and cannot post either.
	kid, seq, ct, err = snoop.Encrypt(cid, src, "mallory", "injected", nil)
	if err != nil {
		t.Fatal(err)
	}
	forged := senderChain{active: true, keyID: kid, seq: seq, chain: wrong.chain}
	if _, _, err := forged.Decrypt(cid, src, kid, seq, ct, &key); err == nil {
		t.Fatal("message from a member without the channel password was accepted")
	}
}
