package main

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSavedClientSessionAndHostState(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	// Build a valid tc4.<invite>#<room_key>.
	var inv relayInvite
	inv.Region = 301
	inv.Expires = uint64(now.Add(24 * time.Hour).Unix())
	_, _ = rand.Read(inv.HostKey[:])
	_, _ = rand.Read(inv.HostCertPin[:])
	_, _ = rand.Read(inv.AdmissionSecret[:])
	bare, err := inv.encode(now)
	if err != nil {
		t.Fatal(err)
	}
	var rk [relayRoomKeyBytes]byte
	_, _ = rand.Read(rk[:])
	share := formatRelayInviteWithRoomKey([]byte(bare), rk)

	cliPath := filepath.Join(dir, "sub", "client-session")
	cs := &savedClientSession{
		Nick:      "alice",
		Invite:    share,
		RelayMap:  "https://127.0.0.1:9999/derpmap.json",
		RelayCA:   "/tmp/ca.pem",
		RelayOnly: true,
		P2PLAN:    false,
	}
	if err := saveClientSessionFile(cliPath, cs); err != nil {
		t.Fatalf("saveClientSessionFile failed: %v", err)
	}
	st, err := os.Stat(cliPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode, got %04o", st.Mode().Perm())
	}
	raw, err := os.ReadFile(cliPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "password") {
		t.Fatal("client session file must never store password")
	}

	gotS, gotInv, gotRK, gotHasRK, err := loadClientSessionFile(cliPath, now)
	if err != nil {
		t.Fatalf("loadClientSessionFile failed: %v", err)
	}
	defer gotS.Clear()
	if gotS.Nick != "alice" || !gotHasRK || gotRK != rk || gotInv != inv || !gotS.RelayOnly || gotS.RelayCA != "/tmp/ca.pem" {
		t.Fatalf("loaded client session mismatch: %+v", gotS)
	}
	// Expired invite must fail closed.
	if _, _, _, _, err := loadClientSessionFile(cliPath, time.Unix(int64(inv.Expires)+1, 0)); err == nil {
		t.Fatal("expired client session accepted")
	}
	// Insecure permissions must fail closed.
	if err := os.Chmod(cliPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := loadClientSessionFile(cliPath, now); err == nil {
		t.Fatal("world-readable client session accepted")
	}

	// Host state round-trip + TLS cert reload produces identical HostCertPin.
	_, pin, seed, certDER, err := newRelayTLSHostWithState(now)
	if err != nil {
		t.Fatal(err)
	}
	var derpPriv, admSec [32]byte
	_, _ = rand.Read(derpPriv[:])
	_, _ = rand.Read(admSec[:])
	hostPath := filepath.Join(dir, "host-session")
	hs := &savedHostState{
		Region:          301,
		Expires:         uint64(now.Add(24 * time.Hour).Unix()),
		AdmissionSecret: admSec,
		DERPPriv:        derpPriv,
		TLSEd25519Seed:  seed,
		TLSCertDER:      certDER,
		RelayMap:        defaultDERPMapURL,
		RelayOnly:       false,
		P2PLAN:          true,
	}
	if err := saveHostStateFile(hostPath, hs); err != nil {
		t.Fatalf("saveHostStateFile failed: %v", err)
	}
	gotH, err := loadHostStateFile(hostPath, now)
	if err != nil {
		t.Fatalf("loadHostStateFile failed: %v", err)
	}
	defer gotH.Clear()
	if gotH.Region != 301 || gotH.AdmissionSecret != admSec || gotH.DERPPriv != derpPriv || !gotH.P2PLAN {
		t.Fatalf("loaded host state mismatch")
	}
	_, loadedPin, err := loadRelayTLSHost(gotH.TLSEd25519Seed, gotH.TLSCertDER, now)
	if err != nil || loadedPin != pin {
		t.Fatalf("loadRelayTLSHost pin mismatch: err=%v", err)
	}
	// Expired host state fails closed.
	if _, err := loadHostStateFile(hostPath, time.Unix(int64(hs.Expires)+1, 0)); err == nil {
		t.Fatal("expired host state accepted")
	}
}
