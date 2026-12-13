package main

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPersistentHostState(t *testing.T) {
	now := time.Now()
	future := now.AddDate(50, 0, 0)
	_, pin, seed, der, err := newRelayTLSHostWithState(now, true)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "host.state")
	hs := &savedHostState{Region: 301, Persistent: true, TLSEd25519Seed: seed, TLSCertDER: der, RelayMap: defaultDERPMapURL}
	_, _ = rand.Read(hs.AdmissionSecret[:])
	_, _ = rand.Read(hs.DERPPriv[:])
	if err := saveHostStateFile(path, hs); err != nil {
		t.Fatal(err)
	}
	got, err := loadHostStateFile(path, future)
	if err != nil || !got.Persistent || got.Expires != 0 {
		t.Fatalf("persistent host state rejected: %v", err)
	}
	if _, gotPin, err := loadRelayTLSHost(got.TLSEd25519Seed, got.TLSCertDER, future); err != nil || gotPin != pin {
		t.Fatalf("persistent host certificate rejected: %v", err)
	}
	if line := formatHostSessionLine(&savedHostEntry{State: got, Pin: pin}, future); !strings.Contains(line, "never expires") {
		t.Fatalf("unexpected session line: %q", line)
	}
	// A zero expiry without the persistent marker (or the reverse) fails closed.
	hs.Persistent = false
	if err := saveHostStateFile(path, hs); err != nil {
		t.Fatal(err)
	}
	if _, err := loadHostStateFile(path, now); err == nil {
		t.Fatal("zero expiry without persistent marker accepted")
	}
	hs.Persistent, hs.Expires = true, uint64(now.Add(time.Hour).Unix())
	if err := saveHostStateFile(path, hs); err != nil {
		t.Fatal(err)
	}
	if _, err := loadHostStateFile(path, now); err == nil {
		t.Fatal("persistent state with an expiry accepted")
	}
}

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
	_, pin, seed, certDER, err := newRelayTLSHostWithState(now, false)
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

	// Multiple saved sessions in a directory: sorted most-recent first, legacy migrated, corrupt pruned.
	sessDir := filepath.Join(dir, "sessions")
	legacyPath := filepath.Join(dir, "client-session")
	makeRoomInvite := func(flags uint8) (relayInvite, []byte) {
		var ri relayInvite
		ri.Flags = flags
		ri.Region = 301
		ri.Expires = uint64(now.Add(24 * time.Hour).Unix())
		_, _ = rand.Read(ri.HostKey[:])
		_, _ = rand.Read(ri.HostCertPin[:])
		_, _ = rand.Read(ri.AdmissionSecret[:])
		b, berr := ri.encode(now)
		if berr != nil {
			t.Fatal(berr)
		}
		var rrk [relayRoomKeyBytes]byte
		_, _ = rand.Read(rrk[:])
		return ri, formatRelayInviteWithRoomKey([]byte(b), rrk)
	}
	inv1, share1 := makeRoomInvite(0)
	inv2, share2 := makeRoomInvite(relayInviteFlagRequirePassword)
	// Put room 1 in legacy path (older SavedAt) and room 2 in sessions/ (newer SavedAt).
	if err := saveClientSessionFile(legacyPath, &savedClientSession{
		Nick: "alice", Invite: share1, RelayMap: defaultDERPMapURL, SavedAt: 1000,
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveClientSessionFile(sessionFilePathInDir(sessDir, inv2.HostCertPin), &savedClientSession{
		Nick: "bob", Invite: share2, RelayMap: defaultDERPMapURL, SavedAt: 2000,
	}); err != nil {
		t.Fatal(err)
	}
	// Plant a corrupt .session file that must be auto-pruned.
	badFile := filepath.Join(sessDir, "deadbeefdeadbeef.session")
	if err := os.WriteFile(badFile, []byte("corrupt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries := listClientSessions(sessDir, legacyPath, now)
	defer func() {
		for _, e := range entries {
			e.Clear()
		}
	}()
	if len(entries) != 2 {
		t.Fatalf("expected 2 saved sessions, got %d", len(entries))
	}
	if entries[0].Session.Nick != "bob" || !entries[0].Inv.RequirePassword() {
		t.Fatalf("expected newest session (bob, password) first, got nick=%s pw=%v", entries[0].Session.Nick, entries[0].Inv.RequirePassword())
	}
	if entries[1].Session.Nick != "alice" || entries[1].Inv.RequirePassword() {
		t.Fatalf("expected migrated session (alice, passwordless) second, got nick=%s pw=%v", entries[1].Session.Nick, entries[1].Inv.RequirePassword())
	}
	if _, serr := os.Stat(legacyPath); !os.IsNotExist(serr) {
		t.Fatal("legacy client-session should have been removed after migration")
	}
	if _, serr := os.Stat(badFile); !os.IsNotExist(serr) {
		t.Fatal("corrupt session file should have been auto-pruned")
	}
	if entries[0].Inv.HostCertPin != inv2.HostCertPin || entries[1].Inv.HostCertPin != inv1.HostCertPin {
		t.Fatal("multi-session server pin mismatch")
	}
}
