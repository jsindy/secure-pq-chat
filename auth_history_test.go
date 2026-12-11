package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"
)

func TestEncryptedHistoryLifecycle(t *testing.T) {
	archiveDir, keyDir := t.TempDir(), t.TempDir()
	cfg := historyConfig{
		ArchivePath:      filepath.Join(archiveDir, "chat.enc"),
		ServerName:       "test-room",
		KeyFilePath:      filepath.Join(keyDir, "history.key"),
		UnlockPassphrase: []byte("synthetic separate history phrase"),
		JoinPassword:     []byte("synthetic join phrase only"),
		Limit:            2,
	}
	if err := generateHistoryKeyFile(cfg.KeyFilePath); err != nil {
		t.Fatal(err)
	}
	s, err := openHistoryStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"synthetic first line", "synthetic second line", "synthetic replay marker"} {
		err = s.Append(historyRecord{Channel: "#general", Kind: "MSG", Nick: "tester", Text: m, Timestamp: time.Now().Unix()})
		if err != nil {
			t.Fatal(err)
		}
	}
	if second, e := openHistoryStore(cfg); e == nil {
		second.Close()
		t.Fatal("second writer acquired busy archive")
	}
	// Force the retention boundary without writing thousands of test frames.
	s.nextSeq = maxArchiveRecords
	if e := s.Append(historyRecord{Channel: "#general", Kind: "MSG", Nick: "tester", Text: "synthetic post-compaction line", Timestamp: time.Now().Unix()}); e != nil {
		t.Fatal(e)
	}
	if err = s.Append(historyRecord{Channel: "recipient", Kind: "MSG", Nick: "tester", Text: "PRIVATE_TEST_MARKER", Timestamp: time.Now().Unix()}); err == nil {
		t.Fatal("DM accepted by history")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = openHistoryStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Replay("#general"); len(got) != 2 || got[0].Text != "synthetic replay marker" || got[1].Text != "synthetic post-compaction line" {
		t.Fatalf("unexpected replay: %#v", got)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	cipher, err := os.ReadFile(cfg.ArchivePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{"synthetic replay marker", "PRIVATE_TEST_MARKER", "tester"} {
		if bytes.Contains(cipher, []byte(plain)) {
			t.Fatal("plaintext on disk")
		}
	}
	altKey := filepath.Join(keyDir, "wrong.key")
	if err = generateHistoryKeyFile(altKey); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, key string
		unlock    []byte
	}{
		{"wrong key", altKey, cfg.UnlockPassphrase},
		{"missing key", filepath.Join(keyDir, "missing"), cfg.UnlockPassphrase},
		{"wrong passphrase", cfg.KeyFilePath, []byte("synthetic incorrect unlock passphrase")},
		{"join passphrase reused", cfg.KeyFilePath, cfg.JoinPassword},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := cfg
			bad.KeyFilePath = tc.key
			bad.UnlockPassphrase = tc.unlock
			if got, e := openHistoryStore(bad); e == nil {
				got.Close()
				t.Fatal("unexpected unlock")
			}
			if current, e := os.ReadFile(cfg.ArchivePath); e != nil || !bytes.Equal(current, cipher) {
				t.Fatal("failed unlock changed archive")
			}
		})
	}
	badCipher := append([]byte(nil), cipher...)
	badCipher[len(badCipher)-1] ^= 1
	for _, tc := range []struct {
		name string
		data []byte
	}{{"modified", badCipher}, {"partial record", cipher[:len(cipher)-1]}} {
		t.Run(tc.name, func(t *testing.T) {
			bad := cfg
			bad.ArchivePath = filepath.Join(archiveDir, tc.name)
			if e := os.WriteFile(bad.ArchivePath, tc.data, 0600); e != nil {
				t.Fatal(e)
			}
			if got, e := openHistoryStore(bad); e == nil {
				got.Close()
				t.Fatal("corrupted history unlocked")
			}
			if current, e := os.ReadFile(bad.ArchivePath); e != nil || !bytes.Equal(current, tc.data) {
				t.Fatal("failed unlock changed corrupted archive")
			}
		})
	}
}

func TestRejectUnauthorizedJoinBeforeHistory(t *testing.T) {
	const server = "test-room.local"
	pw := []byte("synthetic correct join passphrase")
	for _, tc := range []struct {
		name, server string
		pw           []byte
		legacy       bool
	}{
		{"wrong name", "wrong.test", pw, false},
		{"wrong password", server, []byte("synthetic bad join passphrase"), false},
		{"legacy nick first", "", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hist := newMemoryHistoryStore(10)
			if e := hist.Append(historyRecord{Channel: "#general", Kind: "MSG", Nick: "tester", Text: "PREAUTH_SECRET_MARKER", Timestamp: time.Now().Unix()}); e != nil {
				t.Fatal(e)
			}
			hub, e := newChatHub(hubConfig{ServerName: server, Password: pw, History: hist})
			if e != nil {
				t.Fatal(e)
			}
			defer hub.Close()
			conn := hub.AttachLocal(key.NewNode().Public())
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			line := "NICK unauthenticated"
			if !tc.legacy {
				line, e = encodeAuthLine(tc.server, tc.pw)
				if e != nil {
					t.Fatal(e)
				}
			}
			if _, e = conn.Write([]byte(strings.TrimSuffix(line, "\n") + "\n")); e != nil {
				t.Fatal(e)
			}
			reader := bufio.NewReader(conn)
			for {
				buf, e := reader.ReadString('\n')
				if strings.Contains(buf, "PREAUTH_SECRET_MARKER") || strings.HasPrefix(buf, "AUTHOK") || strings.HasPrefix(buf, "WELCOME") {
					t.Fatalf("unauthorized response: %q", buf)
				}
				if e != nil {
					if timeout, ok := e.(interface{ Timeout() bool }); ok && timeout.Timeout() {
						t.Fatal("connection not rejected promptly")
					}
					break
				}
			}
		})
	}
}

func TestHistoryRetention(t *testing.T) {
	if got, err := parseRetention("7d"); err != nil || got != 7*24*time.Hour {
		t.Fatalf("parseRetention(7d) = %v, %v", got, err)
	}
	if got, err := parseRetention("0"); err != nil || got != 0 {
		t.Fatalf("parseRetention(0) = %v, %v", got, err)
	}
	for _, bad := range []string{"-1h", "-7d", "abc", "99999d"} {
		if _, err := parseRetention(bad); err == nil {
			t.Fatalf("parseRetention(%q) unexpectedly succeeded", bad)
		}
	}

	hist := newMemoryHistoryStore(10)
	defer hist.Close()
	now := time.Now().Unix()
	// Old message (8 days ago) should be pruned under default 7d retention.
	if err := hist.Append(historyRecord{Channel: "#general", Kind: "MSG", Nick: "old", Text: "expired", Timestamp: now - 8*86400}); err != nil {
		t.Fatal(err)
	}
	if err := hist.Append(historyRecord{Channel: "#general", Kind: "MSG", Nick: "new", Text: "fresh", Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	got := hist.Replay("#general")
	if len(got) != 1 || got[0].Text != "fresh" {
		t.Fatalf("Replay under 7d retention = %+v; want only fresh", got)
	}
	if err := hist.SetRetention(0); err != nil {
		t.Fatal(err)
	}
	if got := hist.Replay("#general"); len(got) != 0 {
		t.Fatalf("Replay with retention=0 = %+v; want empty", got)
	}
}
