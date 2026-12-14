package suppress

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func fixtureDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_A2_S1_FIXTURES")
	if dir == "" {
		dir = "/root/xbits-notes/fixtures/a2-s1"
	}
	if _, err := os.Stat(filepath.Join(dir, "commands-vectors.json")); err != nil {
		t.Skipf("a2-s1 fixtures not available at %s: %v", dir, err)
	}
	return dir
}

func reviewDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_REVIEW_PACKAGE")
	if dir == "" {
		dir = "/root/xbits-NTM/local-docs/research/item105-v0.7-dataplane-batch1-review"
	}
	if _, err := os.Stat(filepath.Join(dir, "fixtures", "negative", "manifest.json")); err != nil {
		t.Skipf("review package not available at %s: %v", dir, err)
	}
	return dir
}

func readJSON[T any](t *testing.T, path string) T {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return value
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func newTestTable(t *testing.T, dir string, maxEntries int, epoch int64) *Table {
	t.Helper()
	ruleset, err := LoadRulesetSnapshot(readBytes(t, filepath.Join(dir, "ruleset-snapshot.json")))
	if err != nil {
		t.Fatalf("load ruleset: %v", err)
	}
	verifier := NewVerifier()
	if err := verifier.LoadPublicKeyPEM("platform-suppress-review-2026-12", readBytes(t, filepath.Join(dir, "test-only-ed25519-public.pem"))); err != nil {
		t.Fatalf("load public key: %v", err)
	}
	table := NewTable(Options{
		Scope:        Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"},
		MaxEntries:   maxEntries,
		Ruleset:      ruleset,
		Verifier:     verifier,
		CurrentEpoch: epoch,
	})
	// The review command fixtures start at seq 101 after a fixture baseline of
	// last_applied_seq=100.
	table.ReplayGuard().LoadAppliedState(epoch, 100, nil)
	return table
}
