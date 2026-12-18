package main

import (
	"os"
	"path/filepath"
	"testing"
)

func secureIntentFixture(t *testing.T) (string, int) {
	t.Helper()
	dir := t.TempDir()
	intentDir := filepath.Join(dir, "platform-trust")
	if err := os.Mkdir(intentDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	gid := os.Getgid()
	if err := os.Chown(intentDir, os.Geteuid(), gid); err != nil {
		t.Fatalf("chown dir: %v", err)
	}
	if err := os.Chmod(intentDir, 0o770|os.ModeSetgid); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	path := filepath.Join(intentDir, "apply.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":"xbits.platform_trust_intent.v1"}`), 0o600); err != nil {
		t.Fatalf("write intent: %v", err)
	}
	if err := os.Chown(path, os.Geteuid(), gid); err != nil {
		t.Fatalf("chown file: %v", err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		t.Fatalf("chmod file: %v", err)
	}
	return path, gid
}

func TestReadIntentSecurelyAcceptsExactGroupsAndModes(t *testing.T) {
	path, gid := secureIntentFixture(t)
	data, err := readIntentSecurely(path, gid)
	if err != nil {
		t.Fatalf("read secure intent: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("intent bytes are empty")
	}
}

func TestReadIntentSecurelyRejectsWrongGroup(t *testing.T) {
	path, gid := secureIntentFixture(t)
	if _, err := readIntentSecurely(path, gid+1); err == nil {
		t.Fatal("intent was accepted for a different group (connector identity)")
	}
}

func TestReadIntentSecurelyRejectsWrongModes(t *testing.T) {
	path, gid := secureIntentFixture(t)
	if err := os.Chmod(filepath.Dir(path), 0o770); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	if _, err := readIntentSecurely(path, gid); err == nil {
		t.Fatal("intent directory without setgid was accepted")
	}
	if err := os.Chmod(filepath.Dir(path), 0o770|os.ModeSetgid); err != nil {
		t.Fatalf("chmod dir back: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod file: %v", err)
	}
	if _, err := readIntentSecurely(path, gid); err == nil {
		t.Fatal("intent file with mode 0644 was accepted")
	}
}

func TestReadIntentSecurelyRejectsSymlink(t *testing.T) {
	path, gid := secureIntentFixture(t)
	link := filepath.Join(filepath.Dir(path), "apply-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := readIntentSecurely(link, gid); err == nil {
		t.Fatal("symlinked intent was accepted")
	}
}
