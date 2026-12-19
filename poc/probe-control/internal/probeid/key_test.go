package probeid

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyPairGenerateSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe-ed25519.key")
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if kp.KeyID() != KeyIDForPublicKey(kp.PublicKey()) {
		t.Fatal("key id mismatch")
	}
	if err := SavePrivateKey(path, kp); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	loaded, err := LoadPrivateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.KeyID() != kp.KeyID() {
		t.Fatal("loaded key id mismatch")
	}
	pub, err := ParsePublicKey(kp.PublicKeyBase64())
	if err != nil {
		t.Fatal(err)
	}
	if KeyIDForPublicKey(pub) != kp.KeyID() {
		t.Fatal("public key parse mismatch")
	}
}

func TestPrivateKeyPermissionsFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-ed25519.key")
	kp, _ := GenerateKeyPair()
	if err := SavePrivateKey(path, kp); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(path); CodeOf(err) != CodeKeyPermission {
		t.Fatalf("code = %q, want %q", CodeOf(err), CodeKeyPermission)
	}
}

func TestLoadOrCreateNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-ed25519.key")
	first, created, err := LoadOrCreatePrivateKey(path)
	if err != nil || !created {
		t.Fatalf("create: %v created=%v", err, created)
	}
	second, created, err := LoadOrCreatePrivateKey(path)
	if err != nil || created {
		t.Fatalf("reload: %v created=%v", err, created)
	}
	if first.KeyID() != second.KeyID() {
		t.Fatal("recreated key")
	}
}

func TestSaveBindingRejectsRevoked(t *testing.T) {
	_, b := testKeyAndBinding(t)
	for _, status := range []string{"revoked", BindingRejected, "retired", "unknown"} {
		b.Status = status
		if status == "revoked" {
			b.RevokedAt = formatTimestamp(testNow)
		} else {
			b.RevokedAt = ""
		}
		if err := SaveBinding(filepath.Join(t.TempDir(), "binding.json"), b); CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("%s binding save code = %q", status, CodeOf(err))
		}
	}
}
