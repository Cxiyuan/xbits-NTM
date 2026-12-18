package store

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

func TestValidateIntegrityKeyLengths(t *testing.T) {
	for _, size := range []int{0, 1, 31, 33, 64} {
		key := make([]byte, size)
		verr := ValidateIntegrityKey(key)
		if verr == nil {
			t.Fatalf("len %d must be rejected", size)
		}
		if verr.Code != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
			t.Fatalf("len %d code = %q, want %q", size, verr.Code, contract.ERR_INTEGRITY_KEY_UNAVAILABLE)
		}
	}
	// The all-zero 32-byte value is low-entropy material and is rejected.
	if verr := ValidateIntegrityKey(make([]byte, contract.IntegrityKeySize)); verr == nil || verr.Code != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("all-zero key = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", verr)
	}
	// A real 32-byte value (the public test-only vector) is accepted.
	if verr := ValidateIntegrityKey(contracttest.PublicTestOnlyIntegrityKey()); verr != nil {
		t.Fatalf("32-byte key must be accepted, got %v", verr)
	}
	if contract.IntegrityKeySize != 32 {
		t.Fatalf("contract.IntegrityKeySize = %d, want 32", contract.IntegrityKeySize)
	}
}

func TestGenerateIntegrityKeyIsCSPRNG32(t *testing.T) {
	a, err := GenerateIntegrityKey()
	if err != nil {
		t.Fatalf("GenerateIntegrityKey: %v", err)
	}
	b, err := GenerateIntegrityKey()
	if err != nil {
		t.Fatalf("GenerateIntegrityKey: %v", err)
	}
	if len(a) != contract.IntegrityKeySize || len(b) != contract.IntegrityKeySize {
		t.Fatalf("generated lengths = %d/%d, want %d", len(a), len(b), contract.IntegrityKeySize)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two CSPRNG generations must not repeat")
	}
	if verr := ValidateIntegrityKey(a); verr != nil {
		t.Fatalf("generated key failed validation: %v", verr)
	}
}

func TestDiskKeyIsTheOnlyKeySource(t *testing.T) {
	s := openTestStore(t, nil)
	// Static pointer to the on-disk key file must be the only source: without
	// it even a readable, contract-valid document fails closed.
	if _, _, err := s.ReadIdentity(); contract.ErrorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("read without integrity.key = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
	// Once the disk key exists, reads use exactly those bytes.
	writeGoldenIdentity(t, s, false)
	key := contracttest.PublicTestOnlyIntegrityKey()
	if err := os.WriteFile(s.path(contract.LocalIntegrityKeyFile), key, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	identity, present, err := s.ReadIdentity()
	if err != nil || !present {
		t.Fatalf("read with disk key: present=%v err=%v", present, err)
	}
	if !identity.Initialized {
		t.Fatal("golden identity must parse as initialized")
	}
}

func TestOpenRejectsZeroOwnerEnforcement(t *testing.T) {
	root := t.TempDir() + "/probe-control"
	_, err := Open(Options{Root: root, Owner: Owner{Enforce: true}})
	if !errors.Is(err, ErrOwnerUnconfigured) {
		t.Fatalf("Open with zero enforcing owner = %v, want ErrOwnerUnconfigured", err)
	}
	if _, statErr := os.Lstat(root); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("rejected owner must not create the protected directory: %v", statErr)
	}
}

func TestVerifyParentProtection(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if verr := verifyParentProtection(info, os.Getuid(), true); verr != nil {
		t.Fatalf("0755 parent owned by the current user: %v", verr)
	}
	// Wrong owner is rejected in production mode.
	if verr := verifyParentProtection(info, os.Getuid()+4242, true); verr == nil {
		t.Fatal("wrong parent owner must be rejected")
	}
	// The parent group is not frozen: a different (non-writable) group is fine.
	if err := os.Chown(dir, os.Getuid(), os.Getgid()+4242); err != nil {
		// Non-root users cannot change to an arbitrary group; skip this sub-case.
		_ = err
	} else {
		info, err = os.Lstat(dir)
		if err != nil {
			t.Fatalf("lstat: %v", err)
		}
		if verr := verifyParentProtection(info, os.Getuid(), true); verr != nil {
			t.Fatalf("0755 parent with a non-frozen group: %v", verr)
		}
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	info, err = os.Lstat(dir)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	// Group/world writable is rejected even without ownership enforcement.
	if verr := verifyParentProtection(info, os.Getuid(), false); verr == nil {
		t.Fatal("group-writable parent must be rejected")
	}
}

func TestLoadIntegrityKeyMissingIsUnavailable(t *testing.T) {
	s := openTestStore(t, nil)
	_, err := s.LoadIntegrityKey()
	if contract.ErrorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("missing key = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
}

func TestLoadIntegrityKeyAcceptedLengths(t *testing.T) {
	cases := []struct {
		name string
		size int
		ok   bool
	}{
		{"empty", 0, false},
		{"one", 1, false},
		{"short", 31, false},
		{"exact", 32, true},
		{"long", 33, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := openTestStore(t, nil)
			data := make([]byte, tc.size)
			if _, err := rand.Read(data); err != nil {
				t.Fatalf("rand: %v", err)
			}
			if err := os.WriteFile(s.path(contract.LocalIntegrityKeyFile), data, 0o600); err != nil {
				t.Fatalf("write key: %v", err)
			}
			key, err := s.LoadIntegrityKey()
			if tc.ok {
				if err != nil {
					t.Fatalf("LoadIntegrityKey: %v", err)
				}
				if !bytes.Equal(key, data) {
					t.Fatal("loaded key does not match stored bytes")
				}
				return
			}
			if contract.ErrorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
				t.Fatalf("len %d = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", tc.size, err)
			}
		})
	}
}

func TestLoadIntegrityKeyIsSingleEpochAndNonDestructive(t *testing.T) {
	s := openTestStore(t, nil)
	key := contracttest.PublicTestOnlyIntegrityKey()
	if err := os.WriteFile(s.path(contract.LocalIntegrityKeyFile), key, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	first, err := s.LoadIntegrityKey()
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	second, err := s.LoadIntegrityKey()
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if !bytes.Equal(first, second) || !bytes.Equal(first, key) {
		t.Fatal("loading must not rotate or rewrite the single-epoch key")
	}
	stored, readErr := os.ReadFile(s.path(contract.LocalIntegrityKeyFile))
	if readErr != nil {
		t.Fatalf("reread key file: %v", readErr)
	}
	if !bytes.Equal(stored, key) {
		t.Fatal("key file bytes changed on load")
	}
}

func TestLoadIntegrityKeyHasNoEnvironmentFallback(t *testing.T) {
	s := openTestStore(t, nil)
	// Any documented-looking fallback variable must be ignored: production keys
	// only come from the protected file / injected epoch key.
	t.Setenv("XBITS_NTM_INTEGRITY_KEY", contracttest.PublicTestOnlyIntegrityKeyHex)
	t.Setenv("XBITS_PROBE_CONTROL_INTEGRITY_KEY", contracttest.PublicTestOnlyIntegrityKeyHex)
	t.Setenv("PROBE_CONTROL_INTEGRITY_KEY", contracttest.PublicTestOnlyIntegrityKeyHex)
	if _, err := s.LoadIntegrityKey(); contract.ErrorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("environment fallback was used: %v", err)
	}
}

func TestLoadIntegrityKeyRejectsSymlinkAndLooseMode(t *testing.T) {
	s := openTestStore(t, nil)
	key := contracttest.PublicTestOnlyIntegrityKey()
	target := t.TempDir() + "/key"
	if err := os.WriteFile(target, key, 0o600); err != nil {
		t.Fatalf("write key target: %v", err)
	}
	if err := os.Symlink(target, s.path(contract.LocalIntegrityKeyFile)); err != nil {
		t.Fatalf("symlink key: %v", err)
	}
	if _, err := s.LoadIntegrityKey(); contract.ErrorCodeOf(err) != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("symlinked key = %v, want ERR_DISK_INTEGRITY", err)
	}
	if err := os.Remove(s.path(contract.LocalIntegrityKeyFile)); err != nil {
		t.Fatalf("remove key symlink: %v", err)
	}
	if err := os.WriteFile(s.path(contract.LocalIntegrityKeyFile), key, 0o644); err != nil {
		t.Fatalf("write loose key: %v", err)
	}
	if _, err := s.LoadIntegrityKey(); contract.ErrorCodeOf(err) != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("0644 key = %v, want ERR_DISK_INTEGRITY", err)
	}
}

func TestProtectedFileExists(t *testing.T) {
	s := openTestStore(t, nil)
	present, verr := s.protectedFileExists(contract.LocalIdentityFile)
	if verr != nil || present {
		t.Fatalf("absent identity: present=%v err=%v", present, verr)
	}
	if err := os.WriteFile(s.path(contract.LocalIdentityFile), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write identity: %v", err)
	}
	present, verr = s.protectedFileExists(contract.LocalIdentityFile)
	if verr != nil || !present {
		t.Fatalf("present identity: present=%v err=%v", present, verr)
	}
	if err := os.Chmod(s.path(contract.LocalIdentityFile), 0o644); err != nil {
		t.Fatalf("chmod identity: %v", err)
	}
	present, verr = s.protectedFileExists(contract.LocalIdentityFile)
	if present || verr == nil {
		t.Fatalf("loose identity must fail closed: present=%v err=%v", present, verr)
	}
	if verr.Code != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("loose identity code = %q", verr.Code)
	}
	if errors.Is(verr, os.ErrNotExist) {
		t.Fatal("loose identity must not be reported as absent")
	}
}
