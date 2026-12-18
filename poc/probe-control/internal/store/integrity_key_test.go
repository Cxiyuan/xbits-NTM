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
	if verr := ValidateIntegrityKey(make([]byte, IntegrityKeySize)); verr != nil {
		t.Fatalf("len 32 must be accepted, got %v", verr)
	}
	if IntegrityKeySize != 32 {
		t.Fatalf("IntegrityKeySize = %d, want 32", IntegrityKeySize)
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
	if len(a) != IntegrityKeySize || len(b) != IntegrityKeySize {
		t.Fatalf("generated lengths = %d/%d, want %d", len(a), len(b), IntegrityKeySize)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two CSPRNG generations must not repeat")
	}
	if verr := ValidateIntegrityKey(a); verr != nil {
		t.Fatalf("generated key failed validation: %v", verr)
	}
}

func TestOpenCopiesInjectedIntegrityKey(t *testing.T) {
	root := t.TempDir() + "/probe-control"
	key := contracttest.PublicTestOnlyIntegrityKey()
	s, err := Open(Options{Root: root, IntegrityKey: key})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for i := range key {
		key[i] = 0xff
	}
	stored := s.IntegrityKey()
	if bytes.Equal(stored, key) {
		t.Fatal("Open must not alias the caller's integrity key slice")
	}
	if !bytes.Equal(stored, contracttest.PublicTestOnlyIntegrityKey()) {
		t.Fatal("the injected key changed after Open")
	}
	// The accessor itself returns a copy.
	stored[10] = 0xaa
	if s.IntegrityKey()[10] == 0xaa {
		t.Fatal("IntegrityKey must return a copy")
	}
}

func TestOpenRejectsWrongIntegrityKeyLength(t *testing.T) {
	root := t.TempDir() + "/probe-control"
	_, err := Open(Options{Root: root, IntegrityKey: make([]byte, 31)})
	if errorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("Open with 31-byte key = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
}

func TestLoadIntegrityKeyMissingIsUnavailable(t *testing.T) {
	s := openTestStore(t, nil)
	_, err := s.LoadIntegrityKey()
	if errorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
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
			if err := os.WriteFile(s.path(FileNameIntegrityKey), data, 0o600); err != nil {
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
			if errorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
				t.Fatalf("len %d = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", tc.size, err)
			}
		})
	}
}

func TestLoadIntegrityKeyIsSingleEpochAndNonDestructive(t *testing.T) {
	s := openTestStore(t, nil)
	key := contracttest.PublicTestOnlyIntegrityKey()
	if err := os.WriteFile(s.path(FileNameIntegrityKey), key, 0o600); err != nil {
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
	stored, readErr := os.ReadFile(s.path(FileNameIntegrityKey))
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
	if _, err := s.LoadIntegrityKey(); errorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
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
	if err := os.Symlink(target, s.path(FileNameIntegrityKey)); err != nil {
		t.Fatalf("symlink key: %v", err)
	}
	if _, err := s.LoadIntegrityKey(); errorCodeOf(err) != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("symlinked key = %v, want ERR_DISK_INTEGRITY", err)
	}
	if err := os.Remove(s.path(FileNameIntegrityKey)); err != nil {
		t.Fatalf("remove key symlink: %v", err)
	}
	if err := os.WriteFile(s.path(FileNameIntegrityKey), key, 0o644); err != nil {
		t.Fatalf("write loose key: %v", err)
	}
	if _, err := s.LoadIntegrityKey(); errorCodeOf(err) != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("0644 key = %v, want ERR_DISK_INTEGRITY", err)
	}
}

func TestProtectedFileExists(t *testing.T) {
	s := openTestStore(t, nil)
	present, verr := s.protectedFileExists(FileNameIdentity)
	if verr != nil || present {
		t.Fatalf("absent identity: present=%v err=%v", present, verr)
	}
	if err := os.WriteFile(s.path(FileNameIdentity), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write identity: %v", err)
	}
	present, verr = s.protectedFileExists(FileNameIdentity)
	if verr != nil || !present {
		t.Fatalf("present identity: present=%v err=%v", present, verr)
	}
	if err := os.Chmod(s.path(FileNameIdentity), 0o644); err != nil {
		t.Fatalf("chmod identity: %v", err)
	}
	present, verr = s.protectedFileExists(FileNameIdentity)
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
