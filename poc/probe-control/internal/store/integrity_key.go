package store

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// IntegrityKeySize is the only accepted local integrity key length (A8). The
// key is a raw 32-byte CSPRNG value, not a hex string.
const IntegrityKeySize = 32

// ValidateIntegrityKey enforces the A8 invariants at every entry point: exactly
// 32 raw bytes and not the all-zero value (an all-zero key is treated as absent
// low-entropy material, per the agreed hardening). Any failure maps to exactly
// one frozen code.
func ValidateIntegrityKey(key []byte) *contract.ValidationError {
	if len(key) != IntegrityKeySize {
		return bridgeError(contract.ERR_INTEGRITY_KEY_UNAVAILABLE, "integrity_key")
	}
	nonZero := false
	for _, b := range key {
		if b != 0 {
			nonZero = true
			break
		}
	}
	if !nonZero {
		return bridgeErrorDetail(contract.ERR_INTEGRITY_KEY_UNAVAILABLE, "integrity_key", "ALL_ZERO_KEY")
	}
	return nil
}

// GenerateIntegrityKey returns a fresh 32-byte CSPRNG integrity key. This is the
// only key generation path; there is no environment variable or configuration
// fallback, and no deterministic derivation.
func GenerateIntegrityKey() ([]byte, error) {
	key := make([]byte, IntegrityKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, &OpError{Op: "integrity-key", Err: err}
	}
	if verr := ValidateIntegrityKey(key); verr != nil {
		return nil, verr
	}
	return key, nil
}

// LoadIntegrityKey reads the protected single-epoch integrity key. The key is
// read through the protected primitives (0600, no symlink) and must be exactly
// 32 non-zero bytes.
//
// The on-disk integrity.key is the single source of truth: there is no
// in-memory injection, environment or configuration fallback. A8 semantics:
// reset/rekey keep the same key, so loading never rotates, regenerates or
// rewrites it. A missing, unreadable or invalid key is only ever evidence +
// root reinitialization - it is never replaced in place.
func (s *Store) LoadIntegrityKey() ([]byte, error) {
	if s == nil {
		return nil, bridgeError(contract.ERR_STORAGE_BACKPRESSURE, "integrity_key")
	}
	data, err := s.fs.ReadProtectedFile(s.path(FileNameIntegrityKey))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, bridgeError(contract.ERR_INTEGRITY_KEY_UNAVAILABLE, "integrity_key")
		}
		return nil, mapStoreError(err)
	}
	if verr := ValidateIntegrityKey(data); verr != nil {
		return nil, verr
	}
	return append([]byte(nil), data...), nil
}

// protectedFileExists reports whether a protected local file exists with valid
// protection metadata. It is used before parsing documents whose parse needs the
// integrity key (a present identity with a missing key is fail-closed, an
// entirely fresh directory is not).
func (s *Store) protectedFileExists(name string) (bool, *contract.ValidationError) {
	_, err := s.fs.VerifyProtectedFile(s.path(name))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, mapStoreError(err)
}

// anyProtectedItemPresent reports whether any protected document other than the
// always-present lock exists. Protection metadata is not validated here on
// purpose: an unsafe leftover still means the probe is not a fresh install.
// Parent siblings (init-swap record, recovery transaction) count too. Paths
// are derived from the store's own parent so custom test roots stay hermetic.
func (s *Store) anyProtectedItemPresent() (bool, *contract.ValidationError) {
	names := append(LocalFileNames(), SpecialFileNames()...)
	for _, name := range names {
		if name == FileNameLock {
			continue
		}
		present, err := pathPresent(s.path(name))
		if err != nil {
			return false, err
		}
		if present {
			return true, nil
		}
	}
	parent := filepath.Dir(s.root)
	for _, path := range []string{
		filepath.Join(parent, FileNameInitSwap),
		filepath.Join(parent, recoveryTxnName),
	} {
		present, err := pathPresent(path)
		if err != nil {
			return false, err
		}
		if present {
			return true, nil
		}
	}
	return false, nil
}

// pathPresent reports plain existence without validating protection metadata.
func pathPresent(path string) (bool, *contract.ValidationError) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, mapStoreError(&OpError{Op: "lstat", Path: path, Err: err})
}
