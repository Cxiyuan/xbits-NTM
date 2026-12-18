package consoleauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Bootstrap token state is a separate root-only document with the ISO-frozen
// shape. Only the versioned hash is stored; the plaintext token is delivered
// once on the console and never persisted here.
const (
	BootstrapTokenFileName = "bootstrap-token.json"
	BootstrapSource        = "firstboot"
	bootstrapHashV1        = "sha256-v1"
)

// InstallerBootstrapFallbackPath is the root-only fallback the installer reads
// when /dev/console and tty1 are both unwritable. It is a variable so a test can
// point the fallback at a temporary directory; production never reassigns it.
var InstallerBootstrapFallbackPath = "/var/lib/xbits-ntm/installer/web-admin-bootstrap-token.txt"

// BootstrapTokenState mirrors bootstrap-token.json.
type BootstrapTokenState struct {
	TokenHash     string     `json:"token_hash"`
	HashAlgorithm string     `json:"hash_algorithm"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	Used          bool       `json:"used"`
	UsedAt        *time.Time `json:"used_at,omitempty"`
	Source        string     `json:"source"`
}

// Active reports whether the token may still be consumed.
func (doc BootstrapTokenState) Active(now time.Time) bool {
	return !doc.Used && now.Before(doc.ExpiresAt)
}

func (s *StateStore) bootstrapTokenPath() string {
	return filepath.Join(s.Dir, BootstrapTokenFileName)
}

// LoadBootstrapToken reads the root-only token document.
func (s *StateStore) LoadBootstrapToken() (BootstrapTokenState, error) {
	path := s.bootstrapTokenPath()
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BootstrapTokenState{}, ErrNotInitialized
		}
		return BootstrapTokenState{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return BootstrapTokenState{}, ErrStorePermissions
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return BootstrapTokenState{}, err
	}
	var doc BootstrapTokenState
	decoder := json.NewDecoder(bytesReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return BootstrapTokenState{}, fmt.Errorf("decode bootstrap token state: %w", err)
	}
	if err := ensureNoTrailing(decoder); err != nil {
		return BootstrapTokenState{}, err
	}
	if doc.HashAlgorithm != bootstrapHashV1 || len(doc.TokenHash) == 0 {
		return BootstrapTokenState{}, errors.New("bootstrap token state is unsupported")
	}
	return doc, nil
}

// SaveBootstrapToken persists the token document atomically as 0600.
func (s *StateStore) SaveBootstrapToken(doc BootstrapTokenState) error {
	if err := s.faultInjection("bootstrap_token"); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.Dir, BootstrapTokenFileName, append(payload, '\n'), 0o600)
}

// RemoveBootstrapToken deletes the token document once it is consumed.
func (s *StateStore) RemoveBootstrapToken() error {
	err := os.Remove(s.bootstrapTokenPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// NewBootstrapTokenState builds a fresh 72h, single-use token document.
func NewBootstrapTokenState(token string, now time.Time) BootstrapTokenState {
	return BootstrapTokenState{
		TokenHash:     HashToken(token),
		HashAlgorithm: bootstrapHashV1,
		CreatedAt:     now.UTC(),
		ExpiresAt:     now.UTC().Add(BootstrapTokenTTL),
		Source:        BootstrapSource,
	}
}
