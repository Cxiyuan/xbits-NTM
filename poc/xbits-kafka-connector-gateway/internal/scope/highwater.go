package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultHighWaterRoot is the protected non-tmpfs directory holding the
// minimal per-scope epoch/seq high-water metadata. It deliberately lives
// outside /run/xbits (tmpfs) so a host reboot or tmpfs loss cannot reset the
// observed epoch/seq. It carries control-plane high-water metadata only (no
// payload, no event/log lines).
const DefaultHighWaterRoot = "/var/lib/xbits-ntm/connector-gateway-epoch"

const (
	HighWaterSchemaVersion             = 1
	highWaterDirMode       os.FileMode = 0o700
	highWaterFileMode      os.FileMode = 0o600
	maxHighWaterBytes                  = 64 * 1024
)

var (
	ErrHighWaterCorrupt     = errors.New("epoch high-water metadata is corrupt")
	ErrHighWaterSymlink     = errors.New("epoch high-water path must not be a symlink")
	ErrHighWaterPermission  = errors.New("epoch high-water permissions must be 0700 dir / 0600 file")
	ErrHighWaterUnavailable = errors.New("epoch high-water metadata unavailable")
	ErrHighWaterRollback    = errors.New("epoch high-water update would regress")
	ErrHighWaterWriteFail   = errors.New("high_water_write_failed")
	ErrMarkerWriteFail      = errors.New("marker_write_failed")
)

// HighWater is the minimal persistent high-water metadata for one scope. The
// schema is intentionally restricted to control-plane sequence identity and
// contains no payload, log line or alert content.
type HighWater struct {
	SchemaVersion int    `json:"schema_version"`
	ProbeID       string `json:"probe_id"`
	Iface         string `json:"iface"`
	Engine        string `json:"engine"`
	InstanceID    string `json:"instance_id"`
	Stream        string `json:"stream"`
	Epoch         int64  `json:"epoch"`
	LastSeq       int64  `json:"last_seq"`
	UpdatedAt     string `json:"updated_at"`
}

// HighWaterPath returns <highWaterRoot>/<engine>/<instance_id>/<stream>.json.
func HighWaterPath(root string, key ScopeKey) (string, error) {
	if root == "" {
		return "", errors.New("high-water root is required")
	}
	if err := key.validate(); err != nil {
		return "", err
	}
	return filepath.Join(root, key.Engine, key.InstanceID, key.Stream+".json"), nil
}

func validateHighWater(hw HighWater, key ScopeKey) error {
	if hw.SchemaVersion != HighWaterSchemaVersion {
		return fmt.Errorf("%w: schema_version %d", ErrHighWaterCorrupt, hw.SchemaVersion)
	}
	if hw.ProbeID != key.ProbeID || hw.Iface != key.Iface || hw.Engine != key.Engine ||
		hw.InstanceID != key.InstanceID || hw.Stream != key.Stream {
		return fmt.Errorf("%w: scope mismatch", ErrHighWaterCorrupt)
	}
	if hw.Epoch < 1 || hw.LastSeq < 0 {
		return fmt.Errorf("%w: epoch/last_seq out of range", ErrHighWaterCorrupt)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000000Z", hw.UpdatedAt); err != nil {
		return fmt.Errorf("%w: updated_at %q", ErrHighWaterCorrupt, hw.UpdatedAt)
	}
	return nil
}

func checkProtectedDir(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: %s", ErrHighWaterSymlink, path)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%w: %s is not a directory", ErrHighWaterPermission, path)
	}
	if info.Mode().Perm() != highWaterDirMode {
		return false, fmt.Errorf("%w: dir %s mode %o (want 0700)", ErrHighWaterPermission, path, info.Mode().Perm())
	}
	return true, nil
}

// inspectHighWaterPath checks the protected directory chain without creating
// anything. It returns (fileExists, error) and distinguishes missing metadata
// (fileExists=false, err=nil) from unreadable/permission/symlink failures.
func inspectHighWaterPath(root, path string) (bool, error) {
	exists, err := checkProtectedDir(root)
	if err != nil || !exists {
		return false, err
	}
	// Validate each relative component under root exactly as constructed.
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false, fmt.Errorf("%w: path %s outside root %s", ErrHighWaterCorrupt, path, root)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	current := root
	for index, part := range parts {
		current = filepath.Join(current, part)
		last := index == len(parts)-1
		info, statErr := os.Lstat(current)
		if errors.Is(statErr, os.ErrNotExist) {
			return false, nil
		}
		if statErr != nil {
			return false, statErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("%w: %s", ErrHighWaterSymlink, current)
		}
		if last {
			if !info.Mode().IsRegular() {
				return false, fmt.Errorf("%w: %s is not a regular file", ErrHighWaterCorrupt, current)
			}
			if info.Mode().Perm() != highWaterFileMode {
				return false, fmt.Errorf("%w: file %s mode %o (want 0600)", ErrHighWaterPermission, current, info.Mode().Perm())
			}
			return true, nil
		}
		if !info.IsDir() {
			return false, fmt.Errorf("%w: %s is not a directory", ErrHighWaterPermission, current)
		}
		if info.Mode().Perm() != highWaterDirMode {
			return false, fmt.Errorf("%w: dir %s mode %o (want 0700)", ErrHighWaterPermission, current, info.Mode().Perm())
		}
	}
	return false, nil
}

// LoadHighWater reads and strictly validates the protected high-water file for
// key. Missing root/file means no persisted high-water yet (first start).
// Permission errors, symlinks, malformed JSON and scope mismatches are
// integrity failures and must be treated fail-closed by callers.
func LoadHighWater(root string, key ScopeKey) (HighWater, bool, error) {
	path, err := HighWaterPath(root, key)
	if err != nil {
		return HighWater{}, false, err
	}
	exists, err := inspectHighWaterPath(root, path)
	if err != nil {
		return HighWater{}, false, err
	}
	if !exists {
		return HighWater{}, false, nil
	}
	file, err := os.OpenFile(path, os.O_RDONLY|noFollowFlag, 0)
	if err != nil {
		return HighWater{}, false, fmt.Errorf("%w: %v", ErrHighWaterUnavailable, err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxHighWaterBytes+1))
	if err != nil {
		return HighWater{}, false, fmt.Errorf("%w: read: %v", ErrHighWaterUnavailable, err)
	}
	if len(data) > maxHighWaterBytes {
		return HighWater{}, false, fmt.Errorf("%w: file too large", ErrHighWaterCorrupt)
	}
	var hw HighWater
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&hw); err != nil {
		return HighWater{}, false, fmt.Errorf("%w: %v", ErrHighWaterCorrupt, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return HighWater{}, false, fmt.Errorf("%w: trailing data", ErrHighWaterCorrupt)
		}
		return HighWater{}, false, fmt.Errorf("%w: trailing data: %v", ErrHighWaterCorrupt, err)
	}
	if err := validateHighWater(hw, key); err != nil {
		return HighWater{}, false, err
	}
	return hw, true, nil
}

func ensureProtectedDir(root, dir string) error {
	if root != "" {
		rel, err := filepath.Rel(root, dir)
		if err != nil || rel == "." && dir != root || strings.HasPrefix(rel, "..") {
			return fmt.Errorf("%w: dir %s outside root %s", ErrHighWaterCorrupt, dir, root)
		}
	}
	exists, err := checkProtectedDir(dir)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	if err := os.MkdirAll(dir, highWaterDirMode); err != nil {
		return err
	}
	if err := os.Chmod(dir, highWaterDirMode); err != nil {
		return err
	}
	exists, err = checkProtectedDir(dir)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: dir %s missing after create", ErrHighWaterPermission, dir)
	}
	return nil
}

func ensureHighWaterDir(root, leafDir string) error {
	if err := ensureProtectedDir("", root); err != nil {
		return err
	}
	rel, err := filepath.Rel(root, leafDir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: dir %s outside root %s", ErrHighWaterCorrupt, leafDir, root)
	}
	current := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		if err := ensureProtectedDir(root, current); err != nil {
			return err
		}
	}
	return nil
}

func syncHighWaterDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = handle.Close() }()
	if err := handle.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}

// SaveHighWater atomically writes the protected high-water metadata (temp file
// 0600 + write/fsync + rename + directory fsync) and enforces monotonicity:
// an attempted write below the persisted value is rejected as rollback.
func SaveHighWater(root string, key ScopeKey, hw HighWater) error {
	path, err := HighWaterPath(root, key)
	if err != nil {
		return err
	}
	if err := validateHighWater(hw, key); err != nil {
		return err
	}
	if err := ensureHighWaterDir(root, filepath.Dir(path)); err != nil {
		return err
	}
	existing, found, err := LoadHighWater(root, key)
	if err != nil {
		return err
	}
	if found && (existing.Epoch > hw.Epoch || (existing.Epoch == hw.Epoch && existing.LastSeq > hw.LastSeq)) {
		return fmt.Errorf("%w: attempt %d/%d regresses persisted %d/%d", ErrHighWaterRollback, hw.Epoch, hw.LastSeq, existing.Epoch, existing.LastSeq)
	}
	// Refuse to replace a symlink target; rename itself replaces a symlink but
	// requirement is O_NOFOLLOW/strict regular-file handling.
	if info, statErr := os.Lstat(path); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrHighWaterSymlink, path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrHighWaterCorrupt, path)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	data, err := json.MarshalIndent(hw, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	tempFile, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf(".epoch-highwater-%d.tmp", time.Now().UnixNano())), os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag, highWaterFileMode)
	if err != nil {
		return err
	}
	tempName := tempFile.Name()
	cleanup := func() {
		_ = tempFile.Close()
		_ = os.Remove(tempName)
	}
	if _, err := tempFile.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tempFile.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tempFile.Close(); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Chmod(tempName, highWaterFileMode); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := syncHighWaterDir(dir); err != nil {
		return fmt.Errorf("sync high-water directory: %w", err)
	}
	return nil
}
