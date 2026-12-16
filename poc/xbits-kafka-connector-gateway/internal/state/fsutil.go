// Package state owns the gateway's small persistent local state (manual
// initialization anchor, outbound progress and audit ledger). Engine security
// analysis logs are never written here; only control-plane metadata is stored.
package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	DirMode  os.FileMode = 0o700
	FileMode os.FileMode = 0o600

	maxStateFileBytes   = 8 << 20
	maxStateLineBytes   = 8 << 20
	noFollowFlag        = syscall.O_NOFOLLOW
	stateEnvelopeSchema = "xbits.local-state.envelope.v1"
)

var (
	ErrCorrupt            = errors.New("persistent local state is corrupt")
	ErrSymlink            = errors.New("persistent local state path must not be a symlink")
	ErrPermission         = errors.New("persistent local state permissions must be 0700 dir / 0600 file")
	ErrStateLoss          = errors.New("persistent local state missing after initialization; fail-closed until manual reset")
	ErrUnsupported        = errors.New("unsupported persistent local state schema")
	ErrAlreadyInitialized = errors.New("initialization traces already exist; refusing to overwrite; use explicit manual reset confirmation")
)

type envelope struct {
	Schema  string          `json:"schema"`
	Payload json.RawMessage `json:"payload"`
	SHA256  string          `json:"sha256"`
}

func checkDir(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%w: %s is not a directory", ErrPermission, path)
	}
	if info.Mode().Perm() != DirMode {
		return false, fmt.Errorf("%w: dir %s mode %o", ErrPermission, path, info.Mode().Perm())
	}
	return true, nil
}

// EnsureProtectedDir creates root/parts as 0700 directories and rejects
// symlinks or permissive existing directories.
func EnsureProtectedDir(root string, parts ...string) error {
	if root == "" {
		return errors.New("persistent state root is required")
	}
	current := root
	if err := os.MkdirAll(current, DirMode); err != nil {
		return err
	}
	if err := os.Chmod(current, DirMode); err != nil {
		return err
	}
	exists, err := checkDir(current)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: dir %s missing", ErrPermission, current)
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/\\") {
			return fmt.Errorf("invalid persistent state path component %q", part)
		}
		current = filepath.Join(current, part)
		if err := os.MkdirAll(current, DirMode); err != nil {
			return err
		}
		if err := os.Chmod(current, DirMode); err != nil {
			return err
		}
		exists, err := checkDir(current)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: dir %s missing", ErrPermission, current)
		}
	}
	return nil
}

func checkProtectedFileChain(root, path string) (bool, error) {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false, fmt.Errorf("%w: %s outside %s", ErrCorrupt, path, root)
	}
	current := root
	parts := strings.Split(rel, string(filepath.Separator))
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if errors.Is(statErr, os.ErrNotExist) {
			return false, nil
		}
		if statErr != nil {
			return false, statErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("%w: %s", ErrSymlink, current)
		}
		last := index == len(parts)-1
		if last {
			if !info.Mode().IsRegular() {
				return false, fmt.Errorf("%w: %s not a regular file", ErrCorrupt, current)
			}
			if info.Mode().Perm() != FileMode {
				return false, fmt.Errorf("%w: file %s mode %o", ErrPermission, current, info.Mode().Perm())
			}
			return true, nil
		}
		if !info.IsDir() {
			return false, fmt.Errorf("%w: %s not a directory", ErrPermission, current)
		}
		if info.Mode().Perm() != DirMode {
			return false, fmt.Errorf("%w: dir %s mode %o", ErrPermission, current, info.Mode().Perm())
		}
	}
	return false, nil
}

func syncDir(dir string) error {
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

// WriteAtomicFile writes bytes atomically with fsync + directory fsync and
// strict 0600 file / 0700 directory permissions.
func WriteAtomicFile(root, path string, data []byte) error {
	dir := filepath.Dir(path)
	rel, err := filepath.Rel(root, dir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("state path %s outside root %s", path, root)
	}
	parts := []string{}
	if rel != "." {
		parts = strings.Split(rel, string(filepath.Separator))
	}
	if err := EnsureProtectedDir(root, parts...); err != nil {
		return err
	}
	if info, statErr := os.Lstat(path); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrCorrupt, path)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	temp, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf(".state-%d.tmp", time.Now().UnixNano())),
		os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag, FileMode)
	if err != nil {
		return err
	}
	tempName := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}
	if _, err := temp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Chmod(tempName, FileMode); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	return syncDir(dir)
}

// ReadProtectedFile reads one 0600 regular non-symlink file under root.
func ReadProtectedFile(root, path string, maxBytes int64) ([]byte, error) {
	exists, err := checkProtectedFileChain(root, path)
	if err != nil || !exists {
		if err == nil {
			err = os.ErrNotExist
		}
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|noFollowFlag, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s too large", ErrCorrupt, path)
	}
	return data, nil
}

// WriteEnvelope serializes payload (struct field order is canonical), wraps it
// with a SHA-256 digest and writes it atomically with fsync.
func WriteEnvelope(root, path, schema string, payload any) error {
	_ = schema
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	env := envelope{Schema: stateEnvelopeSchema, Payload: json.RawMessage(raw), SHA256: hex.EncodeToString(sum[:])}
	encoded, err := json.Marshal(env)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return WriteAtomicFile(root, path, encoded)
}

// ReadEnvelope reads a checksummed envelope, verifies schema and SHA-256 over
// the exact serialized payload bytes and strictly decodes into out.
func ReadEnvelope(root, path, schema string, out any) (bool, error) {
	_ = schema
	data, err := ReadProtectedFile(root, path, maxStateFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var env envelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&env); err != nil {
		return true, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return true, fmt.Errorf("%w: trailing data", ErrCorrupt)
	}
	if env.Schema != stateEnvelopeSchema {
		return true, fmt.Errorf("%w: envelope schema %q", ErrUnsupported, env.Schema)
	}
	sum := sha256.Sum256(env.Payload)
	if hex.EncodeToString(sum[:]) != env.SHA256 {
		return true, fmt.Errorf("%w: %s sha256 mismatch", ErrCorrupt, path)
	}
	if out != nil {
		strict := json.NewDecoder(bytes.NewReader(env.Payload))
		strict.DisallowUnknownFields()
		if err := strict.Decode(out); err != nil {
			return true, fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		if err := strict.Decode(&trailing); !errors.Is(err, io.EOF) {
			return true, fmt.Errorf("%w: trailing payload data", ErrCorrupt)
		}
	}
	return true, nil
}

// AppendLedgerLine appends one fsynced line to an append-only ledger file.
func AppendLedgerLine(root, path string, data []byte) error {
	if len(data) == 0 || len(data) > maxStateLineBytes || data[len(data)-1] != '\n' {
		return errors.New("invalid ledger line")
	}
	dir := filepath.Dir(path)
	rel, err := filepath.Rel(root, dir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("ledger path %s outside root %s", path, root)
	}
	parts := []string{}
	if rel != "." {
		parts = strings.Split(rel, string(filepath.Separator))
	}
	if err := EnsureProtectedDir(root, parts...); err != nil {
		return err
	}
	if info, statErr := os.Lstat(path); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != FileMode {
			return fmt.Errorf("%w: %s", ErrPermission, path)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|noFollowFlag, FileMode)
	if err != nil {
		return err
	}
	if info, statErr := file.Stat(); statErr == nil && info.Mode().Perm() != FileMode {
		_ = file.Close()
		return fmt.Errorf("%w: ledger %s mode %o", ErrPermission, path, info.Mode().Perm())
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return syncDir(dir)
}

// ReadLedgerFile returns all lines of a protected append-only file.
func ReadLedgerFile(root, path string) ([][]byte, error) {
	data, err := ReadProtectedFile(root, path, maxStateFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return [][]byte{}, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, fmt.Errorf("%w: ledger %s truncated", ErrCorrupt, path)
	}
	rawLines := bytes.Split(data[:len(data)-1], []byte("\n"))
	lines := make([][]byte, 0, len(rawLines))
	for _, line := range rawLines {
		if len(line) == 0 {
			return nil, fmt.Errorf("%w: ledger %s empty line", ErrCorrupt, path)
		}
		lines = append(lines, append([]byte(nil), line...))
	}
	return lines, nil
}

// EnsureEmptyLedgerFile creates an empty 0600 ledger file if absent and fsyncs
// its directory. Existing files are verified, never overwritten.
func EnsureEmptyLedgerFile(root, path string) error {
	dir := filepath.Dir(path)
	rel, err := filepath.Rel(root, dir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("ledger path %s outside root %s", path, root)
	}
	parts := []string{}
	if rel != "." {
		parts = strings.Split(rel, string(filepath.Separator))
	}
	if err := EnsureProtectedDir(root, parts...); err != nil {
		return err
	}
	if info, statErr := os.Lstat(path); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != FileMode {
			return fmt.Errorf("%w: %s", ErrPermission, path)
		}
		return nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag, FileMode)
	if err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return syncDir(dir)
}

// BackupCorrupt renames an existing state file out of the way during an
// explicit manual reset; it never deletes evidence silently.
func BackupCorrupt(root, path string, now time.Time) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	backup := fmt.Sprintf("%s.corrupt.%d", path, now.UTC().UnixNano())
	return os.Rename(path, backup)
}
