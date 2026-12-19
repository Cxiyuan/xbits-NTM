package platformtls

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultPlatformIPFile is the single authoritative platform egress IP file.
// The capture gateway is its only writer; every consumer reads this same path.
const DefaultPlatformIPFile = "/var/lib/xbits-ntm/platform-tls/platform-ip"

// Source returns the current platform IP. It is read for every new TLS
// connection; implementations must not cache across changes.
type Source interface {
	Current(context.Context) (string, error)
}

// SourceFunc adapts a function to Source (tests and custom deployments).
type SourceFunc func(context.Context) (string, error)

func (f SourceFunc) Current(ctx context.Context) (string, error) {
	if f == nil {
		return "", ErrPlatformIPNotSet
	}
	return f(ctx)
}

// FileSource reads DefaultPlatformIPFile (or an injected test path) and uses
// stat (inode/size/mtime) to avoid re-reading unchanged content. A changed file
// is always re-read; a missing file means unconfigured, never a fallback.
type FileSource struct {
	Path string

	mu        sync.Mutex
	cached    string
	cachedAt  time.Time
	stamp     fileStamp
	known     bool
	cachedErr error
	// RequireSecure makes reads fail closed unless the file is a regular
	// non-symlink whose owner/group match and whose mode is not group/world
	// writable. The connector uses this mode.
	RequireSecure bool
	ExpectedUID   uint32
	ExpectedGID   uint32
}

type fileStamp struct {
	inode   uint64
	size    int64
	modTime int64
}

func (s *FileSource) path() string {
	if s == nil || s.Path == "" {
		return DefaultPlatformIPFile
	}
	return s.Path
}

// Current returns the normalized current IP or ErrPlatformIPNotSet when the
// file is missing/empty, and ErrInvalidIP for unparseable or forbidden classes.
func (s *FileSource) Current(ctx context.Context) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	info, err := s.secureInfo()
	if err != nil {
		return "", err
	}
	stamp := stampFor(info)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.known && stamp == s.stamp {
		if s.cachedErr != nil {
			return "", s.cachedErr
		}
		return s.cached, nil
	}
	raw, err := s.readSecure()
	if err != nil {
		return "", err
	}
	value, err := NormalizePlatformIPValue(string(raw))
	if err == nil && value == "" {
		err = ErrPlatformIPNotSet
	}
	if err != nil {
		s.known = true
		s.stamp = stamp
		s.cached = ""
		s.cachedErr = err
		return "", err
	}
	s.known = true
	s.stamp = stamp
	s.cached = value
	s.cachedErr = nil
	s.cachedAt = info.ModTime().UTC()
	return value, nil
}

// LastModified returns the mtime of the backing file, if available.
func (s *FileSource) LastModified() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cachedAt
}

func (s *FileSource) secureInfo() (os.FileInfo, error) {
	if s == nil {
		return nil, ErrPlatformIPNotSet
	}
	info, err := os.Lstat(s.path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrPlatformIPNotSet
		}
		return nil, fmt.Errorf("stat platform IP file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("platform IP file must be a regular file")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("platform IP file must not be a symlink")
	}
	if s.RequireSecure {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, fmt.Errorf("platform IP file ownership is unavailable")
		}
		if s.ExpectedUID != 0 && stat.Uid != s.ExpectedUID {
			return nil, fmt.Errorf("platform IP file owner %d does not match expected %d", stat.Uid, s.ExpectedUID)
		}
		if s.ExpectedGID != 0 && stat.Gid != s.ExpectedGID {
			return nil, fmt.Errorf("platform IP file group %d does not match expected %d", stat.Gid, s.ExpectedGID)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("platform IP file must not be group/world writable")
		}
	}
	return info, nil
}

func (s *FileSource) readSecure() ([]byte, error) {
	flags := os.O_RDONLY
	if s.RequireSecure {
		flags |= syscall.O_NOFOLLOW
	}
	file, err := os.OpenFile(s.path(), flags, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrPlatformIPNotSet
		}
		return nil, fmt.Errorf("read platform IP file: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat platform IP file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("platform IP file must be a regular file")
	}
	if s.RequireSecure && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("platform IP file must not be group/world writable")
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("read platform IP file: %w", err)
	}
	return raw, nil
}

func stampFor(info os.FileInfo) fileStamp {
	stamp := fileStamp{size: info.Size(), modTime: info.ModTime().UnixNano()}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		stamp.inode = stat.Ino
	}
	return stamp
}

// NormalizePlatformIPValue validates an operator value. The empty string is an
// explicit clear and returns "", nil; otherwise it must be a routable IP literal
// that contains no unspecified/loopback/multicast/link-local/broadcast address.
func NormalizePlatformIPValue(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || addr.Zone() != "" {
		return "", ErrInvalidIP
	}
	if err := ValidateAddressClass(addr); err != nil {
		return "", err
	}
	return addr.Unmap().String(), nil
}

// ValidateAddressClass rejects addresses that cannot be a remote platform
// target. At minimum this covers 0.0.0.0/::, 127/8/::1, 224/4, 255.255.255.255,
// fe80::/10 and 169.254/16.
func ValidateAddressClass(addr netip.Addr) error {
	if !addr.IsValid() {
		return ErrInvalidIP
	}
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified(),
		addr.IsLoopback(),
		addr.IsMulticast(),
		addr.IsLinkLocalUnicast(),
		addr.IsLinkLocalMulticast(),
		addr == netip.MustParseAddr("255.255.255.255"):
		return ErrInvalidIP
	default:
		return nil
	}
}

// ReadFile returns the current normalized value and mtime for a settings/read
// model. Missing or empty means unconfigured.
func ReadFile(path string) (string, time.Time, error) {
	if path == "" {
		path = DefaultPlatformIPFile
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", time.Time{}, ErrPlatformIPNotSet
		}
		return "", time.Time{}, fmt.Errorf("stat platform IP file: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("read platform IP file: %w", err)
	}
	value, err := NormalizePlatformIPValue(string(raw))
	if err != nil {
		return "", info.ModTime().UTC(), err
	}
	if value == "" {
		return "", info.ModTime().UTC(), ErrPlatformIPNotSet
	}
	return value, info.ModTime().UTC(), nil
}

// WriteAtomic writes value (which may be empty to clear) with temp+rename and a
// directory fsync. The file is not a secret: 0640 keeps it group-readable for
// the connector while not world-writable.
func WriteAtomic(path, value string) (time.Time, error) {
	if path == "" {
		path = DefaultPlatformIPFile
	}
	dir := filepath.Dir(path)
	if err := ensureOwnedDir(dir); err != nil {
		return time.Time{}, err
	}
	tmp, err := os.CreateTemp(dir, ".platform-ip-*")
	if err != nil {
		return time.Time{}, fmt.Errorf("create platform IP temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o640); err != nil {
		cleanup()
		return time.Time{}, err
	}
	if _, err := tmp.WriteString(value); err != nil {
		cleanup()
		return time.Time{}, err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return time.Time{}, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return time.Time{}, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return time.Time{}, err
	}
	if err := syncDir(dir); err != nil {
		return time.Time{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime().UTC(), nil
}

// WriteBytesAtomic is the rollback path: it restores exactly the previous bytes.
func WriteBytesAtomic(path string, raw []byte) (time.Time, error) {
	if path == "" {
		path = DefaultPlatformIPFile
	}
	dir := filepath.Dir(path)
	if err := ensureOwnedDir(dir); err != nil {
		return time.Time{}, err
	}
	tmp, err := os.CreateTemp(dir, ".platform-ip-rollback-*")
	if err != nil {
		return time.Time{}, err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o640); err != nil {
		cleanup()
		return time.Time{}, err
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return time.Time{}, err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return time.Time{}, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return time.Time{}, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return time.Time{}, err
	}
	if err := syncDir(dir); err != nil {
		return time.Time{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime().UTC(), nil
}

// RemoveFile removes the single authority file. It is used only for rollback to
// the "never configured" state.
func RemoveFile(path string) error {
	if path == "" {
		path = DefaultPlatformIPFile
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// ensureOwnedDir creates/validates the platform IP directory as writable only
// by the current gateway UID: no group/world write bits and owner == euid.
func ensureOwnedDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create platform IP dir: %w", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat platform IP dir: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("platform IP parent is not a directory")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("platform IP parent must not be group/world writable")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("platform IP parent owner %d does not match gateway uid %d", stat.Uid, os.Geteuid())
	}
	return nil
}

func syncDir(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := file.Sync(); err != nil {
		return err
	}
	return nil
}
