package store

import (
	"errors"
	"os"
	"path/filepath"
)

// Options configures the protected local state directory.
type Options struct {
	// Root is the authoritative state directory (for example
	// /var/lib/xbits-ntm/probe-control). Parent is derived from Root and is
	// where future init-staging/init-swap siblings live.
	Root string
	// Owner is the service UID/GID and optional injectable chown hook.
	Owner Owner
	// Fault injects crashes/failures at storage operation boundaries. It is
	// nil in production.
	Fault FaultInjector
	// IntegrityKey is the single-epoch local integrity key (A8). It must be
	// exactly 32 bytes when present; a nil key means the probe is not
	// initialized yet. Production must supply it from a protected source;
	// there is no environment or config fallback.
	IntegrityKey []byte
}

// Store owns the protected state directory and the OS lifecycle lock. The
// public surface is intentionally narrow: Open acquires the single-instance
// lock and validates directory protection, and Close releases it. Higher-level
// contract-validated read/write methods will be added on top of the internal
// atomic primitives once the P1 contract API lands.
type Store struct {
	root string
	fs   *rawFS
	lock *instanceLock
	// integrityKey is immutable after Open for the lifetime of one epoch.
	integrityKey []byte
}

// Open creates the protected root directory if absent (0700), validates no
// symlink/loose permissions, and acquires the exclusive OS flock. A second
// Open on the same root fails with ErrLockHeld.
func Open(opts Options) (*Store, error) {
	if opts.Root == "" {
		return nil, &OpError{Op: "open", Err: ErrPathEscape}
	}
	// Validate the A8 key before touching the filesystem so a bad key never
	// leaves a half-configured directory behind.
	if len(opts.IntegrityKey) != 0 {
		if verr := ValidateIntegrityKey(opts.IntegrityKey); verr != nil {
			return nil, verr
		}
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, &OpError{Op: "abs", Path: opts.Root, Err: err}
	}
	root = filepath.Clean(root)
	fs := newRawFS(opts.Owner, opts.Fault)
	parent := filepath.Dir(root)
	if _, err := os.Lstat(parent); err != nil {
		return nil, &OpError{Op: "lstat-parent", Path: parent, Err: err}
	}
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		if err := fs.EnsureProtectedDir(root, true); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, &OpError{Op: "lstat", Path: root, Err: err}
	}
	if err := fs.EnsureProtectedDir(root, false); err != nil {
		return nil, err
	}
	lock, err := acquireInstanceLock(root, fs)
	if err != nil {
		return nil, err
	}
	var key []byte
	if len(opts.IntegrityKey) != 0 {
		key = append([]byte(nil), opts.IntegrityKey...)
	}
	return &Store{root: root, fs: fs, lock: lock, integrityKey: key}, nil
}

// Close releases the lifecycle lock and is idempotent.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

// Root returns the protected state directory path.
func (s *Store) Root() string {
	if s == nil {
		return ""
	}
	return s.root
}

// path joins a frozen local file name onto the protected state directory.
func (s *Store) path(name string) string {
	return filepath.Join(s.root, name)
}

// IntegrityKey returns a copy of the epoch integrity key held by the store. The
// copy is empty for an uninitialized probe; callers must not treat an empty
// key as permission to operate without one.
func (s *Store) IntegrityKey() []byte {
	if s == nil || len(s.integrityKey) == 0 {
		return nil
	}
	return append([]byte(nil), s.integrityKey...)
}
