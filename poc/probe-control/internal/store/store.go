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
}

// Open creates the protected root directory if absent (0700), validates no
// symlink/loose permissions, and acquires the exclusive OS flock. A second
// Open on the same root fails with ErrLockHeld.
func Open(opts Options) (*Store, error) {
	if opts.Root == "" {
		return nil, &OpError{Op: "open", Err: ErrPathEscape}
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
	return &Store{root: root, fs: fs, lock: lock}, nil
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
