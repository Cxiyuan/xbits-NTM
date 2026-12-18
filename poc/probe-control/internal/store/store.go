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
	// where init-staging/init-swap siblings live.
	Root string
	// Owner is the service UID/GID and optional injectable chown hook. When
	// Enforce is true the service account must be a real non-root identity; the
	// zero value is rejected instead of silently accepting root-owned files.
	Owner Owner
	// Fault injects crashes/failures at storage operation boundaries. It is
	// nil in production.
	Fault FaultInjector
}

// Store owns the protected state directory and the OS lifecycle lock. There is
// no in-memory integrity key field: the on-disk integrity.key is the single
// source of truth for the single epoch (A8).
type Store struct {
	root string
	fs   *rawFS
	lock *instanceLock
}

// Open creates the protected root directory if absent (0700), validates no
// symlink/loose permissions, and acquires the exclusive OS flock. A second
// Open on the same root fails with ErrLockHeld.
//
// Open never accepts an integrity key: keys are read from the protected
// integrity.key file by the typed adapter and the recovery entry point.
func Open(opts Options) (*Store, error) {
	if opts.Root == "" {
		return nil, &OpError{Op: "open", Err: ErrPathEscape}
	}
	// A zero-valued Owner with Enforce=true would accept root-owned files
	// (UID/GID 0); production must name the real service account and group.
	if opts.Owner.Enforce && (opts.Owner.UID == 0 || opts.Owner.GID == 0) {
		return nil, &OpError{Op: "open-owner", Err: ErrOwnerUnconfigured}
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

// path joins a frozen local file name onto the protected state directory.
func (s *Store) path(name string) string {
	return filepath.Join(s.root, name)
}
