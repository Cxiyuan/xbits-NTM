package store

import "errors"

// ErrPowerCut is returned by a FaultInjector to simulate loss of power at a
// specific storage operation boundary. It is a test/fault-injection signal, not
// a contract error code.
var ErrPowerCut = errors.New("store: simulated power cut")

// Storage-layer sentinel errors. These describe local I/O and layout failures
// only; the P1 contract adapter maps them to the frozen contract error codes.
var (
	ErrSymlink        = errors.New("store: symlink is not allowed")
	ErrUnexpectedType = errors.New("store: unexpected filesystem object type")
	ErrPermission     = errors.New("store: protected path permissions are not valid")
	ErrHardlink       = errors.New("store: hard-linked protected file is not allowed")
	ErrLockHeld       = errors.New("store: lifecycle lock is already held")
	ErrPathEscape     = errors.New("store: path escapes its parent directory")
	ErrPartialWrite   = errors.New("store: short write")
	// ErrOwnerUnconfigured rejects an enforcing Owner with the zero UID/GID:
	// the zero value would silently accept root-owned protected files.
	ErrOwnerUnconfigured = errors.New("store: owner enforcement requires a non-root service UID/GID")
	// ErrBadInitSwapID rejects an init-swap id that is not a lowercase UUIDv4;
	// name builders must never produce a path outside the parent directory.
	ErrBadInitSwapID = errors.New("store: init-swap id must be a lowercase UUIDv4")
)

// OpError wraps a storage failure with the operation and path involved. It
// never contains file contents or secret material.
type OpError struct {
	Op   string
	Path string
	Err  error
}

func (e *OpError) Error() string {
	if e == nil {
		return ""
	}
	if e.Path == "" {
		return "store: " + e.Op + ": " + e.Err.Error()
	}
	return "store: " + e.Op + " " + e.Path + ": " + e.Err.Error()
}

func (e *OpError) Unwrap() error { return e.Err }
