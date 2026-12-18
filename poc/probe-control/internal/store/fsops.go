package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// Owner identifies the service account that owns protected state. Chown is
// injectable so tests can verify ownership without requiring root.
type Owner struct {
	UID     int
	GID     int
	Enforce bool
	// Chown overrides os.Chown when non-nil. It is invoked only when Enforce
	// is true.
	Chown func(path string, uid, gid int) error
}

func (o Owner) chown(fs *rawFS, path string) error {
	if !o.Enforce {
		return nil
	}
	if err := fs.clock.checkpoint(OpChown, Before, path); err != nil {
		return err
	}
	var err error
	if o.Chown != nil {
		err = o.Chown(path, o.UID, o.GID)
	} else {
		err = os.Chown(path, o.UID, o.GID)
	}
	if err != nil {
		return &OpError{Op: "chown", Path: path, Err: err}
	}
	if err := fs.clock.checkpoint(OpChown, After, path); err != nil {
		return err
	}
	return nil
}

// rawFS wraps the filesystem with strict permission checks and crash/failure
// injection. It is internal to the store package: callers outside the store
// never receive raw file handles or arbitrary file-write access.
type rawFS struct {
	owner Owner
	clock faultClock
}

func newRawFS(owner Owner, fault FaultInjector) *rawFS {
	return &rawFS{owner: owner, clock: faultClock{fault: fault}}
}

func (fs *rawFS) checkpoint(op Operation, phase Phase, path string) error {
	if fs == nil {
		return nil
	}
	return fs.clock.checkpoint(op, phase, path)
}

func randomSuffix() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", &OpError{Op: "random", Err: err}
	}
	return hex.EncodeToString(buf[:]), nil
}

func checkProtectedOwner(path string, info os.FileInfo, owner Owner) error {
	if !owner.Enforce {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return &OpError{Op: "stat", Path: path, Err: fmt.Errorf("missing stat metadata")}
	}
	if int(st.Uid) != owner.UID || int(st.Gid) != owner.GID {
		return &OpError{
			Op:   "verify-owner",
			Path: path,
			Err:  fmt.Errorf("%w: got %d:%d want %d:%d", ErrPermission, st.Uid, st.Gid, owner.UID, owner.GID),
		}
	}
	return nil
}

// EnsureProtectedDir verifies or creates a 0700 directory with no symlink.
// When create is false a missing directory is reported as an error.
func (fs *rawFS) EnsureProtectedDir(path string, create bool) error {
	info, err := os.Lstat(path)
	if errorsIsNotExist(err) {
		if !create {
			return &OpError{Op: "lstat", Path: path, Err: os.ErrNotExist}
		}
		if err := fs.checkpoint(OpMkdir, Before, path); err != nil {
			return err
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			return &OpError{Op: "mkdir", Path: path, Err: err}
		}
		if err := fs.checkpoint(OpMkdir, After, path); err != nil {
			return err
		}
		if err := fs.checkpoint(OpChmod, Before, path); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o700); err != nil {
			return &OpError{Op: "chmod", Path: path, Err: err}
		}
		if err := fs.checkpoint(OpChmod, After, path); err != nil {
			return err
		}
		if err := fs.owner.chown(fs, path); err != nil {
			return err
		}
		if err := fs.SyncDir(filepath.Dir(path)); err != nil {
			return err
		}
		info, err = os.Lstat(path)
		if err != nil {
			return &OpError{Op: "lstat", Path: path, Err: err}
		}
	} else if err != nil {
		return &OpError{Op: "lstat", Path: path, Err: err}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return &OpError{Op: "verify-dir", Path: path, Err: ErrSymlink}
	}
	if !info.IsDir() {
		return &OpError{Op: "verify-dir", Path: path, Err: ErrUnexpectedType}
	}
	if info.Mode().Perm() != 0o700 {
		return &OpError{
			Op:   "verify-dir",
			Path: path,
			Err:  fmt.Errorf("%w: directory mode %04o, want 0700", ErrPermission, info.Mode().Perm()),
		}
	}
	if err := checkProtectedOwner(path, info, fs.owner); err != nil {
		return err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &OpError{Op: "open-dir", Path: path, Err: err}
	}
	_ = syscall.Close(fd)
	return nil
}

// VerifyProtectedFile checks lstat metadata for a protected regular file:
// no symlink, regular file, mode 0600, link count 1, and expected owner.
func (fs *rawFS) VerifyProtectedFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, &OpError{Op: "lstat", Path: path, Err: err}
	}
	if err := verifyProtectedFileInfo(path, info, fs.owner); err != nil {
		return nil, err
	}
	return info, nil
}

func verifyProtectedFileInfo(path string, info os.FileInfo, owner Owner) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return &OpError{Op: "verify-file", Path: path, Err: ErrSymlink}
	}
	if !info.Mode().IsRegular() {
		return &OpError{Op: "verify-file", Path: path, Err: ErrUnexpectedType}
	}
	if info.Mode().Perm() != 0o600 {
		return &OpError{
			Op:   "verify-file",
			Path: path,
			Err:  fmt.Errorf("%w: file mode %04o, want 0600", ErrPermission, info.Mode().Perm()),
		}
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return &OpError{Op: "verify-file", Path: path, Err: ErrHardlink}
	}
	return checkProtectedOwner(path, info, owner)
}

// ReadProtectedFile reads a protected regular file without following symlinks,
// re-verifies metadata on the opened descriptor to close TOCTOU gaps, and caps
// the body with the frozen per-file read budget from the P1 contract package.
// name selects that budget (A4 file name, or the parent-sibling base name); the
// exact ERR_LIMIT / ERR_INTEGRITY_KEY_UNAVAILABLE errors come from
// contract.ReadLocalFile. O_NOFOLLOW, owner and 0600 checks stay in the store.
func (fs *rawFS) ReadProtectedFile(path, name string) ([]byte, error) {
	file, err := fs.openProtectedFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := contract.ReadLocalFile(name, file, 0)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// openProtectedFile opens a protected file read-only without following
// symlinks and verifies its metadata on the opened descriptor.
func (fs *rawFS) openProtectedFile(path string) (*os.File, error) {
	if err := fs.checkpoint(OpOpen, Before, path); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &OpError{Op: "open", Path: path, Err: openPathError(err)}
	}
	file := os.NewFile(uintptr(fd), path)
	if err := fs.checkpoint(OpOpen, After, path); err != nil {
		file.Close()
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, &OpError{Op: "fstat", Path: path, Err: err}
	}
	if err := verifyProtectedFileInfo(path, info, fs.owner); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// SyncDir fsyncs a directory so renames/removes/creates in it are durable.
func (fs *rawFS) SyncDir(dir string) error {
	if err := fs.checkpoint(OpFsyncDir, Before, dir); err != nil {
		return err
	}
	file, err := os.Open(dir)
	if err != nil {
		return &OpError{Op: "open-dir", Path: dir, Err: err}
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil {
		return &OpError{Op: "fsync-dir", Path: dir, Err: syncErr}
	}
	if closeErr != nil {
		return &OpError{Op: "close-dir", Path: dir, Err: closeErr}
	}
	if err := fs.checkpoint(OpFsyncDir, After, dir); err != nil {
		return err
	}
	return nil
}

// WriteFileAtomic writes a complete protected file using the fixed sequence:
// same-directory temp file -> write -> fsync file -> rename -> fsync parent.
// The final path is either untouched or points to the complete new bytes.
func (fs *rawFS) WriteFileAtomic(dir, name string, data []byte) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return &OpError{Op: "write-atomic", Path: name, Err: ErrPathEscape}
	}
	suffix, err := randomSuffix()
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, "."+name+".tmp-"+suffix)
	finalPath := filepath.Join(dir, name)
	renamed := false
	cleanup := func() {
		if renamed {
			return
		}
		_ = os.Remove(tmpPath)
	}
	if err := fs.checkpoint(OpOpen, Before, tmpPath); err != nil {
		return err
	}
	fd, err := syscall.Open(tmpPath, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return &OpError{Op: "open-temp", Path: tmpPath, Err: err}
	}
	file := os.NewFile(uintptr(fd), tmpPath)
	closed := false
	closeFile := func() error {
		if closed {
			return nil
		}
		closed = true
		return file.Close()
	}
	abort := func(err error) error {
		_ = closeFile()
		if !isPowerCut(err) {
			cleanup()
		}
		return err
	}
	if err := fs.checkpoint(OpOpen, After, tmpPath); err != nil {
		return abort(err)
	}
	if err := fs.checkpoint(OpWrite, Before, tmpPath); err != nil {
		return abort(err)
	}
	n, err := file.Write(data)
	if err != nil {
		return abort(&OpError{Op: "write", Path: tmpPath, Err: err})
	}
	if n != len(data) {
		return abort(&OpError{Op: "write", Path: tmpPath, Err: ErrPartialWrite})
	}
	if err := fs.checkpoint(OpWrite, After, tmpPath); err != nil {
		return abort(err)
	}
	if err := file.Chmod(0o600); err != nil {
		return abort(&OpError{Op: "chmod-temp", Path: tmpPath, Err: err})
	}
	if err := fs.checkpoint(OpFsync, Before, tmpPath); err != nil {
		return abort(err)
	}
	if err := file.Sync(); err != nil {
		return abort(&OpError{Op: "fsync-temp", Path: tmpPath, Err: err})
	}
	if err := fs.checkpoint(OpFsync, After, tmpPath); err != nil {
		return abort(err)
	}
	if err := closeFile(); err != nil {
		return abort(&OpError{Op: "close-temp", Path: tmpPath, Err: err})
	}
	if err := fs.owner.chown(fs, tmpPath); err != nil {
		if !isPowerCut(err) {
			cleanup()
		}
		return err
	}
	if err := fs.checkpoint(OpRename, Before, finalPath); err != nil {
		if !isPowerCut(err) {
			cleanup()
		}
		return err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		cleanup()
		return &OpError{Op: "rename", Path: finalPath, Err: err}
	}
	renamed = true
	// Once rename succeeds the new complete file is visible; an injected crash
	// here must leave it in place and only skip the parent fsync.
	if err := fs.checkpoint(OpRename, After, finalPath); err != nil {
		return err
	}
	if err := fs.SyncDir(dir); err != nil {
		return err
	}
	return nil
}

// AppendLine appends one complete line (including its trailing LF) to a
// protected append-only file and fsyncs it. It does not interpret the line.
func (fs *rawFS) AppendLine(path string, line []byte) error {
	if len(line) == 0 || line[len(line)-1] != '\n' {
		return &OpError{Op: "append-line", Path: path, Err: fmt.Errorf("line must end with LF")}
	}
	if err := fs.checkpoint(OpOpen, Before, path); err != nil {
		return err
	}
	flags := syscall.O_WRONLY | syscall.O_APPEND | syscall.O_CREAT | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Open(path, flags, 0o600)
	if err != nil {
		return &OpError{Op: "open-append", Path: path, Err: openPathError(err)}
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	if err := fs.checkpoint(OpOpen, After, path); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return &OpError{Op: "fstat", Path: path, Err: err}
	}
	if err := verifyProtectedFileInfo(path, info, fs.owner); err != nil {
		return err
	}
	if err := fs.checkpoint(OpWrite, Before, path); err != nil {
		return err
	}
	n, err := file.Write(line)
	if err != nil {
		return &OpError{Op: "append-write", Path: path, Err: err}
	}
	if n != len(line) {
		return &OpError{Op: "append-write", Path: path, Err: ErrPartialWrite}
	}
	if err := fs.checkpoint(OpWrite, After, path); err != nil {
		return err
	}
	if err := fs.checkpoint(OpFsync, Before, path); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return &OpError{Op: "append-fsync", Path: path, Err: err}
	}
	if err := fs.checkpoint(OpFsync, After, path); err != nil {
		return err
	}
	return nil
}

// RenameEntry renames a same-parent entry (used by staging/init-swap
// transactions) and fsyncs both the source and destination parent directory.
// Fault injection brackets the rename and the parent fsyncs.
func (fs *rawFS) RenameEntry(oldPath, newPath string) error {
	oldParent := filepath.Dir(oldPath)
	newParent := filepath.Dir(newPath)
	if err := fs.checkpoint(OpRename, Before, newPath); err != nil {
		return err
	}
	if err := os.Rename(oldPath, newPath); err != nil {
		return &OpError{Op: "rename", Path: newPath, Err: err}
	}
	if err := fs.checkpoint(OpRename, After, newPath); err != nil {
		return err
	}
	if err := fs.SyncDir(newParent); err != nil {
		return err
	}
	if oldParent != newParent {
		return fs.SyncDir(oldParent)
	}
	return nil
}

// RemoveFile removes a protected file and fsyncs its parent directory. If the
// file is already absent, the removal is an idempotent no-op (with parent
// fsync only when something was removed).
func (fs *rawFS) RemoveFile(path string) error {
	if err := fs.checkpoint(OpRemove, Before, path); err != nil {
		return err
	}
	err := os.Remove(path)
	if err != nil && !errorsIsNotExist(err) {
		return &OpError{Op: "remove", Path: path, Err: err}
	}
	if err := fs.checkpoint(OpRemove, After, path); err != nil {
		return err
	}
	if err == nil {
		return fs.SyncDir(filepath.Dir(path))
	}
	return nil
}

var tempFilePattern = regexp.MustCompile(`^\..+\.tmp-[0-9a-f]{16}$`)

// CleanupTempFiles removes leftover same-directory atomic-write temp files
// after a crash. Only names matching the store's own temp naming pattern are
// touched; unknown or unexpected files are left alone for fail-closed
// integrity handling by the caller.
func (fs *rawFS) CleanupTempFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, &OpError{Op: "read-dir", Path: dir, Err: err}
	}
	var removed []string
	for _, entry := range entries {
		if entry.IsDir() || !tempFilePattern.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if err := fs.RemoveFile(path); err != nil {
			return removed, err
		}
		removed = append(removed, entry.Name())
	}
	return removed, nil
}

func openPathError(err error) error {
	if errors.Is(err, syscall.ELOOP) {
		return ErrSymlink
	}
	return err
}

func isPowerCut(err error) bool {
	return err != nil && errors.Is(err, ErrPowerCut)
}

func errorsIsNotExist(err error) bool {
	return err != nil && errors.Is(err, os.ErrNotExist)
}
