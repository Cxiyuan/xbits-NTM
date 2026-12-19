package probeid

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	protectedDirMode  os.FileMode = 0o700
	protectedFileMode os.FileMode = 0o600
)

// DirSyncError means rename completed but the parent directory fsync failed:
// the new bytes are on disk and callers that need commit semantics must treat
// the operation as committed with a warning.
type DirSyncError struct{ Err error }

func (e *DirSyncError) Error() string { return "directory fsync after rename failed: " + e.Err.Error() }
func (e *DirSyncError) Unwrap() error { return e.Err }

var fsyncDirFile = func(f *os.File) error { return f.Sync() }

func randomSuffix() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", failWrap(CodeConfig, "random", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// ensureProtectedDir creates or validates a 0700, non-symlink directory.
func ensureProtectedDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, protectedDirMode); mkErr != nil {
			return failWrap(CodeConfig, "directory", mkErr)
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return failWrap(CodeConfig, "directory", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return failDetail(CodeConfig, "directory", "not_a_plain_directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		if chErr := os.Chmod(dir, protectedDirMode); chErr != nil {
			return failWrap(CodeConfig, "directory.mode", chErr)
		}
	}
	if os.Geteuid() == 0 {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != 0 {
			return failDetail(CodeConfig, "directory.owner", "not_root")
		}
	}
	return nil
}

// checkProtectedFile validates 0600, single-link, regular, non-symlink files.
// When running as root, ownership must be root. Tests run unprivileged and are
// allowed to own their temporary files.
func checkProtectedFile(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return failDetail(CodeKeyPermission, "file", "symlink")
	}
	if !info.Mode().IsRegular() {
		return failDetail(CodeKeyPermission, "file", "not_regular")
	}
	if info.Mode().Perm() != protectedFileMode {
		return failDetail(CodeKeyPermission, "file", "mode_not_0600")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Nlink != 1 {
			return failDetail(CodeKeyPermission, "file", "link_count")
		}
		if os.Geteuid() == 0 && int(st.Uid) != 0 {
			return failDetail(CodeKeyPermission, "file", "owner_not_root")
		}
	}
	return nil
}

// readFileNoFollow reads regular file bytes without following a symlink.
// Callers wrap the error with their own domain code.
func readFileNoFollow(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := protectedMetadata(path, info); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// protectedMetadata enforces regular, 0600, nlink=1 and the effective owner.
// Production (euid 0) requires root ownership; an unprivileged test process
// must own its temporary file. Anything else fails closed.
func protectedMetadata(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if info.Mode().Perm() != protectedFileMode {
		return errors.New("mode is not 0600")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("missing stat metadata")
	}
	if st.Nlink != 1 {
		return errors.New("link count is not 1")
	}
	if strings.HasPrefix(path, "/var/lib/xbits-ntm/") {
		if int(st.Uid) != 0 {
			return errors.New("owner is not root")
		}
	} else if os.Geteuid() == 0 {
		if int(st.Uid) != 0 {
			return errors.New("owner is not root")
		}
	} else if int(st.Uid) != os.Geteuid() {
		return errors.New("owner is not the process user")
	}
	return nil
}

func openProtectedWritable(path string) (int, error) {
	return syscall.Open(path, syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

func syncDirPath(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := fsyncDirFile(f)
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// readProtectedFile reads a protected file without following symlinks.
func readProtectedFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, failWrap(CodeKeyLoad, "file", err)
	}
	if err := checkProtectedFile(path, info); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, failWrap(CodeKeyLoad, "file.open", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, failWrap(CodeKeyLoad, "file.read", err)
	}
	return data, nil
}

// atomicWriteProtected writes complete bytes with temp -> fsync -> rename ->
// fsync(parent). The final path is either absent/unchanged or entirely new.
func atomicWriteProtected(path string, data []byte) error {
	dir := filepath.Dir(path)
	name := filepath.Base(path)
	if name == "." || name == ".." || name == "" {
		return fail(CodeConfig, "file.name")
	}
	if err := ensureProtectedDir(dir); err != nil {
		return err
	}
	suffix, err := randomSuffix()
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+name+".tmp-"+suffix)
	fd, err := syscall.Open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(protectedFileMode))
	if err != nil {
		return failWrap(CodeConfig, "file.temp", err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	closed := false
	closeIt := func() error {
		if closed {
			return nil
		}
		closed = true
		return f.Close()
	}
	cleanup := func() { _ = os.Remove(tmp) }
	if err := f.Chmod(protectedFileMode); err != nil {
		_ = closeIt()
		cleanup()
		return failWrap(CodeConfig, "file.chmod", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = closeIt()
		cleanup()
		return failWrap(CodeConfig, "file.write", err)
	}
	if err := f.Sync(); err != nil {
		_ = closeIt()
		cleanup()
		return failWrap(CodeConfig, "file.fsync", err)
	}
	if err := closeIt(); err != nil {
		cleanup()
		return failWrap(CodeConfig, "file.close", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return failWrap(CodeConfig, "file.rename", err)
	}
	dfd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return failWrap(CodeConfig, "dir.open", err)
	}
	df := os.NewFile(uintptr(dfd), dir)
	syncErr := fsyncDirFile(df)
	closeErr := df.Close()
	if syncErr != nil {
		// The rename already happened. Read the final bytes back before
		// deciding committed-with-warning versus a hard failure.
		got, readErr := readFileNoFollow(path)
		if readErr != nil || !bytes.Equal(got, data) {
			if readErr != nil {
				return failWrap(CodeConfig, "dir.fsync.readback", readErr)
			}
			return fail(CodeConfig, "dir.fsync.readback_mismatch")
		}
		return &DirSyncError{Err: syncErr}
	}
	if closeErr != nil {
		return failWrap(CodeConfig, "dir.close", closeErr)
	}
	return nil
}

type fileLock struct {
	file *os.File
}

func acquireLock(path string) (*fileLock, error) {
	if err := ensureProtectedDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(protectedFileMode))
	if err != nil {
		return nil, failWrap(CodeConfig, "lock.open", err)
	}
	f := os.NewFile(uintptr(fd), path)
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, failWrap(CodeConfig, "lock.flock", err)
	}
	return &fileLock{file: f}, nil
}

func (l *fileLock) release() {
	if l == nil || l.file == nil {
		return
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
