package probeid

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	protectedDirMode  os.FileMode = 0o700
	protectedFileMode os.FileMode = 0o600
)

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
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(f)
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
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		return failWrap(CodeConfig, "dir.fsync", syncErr)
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
