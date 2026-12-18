package store

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// instanceLock is the OS flock single-writer lifecycle lock. It never depends
// on Redis or the network. The lock file lives inside the protected state
// directory and is released when Close is called or the process exits.
type instanceLock struct {
	file *os.File
	path string
	fs   *rawFS
}

func acquireInstanceLock(root string, fs *rawFS) (*instanceLock, error) {
	path := filepath.Join(root, contract.LocalLockFile)
	if err := fs.checkpoint(OpOpen, Before, path); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &OpError{Op: "open-lock", Path: path, Err: openPathError(err)}
	}
	file := os.NewFile(uintptr(fd), path)
	if err := fs.checkpoint(OpOpen, After, path); err != nil {
		_ = file.Close()
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, &OpError{Op: "fstat-lock", Path: path, Err: err}
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, &OpError{Op: "verify-lock", Path: path, Err: ErrUnexpectedType}
	}
	if info.Mode().Perm() != 0o600 {
		_ = file.Close()
		return nil, &OpError{Op: "verify-lock", Path: path, Err: ErrPermission}
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		_ = file.Close()
		return nil, &OpError{Op: "verify-lock", Path: path, Err: ErrHardlink}
	}
	if err := fs.owner.chown(fs, path); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := checkProtectedOwner(path, info, fs.owner); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := fs.checkpoint(OpFlock, Before, path); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if err == syscall.EWOULDBLOCK || err == syscall.EAGAIN {
			return nil, &OpError{Op: "flock", Path: path, Err: ErrLockHeld}
		}
		return nil, &OpError{Op: "flock", Path: path, Err: err}
	}
	if err := fs.checkpoint(OpFlock, After, path); err != nil {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
		return nil, err
	}
	return &instanceLock{file: file, path: path, fs: fs}, nil
}

func (l *instanceLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	if err := l.fs.checkpoint(OpClose, Before, l.path); err != nil {
		return err
	}
	unlockErr := syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	closeErr := l.file.Close()
	l.file = nil
	if unlockErr != nil {
		return &OpError{Op: "unlock", Path: l.path, Err: unlockErr}
	}
	if closeErr != nil {
		return &OpError{Op: "close-lock", Path: l.path, Err: closeErr}
	}
	return nil
}
