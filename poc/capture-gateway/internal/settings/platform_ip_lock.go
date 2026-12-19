package settings

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// lockPlatformIPFile takes the cross-process exclusive lock for the single
// platform-IP save transaction. A busy lock is reported immediately; callers
// never queue and retry.
func lockPlatformIPFile(path string) (func(), error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, ErrStoreUnavailable
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return nil, ErrStoreUnavailable
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, ErrStoreUnavailable
	}
	file, err := os.OpenFile(filepath.Join(dir, ".platform-ip.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrPlatformIPBusy
		}
		return nil, ErrStoreUnavailable
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}
