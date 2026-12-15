//go:build linux

package scope

import (
	"fmt"
	"path/filepath"
	"syscall"
)

const tmpfsMagic = 0x01021994

// CheckTmpfs verifies that path is on a tmpfs filesystem. Payload-free seq
// checkpoints must live on tmpfs under /run/xbits, never on disk.
func CheckTmpfs(path string) error {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return fmt.Errorf("statfs %s: %w", path, err)
	}
	if int64(stat.Type) != int64(tmpfsMagic) {
		return fmt.Errorf("%s is not tmpfs (fstype magic=0x%x)", path, stat.Type)
	}
	return nil
}

// CheckpointFilesystem probes the actual filesystem type backing path. It
// returns "tmpfs" only when statfs reports the tmpfs magic; all other
// filesystems return "non-tmpfs" (never a hard-coded claim).
func CheckpointFilesystem(path string) string {
	probe := path
	for {
		var stat syscall.Statfs_t
		if err := syscall.Statfs(probe, &stat); err == nil {
			if int64(stat.Type) == int64(tmpfsMagic) {
				return "tmpfs"
			}
			return "non-tmpfs"
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return "unknown"
		}
		probe = parent
	}
}
