//go:build linux

package scope

import (
	"fmt"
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
