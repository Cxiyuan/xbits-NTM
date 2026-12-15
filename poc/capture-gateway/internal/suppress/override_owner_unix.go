//go:build unix

package suppress

import (
	"os"
	"syscall"
)

type syscallStat = syscall.Stat_t

func overrideOwnerAllowed(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	euid := uint32(os.Geteuid())
	return stat.Uid == 0 || stat.Uid == euid
}
