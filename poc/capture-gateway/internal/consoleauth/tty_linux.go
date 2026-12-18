//go:build linux

package consoleauth

import (
	"os"
	"syscall"
	"unsafe"
)

// isActiveTTY reports whether the open file is a real, active terminal by
// asking the kernel for its termios settings (TCGETS). A redirect, a stale
// /dev/console symlink target, a pipe or a regular file all fail the ioctl, so
// a token "delivered" to an unreadable target is never reported as delivered.
func isActiveTTY(file *os.File) bool {
	if file == nil {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall6(
		syscall.SYS_IOCTL,
		file.Fd(),
		uintptr(syscall.TCGETS),
		uintptr(unsafe.Pointer(&termios)),
		0, 0, 0,
	)
	return errno == 0
}
