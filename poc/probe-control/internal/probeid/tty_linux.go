//go:build linux

package probeid

import (
	"os"
	"syscall"
	"unsafe"
)

// IsTerminal reports whether f is a terminal (TCGETS succeeds). It is used so a
// redirected /dev/console is never mistaken for an active console delivery.
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&termios)), 0, 0, 0)
	return errno == 0
}
