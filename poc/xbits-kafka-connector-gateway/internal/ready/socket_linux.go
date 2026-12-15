//go:build linux

package ready

import "syscall"

func acceptConnFD(fd uintptr) (bool, error) {
	value, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	if err != nil {
		return false, err
	}
	return value == 1, nil
}
