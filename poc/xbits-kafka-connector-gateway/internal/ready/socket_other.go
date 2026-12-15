//go:build !linux

package ready

import "errors"

func acceptConnFD(uintptr) (bool, error) {
	return false, errors.New("SO_ACCEPTCONN check is only implemented on Linux")
}
