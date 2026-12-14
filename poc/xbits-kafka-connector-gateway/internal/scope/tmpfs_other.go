//go:build !linux

package scope

import "errors"

// CheckTmpfs is only implemented on Linux; TODO(impl) for other targets.
func CheckTmpfs(string) error {
	return errors.New("tmpfs check is only implemented on Linux")
}
