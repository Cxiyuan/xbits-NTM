//go:build !unix

package suppress

import "os"

func overrideOwnerAllowed(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
