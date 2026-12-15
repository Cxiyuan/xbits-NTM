//go:build !unix

package suppress

import (
	"os"
	"time"
)

type syscallStat struct{}

func overrideOwnerAllowed(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

var _ = time.Time{}
