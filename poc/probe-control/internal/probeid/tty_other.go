//go:build !linux

package probeid

import "os"

// IsTerminal is a conservative fallback outside Linux: no terminal is assumed.
func IsTerminal(f *os.File) bool { return false }
