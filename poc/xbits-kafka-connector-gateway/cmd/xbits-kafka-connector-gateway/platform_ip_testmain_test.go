package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "connector-platform-ip-*")
	if err != nil {
		panic(err)
	}
	platformIPFile = filepath.Join(dir, "platform-ip")
	if err := os.WriteFile(platformIPFile, []byte("203.0.113.5\n"), 0o640); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
