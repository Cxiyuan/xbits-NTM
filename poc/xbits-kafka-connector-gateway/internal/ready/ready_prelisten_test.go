//go:build linux

package ready

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSOAcceptConnBeforeListenAndReadyNotWritten(t *testing.T) {
	dir := t.TempDir()
	socketPath := filepath.Join(dir, "not-listening.sock")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(fd) }()
	defer func() { _ = os.Remove(socketPath) }()
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: socketPath}); err != nil {
		t.Fatal(err)
	}
	listening, err := acceptConnFD(uintptr(fd))
	if err != nil || listening {
		t.Fatalf("SO_ACCEPTCONN before listen: value=%v err=%v", listening, err)
	}
	if err := syscall.Listen(fd, 4); err != nil {
		t.Fatal(err)
	}
	listening, err = acceptConnFD(uintptr(fd))
	if err != nil || !listening {
		t.Fatalf("SO_ACCEPTCONN after listen: value=%v err=%v", listening, err)
	}
	root := t.TempDir()
	readyPath, _ := ReadyPath(root, "suricata", "suri-01", "alert")
	if _, _, err := WriteAfterListen(root, nil, socketPath, "suricata", "suri-01", "alert", 4242, time.Now()); err == nil {
		t.Fatal("WriteAfterListen must fail without verified listener")
	}
	if _, err := os.Stat(readyPath); err == nil {
		t.Fatal("ready file must not be written before verified listen")
	}
}
