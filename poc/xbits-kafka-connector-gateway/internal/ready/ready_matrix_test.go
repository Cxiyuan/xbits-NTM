//go:build linux

package ready

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSOAcceptConnBeforeListenAndReadyNotWrittenEarly(t *testing.T) {
	dir := t.TempDir()
	socketPath := filepath.Join(dir, "not-yet-listening.sock")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer syscall.Close(fd)
	defer os.Remove(socketPath)
	address := &syscall.SockaddrUnix{Name: socketPath}
	if err := syscall.Bind(fd, address); err != nil {
		t.Fatalf("bind: %v", err)
	}
	// Before listen(), SO_ACCEPTCONN must be false (ready must not be written).
	listening, err := acceptConnFD(uintptr(fd))
	if err != nil {
		t.Fatalf("acceptConnFD before listen: %v", err)
	}
	if listening {
		t.Fatal("SO_ACCEPTCONN must be false before listen()")
	}
	if err := syscall.Listen(fd, 4); err != nil {
		t.Fatalf("listen: %v", err)
	}
	listening, err = acceptConnFD(uintptr(fd))
	if err != nil || !listening {
		t.Fatalf("SO_ACCEPTCONN after listen: value=%v err=%v", listening, err)
	}

	// WriteAfterListen refuses a nil/non-listening listener and writes nothing.
	root := t.TempDir()
	readyPath, err := ReadyPath(root, "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := WriteAfterListen(root, nil, socketPath, "suricata", "suri-01", "alert", 4242, time.Now()); err == nil {
		t.Fatal("WriteAfterListen must fail without a verified listening listener")
	}
	if _, err := os.Stat(readyPath); !os.IsNotExist(err) {
		t.Fatalf("ready file must not exist after pre-listen failure: %v", err)
	}
}

func TestWriteAfterListenFailureIsFailClosed(t *testing.T) {
	root := t.TempDir()
	socketPath := filepath.Join(root, "sockets", "suri-alert.sock")
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o755); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Block the ready directory so writing must fail.
	if err := os.WriteFile(filepath.Join(root, "ready"), []byte("blocker"), 0o644); err != nil {
		t.Fatal(err)
	}
	readyPath, err := ReadyPath(root, "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := WriteAfterListen(root, listener, socketPath, "suricata", "suri-01", "alert", 4242, time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("ready write failure must be returned so startup exits (fail-closed)")
	}
	if _, err := os.Stat(readyPath); err == nil {
		t.Fatal("no ready file may be left on write failure")
	}
}

func TestCleanupStalePreservesLiveGatewayAndDeletesMissingSocketInode(t *testing.T) {
	root := t.TempDir()
	readyPath, err := ReadyPath(root, "zeek", "zeek-01", "meta")
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(root, "sockets", "zeek-meta.sock")
	base := Ready{
		V: SchemaV1, Engine: "zeek", InstanceID: "zeek-01", Stream: "meta",
		SocketPath: socketPath, SocketInode: 424242, GatewayPID: 7777,
		ReadyAt: "2026-12-14T10:00:00.000000Z",
	}
	if err := Write(root, readyPath, base); err != nil {
		t.Fatal(err)
	}
	livePid := func(pid int) bool { return pid == 7777 }
	matchingInode := func(path string) (uint64, bool) { return 424242, path == socketPath }

	// Live gateway with matching socket inode: never delete.
	removed, err := CleanupStale(root, readyPath, livePid, matchingInode)
	if err != nil || removed {
		t.Fatalf("live gateway ready deleted: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(readyPath); err != nil {
		t.Fatalf("live gateway ready file missing: %v", err)
	}

	// Live pid but socket inode missing is confirmed stale (contract allows delete).
	removed, err = CleanupStale(root, readyPath, livePid, func(string) (uint64, bool) { return 0, false })
	if err != nil || !removed {
		t.Fatalf("ready with missing socket inode should be removed: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(readyPath); !os.IsNotExist(err) {
		t.Fatalf("stale ready still exists: %v", err)
	}
}
