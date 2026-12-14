package ready

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadyPathAndWriteAfterListen(t *testing.T) {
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

	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	ready, path, err := WriteAfterListen(root, listener, socketPath, "suricata", "suri-01", "alert", 4242, now)
	if err != nil {
		t.Fatalf("write after listen: %v", err)
	}
	expectedPath := filepath.Join(root, "ready", "suricata-suri-01-alert.ready")
	if path != expectedPath {
		t.Fatalf("ready path=%s want %s", path, expectedPath)
	}
	if ready.ReadyAt != "2026-12-14T10:00:00.000000Z" {
		t.Fatalf("ready_at=%s", ready.ReadyAt)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("ready mode=%v", info.Mode().Perm())
	}
	loaded, err := Read(path)
	if err != nil {
		t.Fatalf("read ready: %v", err)
	}
	if loaded.V != SchemaV1 || loaded.Engine != "suricata" || loaded.InstanceID != "suri-01" ||
		loaded.Stream != "alert" || loaded.SocketPath != socketPath || loaded.GatewayPID != 4242 ||
		loaded.SocketInode != ready.SocketInode {
		t.Fatalf("loaded ready mismatch: %+v", loaded)
	}
	raw, _ := os.ReadFile(path)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 8 {
		t.Fatalf("ready must have exactly 8 fields, got %v", fields)
	}
	entries, _ := os.ReadDir(filepath.Join(root, "ready"))
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") {
			t.Fatalf("temp ready leftover: %s", entry.Name())
		}
	}
}

func TestAcceptConnDistinguishesListenerAndConnectedSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "test.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if ok, err := IsAcceptConn(listener); err != nil || !ok {
		t.Fatalf("listener SO_ACCEPTCONN: ok=%v err=%v", ok, err)
	}
	if err := VerifyListeningListener(listener); err != nil {
		t.Fatalf("verify listener: %v", err)
	}
	client, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	serverConn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	if ok, err := IsAcceptConn(serverConn); err != nil || ok {
		t.Fatalf("accepted connection must not be listening: ok=%v err=%v", ok, err)
	}
}

func TestCleanupStaleOnlyDeletesConfirmedStale(t *testing.T) {
	root := t.TempDir()
	socketPath := filepath.Join(root, "sockets", "x.sock")
	readyPath, err := ReadyPath(root, "zeek", "zeek-01", "meta")
	if err != nil {
		t.Fatal(err)
	}
	base := Ready{
		V: SchemaV1, Engine: "zeek", InstanceID: "zeek-01", Stream: "meta",
		SocketPath: socketPath, SocketInode: 123456, GatewayPID: 999999,
		ReadyAt: "2026-12-14T10:00:00.000000Z",
	}
	if err := Write(root, readyPath, base); err != nil {
		t.Fatal(err)
	}

	// Live pid + matching inode: must not delete.
	livePid := func(pid int) bool { return pid == 999999 }
	matchingInode := func(path string) (uint64, bool) { return 123456, path == socketPath }
	removed, err := CleanupStale(root, readyPath, livePid, matchingInode)
	if err != nil || removed {
		t.Fatalf("live gateway ready must be preserved: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(readyPath); err != nil {
		t.Fatalf("ready file disappeared: %v", err)
	}

	// Dead pid: confirmed stale and removed.
	deadPid := func(int) bool { return false }
	removed, err = CleanupStale(root, readyPath, deadPid, matchingInode)
	if err != nil || !removed {
		t.Fatalf("dead pid ready must be removed: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(readyPath); !os.IsNotExist(err) {
		t.Fatalf("stale ready still exists: %v", err)
	}

	// Socket inode mismatch with live pid is also stale.
	if err := Write(root, readyPath, base); err != nil {
		t.Fatal(err)
	}
	mismatch := func(string) (uint64, bool) { return 999, true }
	removed, err = CleanupStale(root, readyPath, livePid, mismatch)
	if err != nil || !removed {
		t.Fatalf("inode mismatch ready must be removed: removed=%v err=%v", removed, err)
	}

	// Unparseable file is not confirmed stale and must not be deleted.
	if err := os.WriteFile(readyPath, []byte("not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	removed, err = CleanupStale(root, readyPath, deadPid, mismatch)
	if err != nil || removed {
		t.Fatalf("unparseable ready must not be deleted: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(readyPath); err != nil {
		t.Fatalf("unparseable ready disappeared: %v", err)
	}

	// Path outside <root>/ready must not be touched.
	outside := filepath.Join(root, "elsewhere", "x.ready")
	if err := os.MkdirAll(filepath.Dir(outside), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := CleanupStale(root, outside, deadPid, matchingInode); err == nil {
		t.Fatal("path outside ready root must be rejected")
	}
}

func TestHealthcheckNeverConnects(t *testing.T) {
	root := t.TempDir()
	socketPath := filepath.Join(root, "sockets", "x.sock")
	readyPath, err := ReadyPath(root, "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatal(err)
	}
	r := Ready{
		V: SchemaV1, Engine: "suricata", InstanceID: "suri-01", Stream: "alert",
		SocketPath: socketPath, SocketInode: 555, GatewayPID: 4242,
		ReadyAt: "2026-12-14T10:00:00.000000Z",
	}
	if err := Write(root, readyPath, r); err != nil {
		t.Fatal(err)
	}
	live := func(pid int) bool { return pid == 4242 }
	statOK := func(path string) (uint64, bool) { return 555, path == socketPath }
	if err := Healthcheck(root, readyPath, live, statOK); err != nil {
		t.Fatalf("healthcheck failed: %v", err)
	}
	if err := Healthcheck(root, readyPath, func(int) bool { return false }, statOK); err == nil {
		t.Fatal("dead pid must fail healthcheck")
	}
	if err := Healthcheck(root, readyPath, live, func(string) (uint64, bool) { return 0, false }); err == nil {
		t.Fatal("missing socket must fail healthcheck")
	}
	if err := Healthcheck(root, readyPath, live, func(string) (uint64, bool) { return 556, true }); err == nil {
		t.Fatal("inode mismatch must fail healthcheck")
	}
}

func TestWriteFailureIsReturned(t *testing.T) {
	root := t.TempDir()
	// Make <root>/ready a regular file so ready directory creation fails.
	if err := os.WriteFile(filepath.Join(root, "ready"), []byte("blocker"), 0o644); err != nil {
		t.Fatal(err)
	}
	path, err := ReadyPath(root, "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatal(err)
	}
	ready := Ready{
		V: SchemaV1, Engine: "suricata", InstanceID: "suri-01", Stream: "alert",
		SocketPath: "/run/xbits/sockets/x.sock", SocketInode: 1, GatewayPID: 2,
		ReadyAt: "2026-12-14T10:00:00.000000Z",
	}
	if err := Write(root, path, ready); err == nil {
		t.Fatal("ready write failure must be returned to abort startup")
	}
}
