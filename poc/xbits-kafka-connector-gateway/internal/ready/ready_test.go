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

func schemaReady(engine, instance, stream string) Ready {
	return Ready{
		V: SchemaV1, Engine: engine, InstanceID: instance, Stream: stream,
		SocketPath:  "/run/xbits/sockets/" + engine + "-" + instance + "-" + stream + ".sock",
		SocketInode: 123456, GatewayPID: 4242, ReadyAt: "2026-12-14T10:00:00Z",
	}
}

func TestR3ReadySchemaExamplesAndNegatives(t *testing.T) {
	r3 := os.Getenv("XBITS_R3_PACKAGE")
	if r3 == "" {
		r3 = "/root/xbits-NTM/local-docs/research/item105-v0.7-dataplane-batch1-review-r3"
	}
	if _, err := os.Stat(filepath.Join(r3, "xbits.socket_ready.v1.schema.json")); err != nil {
		t.Skipf("r3 package not available: %v", err)
	}
	var example Ready
	data, err := os.ReadFile(filepath.Join(r3, "examples", "socket-ready.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &example); err != nil {
		t.Fatal(err)
	}
	if err := Validate(example); err != nil {
		t.Fatalf("r3 socket-ready example invalid: %v", err)
	}
	for _, name := range []string{"socket-ready-bad-timestamp.json", "socket-ready-missing-v.json", "socket-ready-non-int-inode.json", "socket-ready-zero-pid.json"} {
		var invalid Ready
		raw, err := os.ReadFile(filepath.Join(r3, "fixtures", "negative", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &invalid); err != nil {
			continue
		}
		if err := Validate(invalid); err == nil {
			t.Fatalf("%s must fail r3 ready schema validation: %+v", name, invalid)
		}
	}
}

func TestReadyPathWriteReadAtomic(t *testing.T) {
	root := t.TempDir()
	readyPath, err := ReadyPath(root, "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatal(err)
	}
	if readyPath != filepath.Join(root, "ready", "suricata-suri-01-alert.ready") {
		t.Fatalf("ready path=%s", readyPath)
	}
	ready := schemaReady("suricata", "suri-01", "alert")
	if err := Write(root, readyPath, ready); err != nil {
		t.Fatalf("write ready: %v", err)
	}
	info, err := os.Stat(readyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("ready mode=%v", info.Mode().Perm())
	}
	loaded, err := Read(readyPath)
	if err != nil {
		t.Fatalf("read ready: %v", err)
	}
	if loaded.V != SchemaV1 || loaded.Engine != "suricata" || loaded.SocketInode != 123456 || loaded.GatewayPID != 4242 {
		t.Fatalf("loaded ready mismatch: %+v", loaded)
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
	defer func() { _ = listener.Close() }()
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
	defer func() { _ = client.Close() }()
	serverConn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = serverConn.Close() }()
	if ok, err := IsAcceptConn(serverConn); err != nil || ok {
		t.Fatalf("accepted connection must not be listening: ok=%v err=%v", ok, err)
	}
	inode, err := SocketInode(socketPath)
	if err != nil || inode == 0 {
		t.Fatalf("socket inode=%d err=%v", inode, err)
	}
}

func TestCleanupStaleOnlyDeletesConfirmedStale(t *testing.T) {
	root := t.TempDir()
	readyPath, err := ReadyPath(root, "zeek", "zeek-01", "meta")
	if err != nil {
		t.Fatal(err)
	}
	base := schemaReady("zeek", "zeek-01", "meta")
	socketPath := base.SocketPath
	if err := Write(root, readyPath, base); err != nil {
		t.Fatal(err)
	}
	livePid := func(pid int) bool { return pid == 4242 }
	matchingInode := func(path string) (uint64, bool) { return 123456, path == socketPath }
	removed, err := CleanupStale(root, readyPath, livePid, matchingInode)
	if err != nil || removed {
		t.Fatalf("live gateway ready must be preserved: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(readyPath); err != nil {
		t.Fatalf("ready file disappeared: %v", err)
	}
	removed, err = CleanupStale(root, readyPath, func(int) bool { return false }, matchingInode)
	if err != nil || !removed {
		t.Fatalf("dead pid ready must be removed: removed=%v err=%v", removed, err)
	}
	if err := Write(root, readyPath, base); err != nil {
		t.Fatal(err)
	}
	removed, err = CleanupStale(root, readyPath, livePid, func(string) (uint64, bool) { return 999, true })
	if err != nil || !removed {
		t.Fatalf("inode mismatch ready must be removed: removed=%v err=%v", removed, err)
	}
	if err := os.WriteFile(readyPath, []byte("not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	removed, err = CleanupStale(root, readyPath, func(int) bool { return false }, matchingInode)
	if err != nil || removed {
		t.Fatalf("unparseable ready must not be deleted: removed=%v err=%v", removed, err)
	}
	outside := filepath.Join(root, "elsewhere", "x.ready")
	if err := os.MkdirAll(filepath.Dir(outside), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := CleanupStale(root, outside, func(int) bool { return false }, matchingInode); err == nil {
		t.Fatal("path outside ready root must be rejected")
	}
}

func TestHealthcheckNeverConnects(t *testing.T) {
	root := t.TempDir()
	readyPath, err := ReadyPath(root, "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatal(err)
	}
	r := schemaReady("suricata", "suri-01", "alert")
	if err := Write(root, readyPath, r); err != nil {
		t.Fatal(err)
	}
	live := func(pid int) bool { return pid == 4242 }
	statOK := func(path string) (uint64, bool) { return 123456, path == r.SocketPath }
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

func TestWriteFailureIsFailClosed(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "ready"), []byte("blocker"), 0o644); err != nil {
		t.Fatal(err)
	}
	path, err := ReadyPath(root, "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(root, path, schemaReady("suricata", "suri-01", "alert")); err == nil {
		t.Fatal("ready write failure must be returned to abort startup")
	}
	if _, _, err := WriteAfterListen(root, nil, "/run/xbits/sockets/suricata-suri-01-alert.sock", "suricata", "suri-01", "alert", 4242, time.Now()); err == nil {
		t.Fatal("WriteAfterListen must fail without verified listener")
	}
}
