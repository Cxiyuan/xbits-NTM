package ingress

import (
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

func currentGroupName() (string, error) {
	grp, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		return "", err
	}
	return grp.Name, nil
}

func TestSocketGroupForBinding(t *testing.T) {
	cases := []struct {
		engine, stream, want string
	}{
		{"zeek", "meta", "xbits-io-zeek"},
		{"zeek", "raw", "xbits-io-zeek"},
		{"ndpi", "hint", "xbits-io-ndpi"},
		{"suricata", "alert", "xbits-io-suricata"},
		{"recorder", "suppress_audit", "xbits"},
		{"gateway", "control_metric", "xbits"},
		{"recorder", "other", "xbits"},
	}
	for _, tc := range cases {
		got, err := SocketGroupForBinding(tc.engine, tc.stream)
		if err != nil {
			t.Fatalf("%s/%s: %v", tc.engine, tc.stream, err)
		}
		if got != tc.want {
			t.Fatalf("%s/%s group=%q want %q", tc.engine, tc.stream, got, tc.want)
		}
	}
	if _, err := SocketGroupForBinding("unknown", "x"); err == nil {
		t.Fatal("unknown engine must not get a socket group")
	}
}

func TestListenSetsRequiredGroupAndMode(t *testing.T) {
	group := testCurrentGroup(t)
	gid, err := ResolveSocketGroup(group)
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(t.TempDir(), "grouped.sock")
	listener, err := Listen(socketPath, 0o660, group)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	info, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Fatalf("mode=%04o want 0660", info.Mode().Perm())
	}
	stat := info.Sys().(*syscall.Stat_t)
	if int(stat.Gid) != gid {
		t.Fatalf("gid=%d want %d (%s)", stat.Gid, gid, group)
	}
	if listener.Group != group || listener.GID != gid {
		t.Fatalf("listener group metadata=%q/%d want %q/%d", listener.Group, listener.GID, group, gid)
	}
}

func TestListenMissingGroupFailsClosed(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "missing-group.sock")
	if _, err := Listen(socketPath, 0o660, "xbits-io-does-not-exist-group"); err == nil {
		t.Fatal("missing socket group must fail closed")
	}
	if _, err := os.Lstat(socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed listen must not leave socket behind: err=%v", err)
	}
}

func TestListenDatagramSetsRequiredGroupAndMode(t *testing.T) {
	group := testCurrentGroup(t)
	gid, err := ResolveSocketGroup(group)
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(t.TempDir(), "grouped-dgram.sock")
	listener, err := ListenDatagram(socketPath, 0o660, group)
	if err != nil {
		t.Fatalf("listen datagram: %v", err)
	}
	defer func() { _ = listener.Close() }()
	info, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Fatalf("mode=%04o want 0660", info.Mode().Perm())
	}
	if int(info.Sys().(*syscall.Stat_t).Gid) != gid {
		t.Fatalf("gid=%d want %d", info.Sys().(*syscall.Stat_t).Gid, gid)
	}
	client, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socketPath, Net: "unixgram"})
	if err != nil {
		t.Fatalf("dial datagram: %v", err)
	}
	_ = client.Close()
}

func TestGatewayDataSocketGroupMatchesBindingEngine(t *testing.T) {
	table := routing.NewTable()
	binding := routing.SourceBinding{
		SourceID: "zeek-meta", ProbeID: "probe-review-01", Iface: "eth0",
		Engine: "zeek", Stream: "meta", PayloadSchemaVersion: "zeek.json.v9",
		InstanceID: "zeek-01", CapturePointID: "cp-review-01",
		Framing:    routing.FramingLengthPrefixU32BE,
		SocketPath: "/run/xbits/sockets/zeek-zeek-01-meta.sock", PeerUID: 1001,
	}
	if err := table.AddBinding(binding); err != nil {
		t.Fatal(err)
	}
	group, err := SocketGroupForBinding(binding.Engine, binding.Stream)
	if err != nil || group != "xbits-io-zeek" {
		t.Fatalf("zeek binding group=%q err=%v", group, err)
	}
}

func TestServerRejectsWrongUIDWithoutBinding(t *testing.T) {
	group := testCurrentGroup(t)
	socketPath := filepath.Join(t.TempDir(), "server.sock")
	listener, err := Listen(socketPath, 0o660, group)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	binding := routing.SourceBinding{
		SourceID: "zeek-meta", ProbeID: "probe-review-01", Iface: "eth0",
		Engine: "zeek", Stream: "meta", PayloadSchemaVersion: "zeek.json.v9",
		InstanceID: "01", CapturePointID: "cp-review-01",
		Framing:    routing.FramingLengthPrefixU32BE,
		SocketPath: socketPath, PeerUID: uint32(os.Getuid()) + 1,
	}
	table := routing.NewTable()
	if err := table.AddBinding(binding); err != nil {
		t.Fatal(err)
	}
	server := &Server{Listener: listener, Bindings: table}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	client, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if server.AcceptTotal.Load() >= 1 && server.AuthFailedTotal.Load() >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if server.AuthFailedTotal.Load() != 1 || server.AcceptTotal.Load() != 1 {
		t.Fatalf("wrong UID must be rejected after SO_PEERCRED: accept=%d auth_failed=%d",
			server.AcceptTotal.Load(), server.AuthFailedTotal.Load())
	}
	cancel()
	_ = client.Close()
	_ = listener.Close()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("server exited with unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not stop after cancel")
	}
}
