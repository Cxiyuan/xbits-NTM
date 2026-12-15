package ingress

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

func TestDatagramListenerExactUIDAndFrame(t *testing.T) {
	dir := t.TempDir()
	socketPath := filepath.Join(dir, "datagram.sock")
	group := testCurrentGroup(t)
	listener, err := ListenDatagram(socketPath, 0o660, group)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	info, err := os.Stat(socketPath)
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("datagram socket mode=%v err=%v", info.Mode(), err)
	}
	client, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socketPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	payload := []byte(`{"datagram":true}`)
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	data, truncated, credentials, err := listener.Receive(1024)
	if err != nil {
		t.Fatal(err)
	}
	if truncated || string(data) != string(payload) {
		t.Fatalf("datagram=%q truncated=%v", data, truncated)
	}
	if credentials.UID != uint32(os.Getuid()) {
		t.Fatalf("SO_PEERCRED/SCM UID=%d want %d", credentials.UID, os.Getuid())
	}
	binding := testBinding(routing.FramingDatagram)
	frame, err := DecodeDatagramFrame(data, binding, DefaultLimits())
	if err != nil || string(frame.Payload) != string(payload) {
		t.Fatalf("decode datagram frame=%+v err=%v", frame, err)
	}
}
