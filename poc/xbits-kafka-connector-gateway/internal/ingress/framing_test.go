package ingress

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

func testBinding(framing routing.Framing) *routing.SourceBinding {
	return &routing.SourceBinding{
		SourceID: "suri-alert-src", ProbeID: "probe-review-01", Iface: "eth0",
		Engine: "suricata", Stream: "alert", PayloadSchemaVersion: "suricata.eve.v8",
		InstanceID: "suri-01", CapturePointID: "cp-review-01", Framing: framing,
		SocketPath: "/run/xbits/sockets/suricata-suri-01-alert.sock", PeerUID: 1001,
	}
}

func newlinePayload(data []byte) []byte {
	return append(append([]byte(nil), data...), '\n')
}

func lengthPrefixedPayload(data []byte) []byte {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(data)))
	return append(header[:], data...)
}

func TestNewlineRawFramingPreservesCRAndDelimiter(t *testing.T) {
	binding := testBinding(routing.FramingNewline)
	payload := []byte(`{"event_type":"alert","note":"cr-preserved"}` + "\r")
	reader := bufio.NewReader(bytes.NewReader(newlinePayload(payload)))
	frame, err := ReadFrame(reader, binding, DefaultLimits())
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if !bytes.Equal(frame.Payload, payload) {
		t.Fatalf("payload changed: got %q want %q", frame.Payload, payload)
	}
	if frame.PayloadBytes != len(payload) {
		t.Fatalf("payload bytes=%d want %d", frame.PayloadBytes, len(payload))
	}
	sum := sha256.Sum256(payload)
	if frame.PayloadSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("payload sha mismatch: %s", frame.PayloadSHA256)
	}
	if _, err := ReadFrame(reader, binding, DefaultLimits()); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestLengthPrefixRawFramingMultipleFrames(t *testing.T) {
	binding := testBinding(routing.FramingLengthPrefixU32BE)
	payload1 := []byte(`{"one": 1}` + "\n embedded newline")
	payload2 := []byte(`{"two": 2}`)
	stream := append(lengthPrefixedPayload(payload1), lengthPrefixedPayload(payload2)...)
	reader := bufio.NewReader(bytes.NewReader(stream))
	f1, err := ReadFrame(reader, binding, DefaultLimits())
	if err != nil || !bytes.Equal(f1.Payload, payload1) {
		t.Fatalf("frame1=%+v err=%v", f1, err)
	}
	f2, err := ReadFrame(reader, binding, DefaultLimits())
	if err != nil || !bytes.Equal(f2.Payload, payload2) {
		t.Fatalf("frame2=%+v err=%v", f2, err)
	}
}

func TestFramingTruncatedOversizedAndDatagram(t *testing.T) {
	bindingNewline := testBinding(routing.FramingNewline)
	limits := DefaultLimits()
	limits.MaxPayloadBytes = 4
	limits.MaxFrameBytes = 4

	var fe *FrameError
	// Truncated newline (no LF).
	if _, err := ReadFrame(bufio.NewReader(bytes.NewReader([]byte("partial"))), bindingNewline, DefaultLimits()); !errors.As(err, &fe) || fe.Reason != "truncated_frame" {
		t.Fatalf("newline truncated err=%v", err)
	}
	// Oversized newline drains to LF and resyncs on next frame.
	stream := append([]byte("too-long\n"), []byte("ok\n")...)
	reader := bufio.NewReader(bytes.NewReader(stream))
	if _, err := ReadFrame(reader, bindingNewline, limits); !errors.As(err, &fe) || fe.Reason != "oversized_frame" {
		t.Fatalf("newline oversized err=%v", err)
	}
	next, err := ReadFrame(reader, bindingNewline, limits)
	if err != nil || string(next.Payload) != "ok" {
		t.Fatalf("newline resync err=%v next=%+v", err, next)
	}
	// length_prefix short header/short body/oversized N.
	bindingLP := testBinding(routing.FramingLengthPrefixU32BE)
	if _, err := ReadFrame(bufio.NewReader(bytes.NewReader([]byte{0, 0})), bindingLP, limits); !errors.As(err, &fe) || fe.Reason != "truncated_frame" {
		t.Fatalf("short length header err=%v", err)
	}
	if _, err := ReadFrame(bufio.NewReader(bytes.NewReader([]byte{0, 0, 0, 8, 1, 2, 3})), bindingLP, DefaultLimits()); !errors.As(err, &fe) || fe.Reason != "truncated_frame" {
		t.Fatalf("short length body err=%v", err)
	}
	if _, err := ReadFrame(bufio.NewReader(bytes.NewReader([]byte{0, 0, 0, 9, 1, 2, 3})), bindingLP, limits); !errors.As(err, &fe) || fe.Reason != "oversized_frame" {
		t.Fatalf("oversized length prefix err=%v", err)
	}
	// datagram one frame = whole datagram, oversized rejected.
	bindingDG := testBinding(routing.FramingDatagram)
	frame, err := DecodeDatagramFrame([]byte(`{"hint":true}`), bindingDG, DefaultLimits())
	if err != nil || string(frame.Payload) != `{"hint":true}` {
		t.Fatalf("datagram decode err=%v frame=%+v", err, frame)
	}
	if _, err := DecodeDatagramFrame([]byte("12345"), bindingDG, limits); !errors.As(err, &fe) || fe.Reason != "oversized_frame" {
		t.Fatalf("oversized datagram err=%v", err)
	}
}

func TestListenerPeerCredentialsExactUIDAndBindingLookup(t *testing.T) {
	root := t.TempDir()
	socketPath := filepath.Join(root, "test.sock")
	group := testCurrentGroup(t)
	listener, err := Listen(socketPath, 0o660, group)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	info, err := os.Stat(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o660 {
		t.Fatalf("unexpected socket mode %v", info.Mode())
	}
	client, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	serverConn, credentials, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = serverConn.Close() }()
	if credentials.UID != uint32(os.Getuid()) {
		t.Fatalf("SO_PEERCRED UID=%d want %d", credentials.UID, os.Getuid())
	}
	table := routing.NewTable()
	binding := routing.SourceBinding{
		SourceID: "s", ProbeID: "probe-review-01", Iface: "eth0", Engine: "suricata", Stream: "alert",
		PayloadSchemaVersion: "suricata.eve.v8", InstanceID: "suri-01", CapturePointID: "cp-review-01",
		Framing: routing.FramingNewline, SocketPath: socketPath, PeerUID: 1001,
	}
	if binding.PeerUID == credentials.UID {
		binding.PeerUID = credentials.UID + 1
	}
	if err := table.AddBinding(binding); err != nil {
		t.Fatal(err)
	}
	if _, ok := table.LookupBinding(socketPath, binding.PeerUID); !ok {
		t.Fatal("exact socket+UID binding lookup failed")
	}
	if _, ok := table.LookupBinding(socketPath, binding.PeerUID+1); ok {
		t.Fatal("wrong UID must not resolve binding")
	}
	var authErr *AuthError
	if _, err := AuthenticatePeer(serverConn, uint32(os.Getuid())+1); !errors.As(err, &authErr) {
		t.Fatalf("wrong UID must fail AuthError, got %v", err)
	}
}

func testCurrentGroup(t *testing.T) string {
	t.Helper()
	group, err := currentGroupName()
	if err != nil {
		t.Fatalf("resolve current gid group: %v", err)
	}
	return group
}
