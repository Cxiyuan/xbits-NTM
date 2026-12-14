package ingress

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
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
		SourceID:             "suri-alert-src",
		ProbeID:              "probe-review-01",
		Iface:                "eth0",
		Engine:               "suricata",
		Stream:               "alert",
		PayloadSchemaVersion: "suricata.eve.v8",
		InstanceID:           "suri-01",
		CapturePointID:       "cp-review-01",
		Framing:              framing,
		SocketPath:           "/run/xbits/sockets/suricata-suri-01-alert.sock",
		PeerUID:              1001,
	}
}

func validMeta(eventTS *string) Meta {
	return Meta{
		V:               MetaSchemaV1,
		CaptureTS:       "2026-12-14T10:00:01.100003000Z",
		TimestampSource: "SW",
		CaptureTSMeta: CaptureTSMeta{
			Origin:          "tp_status_ts_software",
			Timezone:        "UTC",
			Precision:       "ns",
			SourcePrecision: "ns",
			Normalization:   "floor_to_ns",
		},
		EventTS: eventTS,
		Source: MetaSource{
			Engine:         "suricata",
			Stream:         "alert",
			InstanceID:     "suri-01",
			CapturePointID: "cp-review-01",
		},
		SourceSeq: 17,
	}
}

func buildFrame(t *testing.T, meta any, payload []byte, framing routing.Framing) []byte {
	t.Helper()
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("marshal meta: %v", err)
	}
	var buffer bytes.Buffer
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(metaBytes)))
	buffer.Write(length[:])
	buffer.Write(metaBytes)
	switch framing {
	case routing.FramingNewline:
		buffer.Write(payload)
		buffer.WriteByte('\n')
	case routing.FramingLengthPrefixU32BE:
		binary.BigEndian.PutUint32(length[:], uint32(len(payload)))
		buffer.Write(length[:])
		buffer.Write(payload)
	default:
		t.Fatalf("unsupported framing %s", framing)
	}
	return buffer.Bytes()
}

func TestReadFrameNewlinePreservesPayloadBytes(t *testing.T) {
	binding := testBinding(routing.FramingNewline)
	eventTS := "2026-12-14T10:00:01.100000000Z"
	meta := validMeta(&eventTS)
	payload := []byte(`{"event_type":"alert","note":"trailing-cr-not-stripped"}` + "\r")
	framer := buildFrame(t, meta, payload, binding.Framing)

	reader := bufio.NewReader(bytes.NewReader(framer))
	frame, err := ReadFrameWithMeta(reader, binding, DefaultLimits())
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if !bytes.Equal(frame.Payload, payload) {
		t.Fatalf("payload changed: got %q want %q", frame.Payload, payload)
	}
	if len(frame.Payload) != len(payload) || frame.PayloadBytes != len(payload) {
		t.Fatalf("payload length mismatch: %d", frame.PayloadBytes)
	}
	sum := sha256.Sum256(payload)
	if frame.PayloadSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("payload sha mismatch: %s", frame.PayloadSHA256)
	}
	if frame.Meta == nil || frame.Meta.Source.InstanceID != "suri-01" || frame.Meta.CaptureTS != meta.CaptureTS {
		t.Fatalf("meta mismatch: %+v", frame.Meta)
	}
	if _, err := ReadFrameWithMeta(reader, binding, DefaultLimits()); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after single frame, got %v", err)
	}
}

func TestReadFrameLengthPrefixAndMultipleFrames(t *testing.T) {
	binding := testBinding(routing.FramingLengthPrefixU32BE)
	meta := validMeta(nil)
	payload1 := []byte(`{"one": 1}` + "\n embedded newline")
	payload2 := []byte(`{"two": 2}`)
	var stream []byte
	stream = append(stream, buildFrame(t, meta, payload1, binding.Framing)...)
	stream = append(stream, buildFrame(t, meta, payload2, binding.Framing)...)

	reader := bufio.NewReader(bytes.NewReader(stream))
	frame1, err := ReadFrameWithMeta(reader, binding, DefaultLimits())
	if err != nil {
		t.Fatalf("frame1: %v", err)
	}
	if !bytes.Equal(frame1.Payload, payload1) {
		t.Fatalf("frame1 payload mismatch")
	}
	frame2, err := ReadFrameWithMeta(reader, binding, DefaultLimits())
	if err != nil {
		t.Fatalf("frame2: %v", err)
	}
	if !bytes.Equal(frame2.Payload, payload2) {
		t.Fatalf("frame2 payload mismatch")
	}
}

func TestFramingErrors(t *testing.T) {
	bindingNewline := testBinding(routing.FramingNewline)
	meta := validMeta(nil)
	metaBytes, _ := json.Marshal(meta)

	// Truncated newline frame (no delimiter).
	var truncated bytes.Buffer
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(metaBytes)))
	truncated.Write(length[:])
	truncated.Write(metaBytes)
	truncated.WriteString("partial")
	_, err := ReadFrameWithMeta(bufio.NewReader(bytes.NewReader(truncated.Bytes())), bindingNewline, DefaultLimits())
	var frameErr *FrameError
	if !errors.As(err, &frameErr) || frameErr.Reason != "truncated_frame" {
		t.Fatalf("newline truncated: got %v", err)
	}

	// Oversized newline frame then a valid frame for resync.
	limits := DefaultLimits()
	limits.MaxPayloadBytes = 4
	limits.MaxFrameBytes = 4
	stream := buildFrame(t, meta, []byte("too-long"), bindingNewline.Framing)
	stream = append(stream, buildFrame(t, meta, []byte("ok"), bindingNewline.Framing)...)
	reader := bufio.NewReader(bytes.NewReader(stream))
	_, err = ReadFrameWithMeta(reader, bindingNewline, limits)
	if !errors.As(err, &frameErr) || frameErr.Reason != "oversized_frame" {
		t.Fatalf("newline oversized: got %v", err)
	}
	next, err := ReadFrameWithMeta(reader, bindingNewline, limits)
	if err != nil || string(next.Payload) != "ok" {
		t.Fatalf("newline resync failed: %v frame=%+v", err, next)
	}

	// length_prefix: short header, short body, oversized N.
	bindingLP := testBinding(routing.FramingLengthPrefixU32BE)
	if _, err := ReadPayloadFrame(bufio.NewReader(bytes.NewReader([]byte{0, 0})), routing.FramingLengthPrefixU32BE, limits); !errors.As(err, &frameErr) || frameErr.Reason != "truncated_frame" {
		t.Fatalf("short length header: %v", err)
	}
	shortBody := []byte{0, 0, 0, 8, 1, 2, 3}
	if _, err := ReadPayloadFrame(bufio.NewReader(bytes.NewReader(shortBody)), routing.FramingLengthPrefixU32BE, DefaultLimits()); !errors.As(err, &frameErr) || frameErr.Reason != "truncated_frame" {
		t.Fatalf("short length body: %v", err)
	}
	oversized := []byte{0, 0, 0, 9, 1, 2, 3}
	if _, err := ReadPayloadFrame(bufio.NewReader(bytes.NewReader(oversized)), routing.FramingLengthPrefixU32BE, limits); !errors.As(err, &frameErr) || frameErr.Reason != "oversized_frame" {
		t.Fatalf("oversized length prefix: %v", err)
	}
	// Outer short meta header/body.
	if _, err := ReadFrameWithMeta(bufio.NewReader(bytes.NewReader([]byte{0, 0})), bindingLP, DefaultLimits()); !errors.As(err, &frameErr) || frameErr.Reason != "truncated_frame" {
		t.Fatalf("short meta header: %v", err)
	}
}

func TestMetaCrossCheck(t *testing.T) {
	binding := testBinding(routing.FramingNewline)

	meta := validMeta(nil)
	if err := ValidateMeta(&meta, binding); err != nil {
		t.Fatalf("valid meta rejected: %v", err)
	}

	spoof := validMeta(nil)
	spoof.Source.Engine = "zeek"
	err := ValidateMeta(&spoof, binding)
	var metaErr *MetaError
	if !errors.As(err, &metaErr) || metaErr.Reason != "source_meta_mismatch" {
		t.Fatalf("source spoof: got %v", err)
	}

	invalidCapture := validMeta(nil)
	invalidCapture.CaptureTS = ""
	if err := ValidateMeta(&invalidCapture, binding); !errors.As(err, &metaErr) || metaErr.Reason != "capture_ts_invalid" {
		t.Fatalf("missing capture_ts: got %v", err)
	}
	invalidSource := validMeta(nil)
	invalidSource.TimestampSource = ""
	if err := ValidateMeta(&invalidSource, binding); !errors.As(err, &metaErr) || metaErr.Reason != "capture_ts_invalid" {
		t.Fatalf("missing timestamp_source: got %v", err)
	}
	invalidTZ := validMeta(nil)
	invalidTZ.CaptureTSMeta.Timezone = "Local"
	if err := ValidateMeta(&invalidTZ, binding); !errors.As(err, &metaErr) || metaErr.Reason != "capture_ts_invalid" {
		t.Fatalf("non-UTC timezone: got %v", err)
	}
	invalidEventTS := validMeta(nil)
	bad := "2026-12-14T10:00:01Z"
	invalidEventTS.EventTS = &bad
	if err := ValidateMeta(&invalidEventTS, binding); !errors.As(err, &metaErr) || metaErr.Reason != "capture_ts_invalid" {
		t.Fatalf("bad event_ts: got %v", err)
	}

	// Null capture_ts in wire meta must be rejected as capture_ts_invalid.
	nullCapture := `{
		"v":"xbits.ingress.meta.v1",
		"capture_ts":null,
		"timestamp_source":"SW",
		"capture_ts_meta":{"origin":"tp_status_ts_software","timezone":"UTC","precision":"ns","source_precision":"ns","normalization":"floor_to_ns"},
		"event_ts":null,
		"source":{"engine":"suricata","stream":"alert","instance_id":"suri-01","capture_point_id":"cp-review-01"},
		"source_seq":18
	}`
	parsed, err := ParseMetaJSON([]byte(nullCapture))
	if err != nil {
		t.Fatalf("parse null capture meta: %v", err)
	}
	if err := ValidateMeta(parsed, binding); !errors.As(err, &metaErr) || metaErr.Reason != "capture_ts_invalid" {
		t.Fatalf("null capture_ts: got %v", err)
	}

	// Missing required meta field is an illegal frame.
	if _, err := ParseMetaJSON([]byte(`{"v":"xbits.ingress.meta.v1"}`)); !errors.As(err, &metaErr) || metaErr.Reason != "illegal_frame" {
		t.Fatalf("missing meta fields: %v", err)
	}
}

func TestListenerPeerCredentialsExactUID(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "test.sock")
	listener, err := Listen(socketPath, 0o660)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	info, err := os.Stat(socketPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o660 {
		t.Fatalf("unexpected socket mode %v", info.Mode())
	}

	client, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	serverConn, credentials, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer serverConn.Close()
	if credentials.UID != uint32(os.Getuid()) {
		t.Fatalf("SO_PEERCRED UID=%d want %d", credentials.UID, os.Getuid())
	}
	if _, err := AuthenticatePeer(serverConn, uint32(os.Getuid())); err != nil {
		t.Fatalf("exact UID should authenticate: %v", err)
	}
	var authErr *AuthError
	if _, err := AuthenticatePeer(serverConn, uint32(os.Getuid())+1); !errors.As(err, &authErr) {
		t.Fatalf("wrong UID must fail AuthError, got %v", err)
	}
}
