package ingress

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/scope"
)

func buildFrameFromMetaBytes(t *testing.T, metaBytes []byte, payload []byte, framing routing.Framing, includePayload bool) []byte {
	t.Helper()
	var buffer bytes.Buffer
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(metaBytes)))
	buffer.Write(length[:])
	buffer.Write(metaBytes)
	if !includePayload {
		return buffer.Bytes()
	}
	switch framing {
	case routing.FramingNewline:
		buffer.Write(payload)
		buffer.WriteByte('\n')
	case routing.FramingLengthPrefixU32BE:
		binary.BigEndian.PutUint32(length[:], uint32(len(payload)))
		buffer.Write(length[:])
		buffer.Write(payload)
	}
	return buffer.Bytes()
}

func TestRejectedFramesNeverAllocateSeqAndFakeMetaRejected(t *testing.T) {
	binding := testBinding(routing.FramingNewline)
	key := scope.ScopeKey{
		ProbeID: binding.ProbeID, Iface: binding.Iface, Engine: binding.Engine,
		InstanceID: binding.InstanceID, Stream: binding.Stream,
	}
	manager, err := scope.NewManager(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if _, err := manager.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	status, ok := manager.Status(key)
	if !ok || status.LastSeq != 0 {
		t.Fatalf("initial status=%+v ok=%v", status, ok)
	}

	readAndCheckReason := func(raw []byte, wantReason string) {
		t.Helper()
		_, err := ReadFrameWithMeta(bufio.NewReader(bytes.NewReader(raw)), binding, DefaultLimits())
		var frameErr *FrameError
		if !errors.As(err, &frameErr) || frameErr.Reason != wantReason {
			t.Fatalf("frame error=%v want reason %q", err, wantReason)
		}
		status, _ := manager.Status(key)
		if status.LastSeq != 0 {
			t.Fatalf("rejected frame allocated seq: last_seq=%d reason=%q", status.LastSeq, wantReason)
		}
	}

	// Spoofed meta source fields must be rejected against the protected binding.
	for name, mutate := range map[string]func(*Meta){
		"stream":           func(m *Meta) { m.Source.Stream = "eve" },
		"instance_id":      func(m *Meta) { m.Source.InstanceID = "other-instance" },
		"capture_point_id": func(m *Meta) { m.Source.CapturePointID = "other-cp" },
		"engine":           func(m *Meta) { m.Source.Engine = "zeek" },
	} {
		meta := validMeta(nil)
		mutate(&meta)
		readAndCheckReason(buildFrame(t, meta, []byte(`{"x":1}`), binding.Framing), "source_meta_mismatch")
		status, _ := manager.Status(key)
		if status.LastSeq != 0 {
			t.Fatalf("%s spoof allocated seq", name)
		}
	}

	// Invalid capture_ts / timestamp_source / capture_ts_meta timezone.
	badCapture := validMeta(nil)
	badCapture.CaptureTS = "2026-12-14T10:00:01Z"
	readAndCheckReason(buildFrame(t, badCapture, []byte(`{"x":1}`), binding.Framing), "capture_ts_invalid")
	badSource := validMeta(nil)
	badSource.TimestampSource = ""
	readAndCheckReason(buildFrame(t, badSource, []byte(`{"x":1}`), binding.Framing), "capture_ts_invalid")
	badTZ := validMeta(nil)
	badTZ.CaptureTSMeta.Timezone = "Local"
	readAndCheckReason(buildFrame(t, badTZ, []byte(`{"x":1}`), binding.Framing), "capture_ts_invalid")

	// Missing required meta field and unexpected extra meta field.
	metaBytes, _ := json.Marshal(validMeta(nil))
	var generic map[string]any
	_ = json.Unmarshal(metaBytes, &generic)
	delete(generic, "source_seq")
	missing, _ := json.Marshal(generic)
	readAndCheckReason(buildFrameFromMetaBytes(t, missing, []byte(`{"x":1}`), binding.Framing, true), "illegal_frame")

	generic = map[string]any{}
	_ = json.Unmarshal(metaBytes, &generic)
	generic["extra_field"] = true
	extra, _ := json.Marshal(generic)
	readAndCheckReason(buildFrameFromMetaBytes(t, extra, []byte(`{"x":1}`), binding.Framing, true), "illegal_frame")

	// Truncated newline frame (EOF before LF) allocates no seq.
	validMetaBytes, _ := json.Marshal(validMeta(nil))
	var truncated bytes.Buffer
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(validMetaBytes)))
	truncated.Write(length[:])
	truncated.Write(validMetaBytes)
	truncated.WriteString("partial-no-newline")
	readAndCheckReason(truncated.Bytes(), "truncated_frame")

	// length_prefix_u32be truncated body and oversized length prefix allocate no seq.
	lpBinding := testBinding(routing.FramingLengthPrefixU32BE)
	lpKey := scope.ScopeKey{
		ProbeID: lpBinding.ProbeID, Iface: lpBinding.Iface, Engine: lpBinding.Engine,
		InstanceID: lpBinding.InstanceID, Stream: lpBinding.Stream,
	}
	lpManager, err := scope.NewManager(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lpManager.OpenScope(lpKey, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := lpManager.Acquire(lpKey, "conn-lp"); err != nil {
		t.Fatal(err)
	}
	truncatedLP := append([]byte(nil), buildFrameFromMetaBytes(t, validMetaBytes, nil, lpBinding.Framing, false)...)
	truncatedLP = append(truncatedLP, 0, 0, 0, 8, 1, 2, 3) // declares 8 bytes, provides 3
	if _, err := ReadFrameWithMeta(bufio.NewReader(bytes.NewReader(truncatedLP)), lpBinding, DefaultLimits()); err == nil {
		t.Fatal("truncated length-prefix body must be rejected")
	} else {
		var frameErr *FrameError
		if !errors.As(err, &frameErr) || frameErr.Reason != "truncated_frame" {
			t.Fatalf("truncated length-prefix error=%v", err)
		}
	}
	oversizedLP := append([]byte(nil), buildFrameFromMetaBytes(t, validMetaBytes, nil, lpBinding.Framing, false)...)
	oversizedLP = append(oversizedLP, 0x01, 0x00, 0x00, 0x00) // > 8 MiB placeholder limit
	if _, err := ReadFrameWithMeta(bufio.NewReader(bytes.NewReader(oversizedLP)), lpBinding, DefaultLimits()); err == nil {
		t.Fatal("oversized length-prefix frame must be rejected")
	} else {
		var frameErr *FrameError
		if !errors.As(err, &frameErr) || frameErr.Reason != "oversized_frame" {
			t.Fatalf("oversized length-prefix error=%v", err)
		}
	}
	if status, _ := lpManager.Status(lpKey); status.LastSeq != 0 {
		t.Fatalf("rejected length-prefix frames allocated seq: %d", status.LastSeq)
	}

	// First valid frame now allocates seq 1 (nothing was consumed by rejections).
	validPayload := []byte(`{"event_type":"alert","ok":true}`)
	frame, err := ReadFrameWithMeta(bufio.NewReader(bytes.NewReader(buildFrame(t, validMeta(nil), validPayload, binding.Framing))), binding, DefaultLimits())
	if err != nil {
		t.Fatalf("valid frame rejected: %v", err)
	}
	if !bytes.Equal(frame.Payload, validPayload) {
		t.Fatalf("valid payload changed")
	}
	epoch, seq, err := manager.NextSeq(key, "conn-1", now)
	if err != nil || epoch != 7 || seq != 1 {
		t.Fatalf("first admitted seq: epoch=%d seq=%d err=%v", epoch, seq, err)
	}
	if status, _ := manager.Status(key); status.LastSeq != 1 {
		t.Fatalf("status last_seq=%d want 1", status.LastSeq)
	}
	// Next valid frame allocates strictly next seq.
	frame, err = ReadFrameWithMeta(bufio.NewReader(bytes.NewReader(buildFrame(t, validMeta(nil), validPayload, binding.Framing))), binding, DefaultLimits())
	if err != nil {
		t.Fatalf("second valid frame rejected: %v", err)
	}
	_, seq, err = manager.NextSeq(key, "conn-1", now)
	if err != nil || seq != 2 {
		t.Fatalf("second admitted seq=%d err=%v", seq, err)
	}

	// LP manager: first valid LP frame also starts at seq 1.
	lpPayload := []byte(`{"hint":true}`)
	lpFrame := buildFrame(t, validMeta(nil), lpPayload, lpBinding.Framing)
	frame, err = ReadFrameWithMeta(bufio.NewReader(bytes.NewReader(lpFrame)), lpBinding, DefaultLimits())
	if err != nil || !bytes.Equal(frame.Payload, lpPayload) {
		t.Fatalf("valid lp frame failed: err=%v frame=%+v", err, frame)
	}
	_, seq, err = lpManager.NextSeq(lpKey, "conn-lp", now)
	if err != nil || seq != 1 {
		t.Fatalf("lp first admitted seq=%d err=%v", seq, err)
	}
}
