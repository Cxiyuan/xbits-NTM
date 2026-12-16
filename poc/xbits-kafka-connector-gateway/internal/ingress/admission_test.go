package ingress

import (
	"bufio"
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/scope"
)

func TestRejectedRawFramesNeverAllocateSeq(t *testing.T) {
	binding := testBinding(routing.FramingNewline)
	key := scope.ScopeKey{ProbeID: binding.ProbeID, Iface: binding.Iface, Engine: binding.Engine, InstanceID: binding.InstanceID, Stream: binding.Stream}
	manager, err := scope.NewManager(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if err := manager.Initialize(now); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	// Truncated newline frame -> truncated_frame, no seq.
	_, err = ReadFrame(bufio.NewReader(bytes.NewReader([]byte("partial-no-newline"))), binding, DefaultLimits())
	var frameErr *FrameError
	if !errors.As(err, &frameErr) || frameErr.Reason != "truncated_frame" {
		t.Fatalf("truncated err=%v", err)
	}
	if status, _ := manager.Status(key); status.LastSeq != 0 {
		t.Fatalf("rejected frame allocated seq=%d", status.LastSeq)
	}
	// Oversized length_prefix frame -> no seq.
	lpBinding := testBinding(routing.FramingLengthPrefixU32BE)
	lpKey := scope.ScopeKey{ProbeID: lpBinding.ProbeID, Iface: lpBinding.Iface, Engine: lpBinding.Engine, InstanceID: lpBinding.InstanceID, Stream: lpBinding.Stream}
	lpManager, _ := scope.NewManager(t.TempDir(), false)
	if err := lpManager.Initialize(now); err != nil {
		t.Fatal(err)
	}
	if _, err := lpManager.OpenScope(lpKey, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := lpManager.Acquire(lpKey, "conn-lp"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(bufio.NewReader(bytes.NewReader([]byte{0x01, 0, 0, 0})), lpBinding, DefaultLimits()); !errors.As(err, &frameErr) || frameErr.Reason != "oversized_frame" {
		t.Fatalf("oversized lp err=%v", err)
	}
	if status, _ := lpManager.Status(lpKey); status.LastSeq != 0 {
		t.Fatalf("oversized frame allocated seq=%d", status.LastSeq)
	}
	// First valid frame allocates seq 1 (nothing consumed by rejections).
	payload := []byte(`{"event_type":"alert"}`)
	frame, err := ReadFrame(bufio.NewReader(bytes.NewReader(newlinePayload(payload))), binding, DefaultLimits())
	if err != nil || !bytes.Equal(frame.Payload, payload) {
		t.Fatalf("valid frame err=%v frame=%+v", err, frame)
	}
	_, seq, err := manager.NextSeq(key, "conn-1", now)
	if err != nil || seq != 1 {
		t.Fatalf("first admitted seq=%d err=%v", seq, err)
	}
	_, seq, err = manager.NextSeq(key, "conn-1", now)
	if err != nil || seq != 2 {
		t.Fatalf("second admitted seq=%d err=%v", seq, err)
	}
}
