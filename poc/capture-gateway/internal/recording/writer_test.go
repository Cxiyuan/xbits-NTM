package recording

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testLimits() Limits {
	duration := uint64(60)
	ttl := uint64(60)
	return Limits{Mode: ModeTriggered, Trigger: "unit-test", DurationSeconds: &duration, TTLSeconds: ttl}
}

func TestWriterProducesReadablePcapngSectionAndPackets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.pcapng")
	writer, err := NewWriter(path, 262144, 1<<20, 0)
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	start := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	for index := 0; index < 3; index++ {
		frame := make([]byte, 60)
		frame[0] = 0xde
		frame[1] = 0xad
		if err := writer.WriteFrame(start.Add(time.Duration(index)*time.Millisecond), frame); err != nil {
			t.Fatalf("write frame %d: %v", index, err)
		}
	}
	summary, err := writer.Close()
	if err != nil {
		t.Fatalf("close: %v", err)
	}
	if summary.Packets != 3 {
		t.Fatalf("packets = %d, want 3", summary.Packets)
	}
	if len(summary.SHA256) != 64 {
		t.Fatalf("sha256 = %q, want 64 hex characters", summary.SHA256)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if len(payload) < 32 {
		t.Fatalf("file is %d bytes, want at least 32", len(payload))
	}
	if got := binary.LittleEndian.Uint32(payload[0:4]); got != blockSectionHeader {
		t.Fatalf("section header magic = %#x, want %#x", got, blockSectionHeader)
	}
	if got := binary.LittleEndian.Uint32(payload[8:12]); got != 0x1A2B3C4D {
		t.Fatalf("byte-order magic = %#x", got)
	}
	// Section header (28 B) + interface description (32 B) precede the first
	// enhanced packet block.
	if got := binary.LittleEndian.Uint32(payload[60:64]); got != blockEnhancedPacket {
		t.Fatalf("first packet block type = %d, want %d", got, blockEnhancedPacket)
	}
	if summary.Bytes != uint64(len(payload)) {
		t.Fatalf("summary bytes = %d, file = %d", summary.Bytes, len(payload))
	}
}

func TestWriterEnforcesPacketLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capped.pcapng")
	writer, err := NewWriter(path, 262144, 1<<20, 1)
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	frame := make([]byte, 60)
	if err := writer.WriteFrame(time.Now().UTC(), frame); err != nil {
		t.Fatalf("first frame: %v", err)
	}
	if err := writer.WriteFrame(time.Now().UTC(), frame); err != ErrLimitReached {
		t.Fatalf("second frame error = %v, want ErrLimitReached", err)
	}
	if _, err := writer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestRecorderStartStopWritesManifestAndCompletes(t *testing.T) {
	dir := t.TempDir()
	recorder, err := NewRecorder(dir, 2, 8, 262144, 1<<20)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	snapshot, err := recorder.Start("rec-test", testLimits(), nil)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if snapshot.State != StateActive {
		t.Fatalf("state = %s, want %s", snapshot.State, StateActive)
	}
	frame := make([]byte, 60)
	for index := 0; index < 4; index++ {
		recorder.WriteFrame("poc1", time.Now().UTC(), frame)
	}
	final, err := recorder.Stop("rec-test")
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if final.State != StateCompleted {
		t.Fatalf("final state = %s, want %s", final.State, StateCompleted)
	}
	if final.Manifest == nil || final.Manifest.Packets != 4 {
		t.Fatalf("manifest = %+v, want 4 packets", final.Manifest)
	}
	manifestPath := filepath.Join(dir, "rec-test.manifest.json")
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("manifest file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "rec-test.pcapng")); err != nil {
		t.Fatalf("artifact file: %v", err)
	}
}

func TestRecorderFailsWhenItCapturesNothing(t *testing.T) {
	dir := t.TempDir()
	recorder, err := NewRecorder(dir, 2, 8, 262144, 1<<20)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	if _, err := recorder.Start("rec-empty", testLimits(), nil); err != nil {
		t.Fatalf("start: %v", err)
	}
	final, err := recorder.Stop("rec-empty")
	if err == nil {
		t.Fatal("stop of a zero-packet recording must not report success")
	}
	if final.State != StateFailed {
		t.Fatalf("state = %s, want %s", final.State, StateFailed)
	}
}
