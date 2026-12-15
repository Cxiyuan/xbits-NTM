package recording

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func TestRecorderSetDefaultLimitsAffectsOnlyFutureRecordings(t *testing.T) {
	recorder, err := NewRecorder(t.TempDir(), 2, 8, 262144, MaxRecordingBytes)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	duration := uint64(60)
	limits := Limits{Mode: ModeTriggered, Trigger: "qa", DurationSeconds: &duration, TTLSeconds: 60}

	first, err := recorder.Start("rec-before", limits, nil)
	if err != nil {
		t.Fatalf("start first recording: %v", err)
	}
	defer func() { _, _ = recorder.Stop(first.ID) }()

	if err := recorder.SetDefaultLimits(128, 4096); err != nil {
		t.Fatalf("set default limits: %v", err)
	}

	recorder.mu.Lock()
	if recorder.defaultSnaplen != 128 || recorder.defaultMaxBytes != 4096 {
		t.Fatalf("recorder defaults = %d/%d, want 128/4096", recorder.defaultSnaplen, recorder.defaultMaxBytes)
	}
	firstTask := recorder.tasks["rec-before"]
	if firstTask == nil || firstTask.writer == nil {
		recorder.mu.Unlock()
		t.Fatal("active recording task missing")
	}
	if firstTask.writer.snaplen != 262144 || firstTask.writer.maxBytes != MaxRecordingBytes {
		recorder.mu.Unlock()
		t.Fatalf("active recording limits = %d/%d, want original 262144/%d", firstTask.writer.snaplen, firstTask.writer.maxBytes, MaxRecordingBytes)
	}
	recorder.mu.Unlock()

	second, err := recorder.Start("rec-after", limits, nil)
	if err != nil {
		t.Fatalf("start second recording: %v", err)
	}
	defer func() { _, _ = recorder.Stop(second.ID) }()

	recorder.mu.Lock()
	secondTask := recorder.tasks["rec-after"]
	if secondTask == nil || secondTask.writer == nil {
		recorder.mu.Unlock()
		t.Fatal("second recording task missing")
	}
	if secondTask.writer.snaplen != 128 || secondTask.writer.maxBytes != 4096 {
		recorder.mu.Unlock()
		t.Fatalf("future recording limits = %d/%d, want 128/4096", secondTask.writer.snaplen, secondTask.writer.maxBytes)
	}
	recorder.mu.Unlock()
}

func TestRecorderAndEvidenceRecorderSetDefaultLimitsRejectInvalidValues(t *testing.T) {
	recorder, err := NewRecorder(t.TempDir(), 2, 8, 262144, MaxRecordingBytes)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	table := suppress.NewTable(suppress.Options{MaxEntries: 16, CurrentEpoch: 1})
	evidence, err := NewEvidenceRecorder(
		filepath.Join(t.TempDir(), "evidence"),
		table,
		suppress.Scope{Engine: "recorder", ProbeID: "probe-1", Iface: "eth0"},
		1,
		262144,
		MaxRecordingBytes,
	)
	if err != nil {
		t.Fatalf("new evidence recorder: %v", err)
	}

	cases := []struct {
		name     string
		snaplen  uint32
		maxBytes uint64
	}{
		{name: "snaplen below minimum", snaplen: 63, maxBytes: 4096},
		{name: "snaplen above maximum", snaplen: 262145, maxBytes: 4096},
		{name: "zero max bytes", snaplen: 128, maxBytes: 0},
		{name: "max bytes above limit", snaplen: 128, maxBytes: MaxRecordingBytes + 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := recorder.SetDefaultLimits(tc.snaplen, tc.maxBytes); !errors.Is(err, errInvalidDefaultLimits) {
				t.Fatalf("recorder error = %v, want errInvalidDefaultLimits", err)
			}
			if err := evidence.SetDefaultLimits(tc.snaplen, tc.maxBytes); !errors.Is(err, errInvalidDefaultLimits) {
				t.Fatalf("evidence error = %v, want errInvalidDefaultLimits", err)
			}
		})
	}

	var nilRecorder *Recorder
	if err := nilRecorder.SetDefaultLimits(128, 4096); !errors.Is(err, errInvalidDefaultLimits) {
		t.Fatalf("nil recorder error = %v", err)
	}
	var nilEvidence *EvidenceRecorder
	if err := nilEvidence.SetDefaultLimits(128, 4096); !errors.Is(err, errInvalidDefaultLimits) {
		t.Fatalf("nil evidence error = %v", err)
	}

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if recorder.defaultSnaplen != 262144 || recorder.defaultMaxBytes != MaxRecordingBytes {
		t.Fatalf("invalid updates mutated recorder defaults: %d/%d", recorder.defaultSnaplen, recorder.defaultMaxBytes)
	}
}

func TestEvidenceRecorderSetDefaultLimitsUpdatesFutureWrites(t *testing.T) {
	table := suppress.NewTable(suppress.Options{MaxEntries: 16, CurrentEpoch: 1})
	evidence, err := NewEvidenceRecorder(
		filepath.Join(t.TempDir(), "evidence"),
		table,
		suppress.Scope{Engine: "recorder", ProbeID: "probe-1", Iface: "eth0"},
		1,
		262144,
		MaxRecordingBytes,
	)
	if err != nil {
		t.Fatalf("new evidence recorder: %v", err)
	}

	if err := evidence.SetDefaultLimits(128, 4096); err != nil {
		t.Fatalf("set evidence defaults: %v", err)
	}
	evidence.mu.Lock()
	defer evidence.mu.Unlock()
	if evidence.snaplen != 128 || evidence.maxBytes != 4096 {
		t.Fatalf("evidence defaults = %d/%d, want 128/4096", evidence.snaplen, evidence.maxBytes)
	}
}
