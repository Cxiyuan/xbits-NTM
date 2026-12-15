package recording

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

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

func TestRecorderTTLPolicyDefaultAndMaximumAreConsumed(t *testing.T) {
	recorder, err := NewRecorder(t.TempDir(), 2, 8, 262144, MaxRecordingBytes)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	recorder.now = func() time.Time { return now }
	if err := recorder.SetTTLPolicy(30, 60); err != nil {
		t.Fatalf("set TTL policy: %v", err)
	}
	duration := uint64(600)

	// TTLSeconds==0 selects the configured default. The HTTP API still requires
	// an explicit ttl_seconds; this exercises the internal Recorder contract.
	defaulted, err := recorder.Start("rec-default-ttl", Limits{
		Mode: ModeTriggered, Trigger: "unit", DurationSeconds: &duration, TTLSeconds: 0,
	}, nil)
	if err != nil {
		t.Fatalf("start default-TTL recording: %v", err)
	}
	clamped, err := recorder.Start("rec-clamped-ttl", Limits{
		Mode: ModeTriggered, Trigger: "unit", DurationSeconds: &duration, TTLSeconds: 180,
	}, nil)
	if err != nil {
		t.Fatalf("start max-clamped recording: %v", err)
	}

	recorder.mu.Lock()
	defaultTask := recorder.tasks[defaulted.ID]
	clampedTask := recorder.tasks[clamped.ID]
	if defaultTask == nil || clampedTask == nil {
		recorder.mu.Unlock()
		t.Fatal("recorded tasks missing")
	}
	if defaultTask.limits.TTLSeconds != 30 || clampedTask.limits.TTLSeconds != 60 {
		recorder.mu.Unlock()
		t.Fatalf("effective TTLs = %d/%d, want 30/60", defaultTask.limits.TTLSeconds, clampedTask.limits.TTLSeconds)
	}
	recorder.mu.Unlock()

	now = now.Add(30 * time.Second)
	recorder.Expire()
	if got, _ := recorder.Get(defaulted.ID); got.State != StateExpired {
		t.Fatalf("default-TTL recording state at +30s = %s, want EXPIRED", got.State)
	}
	if got, _ := recorder.Get(clamped.ID); got.State != StateActive {
		t.Fatalf("max-clamped recording state at +30s = %s, want ACTIVE", got.State)
	}
	now = now.Add(30 * time.Second)
	recorder.Expire()
	if got, _ := recorder.Get(clamped.ID); got.State != StateExpired {
		t.Fatalf("max-clamped recording state at +60s = %s, want EXPIRED", got.State)
	}
}

func TestRecorderTTLPolicyLeavesActiveRecordingsUnchanged(t *testing.T) {
	recorder, err := NewRecorder(t.TempDir(), 2, 8, 262144, MaxRecordingBytes)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	now := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	recorder.now = func() time.Time { return now }
	if err := recorder.SetTTLPolicy(60, 120); err != nil {
		t.Fatalf("initial TTL policy: %v", err)
	}
	duration := uint64(600)
	active, err := recorder.Start("rec-active", Limits{
		Mode: ModeTriggered, Trigger: "unit", DurationSeconds: &duration, TTLSeconds: 90,
	}, nil)
	if err != nil {
		t.Fatalf("start active recording: %v", err)
	}
	if err := recorder.SetTTLPolicy(10, 20); err != nil {
		t.Fatalf("tighten TTL policy: %v", err)
	}

	now = now.Add(21 * time.Second)
	recorder.Expire()
	if got, _ := recorder.Get(active.ID); got.State != StateActive {
		t.Fatalf("active recording expired under new policy: %s", got.State)
	}
	recorder.mu.Lock()
	activeTask := recorder.tasks[active.ID]
	if activeTask == nil || activeTask.limits.TTLSeconds != 90 {
		recorder.mu.Unlock()
		t.Fatalf("active TTL mutated: %+v", activeTask)
	}
	recorder.mu.Unlock()

	future, err := recorder.Start("rec-future", Limits{
		Mode: ModeTriggered, Trigger: "unit", DurationSeconds: &duration, TTLSeconds: 0,
	}, nil)
	if err != nil {
		t.Fatalf("start future recording: %v", err)
	}
	recorder.mu.Lock()
	futureTask := recorder.tasks[future.ID]
	if futureTask == nil || futureTask.limits.TTLSeconds != 10 {
		recorder.mu.Unlock()
		t.Fatalf("future recording TTL = %+v, want 10", futureTask)
	}
	recorder.mu.Unlock()

	now = now.Add(10 * time.Second) // +31s; future recording reached its 10s TTL
	recorder.Expire()
	if got, _ := recorder.Get(active.ID); got.State != StateActive {
		t.Fatalf("original recording state at +31s = %s, want ACTIVE", got.State)
	}
	if got, _ := recorder.Get(future.ID); got.State != StateExpired {
		t.Fatalf("future recording state at +10s = %s, want EXPIRED", got.State)
	}
	now = now.Add(59 * time.Second) // +90s from the original recording start
	recorder.Expire()
	if got, _ := recorder.Get(active.ID); got.State != StateExpired {
		t.Fatalf("original recording state at +90s = %s, want EXPIRED", got.State)
	}
}

func TestRecorderSetTTLPolicyRejectsInvalidValues(t *testing.T) {
	recorder, err := NewRecorder(t.TempDir(), 2, 8, 262144, MaxRecordingBytes)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	for _, tc := range []struct {
		defaultTTL uint64
		maxTTL     uint64
	}{
		{defaultTTL: 0, maxTTL: 60},
		{defaultTTL: 60, maxTTL: 0},
		{defaultTTL: 61, maxTTL: 60},
		{defaultTTL: 1, maxTTL: MaxRecordingTTLSeconds + 1},
		{defaultTTL: MaxRecordingTTLSeconds + 1, maxTTL: MaxRecordingTTLSeconds + 1},
	} {
		if err := recorder.SetTTLPolicy(tc.defaultTTL, tc.maxTTL); !errors.Is(err, errInvalidDefaultTTL) {
			t.Fatalf("SetTTLPolicy(%d, %d) error = %v, want errInvalidDefaultTTL", tc.defaultTTL, tc.maxTTL, err)
		}
	}
	recorder.mu.Lock()
	gotDefault, gotMax := recorder.defaultTTL, recorder.maxTTL
	recorder.mu.Unlock()
	if gotDefault != DefaultRecordingTTLSeconds || gotMax != DefaultMaxRecordingTTLSeconds {
		t.Fatalf("invalid policy mutated defaults to %d/%d", gotDefault, gotMax)
	}
	if err := recorder.SetTTLPolicy(MaxRecordingTTLSeconds, MaxRecordingTTLSeconds); err != nil {
		t.Fatalf("maximum TTL policy rejected: %v", err)
	}
	var nilRecorder *Recorder
	if err := nilRecorder.SetTTLPolicy(10, 20); !errors.Is(err, errInvalidDefaultTTL) {
		t.Fatalf("nil receiver error = %v, want errInvalidDefaultTTL", err)
	}
}
