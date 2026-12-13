package recording

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func triggeredLimits(ttl uint64) Limits {
	duration := uint64(60)
	return Limits{Mode: ModeTriggered, Trigger: "manual", DurationSeconds: &duration, TTLSeconds: ttl}
}

func TestRecordingHappyPath(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	duration := uint64(60)
	snaplen := uint32(1514)
	limits := triggeredLimits(60)
	limits.DurationSeconds = &duration
	limits.Snaplen = &snaplen
	machine, err := New("rec-1", limits, now)
	if err != nil {
		t.Fatalf("new recording: %v", err)
	}
	for _, step := range []struct {
		name string
		fn   func(time.Time) error
	}{
		{name: "arm", fn: machine.Arm},
		{name: "activate", fn: machine.Activate},
		{name: "finalize", fn: machine.BeginFinalize},
	} {
		if err := step.fn(now.Add(time.Second)); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
	}
	manifest := Manifest{
		RecordingID: "rec-1",
		Artifact:    "/tmp/rec-1.pcapng",
		Format:      "pcapng",
		FirstPacket: now,
		LastPacket:  now.Add(time.Second),
		Checksum:    Checksum{Algorithm: "sha256", Value: strings.Repeat("a", 64)},
		Complete:    true,
	}
	if err := machine.Complete(now.Add(2*time.Second), manifest); err != nil {
		t.Fatalf("complete: %v", err)
	}
	state, revision, gotManifest, lastError := machine.Snapshot()
	if state != StateCompleted || revision < 4 || gotManifest == nil || gotManifest.Artifact != manifest.Artifact || lastError != "" {
		t.Fatalf("snapshot = %s revision=%d manifest=%+v error=%q", state, revision, gotManifest, lastError)
	}
}

func TestRecordingRejectsInvalidTransitions(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	machine, err := New("rec-2", triggeredLimits(60), now)
	if err != nil {
		t.Fatalf("new recording: %v", err)
	}
	if err := machine.Activate(now); err == nil {
		t.Fatal("requested -> active succeeded, want error")
	}
	if err := machine.Arm(now); err != nil {
		t.Fatalf("arm: %v", err)
	}
	if err := machine.BeginFinalize(now); err == nil {
		t.Fatal("arming -> finalizing succeeded, want error")
	}
	if err := machine.Cancel(now); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if err := machine.Arm(now); err == nil {
		t.Fatal("terminal -> arming succeeded, want error")
	}
}

func TestRecordingTTLExpiresWithoutCompletion(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	limits := triggeredLimits(1)
	duration := uint64(600)
	limits.DurationSeconds = &duration
	machine, err := New("rec-3", limits, now)
	if err != nil {
		t.Fatalf("new recording: %v", err)
	}
	if err := machine.Arm(now); err != nil {
		t.Fatalf("arm: %v", err)
	}
	if err := machine.Activate(now); err != nil {
		t.Fatalf("activate: %v", err)
	}
	expired, err := machine.Expire(now.Add(2 * time.Second))
	if err != nil || !expired {
		t.Fatalf("expire = %v, %v; want true, nil", expired, err)
	}
	state, _, manifest, _ := machine.Snapshot()
	if state != StateExpired || manifest != nil {
		t.Fatalf("state=%s manifest=%+v, want EXPIRED/nil", state, manifest)
	}
}

func TestRecordingCompletionRequiresChecksum(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	machine, err := New("rec-4", triggeredLimits(60), now)
	if err != nil {
		t.Fatalf("new recording: %v", err)
	}
	for _, call := range []func(time.Time) error{machine.Arm, machine.Activate, machine.BeginFinalize} {
		if err := call(now); err != nil {
			t.Fatalf("transition: %v", err)
		}
	}
	if err := machine.Complete(now, Manifest{RecordingID: "rec-4", Artifact: "/tmp/rec-4.pcapng", Format: "pcapng", FirstPacket: now, LastPacket: now, Complete: true}); err == nil {
		t.Fatal("complete without checksum succeeded")
	}
}

func TestRecordingLimits(t *testing.T) {
	zero := uint64(0)
	snaplen := uint32(10)
	zeroDuration := triggeredLimits(60)
	zeroDuration.DurationSeconds = &zero
	if err := zeroDuration.Validate(); err == nil {
		t.Fatal("zero duration accepted")
	}
	badSnaplen := triggeredLimits(60)
	badSnaplen.Snaplen = &snaplen
	if err := badSnaplen.Validate(); err == nil {
		t.Fatal("invalid snaplen accepted")
	}
	missingTTL := triggeredLimits(0)
	if err := missingTTL.Validate(); err == nil {
		t.Fatal("missing TTL accepted")
	}
	continuous := triggeredLimits(60)
	continuous.Mode = ModeContinuous
	if err := continuous.Validate(); !errors.Is(err, ErrContinuousNotSupported) {
		t.Fatalf("continuous mode error = %v, want ErrContinuousNotSupported", err)
	}
	missingEnd := triggeredLimits(60)
	missingEnd.DurationSeconds = nil
	if err := missingEnd.Validate(); err == nil {
		t.Fatal("missing duration/ends_at accepted")
	}
	tooLong := triggeredLimits(60)
	long := uint64(MaxDurationSeconds + 1)
	tooLong.DurationSeconds = &long
	if err := tooLong.Validate(); err == nil {
		t.Fatal("duration above 600 seconds accepted")
	}
}

func TestRecordingEffectiveByteCapAndEndTime(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	requestedBytes := MaxRecordingBytes + 1
	limits := triggeredLimits(60)
	limits.MaxBytes = &requestedBytes
	machine, err := New("rec-cap", limits, now)
	if err != nil {
		t.Fatalf("new recording: %v", err)
	}
	if machine.EffectiveMaxBytes() != MaxRecordingBytes {
		t.Fatalf("effective bytes = %d, want %d", machine.EffectiveMaxBytes(), MaxRecordingBytes)
	}
	if !machine.EndsAt().Equal(now.Add(60 * time.Second)) {
		t.Fatalf("ends_at = %s", machine.EndsAt())
	}
	if machine.ReachedEnd(now.Add(59 * time.Second)) || !machine.ReachedEnd(now.Add(60*time.Second)) {
		t.Fatal("duration end boundary is incorrect")
	}
	end := now.Add(30 * time.Second)
	limits = triggeredLimits(60)
	limits.DurationSeconds = nil
	limits.EndsAt = &end
	if _, err := New("rec-end", limits, now); err != nil {
		t.Fatalf("explicit ends_at recording: %v", err)
	}
}

func TestRecordingConcurrencyLimit(t *testing.T) {
	manager, err := NewManager(MaxConcurrentRecordings)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	if err := manager.Acquire("one"); err != nil {
		t.Fatalf("acquire one: %v", err)
	}
	if err := manager.Acquire("two"); err != nil {
		t.Fatalf("acquire two: %v", err)
	}
	if err := manager.Acquire("three"); !errors.Is(err, ErrConcurrencyLimit) {
		t.Fatalf("third acquire = %v, want ErrConcurrencyLimit", err)
	}
	manager.Release("one")
	if err := manager.Acquire("three"); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	if _, err := NewManager(MaxConcurrentRecordings + 1); err == nil {
		t.Fatal("manager accepted concurrency above two")
	}
}

func TestCompleteRejectsInvalidManifest(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	valid := Manifest{
		RecordingID: "rec-5",
		Artifact:    "/tmp/rec-5.pcapng",
		Format:      "pcapng",
		FirstPacket: now,
		LastPacket:  now.Add(time.Second),
		Checksum:    Checksum{Algorithm: "sha256", Value: strings.Repeat("a", 64)},
		Complete:    true,
	}
	tests := []struct {
		name     string
		mutate   func(*Manifest)
	}{
		{name: "incomplete", mutate: func(manifest *Manifest) { manifest.Complete = false }},
		{name: "wrong id", mutate: func(manifest *Manifest) { manifest.RecordingID = "other" }},
		{name: "empty artifact", mutate: func(manifest *Manifest) { manifest.Artifact = "" }},
		{name: "wrong format", mutate: func(manifest *Manifest) { manifest.Format = "pcap" }},
		{name: "zero first packet", mutate: func(manifest *Manifest) { manifest.FirstPacket = time.Time{} }},
		{name: "reversed packet times", mutate: func(manifest *Manifest) { manifest.LastPacket = now.Add(-time.Second) }},
		{name: "wrong checksum algorithm", mutate: func(manifest *Manifest) { manifest.Checksum.Algorithm = "md5" }},
		{name: "uppercase checksum", mutate: func(manifest *Manifest) { manifest.Checksum.Value = strings.Repeat("A", 64) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			machine, err := New("rec-5", triggeredLimits(60), now)
			if err != nil {
				t.Fatalf("new recording: %v", err)
			}
			for _, call := range []func(time.Time) error{machine.Arm, machine.Activate, machine.BeginFinalize} {
				if err := call(now); err != nil {
					t.Fatalf("transition: %v", err)
				}
			}
			manifest := valid
			test.mutate(&manifest)
			if err := machine.Complete(now, manifest); err == nil {
				t.Fatal("invalid manifest completed")
			}
		})
	}
}
