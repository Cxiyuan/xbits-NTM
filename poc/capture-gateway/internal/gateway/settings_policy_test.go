package gateway

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func TestInitialSettingsPolicyAndDurationParsing(t *testing.T) {
	cfg := config.Default()
	policy := initialSettingsPolicy(cfg)
	if policy.captureWarnPercent != 80 || policy.captureDegradePercent != 90 {
		t.Fatalf("capture policy = %d/%d, want 80/90", policy.captureWarnPercent, policy.captureDegradePercent)
	}
	wantRecording := settings.RecordingSettings{
		DefaultTTLSeconds: 3600,
		MaxTTLSeconds:     86400,
		DefaultSnaplen:    262144,
		MaxArtifactBytes:  2147483648,
	}
	if policy.recording != wantRecording {
		t.Fatalf("recording policy = %+v, want %+v", policy.recording, wantRecording)
	}
	wantSuppression := settings.SuppressionSettings{
		MaxEntries:           4096,
		ClockSkewSeconds:     5,
		CommandRatePerSecond: 20,
		CommandRateBurst:     100,
	}
	if policy.suppression != wantSuppression {
		t.Fatalf("suppression policy = %+v, want %+v", policy.suppression, wantSuppression)
	}

	valid := map[string]int{"1s": 1, "1m30s": 90, "168h": 604800}
	for raw, want := range valid {
		got, ok := settingsDurationSeconds(raw)
		if !ok || got != want {
			t.Fatalf("settingsDurationSeconds(%q) = %d/%v, want %d/true", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "500ms", "0s", "-1s", "1.5s", "168h1s", "not-a-duration"} {
		if got, ok := settingsDurationSeconds(raw); ok {
			t.Fatalf("settingsDurationSeconds(%q) = %d, want rejection", raw, got)
		}
	}

	invalidRecording := cfg
	invalidRecording.Recording.DefaultTTL = "not-a-duration"
	if got := initialSettingsPolicy(invalidRecording).recording; got != (settings.RecordingSettings{}) {
		t.Fatalf("invalid recording config produced partial policy: %+v", got)
	}
}

func TestGatewayApplyCaptureSettingsHot(t *testing.T) {
	gateway := &Gateway{settingsPolicy: initialSettingsPolicy(config.Default())}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := gateway.ApplyCaptureSettingsHot(canceled, settings.CaptureSettings{RingMiB: 128, WarnPercent: 70, DegradePercent: 85}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error = %v", err)
	}

	if err := gateway.ApplyCaptureSettingsHot(context.Background(), settings.CaptureSettings{RingMiB: 128, WarnPercent: 90, DegradePercent: 90}); err == nil {
		t.Fatal("invalid capture settings were accepted")
	}
	gateway.settingsPolicyMu.RLock()
	warn, degrade := gateway.settingsPolicy.captureWarnPercent, gateway.settingsPolicy.captureDegradePercent
	gateway.settingsPolicyMu.RUnlock()
	if warn != 80 || degrade != 90 {
		t.Fatalf("invalid update changed capture watermarks to %d/%d", warn, degrade)
	}

	if err := gateway.ApplyCaptureSettingsHot(context.Background(), settings.CaptureSettings{RingMiB: 512, WarnPercent: 70, DegradePercent: 85}); err != nil {
		t.Fatalf("valid capture hot update: %v", err)
	}
	gateway.settingsPolicyMu.RLock()
	defer gateway.settingsPolicyMu.RUnlock()
	if gateway.settingsPolicy.captureWarnPercent != 70 || gateway.settingsPolicy.captureDegradePercent != 85 {
		t.Fatalf("capture watermarks = %d/%d, want 70/85", gateway.settingsPolicy.captureWarnPercent, gateway.settingsPolicy.captureDegradePercent)
	}
}

func TestGatewayApplyRecordingSettings(t *testing.T) {
	valid := settings.RecordingSettings{
		DefaultTTLSeconds: 1800,
		MaxTTLSeconds:     7200,
		DefaultSnaplen:    128,
		MaxArtifactBytes:  4096,
	}
	gateway := &Gateway{settingsPolicy: initialSettingsPolicy(config.Default())}
	if err := gateway.ApplyRecordingSettings(context.Background(), valid); err != nil {
		t.Fatalf("apply recording settings without recorder: %v", err)
	}
	gateway.settingsPolicyMu.RLock()
	if gateway.settingsPolicy.recording != valid {
		gateway.settingsPolicyMu.RUnlock()
		t.Fatalf("recording policy = %+v, want %+v", gateway.settingsPolicy.recording, valid)
	}
	gateway.settingsPolicyMu.RUnlock()

	invalid := valid
	invalid.DefaultTTLSeconds = 9000
	if err := gateway.ApplyRecordingSettings(context.Background(), invalid); err == nil {
		t.Fatal("default TTL above max TTL was accepted")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := gateway.ApplyRecordingSettings(canceled, valid); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled recording update error = %v", err)
	}

	recorder, err := recording.NewRecorder(t.TempDir(), 2, 8, 262144, recording.MaxRecordingBytes)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	evidence, err := recording.NewEvidenceRecorder(
		filepath.Join(t.TempDir(), "evidence"),
		suppress.NewTable(suppress.Options{MaxEntries: 16, CurrentEpoch: 1}),
		suppress.Scope{Engine: "recorder", ProbeID: "probe-1", Iface: "eth0"},
		1,
		262144,
		recording.MaxRecordingBytes,
	)
	if err != nil {
		t.Fatalf("new evidence recorder: %v", err)
	}
	gateway.recorder = recorder
	gateway.evidence = evidence
	if err := gateway.ApplyRecordingSettings(context.Background(), valid); err != nil {
		t.Fatalf("apply recording settings with runtime recorders: %v", err)
	}
}

func TestGatewayApplySuppressionSettingsHot(t *testing.T) {
	valid := settings.SuppressionSettings{
		MaxEntries:           2048,
		ClockSkewSeconds:     0,
		CommandRatePerSecond: 50,
		CommandRateBurst:     200,
	}
	gateway := &Gateway{settingsPolicy: initialSettingsPolicy(config.Default())}
	if err := gateway.ApplySuppressionSettingsHot(context.Background(), valid); err != nil {
		t.Fatalf("apply suppression settings without table: %v", err)
	}
	gateway.settingsPolicyMu.RLock()
	if gateway.settingsPolicy.suppression != valid {
		gateway.settingsPolicyMu.RUnlock()
		t.Fatalf("suppression policy = %+v, want %+v", gateway.settingsPolicy.suppression, valid)
	}
	gateway.settingsPolicyMu.RUnlock()

	invalid := valid
	invalid.MaxEntries = 0
	if err := gateway.ApplySuppressionSettingsHot(context.Background(), invalid); err == nil {
		t.Fatal("zero max_entries was accepted")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := gateway.ApplySuppressionSettingsHot(canceled, valid); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled suppression update error = %v", err)
	}

	gateway.suppressionTable = suppress.NewTable(suppress.Options{
		Scope:                suppress.Scope{Engine: "recorder", ProbeID: "probe-1", Iface: "eth0"},
		MaxEntries:           4096,
		CurrentEpoch:         1,
		ClockSkew:            5 * time.Second,
		CommandRatePerSecond: 20,
		CommandRateBurst:     100,
	})
	if err := gateway.ApplySuppressionSettingsHot(context.Background(), valid); err != nil {
		t.Fatalf("apply suppression settings with table: %v", err)
	}
}
