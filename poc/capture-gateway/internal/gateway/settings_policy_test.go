package gateway

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/ndpinormalization"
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
	if err := gateway.ApplyRecordingSettings(context.Background(), valid); !errors.Is(err, settings.ErrRuntimeUnavailable) {
		t.Fatalf("apply recording settings without recorder error = %v, want ErrRuntimeUnavailable", err)
	}
	gateway.settingsPolicyMu.RLock()
	if gateway.settingsPolicy.recording != initialSettingsPolicy(config.Default()).recording {
		gateway.settingsPolicyMu.RUnlock()
		t.Fatalf("unwired recorder mutated recording policy = %+v", gateway.settingsPolicy.recording)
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
	gateway.settingsPolicyMu.RLock()
	defer gateway.settingsPolicyMu.RUnlock()
	if gateway.settingsPolicy.recording != valid {
		t.Fatalf("recording policy = %+v, want %+v", gateway.settingsPolicy.recording, valid)
	}
}

func TestGatewayApplyNormalizationSettingsAndStrictReceiptObservation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "ndpi-normalization.conf")
	receiptPath := filepath.Join(dir, "ndpi-normalization.receipt.json")
	ja4r := string(settings.Ja4rAvailable)
	gateway := &Gateway{
		settingsPolicy:           initialSettingsPolicy(config.Default()),
		normalizationConfigPath:  configPath,
		normalizationReceiptPath: receiptPath,
		normalizationDerivedBase: settings.NormalizationDerived{Ndpi: settings.NdpiDerivedInfo{Ja4r: &ja4r}},
	}

	if err := gateway.ApplyNormalizationSettings(ctx, settings.DefaultNormalizationSettings()); err != nil {
		t.Fatalf("apply default normalization settings: %v", err)
	}
	wantConfig := ndpinormalization.Config{
		JA3SFingerprintEnabled: true,
		JA4CFingerprintEnabled: true,
		TLSMaxBlocks:           0,
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read normalization snapshot: %v", err)
	}
	if !bytes.Equal(raw, wantConfig.Encode()) {
		t.Fatalf("normalization snapshot = %q, want %q", raw, wantConfig.Encode())
	}
	if observation := gateway.ObserveRestartSettings(ctx); observation.Normalization != nil {
		t.Fatalf("normalization observed without exporter receipt: %+v", observation.Normalization)
	}
	baseDerived := gateway.NormalizationDerivedInfo(ctx)
	if baseDerived.Ndpi.ConfigSHA256 != nil || baseDerived.Ndpi.ExporterConfigSHA256 != nil ||
		baseDerived.Ndpi.Ja4r == nil || *baseDerived.Ndpi.Ja4r != ja4r {
		t.Fatalf("derived before receipt = %+v", baseDerived)
	}

	exporterDigest := strings.Repeat("b", 64)
	if err := ndpinormalization.WriteReceipt(receiptPath, ndpinormalization.Receipt{
		Schema:                 ndpinormalization.ReceiptSchema,
		JA3SFingerprintEnabled: wantConfig.JA3SFingerprintEnabled,
		JA4CFingerprintEnabled: wantConfig.JA4CFingerprintEnabled,
		TLSMaxBlocks:           wantConfig.TLSMaxBlocks,
		ConfigSHA256:           wantConfig.SHA256(),
		ExporterConfigSHA256:   exporterDigest,
	}); err != nil {
		t.Fatalf("write matching normalization receipt: %v", err)
	}
	observation := gateway.ObserveRestartSettings(ctx)
	if observation.Normalization == nil || *observation.Normalization != settings.DefaultNormalizationSettings() {
		t.Fatalf("normalization observation = %+v", observation.Normalization)
	}
	derived := gateway.NormalizationDerivedInfo(ctx)
	wantConfigDigest := "sha256:" + wantConfig.SHA256()
	if derived.Ndpi.ConfigSHA256 == nil || *derived.Ndpi.ConfigSHA256 != wantConfigDigest ||
		derived.Ndpi.ExporterConfigSHA256 == nil || *derived.Ndpi.ExporterConfigSHA256 != "sha256:"+exporterDigest {
		t.Fatalf("derived after receipt = %+v", derived)
	}

	if err := gateway.ApplyNormalizationSettings(ctx, settings.DefaultNormalizationSettings()); err != nil {
		t.Fatalf("reapply unchanged normalization snapshot: %v", err)
	}
	if _, err := os.Stat(receiptPath); err != nil {
		t.Fatalf("unchanged snapshot must preserve receipt: %v", err)
	}

	changed := settings.NormalizationSettings{Ndpi: settings.NdpiSettings{
		JA3SFingerprintEnabled: false,
		JA4CFingerprintEnabled: false,
		TLSMaxBlocks:           32,
	}}
	if err := gateway.ApplyNormalizationSettings(ctx, changed); err != nil {
		t.Fatalf("apply changed normalization settings: %v", err)
	}
	if _, err := os.Stat(receiptPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("changed snapshot must invalidate receipt: %v", err)
	}
	if observation := gateway.ObserveRestartSettings(ctx); observation.Normalization != nil {
		t.Fatalf("stale receipt confirmed changed normalization: %+v", observation.Normalization)
	}

	invalid := changed
	invalid.Ndpi.TLSMaxBlocks = ndpinormalization.MaxTLSBlocks + 1
	if err := gateway.ApplyNormalizationSettings(ctx, invalid); err == nil {
		t.Fatal("out-of-range normalization value was accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := gateway.ApplyNormalizationSettings(canceled, changed); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled normalization update error = %v", err)
	}
	unavailable := &Gateway{settingsPolicy: initialSettingsPolicy(config.Default())}
	if err := unavailable.ApplyNormalizationSettings(ctx, changed); !errors.Is(err, settings.ErrRuntimeUnavailable) {
		t.Fatalf("normalization without paths error = %v, want ErrRuntimeUnavailable", err)
	}
	symlinkPath := filepath.Join(dir, "normalization-link.conf")
	if linkErr := os.Symlink(configPath, symlinkPath); linkErr != nil {
		t.Fatalf("create symlink: %v", linkErr)
	}
	if err := ndpinormalization.Apply(symlinkPath, receiptPath, wantConfig); err == nil {
		t.Fatal("symlink normalization snapshot was accepted")
	}
}

func TestGatewayObserveRestartSettingsReadsEffectiveValues(t *testing.T) {
	cfg := config.Default()
	cfg.Limits.RingMiB = 256
	cfg.Limits.MaxFilters = 128
	table := suppress.NewTable(suppress.Options{
		Scope:        suppress.Scope{Engine: "recorder", ProbeID: "probe-1", Iface: "eth0"},
		MaxEntries:   2048,
		CurrentEpoch: 1,
	})
	gateway := &Gateway{cfg: cfg, suppressionTable: table}
	observation := gateway.ObserveRestartSettings(context.Background())
	if observation.CaptureRingMiB == nil || *observation.CaptureRingMiB != 256 ||
		observation.FiltersMaxActiveSets == nil || *observation.FiltersMaxActiveSets != 128 ||
		observation.SuppressionMaxEntries == nil || *observation.SuppressionMaxEntries != 2048 {
		t.Fatalf("restart observation = %+v", observation)
	}
	if observation.Normalization != nil {
		t.Fatalf("unconfigured normalization was observed: %+v", observation.Normalization)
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
