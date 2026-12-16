package gateway

import (
	"context"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/ndpinormalization"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
)

type settingsPolicy struct {
	captureWarnPercent    int
	captureDegradePercent int
	recording             settings.RecordingSettings
	suppression           settings.SuppressionSettings
}

func initialSettingsPolicy(cfg config.Config) settingsPolicy {
	policy := settingsPolicy{
		captureWarnPercent:    cfg.Limits.WarnPercent,
		captureDegradePercent: cfg.Limits.DegradePercent,
		suppression: settings.SuppressionSettings{
			MaxEntries:           cfg.Suppression.MaxEntries,
			ClockSkewSeconds:     cfg.Suppression.ClockSkewSeconds,
			CommandRatePerSecond: cfg.Suppression.CommandRatePerSecond,
			CommandRateBurst:     cfg.Suppression.CommandRateBurst,
		},
	}
	defaultTTL, defaultOK := settingsDurationSeconds(cfg.Recording.DefaultTTL)
	maxTTL, maxOK := settingsDurationSeconds(cfg.Recording.MaxTTL)
	recording := settings.RecordingSettings{
		DefaultTTLSeconds: defaultTTL,
		MaxTTLSeconds:     maxTTL,
		DefaultSnaplen:    cfg.Recording.DefaultSnaplen,
		MaxArtifactBytes:  int(cfg.Recording.MaxArtifactBytes),
	}
	if defaultOK && maxOK && settings.ValidateRecordingSettings(recording) == nil {
		policy.recording = recording
	}
	return policy
}

func settingsDurationSeconds(raw string) (int, bool) {
	duration, err := time.ParseDuration(raw)
	if err != nil || duration < time.Second || duration > 604800*time.Second || duration%time.Second != 0 {
		return 0, false
	}
	seconds := int(duration / time.Second)
	if seconds < 1 || seconds > 604800 {
		return 0, false
	}
	return seconds, true
}

// ApplyCaptureSettingsHot applies the HOT capture watermark fields. ring_mib
// remains RESTART-only and is intentionally untouched until process restart.
func (g *Gateway) ApplyCaptureSettingsHot(ctx context.Context, value settings.CaptureSettings) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := settings.ValidateCaptureSettings(value); err != nil {
		return err
	}
	g.settingsPolicyMu.Lock()
	g.settingsPolicy.captureWarnPercent = value.WarnPercent
	g.settingsPolicy.captureDegradePercent = value.DegradePercent
	g.settingsPolicyMu.Unlock()
	return nil
}

// ApplyRecordingSettings updates defaults for future recordings and evidence
// captures. Existing recordings keep their original limits.
func (g *Gateway) ApplyRecordingSettings(ctx context.Context, value settings.RecordingSettings) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := settings.ValidateRecordingSettings(value); err != nil {
		return err
	}
	if g == nil || g.recorder == nil {
		return settings.ErrRuntimeUnavailable
	}
	if err := g.recorder.SetTTLPolicy(
		uint64(value.DefaultTTLSeconds),
		uint64(value.MaxTTLSeconds),
	); err != nil {
		return err
	}
	if err := g.recorder.SetDefaultLimits(uint32(value.DefaultSnaplen), uint64(value.MaxArtifactBytes)); err != nil {
		return err
	}
	if g.evidence != nil {
		if err := g.evidence.SetDefaultLimits(uint32(value.DefaultSnaplen), uint64(value.MaxArtifactBytes)); err != nil {
			return err
		}
	}
	g.settingsPolicyMu.Lock()
	g.settingsPolicy.recording = value
	g.settingsPolicyMu.Unlock()
	return nil
}

// ApplyNormalizationSettings stages the canonical nDPI normalization snapshot
// for the next exporter start. A changed snapshot invalidates any receipt from
// the previous exporter process until that process restarts and observes it.
func (g *Gateway) ApplyNormalizationSettings(ctx context.Context, value settings.NormalizationSettings) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := settings.ValidateNormalizationSettings(value); err != nil {
		return err
	}
	if g == nil || strings.TrimSpace(g.normalizationConfigPath) == "" || strings.TrimSpace(g.normalizationReceiptPath) == "" {
		return settings.ErrRuntimeUnavailable
	}
	return ndpinormalization.Apply(g.normalizationConfigPath, g.normalizationReceiptPath, ndpinormalization.Config{
		JA3SFingerprintEnabled: value.Ndpi.JA3SFingerprintEnabled,
		JA4CFingerprintEnabled: value.Ndpi.JA4CFingerprintEnabled,
		TLSMaxBlocks:           value.Ndpi.TLSMaxBlocks,
	})
}

// ObserveRestartSettings reads only values that are genuinely effective in
// this process or proven by an exporter receipt. Unobserved values remain nil
// so ConfirmRestart keeps the corresponding fields PENDING.
func (g *Gateway) ObserveRestartSettings(ctx context.Context) settings.RestartObservation {
	var observation settings.RestartObservation
	if g == nil || ctx.Err() != nil {
		return observation
	}
	g.mu.RLock()
	ringMiB := g.cfg.Limits.RingMiB
	maxFilters := g.cfg.Limits.MaxFilters
	g.mu.RUnlock()
	observation.CaptureRingMiB = cloneInt(&ringMiB)
	observation.FiltersMaxActiveSets = cloneInt(&maxFilters)
	if g.suppressionTable != nil {
		maxEntries := g.suppressionTable.StatusSnapshot().MaxEntries
		observation.SuppressionMaxEntries = cloneInt(&maxEntries)
	}
	if strings.TrimSpace(g.normalizationConfigPath) != "" && strings.TrimSpace(g.normalizationReceiptPath) != "" {
		if current, err := ndpinormalization.ReadObservation(g.normalizationConfigPath, g.normalizationReceiptPath); err == nil {
			value := settings.NormalizationSettings{Ndpi: settings.NdpiSettings{
				JA3SFingerprintEnabled: current.Config.JA3SFingerprintEnabled,
				JA4CFingerprintEnabled: current.Config.JA4CFingerprintEnabled,
				TLSMaxBlocks:           current.Config.TLSMaxBlocks,
			}}
			observation.Normalization = &value
		}
	}
	return observation
}

// NormalizationDerivedInfo exposes build-time derived values with the strict
// exporter receipt overriding the two configuration digests once observed.
func (g *Gateway) NormalizationDerivedInfo(ctx context.Context) settings.NormalizationDerived {
	derived := settings.NormalizationDerived{}
	if g != nil {
		derived = cloneNormalizationDerived(g.normalizationDerivedBase)
	}
	if g == nil || ctx.Err() != nil || strings.TrimSpace(g.normalizationConfigPath) == "" || strings.TrimSpace(g.normalizationReceiptPath) == "" {
		return derived
	}
	if current, err := ndpinormalization.ReadObservation(g.normalizationConfigPath, g.normalizationReceiptPath); err == nil {
		configDigest := "sha256:" + current.ConfigSHA256
		exporterDigest := "sha256:" + current.ExporterConfigSHA256
		derived.Ndpi.ConfigSHA256 = &configDigest
		derived.Ndpi.ExporterConfigSHA256 = &exporterDigest
	}
	return derived
}

func cloneNormalizationDerived(value settings.NormalizationDerived) settings.NormalizationDerived {
	var cloned settings.NormalizationDerived
	cloned.Ndpi.Ja4r = cloneString(value.Ndpi.Ja4r)
	cloned.Ndpi.RiskBitmapVersion = cloneString(value.Ndpi.RiskBitmapVersion)
	cloned.Ndpi.ModelVersion = cloneString(value.Ndpi.ModelVersion)
	cloned.Ndpi.ConfigSHA256 = cloneString(value.Ndpi.ConfigSHA256)
	cloned.Ndpi.ExporterConfigSHA256 = cloneString(value.Ndpi.ExporterConfigSHA256)
	return cloned
}

func cloneString(value *string) *string {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// ApplySuppressionSettingsHot updates the HOT suppression fields. It remains
// valid when S1 is disabled because capture attestation can still own a table.
func (g *Gateway) ApplySuppressionSettingsHot(ctx context.Context, value settings.SuppressionSettings) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := settings.ValidateSuppressionSettings(value); err != nil {
		return err
	}
	if g.suppressionTable != nil {
		if err := g.suppressionTable.ApplySettingsHot(value.ClockSkewSeconds, value.CommandRatePerSecond, value.CommandRateBurst); err != nil {
			return err
		}
	}
	g.settingsPolicyMu.Lock()
	g.settingsPolicy.suppression = value
	g.settingsPolicyMu.Unlock()
	return nil
}
