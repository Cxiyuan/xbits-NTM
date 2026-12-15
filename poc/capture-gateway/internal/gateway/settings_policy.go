package gateway

import (
	"context"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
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
	if g.recorder != nil {
		if err := g.recorder.SetDefaultLimits(uint32(value.DefaultSnaplen), uint64(value.MaxArtifactBytes)); err != nil {
			return err
		}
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
