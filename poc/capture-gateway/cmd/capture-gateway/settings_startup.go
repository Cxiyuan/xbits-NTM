package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/ndpinormalization"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

// optionalBoolFlag distinguishes an omitted CLI flag from an explicit false.
// Its String method never includes an environment value or credential.
type optionalBoolFlag struct {
	value bool
	set   bool
}

func (f *optionalBoolFlag) String() string {
	if f == nil || !f.set {
		return ""
	}
	return strconv.FormatBool(f.value)
}

func (f *optionalBoolFlag) Set(raw string) error {
	if f == nil {
		return errors.New("flag receiver is nil")
	}
	switch {
	case strings.EqualFold(strings.TrimSpace(raw), "true"):
		f.value = true
	case strings.EqualFold(strings.TrimSpace(raw), "false"):
		f.value = false
	default:
		return errors.New("must be true or false")
	}
	f.set = true
	return nil
}

func (f *optionalBoolFlag) IsBoolFlag() bool { return true }

type settingsStartupOptions struct {
	DSN           string
	Migrate       bool
	DSNConfigured bool
}

// resolveSettingsStartupOptions gives an explicit CLI flag precedence over the
// environment. The DSN value is never included in returned errors or logs.
func resolveSettingsStartupOptions(cliDSN string, cliMigrate *optionalBoolFlag, lookup settings.LookupEnv) (settingsStartupOptions, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	dsn := strings.TrimSpace(cliDSN)
	if dsn == "" {
		if raw, ok := lookup("XBITS_SETTINGS_MYSQL_DSN"); ok {
			dsn = strings.TrimSpace(raw)
		}
	}
	opts := settingsStartupOptions{DSN: dsn, DSNConfigured: dsn != ""}
	if cliMigrate != nil && cliMigrate.set {
		opts.Migrate = cliMigrate.value
	} else if raw, ok := lookup("XBITS_SETTINGS_MYSQL_MIGRATE"); ok {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			switch {
			case strings.EqualFold(trimmed, "true"):
				opts.Migrate = true
			case strings.EqualFold(trimmed, "false"):
				opts.Migrate = false
			default:
				return settingsStartupOptions{}, errors.New("XBITS_SETTINGS_MYSQL_MIGRATE must be true or false")
			}
		} else {
			opts.Migrate = opts.DSNConfigured
		}
	} else {
		opts.Migrate = opts.DSNConfigured
	}
	if opts.Migrate && !opts.DSNConfigured {
		return settingsStartupOptions{}, errors.New("settings MySQL migration requested without a settings MySQL DSN")
	}
	return opts, nil
}

// initSettingsStore opens and optionally migrates the MySQL store, then loads
// only the pending RESTART overlay needed before runtime construction.
func initSettingsStore(ctx context.Context, opts settingsStartupOptions, seed settings.BootstrapSeed) (settings.Repository, settings.StartupOverlay, bool, error) {
	if !opts.DSNConfigured {
		return settings.NewUnavailableRepository(), settings.StartupOverlay{}, false, nil
	}
	repo, err := settings.NewMySQLRepository(opts.DSN)
	if err != nil {
		return nil, settings.StartupOverlay{}, false, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = repo.Close()
		}
	}()
	if opts.Migrate {
		if err := repo.MigrateAndSeed(ctx, seed); err != nil {
			return nil, settings.StartupOverlay{}, false, errors.New("migrate settings MySQL store failed")
		}
	} else {
		if err := repo.Ping(ctx); err != nil {
			slog.Warn("settings MySQL store unavailable at startup; settings API will fail closed", "code", "settings_store_unavailable")
			keep = true
			return repo, settings.StartupOverlay{}, true, nil
		}
	}
	overlay, err := settings.LoadStartupOverlay(ctx, repo)
	if err != nil {
		return nil, settings.StartupOverlay{}, false, fmt.Errorf("load settings startup overlay: %w", err)
	}
	keep = true
	return repo, overlay, true, nil
}

// applySettingsOverlay applies confirmed and pending RESTART values to the
// process-local configuration copy. The source config file is never modified.
func applySettingsOverlay(cfg config.Config, overlay settings.StartupOverlay) config.Config {
	if overlay.Capture != nil {
		cfg.Limits.RingMiB = overlay.Capture.RingMiB
		cfg.Limits.WarnPercent = overlay.Capture.WarnPercent
		cfg.Limits.DegradePercent = overlay.Capture.DegradePercent
	}
	if overlay.Recording != nil {
		cfg.Recording.DefaultTTL = fmt.Sprintf("%ds", overlay.Recording.DefaultTTLSeconds)
		cfg.Recording.MaxTTL = fmt.Sprintf("%ds", overlay.Recording.MaxTTLSeconds)
		cfg.Recording.DefaultSnaplen = overlay.Recording.DefaultSnaplen
		cfg.Recording.MaxArtifactBytes = int64(overlay.Recording.MaxArtifactBytes)
	}
	if overlay.Filters != nil {
		cfg.Limits.MaxFilters = overlay.Filters.MaxActiveSets
	}
	if overlay.Suppression != nil {
		cfg.Suppression.MaxEntries = overlay.Suppression.MaxEntries
		cfg.Suppression.ClockSkewSeconds = overlay.Suppression.ClockSkewSeconds
		cfg.Suppression.CommandRatePerSecond = overlay.Suppression.CommandRatePerSecond
		cfg.Suppression.CommandRateBurst = overlay.Suppression.CommandRateBurst
	}
	return cfg
}

// applyNormalizationStartupOverlay materializes a concrete normalization
// policy before the exporter starts. Apply leaves an unchanged snapshot and its
// receipt untouched, while a changed snapshot invalidates the old receipt.
func applyNormalizationStartupOverlay(value *settings.NormalizationSettings, configPath, receiptPath string) error {
	if value == nil {
		return nil
	}
	return ndpinormalization.Apply(configPath, receiptPath, ndpinormalization.Config{
		JA3SFingerprintEnabled: value.Ndpi.JA3SFingerprintEnabled,
		JA4CFingerprintEnabled: value.Ndpi.JA4CFingerprintEnabled,
		TLSMaxBlocks:           value.Ndpi.TLSMaxBlocks,
	})
}

const (
	normalizationSourceMySQLOverlay      = "settings_mysql_overlay"
	normalizationSourceBootstrapDefault  = "settings_bootstrap_default"
	normalizationSourceBootstrapOverride = "settings_bootstrap_environment"
)

// resolveNormalizationStartupSettings selects the canonical nDPI normalization
// policy used to generate the startup snapshot. Precedence is:
//
//  1. A ready Settings MySQL startup overlay (applied values plus pending
//     RESTART values). This preserves the existing snapshot path.
//  2. The immutable Settings bootstrap values when the MySQL store is not
//     configured, unavailable, or uninitialized. These start from
//     settings.DefaultNormalizationSettings() (ja3s=true, ja4c=true,
//     tls_max_blocks=0) and honor the shared XBITS_NDPI_* env overrides.
//  3. settings.DefaultNormalizationSettings() as a final defensive fallback.
//
// The exporter therefore always receives a canonical snapshot that cannot
// contradict the effective Settings defaults.
func resolveNormalizationStartupSettings(overlay *settings.NormalizationSettings, seed settings.BootstrapSeed) (settings.NormalizationSettings, string) {
	if overlay != nil {
		return *overlay, normalizationSourceMySQLOverlay
	}
	if seed.Effective.Normalization != nil {
		source := normalizationSourceBootstrapDefault
		if seed.CategorySources[settings.CategoryNormalization] == settings.SourceEnvironment {
			source = normalizationSourceBootstrapOverride
		}
		return *seed.Effective.Normalization, source
	}
	return settings.DefaultNormalizationSettings(), normalizationSourceBootstrapDefault
}

type normalizationStartupMaterialization struct {
	Settings settings.NormalizationSettings
	Source   string
}

// materializeNormalizationStartupSnapshot always writes the canonical snapshot
// before the exporter starts, including the no-MySQL default path. Corrupt
// existing snapshots, symlink targets, or write failures return an error so
// capture-gateway fails closed instead of starting with a missing or stale
// normalization configuration.
func materializeNormalizationStartupSnapshot(overlay *settings.NormalizationSettings, seed settings.BootstrapSeed, configPath, receiptPath string) (normalizationStartupMaterialization, error) {
	value, source := resolveNormalizationStartupSettings(overlay, seed)
	if err := applyNormalizationStartupOverlay(&value, configPath, receiptPath); err != nil {
		return normalizationStartupMaterialization{Settings: value, Source: source}, err
	}
	return normalizationStartupMaterialization{Settings: value, Source: source}, nil
}

func confirmSettingsRestartOnce(ctx context.Context, service *settings.Service) {
	if service == nil {
		return
	}
	err := service.ConfirmRestart(ctx)
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, settings.ErrStoreUnavailable) || errors.Is(err, settings.ErrStoreUninitialized) {
		return
	}
	slog.Warn("settings restart confirmation failed; pending fields remain pending", "code", "settings_confirm_restart_failed")
}

// startSettingsRestartConfirmation observes runtime values once immediately
// and then retries at a low rate so an exporter that starts after the gateway
// can still confirm its RESTART fields without any manual action.
func startSettingsRestartConfirmation(ctx context.Context, service *settings.Service) {
	confirmSettingsRestartOnce(ctx, service)
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				confirmSettingsRestartOnce(ctx, service)
			}
		}
	}()
}

// applySuppressionStartupPolicy applies the exact startup suppression policy.
// NewTable treats non-positive clock skew as its default, so this call is
// needed to preserve an explicit zero-skew setting after restart.
func applySuppressionStartupPolicy(table *suppress.Table, cfg config.Config) error {
	if table == nil {
		return nil
	}
	skew, rate, burst := suppressionStartupPolicy(cfg)
	if err := table.ApplySettingsHot(skew, rate, burst); err != nil {
		return errors.New("apply startup suppression settings policy")
	}
	return nil
}

func suppressionStartupPolicy(cfg config.Config) (int, int, int) {
	skew := cfg.Suppression.ClockSkewSeconds
	if skew < 0 || skew > 5 {
		skew = int(suppress.DefaultClockSkew / time.Second)
	}
	rate := cfg.Suppression.CommandRatePerSecond
	if rate < 1 || rate > 10000 {
		rate = suppress.DefaultCommandRatePerSecond
	}
	burst := cfg.Suppression.CommandRateBurst
	if burst < 1 || burst > 100000 {
		burst = suppress.DefaultCommandRateBurst
	}
	return skew, rate, burst
}
