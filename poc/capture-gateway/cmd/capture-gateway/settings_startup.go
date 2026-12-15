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
