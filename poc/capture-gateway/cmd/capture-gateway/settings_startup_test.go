package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/ndpinormalization"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func startupLookup(values map[string]string) settings.LookupEnv {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestOptionalBoolFlagParsing(t *testing.T) {
	var flag optionalBoolFlag
	if flag.String() != "" || flag.set {
		t.Fatalf("zero flag = value:%v set:%v", flag.value, flag.set)
	}
	if err := flag.Set(" TRUE "); err != nil || !flag.value || !flag.set || flag.String() != "true" {
		t.Fatalf("set true = value:%v set:%v err:%v", flag.value, flag.set, err)
	}
	if err := flag.Set("false"); err != nil || flag.value || !flag.set || flag.String() != "false" {
		t.Fatalf("set false = value:%v set:%v err:%v", flag.value, flag.set, err)
	}
	if err := flag.Set("maybe"); err == nil {
		t.Fatal("invalid boolean was accepted")
	}
	if flag.value || !flag.set {
		t.Fatalf("invalid boolean mutated flag: value:%v set:%v", flag.value, flag.set)
	}
	if !flag.IsBoolFlag() {
		t.Fatal("optionalBoolFlag must implement IsBoolFlag")
	}

	var nilFlag *optionalBoolFlag
	if nilFlag.String() != "" {
		t.Fatalf("nil flag String() = %q", nilFlag.String())
	}
	if err := nilFlag.Set("true"); err == nil {
		t.Fatal("nil flag Set succeeded")
	}
}

func TestResolveSettingsStartupOptions(t *testing.T) {
	const secret = "super-secret-password"
	envDSN := "user:" + secret + "@tcp(db.internal:3306)/settings"
	cliDSN := "cli-user:" + secret + "@tcp(cli.internal:3306)/settings"

	cases := []struct {
		name        string
		cliDSN      string
		cliMigrate  *optionalBoolFlag
		env         map[string]string
		want        settingsStartupOptions
		wantErrText string
	}{
		{
			name: "unconfigured",
			want: settingsStartupOptions{},
		},
		{
			name: "env dsn enables migration by default",
			env:  map[string]string{"XBITS_SETTINGS_MYSQL_DSN": "  " + envDSN + "  "},
			want: settingsStartupOptions{DSN: envDSN, Migrate: true, DSNConfigured: true},
		},
		{
			name: "env dsn with migration disabled",
			env: map[string]string{
				"XBITS_SETTINGS_MYSQL_DSN":     envDSN,
				"XBITS_SETTINGS_MYSQL_MIGRATE": "false",
			},
			want: settingsStartupOptions{DSN: envDSN, Migrate: false, DSNConfigured: true},
		},
		{
			name: "env blank migration falls back to dsn presence",
			env: map[string]string{
				"XBITS_SETTINGS_MYSQL_DSN":     envDSN,
				"XBITS_SETTINGS_MYSQL_MIGRATE": "  ",
			},
			want: settingsStartupOptions{DSN: envDSN, Migrate: true, DSNConfigured: true},
		},
		{
			name: "blank dsn is unconfigured",
			env:  map[string]string{"XBITS_SETTINGS_MYSQL_DSN": "   "},
			want: settingsStartupOptions{},
		},
		{
			name:   "cli dsn overrides env dsn",
			cliDSN: " " + cliDSN + " ",
			env: map[string]string{
				"XBITS_SETTINGS_MYSQL_DSN":     envDSN,
				"XBITS_SETTINGS_MYSQL_MIGRATE": "false",
			},
			want: settingsStartupOptions{DSN: cliDSN, Migrate: false, DSNConfigured: true},
		},
		{
			name:       "cli migration flag overrides invalid env value",
			cliDSN:     cliDSN,
			cliMigrate: &optionalBoolFlag{value: true, set: true},
			env: map[string]string{
				"XBITS_SETTINGS_MYSQL_DSN":     envDSN,
				"XBITS_SETTINGS_MYSQL_MIGRATE": "invalid",
			},
			want: settingsStartupOptions{DSN: cliDSN, Migrate: true, DSNConfigured: true},
		},
		{
			name:        "migration without dsn rejects",
			env:         map[string]string{"XBITS_SETTINGS_MYSQL_MIGRATE": "true"},
			wantErrText: "without a settings MySQL DSN",
		},
		{
			name: "invalid env migration value rejects",
			env: map[string]string{
				"XBITS_SETTINGS_MYSQL_DSN":     envDSN,
				"XBITS_SETTINGS_MYSQL_MIGRATE": "maybe",
			},
			wantErrText: "must be true or false",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveSettingsStartupOptions(tc.cliDSN, tc.cliMigrate, startupLookup(tc.env))
			if tc.wantErrText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrText) {
					t.Fatalf("error = %v, want substring %q", err, tc.wantErrText)
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("startup option error leaked DSN secret: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolve settings startup options: %v", err)
			}
			if got != tc.want {
				t.Fatalf("options = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestApplySettingsOverlayUpdatesPersistentRuntimeFields(t *testing.T) {
	cfg := config.Default()
	original := cfg
	capture := &settings.CaptureSettings{RingMiB: 256, WarnPercent: 70, DegradePercent: 85}
	recording := &settings.RecordingSettings{DefaultTTLSeconds: 1800, MaxTTLSeconds: 7200, DefaultSnaplen: 131072, MaxArtifactBytes: 1048576}
	filters := &settings.FilterSettings{MaxActiveSets: 128}
	suppression := &settings.SuppressionSettings{MaxEntries: 2048, ClockSkewSeconds: 3, CommandRatePerSecond: 40, CommandRateBurst: 200}
	platform := &settings.PlatformSettings{KafkaBrokers: []string{"10.0.0.1:9092"}}
	normalization := &settings.NormalizationSettings{Ndpi: settings.NdpiSettings{JA3SFingerprintEnabled: false, JA4CFingerprintEnabled: true, TLSMaxBlocks: 32}}

	got := applySettingsOverlay(cfg, settings.StartupOverlay{
		Platform:      platform,
		Capture:       capture,
		Recording:     recording,
		Filters:       filters,
		Suppression:   suppression,
		Normalization: normalization,
	})

	want := original
	want.Limits.RingMiB = 256
	want.Limits.WarnPercent = 70
	want.Limits.DegradePercent = 85
	want.Limits.MaxFilters = 128
	want.Recording.DefaultTTL = "1800s"
	want.Recording.MaxTTL = "7200s"
	want.Recording.DefaultSnaplen = 131072
	want.Recording.MaxArtifactBytes = 1048576
	want.Suppression.MaxEntries = 2048
	want.Suppression.ClockSkewSeconds = 3
	want.Suppression.CommandRatePerSecond = 40
	want.Suppression.CommandRateBurst = 200
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("overlay config = %+v, want %+v", got, want)
	}
	if !reflect.DeepEqual(cfg, original) {
		t.Fatal("applySettingsOverlay mutated the input config")
	}
	if *capture != (settings.CaptureSettings{RingMiB: 256, WarnPercent: 70, DegradePercent: 85}) || *recording != (settings.RecordingSettings{DefaultTTLSeconds: 1800, MaxTTLSeconds: 7200, DefaultSnaplen: 131072, MaxArtifactBytes: 1048576}) {
		t.Fatal("applySettingsOverlay mutated overlay values")
	}

	unchanged := applySettingsOverlay(original, settings.StartupOverlay{})
	if !reflect.DeepEqual(unchanged, original) {
		t.Fatalf("empty overlay changed config: %+v", unchanged)
	}
}

func TestSuppressionStartupPolicySanitization(t *testing.T) {
	cfg := config.Default()
	if skew, rate, burst := suppressionStartupPolicy(cfg); skew != 5 || rate != 20 || burst != 100 {
		t.Fatalf("default suppression policy = %d/%d/%d", skew, rate, burst)
	}

	cfg.Suppression.ClockSkewSeconds = 0
	if skew, rate, burst := suppressionStartupPolicy(cfg); skew != 0 || rate != 20 || burst != 100 {
		t.Fatalf("zero skew policy = %d/%d/%d, want 0/20/100", skew, rate, burst)
	}

	cfg.Suppression.ClockSkewSeconds = 5
	cfg.Suppression.CommandRatePerSecond = 10000
	cfg.Suppression.CommandRateBurst = 100000
	if skew, rate, burst := suppressionStartupPolicy(cfg); skew != 5 || rate != 10000 || burst != 100000 {
		t.Fatalf("upper-bound suppression policy = %d/%d/%d", skew, rate, burst)
	}

	for _, tc := range []struct {
		input [3]int
		want  [3]int
	}{
		{input: [3]int{-1, 20, 100}, want: [3]int{5, 20, 100}},
		{input: [3]int{6, 20, 100}, want: [3]int{5, 20, 100}},
		{input: [3]int{1, 0, 100}, want: [3]int{1, 20, 100}},
		{input: [3]int{1, 10001, 100}, want: [3]int{1, 20, 100}},
		{input: [3]int{1, 20, 0}, want: [3]int{1, 20, 100}},
		{input: [3]int{1, 20, 100001}, want: [3]int{1, 20, 100}},
	} {
		cfg.Suppression.ClockSkewSeconds = tc.input[0]
		cfg.Suppression.CommandRatePerSecond = tc.input[1]
		cfg.Suppression.CommandRateBurst = tc.input[2]
		skew, rate, burst := suppressionStartupPolicy(cfg)
		if skew != tc.want[0] || rate != tc.want[1] || burst != tc.want[2] {
			t.Fatalf("suppression policy %v sanitized to %d/%d/%d, want %v", tc.input, skew, rate, burst, tc.want)
		}
	}

	if err := applySuppressionStartupPolicy(nil, cfg); err != nil {
		t.Fatalf("nil table policy apply: %v", err)
	}
	table := suppress.NewTable(suppress.Options{Scope: suppress.Scope{Engine: "recorder"}, MaxEntries: 16, CurrentEpoch: 1, ClockSkew: time.Second})
	cfg.Suppression.ClockSkewSeconds = 0
	if err := applySuppressionStartupPolicy(table, cfg); err != nil {
		t.Fatalf("apply startup suppression policy: %v", err)
	}
}

func TestInitSettingsStoreFailsClosedAndRedactsDSN(t *testing.T) {
	ctx := context.Background()
	seed := settings.ResolveBootstrap(config.Default(), false, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), nil)

	repo, overlay, enabled, err := initSettingsStore(ctx, settingsStartupOptions{}, seed)
	if err != nil || enabled || repo == nil || !reflect.DeepEqual(overlay, settings.StartupOverlay{}) {
		t.Fatalf("unconfigured init = repo:%v overlay:%+v enabled:%v err:%v", repo, overlay, enabled, err)
	}
	_ = repo.Close()

	const secret = "super-secret-password"
	invalidDSN := "user:" + secret + "@tcp("
	repo, overlay, enabled, err = initSettingsStore(ctx, settingsStartupOptions{DSN: invalidDSN, DSNConfigured: true}, seed)
	if err == nil || repo != nil || enabled || !reflect.DeepEqual(overlay, settings.StartupOverlay{}) {
		t.Fatalf("invalid DSN init = repo:%v overlay:%+v enabled:%v err:%v", repo, overlay, enabled, err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("invalid DSN error leaked secret: %v", err)
	}

	validDSN := "user:" + secret + "@tcp(127.0.0.1:1)/settings_test?timeout=100ms"
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	repo, overlay, enabled, err = initSettingsStore(canceled, settingsStartupOptions{DSN: validDSN, DSNConfigured: true, Migrate: false}, seed)
	if err != nil || repo == nil || !enabled || !reflect.DeepEqual(overlay, settings.StartupOverlay{}) {
		t.Fatalf("unavailable store init = repo:%v overlay:%+v enabled:%v err:%v", repo, overlay, enabled, err)
	}
	_ = repo.Close()

	repo, overlay, enabled, err = initSettingsStore(canceled, settingsStartupOptions{DSN: validDSN, DSNConfigured: true, Migrate: true}, seed)
	if err == nil || repo != nil || enabled || !reflect.DeepEqual(overlay, settings.StartupOverlay{}) {
		t.Fatalf("failed migration init = repo:%v overlay:%+v enabled:%v err:%v", repo, overlay, enabled, err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("migration error leaked secret: %v", err)
	}
}

func TestApplyNormalizationStartupOverlay(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "ndpi-normalization.conf")
	receiptPath := filepath.Join(dir, "ndpi-normalization.receipt.json")

	if err := applyNormalizationStartupOverlay(nil, configPath, receiptPath); err != nil {
		t.Fatalf("nil normalization overlay: %v", err)
	}
	for _, path := range []string{configPath, receiptPath} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("nil normalization overlay created %s: %v", path, err)
		}
	}

	value := &settings.NormalizationSettings{Ndpi: settings.NdpiSettings{
		JA3SFingerprintEnabled: false,
		JA4CFingerprintEnabled: true,
		TLSMaxBlocks:           32,
	}}
	if err := applyNormalizationStartupOverlay(value, configPath, receiptPath); err != nil {
		t.Fatalf("apply normalization overlay: %v", err)
	}
	want := ndpinormalization.Config{
		JA3SFingerprintEnabled: false,
		JA4CFingerprintEnabled: true,
		TLSMaxBlocks:           32,
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read normalization snapshot: %v", err)
	}
	if !bytes.Equal(raw, want.Encode()) {
		t.Fatalf("normalization snapshot = %q, want %q", raw, want.Encode())
	}

	if err := ndpinormalization.WriteReceipt(receiptPath, ndpinormalization.Receipt{
		Schema:                 ndpinormalization.ReceiptSchema,
		JA3SFingerprintEnabled: want.JA3SFingerprintEnabled,
		JA4CFingerprintEnabled: want.JA4CFingerprintEnabled,
		TLSMaxBlocks:           want.TLSMaxBlocks,
		ConfigSHA256:           want.SHA256(),
		ExporterConfigSHA256:   strings.Repeat("a", 64),
	}); err != nil {
		t.Fatalf("write normalization receipt: %v", err)
	}
	if err := applyNormalizationStartupOverlay(value, configPath, receiptPath); err != nil {
		t.Fatalf("reapply unchanged normalization overlay: %v", err)
	}
	if _, err := os.Stat(receiptPath); err != nil {
		t.Fatalf("unchanged overlay removed receipt: %v", err)
	}

	changed := &settings.NormalizationSettings{Ndpi: settings.NdpiSettings{
		JA3SFingerprintEnabled: true,
		JA4CFingerprintEnabled: false,
		TLSMaxBlocks:           256,
	}}
	if err := applyNormalizationStartupOverlay(changed, configPath, receiptPath); err != nil {
		t.Fatalf("apply changed normalization overlay: %v", err)
	}
	if _, err := os.Stat(receiptPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("changed overlay kept stale receipt: %v", err)
	}

	invalid := &settings.NormalizationSettings{Ndpi: settings.NdpiSettings{
		JA3SFingerprintEnabled: true,
		JA4CFingerprintEnabled: true,
		TLSMaxBlocks:           ndpinormalization.MaxTLSBlocks + 1,
	}}
	if err := applyNormalizationStartupOverlay(invalid, configPath, receiptPath); err == nil {
		t.Fatal("out-of-range normalization overlay was accepted")
	}

	symlinkPath := filepath.Join(dir, "normalization-link.conf")
	if err := os.Symlink(configPath, symlinkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if err := applyNormalizationStartupOverlay(value, symlinkPath, receiptPath); err == nil {
		t.Fatal("symlink normalization overlay path was accepted")
	}
}

func TestConfirmSettingsRestartOnce(t *testing.T) {
	ctx := context.Background()
	confirmSettingsRestartOnce(ctx, nil)

	seed := settings.ResolveBootstrap(config.Default(), false, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), nil)
	repo := settings.NewMemoryRepository()
	if err := repo.MigrateAndSeed(ctx, seed); err != nil {
		t.Fatalf("migrate memory settings store: %v", err)
	}
	var observed settings.RestartObservation
	service := settings.NewService(repo, seed, settings.Hooks{
		ObserveRestartFunc: func(context.Context) settings.RestartObservation {
			return observed
		},
	}, nil)

	confirmSettingsRestartOnce(ctx, service)

	parsed, inputErr := settings.ParseProbeConfigInput(settings.CategoryFilters, []byte(`{"max_active_sets":128}`))
	if inputErr != nil {
		t.Fatalf("parse filter settings: %+v", inputErr)
	}
	op, err := service.Update(ctx, settings.UpdateRequest{
		Category:       settings.CategoryFilters,
		Values:         parsed.Values,
		IdempotencyKey: "startup-confirm-1",
		IfMatch:        1,
		Principal:      settings.Principal{ID: "tester", Role: "admin"},
	})
	if err != nil {
		t.Fatalf("stage restart setting: %v", err)
	}
	if op.State != settings.OperationAwaitingRestart {
		t.Fatalf("staged operation state = %s, want %s", op.State, settings.OperationAwaitingRestart)
	}

	snapshot, err := service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot before confirmation: %v", err)
	}
	if snapshot.Filters.Applied == nil || snapshot.Filters.Applied.MaxActiveSets != settings.DefaultFilterSettings().MaxActiveSets ||
		snapshot.Filters.FieldStates[0].ApplyState != settings.ApplyPending {
		t.Fatalf("unconfirmed filter state = %+v", snapshot.Filters)
	}

	confirmSettingsRestartOnce(ctx, service)
	snapshot, err = service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after missing observation: %v", err)
	}
	if snapshot.Filters.FieldStates[0].ApplyState != settings.ApplyPending || snapshot.Filters.Applied.MaxActiveSets != settings.DefaultFilterSettings().MaxActiveSets {
		t.Fatalf("missing observation confirmed restart: %+v", snapshot.Filters)
	}

	wrong := settings.DefaultFilterSettings().MaxActiveSets
	observed.FiltersMaxActiveSets = &wrong
	confirmSettingsRestartOnce(ctx, service)
	snapshot, err = service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after mismatched observation: %v", err)
	}
	if snapshot.Filters.FieldStates[0].ApplyState != settings.ApplyPending || snapshot.Filters.Applied.MaxActiveSets != wrong {
		t.Fatalf("mismatched observation confirmed restart: %+v", snapshot.Filters)
	}

	matching := 128
	observed.FiltersMaxActiveSets = &matching
	confirmSettingsRestartOnce(ctx, service)
	snapshot, err = service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after matching observation: %v", err)
	}
	if snapshot.Filters.Applied == nil || snapshot.Filters.Applied.MaxActiveSets != matching ||
		snapshot.Filters.FieldStates[0].ApplyState != settings.ApplyApplied ||
		snapshot.Filters.AppliedRevision == nil || *snapshot.Filters.AppliedRevision != 2 {
		t.Fatalf("confirmed filter state = %+v", snapshot.Filters)
	}
}
