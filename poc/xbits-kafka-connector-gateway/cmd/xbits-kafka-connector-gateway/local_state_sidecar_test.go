package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/state"
)

func sidecarTestConfig(t *testing.T) (Config, string, string) {
	t.Helper()
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	cfg.Bindings = []routing.SourceBinding{{
		SourceID: "recorder-suppress-audit", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "recorder", Stream: "suppress_audit", PayloadSchemaVersion: "xbits.suppress_audit.v1",
		InstanceID: "rec-01", CapturePointID: "cp-review-01",
		Framing:    routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"), PeerUID: 1001,
	}}
	cfg.StateRoot = filepath.Join(t.TempDir(), "state")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "gateway-config.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, configPath, configDir
}

func runCLIArgs(t *testing.T, args ...string) error {
	t.Helper()
	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	os.Args = append([]string{"xbits-kafka-connector-gateway"}, args...)
	return run()
}

func initSidecarStateForTest(t *testing.T) (Config, string) {
	t.Helper()
	cfg, configPath, _ := sidecarTestConfig(t)
	if err := runCLIArgs(t, "--config", configPath, "--init-local-state"); err != nil {
		t.Fatalf("--init-local-state: %v", err)
	}
	return cfg, configPath
}

func TestLocalStateSidecarFirstInitResetRestartAndReadOnlyConfigDir(t *testing.T) {
	cfg, configPath, configDir := sidecarTestConfig(t)
	// Config directory is read-only/persistent-read only: all sidecar writes
	// must go to state_root instead.
	if err := os.Chmod(configDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(configDir, 0o700) })
	configBefore, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := runCLIArgs(t, "--config", configPath, "--init-local-state"); err != nil {
		t.Fatalf("init with read-only config dir: %v", err)
	}
	sidecarPath := registrationSidecarPath(cfg.StateRoot)
	if sidecarPath != filepath.Join(cfg.StateRoot, "registration.json") {
		t.Fatalf("sidecar path=%q want <state_root>/registration.json", sidecarPath)
	}
	info, err := os.Stat(sidecarPath)
	if err != nil {
		t.Fatalf("sidecar missing in state_root: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("sidecar mode=%04o want 0600", info.Mode().Perm())
	}
	rootInfo, err := os.Stat(cfg.StateRoot)
	if err != nil || rootInfo.Mode().Perm() != 0o700 {
		t.Fatalf("state_root stat=%v err=%v mode want 0700", rootInfo, err)
	}
	if _, err := os.Lstat(legacyRegistrationSidecarPath(configPath)); !os.IsNotExist(err) {
		t.Fatalf("legacy sidecar beside config must not be created: err=%v", err)
	}
	entries, err := os.ReadDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "gateway-config.json" {
		t.Fatalf("config dir gained sidecar/state entries: %v", entries)
	}
	configAfter, err := os.ReadFile(configPath)
	if err != nil || string(configAfter) != string(configBefore) {
		t.Fatalf("config file changed during init: err=%v", err)
	}
	marker, found, err := readRegistrationSidecar(cfg.StateRoot)
	if err != nil || !found {
		t.Fatalf("read sidecar found=%v err=%v", found, err)
	}
	if marker.Schema != registrationSidecarSchema || marker.ProbeID != cfg.ProbeID ||
		marker.Iface != cfg.Iface || marker.GatewayInstanceID != cfg.GatewayInstanceID || marker.LastEpoch != cfg.InitialEpoch {
		t.Fatalf("unexpected sidecar marker: %+v", marker)
	}
	if err := state.VerifyStateFiles(cfg.StateRoot); err != nil {
		t.Fatalf("state after init: %v", err)
	}

	// Restart recovery through newGateway resolves sidecar + durable state.
	restarted, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("restart after init: %v", err)
	}
	if !restarted.cfg.LocalStateRegistered {
		t.Fatal("restart did not mark local state registered from sidecar")
	}
	if err := restarted.ensureStateLoaded(); err != nil {
		t.Fatalf("restart load state: %v", err)
	}
	key := scopeKeyForBinding(cfg.Bindings[0])
	initializeTestGateway(t, restarted)
	if _, err := restarted.scopes.OpenScope(key, cfg.InitialEpoch, time.Now().UTC()); err != nil {
		t.Fatalf("open scope after restart: %v", err)
	}
	if err := restarted.scopes.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := restarted.scopes.NextSeq(key, "conn-1", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	restarted.stop()

	// Reset with read-only config dir updates only state_root sidecar/state.
	if err := runCLIArgs(t, "--config", configPath, "--reset-local-state", "--confirm-local-state-reset"); err != nil {
		t.Fatalf("reset with read-only config dir: %v", err)
	}
	marker, found, err = readRegistrationSidecar(cfg.StateRoot)
	if err != nil || !found || marker.LastEpoch != cfg.InitialEpoch+1 {
		t.Fatalf("sidecar after reset marker=%+v found=%v err=%v", marker, found, err)
	}
	entries, err = os.ReadDir(configDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "gateway-config.json" {
		t.Fatalf("config dir mutated by reset: entries=%v err=%v", entries, err)
	}
	again, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("restart after reset: %v", err)
	}
	defer again.stop()
	if !again.cfg.LocalStateRegistered {
		t.Fatal("restart after reset did not load registration sidecar")
	}
}

func TestLocalStateSidecarNegativeCasesFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(t *testing.T, cfg Config)
		wantErr string
	}{
		{
			name: "unreadable_mode_000",
			mutate: func(t *testing.T, cfg Config) {
				if err := os.Chmod(registrationSidecarPath(cfg.StateRoot), 0o000); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(registrationSidecarPath(cfg.StateRoot), 0o600) })
			},
			wantErr: "0700 dir / 0600 file",
		},
		{
			name: "wrong_sidecar_mode_0644",
			mutate: func(t *testing.T, cfg Config) {
				if err := os.Chmod(registrationSidecarPath(cfg.StateRoot), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "0700 dir / 0600 file",
		},
		{
			name: "wrong_state_root_mode",
			mutate: func(t *testing.T, cfg Config) {
				if err := os.Chmod(cfg.StateRoot, 0o755); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(cfg.StateRoot, 0o700) })
			},
			wantErr: "must be 0700",
		},
		{
			name: "truncated_json",
			mutate: func(t *testing.T, cfg Config) {
				if err := os.WriteFile(registrationSidecarPath(cfg.StateRoot), []byte(`{"schema":"xbits.local-state.registration.v1"`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "decode registration sidecar",
		},
		{
			name: "invalid_json",
			mutate: func(t *testing.T, cfg Config) {
				if err := os.WriteFile(registrationSidecarPath(cfg.StateRoot), []byte("not-json\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "decode registration sidecar",
		},
		{
			name: "unknown_field",
			mutate: func(t *testing.T, cfg Config) {
				data := `{"schema":"xbits.local-state.registration.v1","probe_id":"probe-review-01","iface":"eth0","gateway_instance_id":"gateway-01","last_epoch":7,"registered_at":"2026-12-14T10:00:00.000000Z","extra":1}`
				if err := os.WriteFile(registrationSidecarPath(cfg.StateRoot), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "unknown field",
		},
		{
			name: "wrong_schema",
			mutate: func(t *testing.T, cfg Config) {
				data := `{"schema":"xbits.local-state.registration.v2","probe_id":"probe-review-01","iface":"eth0","gateway_instance_id":"gateway-01","last_epoch":7,"registered_at":"2026-12-14T10:00:00.000000Z"}`
				if err := os.WriteFile(registrationSidecarPath(cfg.StateRoot), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "schema",
		},
		{
			name: "missing_probe_id",
			mutate: func(t *testing.T, cfg Config) {
				data := `{"schema":"xbits.local-state.registration.v1","iface":"eth0","gateway_instance_id":"gateway-01","last_epoch":7,"registered_at":"2026-12-14T10:00:00.000000Z"}`
				if err := os.WriteFile(registrationSidecarPath(cfg.StateRoot), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "probe_id",
		},
		{
			name: "invalid_last_epoch_zero",
			mutate: func(t *testing.T, cfg Config) {
				data := `{"schema":"xbits.local-state.registration.v1","probe_id":"probe-review-01","iface":"eth0","gateway_instance_id":"gateway-01","last_epoch":0,"registered_at":"2026-12-14T10:00:00.000000Z"}`
				if err := os.WriteFile(registrationSidecarPath(cfg.StateRoot), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "last_epoch",
		},
		{
			name: "invalid_registered_at",
			mutate: func(t *testing.T, cfg Config) {
				data := `{"schema":"xbits.local-state.registration.v1","probe_id":"probe-review-01","iface":"eth0","gateway_instance_id":"gateway-01","last_epoch":7,"registered_at":"yesterday"}`
				if err := os.WriteFile(registrationSidecarPath(cfg.StateRoot), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "registered_at",
		},
		{
			name: "identity_mismatch",
			mutate: func(t *testing.T, cfg Config) {
				data := `{"schema":"xbits.local-state.registration.v1","probe_id":"other-probe","iface":"eth0","gateway_instance_id":"gateway-01","last_epoch":7,"registered_at":"2026-12-14T10:00:00.000000Z"}`
				if err := os.WriteFile(registrationSidecarPath(cfg.StateRoot), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "does not match configured",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, configPath := initSidecarStateForTest(t)
			sidecarPath := registrationSidecarPath(cfg.StateRoot)
			tc.mutate(t, cfg)
			before, readErr := os.ReadFile(sidecarPath)
			if readErr != nil && tc.name != "unreadable_mode_000" && tc.name != "wrong_sidecar_mode_0644" {
				t.Fatal(readErr)
			}
			// Normal startup fails closed before mutating state.
			if err := runCLIArgs(t, "--config", configPath); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("normal startup err=%v want %q", err, tc.wantErr)
			}
			if _, err := newGateway(cfg); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("newGateway err=%v want %q", err, tc.wantErr)
			}
			if err := runCLIArgs(t, "--config", configPath, "--init-local-state"); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("init err=%v want %q", err, tc.wantErr)
			}
			if err := runCLIArgs(t, "--config", configPath, "--reset-local-state", "--confirm-local-state-reset"); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("reset err=%v want %q", err, tc.wantErr)
			}
			if before != nil {
				after, err := os.ReadFile(sidecarPath)
				if err == nil && string(after) != string(before) {
					t.Fatalf("fail-closed command mutated sidecar: before=%q after=%q", before, after)
				}
			}
			if tc.name != "wrong_state_root_mode" {
				if err := state.VerifyStateFiles(cfg.StateRoot); err != nil {
					t.Fatalf("fail-closed command corrupted local state: %v", err)
				}
			}
		})
	}
}

func TestLocalStateSidecarMissingWithTracesFailClosedAndResetRepairs(t *testing.T) {
	cfg, configPath := initSidecarStateForTest(t)
	sidecarPath := registrationSidecarPath(cfg.StateRoot)
	if err := os.Remove(sidecarPath); err != nil {
		t.Fatal(err)
	}
	if err := runCLIArgs(t, "--config", configPath); err == nil ||
		!strings.Contains(err.Error(), "registration sidecar missing") || !strings.Contains(err.Error(), "traces") {
		t.Fatalf("normal startup with missing sidecar+traces err=%v", err)
	}
	if _, err := newGateway(cfg); err == nil ||
		!strings.Contains(err.Error(), "registration sidecar missing") || !strings.Contains(err.Error(), "traces") {
		t.Fatalf("newGateway with missing sidecar+traces err=%v", err)
	}
	if err := runCLIArgs(t, "--config", configPath, "--init-local-state"); err == nil ||
		!strings.Contains(err.Error(), "refusing --init-local-state") {
		t.Fatalf("init with missing sidecar+traces err=%v", err)
	}
	// Explicit confirmed manual reset repairs the missing sidecar using the
	// configured epoch floor and writes the new sidecar under state_root.
	if err := runCLIArgs(t, "--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "8"); err != nil {
		t.Fatalf("manual reset repairing missing sidecar: %v", err)
	}
	marker, found, err := readRegistrationSidecar(cfg.StateRoot)
	if err != nil || !found || marker.LastEpoch != 8 {
		t.Fatalf("sidecar after repair marker=%+v found=%v err=%v", marker, found, err)
	}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("restart after sidecar repair: %v", err)
	}
	defer gw.stop()
	if !gw.cfg.LocalStateRegistered {
		t.Fatal("restart after sidecar repair not registered")
	}
}

func TestLocalStateSidecarCorruptRecoveryViaIsolationAndConfirmedReset(t *testing.T) {
	cfg, configPath := initSidecarStateForTest(t)
	sidecarPath := registrationSidecarPath(cfg.StateRoot)
	corrupt := []byte("{corrupt-sidecar-evidence\n")
	if err := os.WriteFile(sidecarPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	progressBefore, err := os.ReadFile(state.ProgressPath(cfg.StateRoot))
	if err != nil {
		t.Fatal(err)
	}

	// Normal startup and every reset path fail closed while the sidecar is
	// corrupt; reset must not auto-repair or mutate state/sidecar.
	if err := runCLIArgs(t, "--config", configPath); err == nil || !strings.Contains(err.Error(), "registration sidecar fail-closed") {
		t.Fatalf("normal startup with corrupt sidecar err=%v", err)
	}
	if _, err := newGateway(cfg); err == nil || !strings.Contains(err.Error(), "registration sidecar fail-closed") {
		t.Fatalf("newGateway with corrupt sidecar err=%v", err)
	}
	for _, args := range [][]string{
		{"--config", configPath, "--reset-local-state", "--confirm-local-state-reset"},
		{"--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "8"},
	} {
		if err := runCLIArgs(t, args...); err == nil || !strings.Contains(err.Error(), "registration sidecar fail-closed") {
			t.Fatalf("reset with corrupt sidecar err=%v", err)
		}
		if got, readErr := os.ReadFile(sidecarPath); readErr != nil || !bytes.Equal(got, corrupt) {
			t.Fatalf("rejected reset mutated corrupt sidecar: got=%q err=%v", got, readErr)
		}
		if got, readErr := os.ReadFile(state.ProgressPath(cfg.StateRoot)); readErr != nil || !bytes.Equal(got, progressBefore) {
			t.Fatalf("rejected reset mutated durable state: err=%v", readErr)
		}
	}

	// Operator/administrator preserves the damaged sidecar as evidence by
	// isolating it inside the gateway-owned 0700 state_root. The sidecar is now
	// missing while state traces remain.
	evidencePath := filepath.Join(cfg.StateRoot, "registration.json.corrupt.1700000000000000000")
	if err := os.Rename(sidecarPath, evidencePath); err != nil {
		t.Fatalf("isolate corrupt sidecar as privileged operator: %v", err)
	}

	// Reusing the old/configured floor epoch is rejected and does not recreate
	// the sidecar or mutate state.
	if err := runCLIArgs(t, "--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "7"); err == nil ||
		!strings.Contains(err.Error(), "prior floor 7") {
		t.Fatalf("reset reusing old epoch after isolation err=%v want floor 7 rejection", err)
	}
	if _, statErr := os.Stat(sidecarPath); !os.IsNotExist(statErr) {
		t.Fatalf("rejected epoch reset recreated sidecar: err=%v", statErr)
	}
	if got, readErr := os.ReadFile(state.ProgressPath(cfg.StateRoot)); readErr != nil || !bytes.Equal(got, progressBefore) {
		t.Fatalf("rejected epoch reset mutated durable state: err=%v", readErr)
	}

	// Confirmed reset with a strictly higher safe epoch rebuilds state and a
	// fresh sidecar while preserving the isolated corrupt evidence.
	if err := runCLIArgs(t, "--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "8"); err != nil {
		t.Fatalf("confirmed reset after isolating corrupt sidecar: %v", err)
	}
	marker, found, err := readRegistrationSidecar(cfg.StateRoot)
	if err != nil || !found || marker.LastEpoch != 8 {
		t.Fatalf("rebuilt sidecar marker=%+v found=%v err=%v", marker, found, err)
	}
	info, err := os.Stat(sidecarPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("rebuilt sidecar stat=%v err=%v mode want 0600", info, err)
	}
	rootInfo, err := os.Stat(cfg.StateRoot)
	if err != nil || rootInfo.Mode().Perm() != 0o700 {
		t.Fatalf("state_root stat=%v err=%v mode want 0700", rootInfo, err)
	}
	if err := state.VerifyStateFiles(cfg.StateRoot); err != nil {
		t.Fatalf("state after recovery reset: %v", err)
	}
	if got, err := os.ReadFile(evidencePath); err != nil || !bytes.Equal(got, corrupt) {
		t.Fatalf("corrupt evidence not preserved: got=%q err=%v", got, err)
	}

	// Restart succeeds using the rebuilt sidecar and durable state.
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("restart after corrupt-sidecar isolation reset: %v", err)
	}
	defer gw.stop()
	if !gw.cfg.LocalStateRegistered {
		t.Fatal("restart did not load rebuilt registration sidecar")
	}
	if err := gw.ensureStateLoaded(); err != nil {
		t.Fatalf("restart load state after recovery: %v", err)
	}
}

func TestLocalStateSidecarLegacyPathFailClosedMigration(t *testing.T) {
	cfg, configPath, configDir := sidecarTestConfig(t)
	legacyPath := legacyRegistrationSidecarPath(configPath)
	legacyData := []byte(`{"schema":"xbits.local-state.registration.v1","probe_id":"probe-review-01","iface":"eth0","gateway_instance_id":"gateway-01","last_epoch":7,"registered_at":"2026-12-14T10:00:00.000000Z"}`)
	if err := os.WriteFile(legacyPath, legacyData, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"normal_start", []string{"--config", configPath}},
		{"init", []string{"--config", configPath, "--init-local-state"}},
		{"reset", []string{"--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "8"}},
	} {
		t.Run("legacy_only_"+tc.name, func(t *testing.T) {
			err := runCLIArgs(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), "legacy registration sidecar") || !strings.Contains(err.Error(), "mv") {
				t.Fatalf("legacy sidecar %s err=%v want fail-closed migration instructions", tc.name, err)
			}
			if _, statErr := os.Stat(cfg.StateRoot); !os.IsNotExist(statErr) {
				t.Fatalf("legacy fail-closed %s created state_root: err=%v", tc.name, statErr)
			}
			if data, readErr := os.ReadFile(legacyPath); readErr != nil || string(data) != string(legacyData) {
				t.Fatalf("legacy fail-closed %s mutated legacy sidecar: err=%v", tc.name, readErr)
			}
		})
	}
	// Remove legacy path, initialize normally, then ensure old path + new path
	// together still fails closed rather than silently ignoring the old file.
	if err := os.Remove(legacyPath); err != nil {
		t.Fatal(err)
	}
	if err := runCLIArgs(t, "--config", configPath, "--init-local-state"); err != nil {
		t.Fatalf("init after removing legacy sidecar: %v", err)
	}
	if err := os.WriteFile(legacyPath, legacyData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runCLIArgs(t, "--config", configPath); err == nil ||
		!strings.Contains(err.Error(), "legacy registration sidecar") || !strings.Contains(err.Error(), "still exists while new sidecar") {
		t.Fatalf("both sidecars normal startup err=%v", err)
	}
	entries, err := os.ReadDir(configDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected config dir entries: %v err=%v", entries, err)
	}
}
