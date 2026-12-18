package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validSuppressionConfig() SuppressionConfig {
	return SuppressionConfig{
		Enabled:              true,
		ProbeID:              "probe-review-01",
		Iface:                "eth0",
		RulesetSnapshotFile:  "/etc/xbits/ruleset-snapshot.json",
		MaxEntries:           4096,
		ClockSkewSeconds:     5,
		InitialEpoch:         1,
		AuditQueueCapacity:   1024,
		AuditLogFile:         "/var/lib/xbits-ntm/suppress-audit.jsonl",
		CommandRatePerSecond: 20,
		CommandRateBurst:     100,
		Keys: []SuppressionKeyConfig{{
			KeyID: "platform-suppress-review-2026-12", Status: "active",
			PublicKeyFile: "/etc/xbits/test-only-ed25519-public.pem",
		}},
	}
}

func TestSuppressionConfigValidation(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default disabled suppression must validate: %v", err)
	}
	if err := cfg.Suppression.validate(); len(err) != 0 {
		t.Fatalf("disabled suppression validation: %v", err)
	}

	valid := validSuppressionConfig()
	if problems := valid.validate(); len(problems) != 0 {
		t.Fatalf("valid suppression config rejected: %v", problems)
	}

	missing := SuppressionConfig{Enabled: true}
	for _, problem := range missing.validate() {
		if !strings.Contains(problem.Error(), "is required when suppression.enabled") &&
			!strings.Contains(problem.Error(), "suppression.") {
			t.Fatalf("unexpected missing-field problem: %v", problem)
		}
	}
	if len(missing.validate()) == 0 {
		t.Fatal("enabled suppression without files/keys must fail validation")
	}

	cases := []struct {
		name   string
		mutate func(*SuppressionConfig)
		want   string
	}{
		{"max entries zero", func(c *SuppressionConfig) { c.MaxEntries = 0 }, "max_entries"},
		{"max entries high", func(c *SuppressionConfig) { c.MaxEntries = 4097 }, "max_entries"},
		{"clock skew high", func(c *SuppressionConfig) { c.ClockSkewSeconds = 6 }, "clock_skew_seconds"},
		{"initial epoch", func(c *SuppressionConfig) { c.InitialEpoch = 0 }, "initial_epoch"},
		{"audit queue", func(c *SuppressionConfig) { c.AuditQueueCapacity = 0 }, "audit_queue_capacity"},
		{"audit log file empty", func(c *SuppressionConfig) { c.AuditLogFile = "" }, "audit_log_file"},
		{"command rate zero", func(c *SuppressionConfig) { c.CommandRatePerSecond = 0 }, "command_rate_per_second"},
		{"command rate high", func(c *SuppressionConfig) { c.CommandRatePerSecond = 10001 }, "command_rate_per_second"},
		{"command burst zero", func(c *SuppressionConfig) { c.CommandRateBurst = 0 }, "command_rate_burst"},
		{"sideband uid negative", func(c *SuppressionConfig) { c.SidebandUID = -1 }, "sideband_uid"},
		{"heartbeat negative", func(c *SuppressionConfig) { c.LocalOverrideHeartbeatSeconds = -1 }, "local_override_heartbeat_seconds"},
		{"keys empty", func(c *SuppressionConfig) { c.Keys = nil }, "must contain at least one key"},
		{"duplicate key", func(c *SuppressionConfig) { c.Keys = append(c.Keys, c.Keys[0]) }, "duplicated"},
		{"bad status", func(c *SuppressionConfig) { c.Keys[0].Status = "disabled" }, "status must be active or revoked"},
		{"revoked only is valid without an active command key", func(c *SuppressionConfig) {
			c.Keys[0].Status = "revoked"
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			value := validSuppressionConfig()
			tc.mutate(&value)
			problems := value.validate()
			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("unexpected problems: %v", problems)
				}
				return
			}
			found := false
			for _, problem := range problems {
				if strings.Contains(problem.Error(), tc.want) {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %q in problems: %v", tc.want, problems)
			}
		})
	}
}

func TestDeployConfigExampleLoadsWithSuppressionDisabled(t *testing.T) {
	cfg, err := Load("../../deploy/config.example.json")
	if err != nil {
		t.Fatalf("load deploy config example: %v", err)
	}
	if cfg.Suppression.Enabled {
		t.Fatal("deploy config example must keep S1 suppression disabled by default")
	}
	if cfg.Suppression.MaxEntries != 4096 || cfg.Suppression.ClockSkewSeconds != 5 {
		t.Fatalf("deploy config example suppression defaults = %+v", cfg.Suppression)
	}
}

func TestLegacySuppressionMTLSKeysFailClosedWithNamedField(t *testing.T) {
	base := Default()
	payload, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatal(err)
	}
	suppression := raw["suppression"].(map[string]any)
	dir := t.TempDir()
	cases := []struct {
		name string
		key  string
		set  func(map[string]any)
	}{
		{"listen", "listen", func(value map[string]any) { value["listen"] = "127.0.0.1:8443" }},
		{"cert_file", "cert_file", func(value map[string]any) { value["cert_file"] = "/tmp/server.pem" }},
		{"key_file", "key_file", func(value map[string]any) { value["key_file"] = "/tmp/server-key.pem" }},
		{"client_ca_file", "client_ca_file", func(value map[string]any) { value["client_ca_file"] = "/tmp/ca.pem" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := make(map[string]any, len(raw))
			for key, value := range raw {
				body[key] = value
			}
			copiedSuppression := make(map[string]any, len(suppression))
			for key, value := range suppression {
				copiedSuppression[key] = value
			}
			tc.set(copiedSuppression)
			body["suppression"] = copiedSuppression
			path := filepath.Join(dir, tc.name+".json")
			data, _ := json.Marshal(body)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("legacy suppression key %s must fail with its name, got %v", tc.key, err)
			}
		})
	}
	for _, key := range []string{"client_cert_sha256", "client_subject"} {
		t.Run(key, func(t *testing.T) {
			body := make(map[string]any, len(raw))
			for k, value := range raw {
				body[k] = value
			}
			copiedSuppression := make(map[string]any, len(suppression))
			for k, value := range suppression {
				copiedSuppression[k] = value
			}
			copiedSuppression["keys"] = []any{map[string]any{
				"key_id": key, "status": "revoked", "public_key_file": "/tmp/pub.pem",
				key: "legacy-value",
			}}
			body["suppression"] = copiedSuppression
			path := filepath.Join(dir, key+".json")
			data, _ := json.Marshal(body)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("legacy key field %s must fail with its name, got %v", key, err)
			}
		})
	}
}
