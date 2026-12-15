package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureAttestationDefaultsEnabledIndependentOfSuppression(t *testing.T) {
	cfg := Default()
	if !cfg.CaptureAttestation.Enabled {
		t.Fatal("capture_attestation must default to enabled (fail-closed)")
	}
	if cfg.Suppression.Enabled {
		t.Fatal("suppression must stay disabled by default")
	}
	if got := cfg.CaptureAttestationSocketPath(); got != DefaultCaptureAttestationSocketPath {
		t.Fatalf("default capture attestation socket=%q", got)
	}
	if got := cfg.CaptureAttestationRecorderInstanceID(); got == "" {
		t.Fatal("default capture attestation recorder_instance_id must not be empty")
	}

	example, err := Load(filepath.Join("..", "..", "deploy", "config.example.json"))
	if err != nil {
		t.Fatalf("load deploy/example config: %v", err)
	}
	if !example.CaptureAttestation.Enabled || example.CaptureAttestation.RecorderInstanceID != "rec-01" ||
		example.CaptureAttestationSocketPath() != DefaultCaptureAttestationSocketPath {
		t.Fatalf("deploy example capture_attestation=%+v", example.CaptureAttestation)
	}
	if example.CaptureAttestationUID() != 1000 || example.Suppression.SidebandUID != 1000 {
		t.Fatalf("deploy example sideband UID=%d capture_attestation.uid=%d want 1000/1000",
			example.Suppression.SidebandUID, example.CaptureAttestationUID())
	}
}

func TestCaptureAttestationConfigLoadDefaultAndExplicitFalse(t *testing.T) {
	base := Default()
	base.Capture.Backend = SourceDisabled
	payload, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatal(err)
	}
	// Older config without the new block must still default to enabled=true.
	delete(raw, "capture_attestation")
	omitted, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	omittedPath := filepath.Join(dir, "omitted.json")
	if err := os.WriteFile(omittedPath, omitted, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(omittedPath)
	if err != nil {
		t.Fatalf("load config without capture_attestation: %v", err)
	}
	if !loaded.CaptureAttestation.Enabled {
		t.Fatal("omitting capture_attestation must keep enabled=true")
	}

	raw["capture_attestation"] = map[string]any{"enabled": false}
	disabledJSON, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	disabledPath := filepath.Join(dir, "disabled.json")
	if err := os.WriteFile(disabledPath, disabledJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	disabled, err := Load(disabledPath)
	if err != nil {
		t.Fatalf("load explicit disabled capture_attestation: %v", err)
	}
	if disabled.CaptureAttestation.Enabled {
		t.Fatal("explicit enabled=false must disable capture_attestation")
	}
}

func intPtr(value int) *int { return &value }

func TestCaptureAttestationUIDFieldIndependentFallback(t *testing.T) {
	cfg := Default()
	cfg.Suppression.SidebandUID = 1000
	if got := cfg.CaptureAttestationUID(); got != 1000 {
		t.Fatalf("omitted capture_attestation uid must fall back to suppression.sideband_uid=1000, got %d", got)
	}
	cfg.CaptureAttestation.SocketPath = "/run/xbits/sideband/capture-attest.sock"
	cfg.CaptureAttestation.RecorderInstanceID = "rec-02"
	if got := cfg.CaptureAttestationUID(); got != 1000 {
		t.Fatalf("partial capture_attestation override without uid must still fall back to 1000, got %d", got)
	}
	cfg.CaptureAttestation.UID = intPtr(4321)
	if got := cfg.CaptureAttestationUID(); got != 4321 {
		t.Fatalf("explicit uid must override fallback, got %d", got)
	}
	cfg.CaptureAttestation.TrustedUID = intPtr(5000)
	if got := cfg.CaptureAttestationUID(); got != 5000 {
		t.Fatalf("explicit trusted_uid must override uid, got %d", got)
	}
	cfg.CaptureAttestation.TrustedUID = nil
	cfg.CaptureAttestation.UID = intPtr(0)
	if got := cfg.CaptureAttestationUID(); got != 0 {
		t.Fatalf("explicit uid=0 must be preserved as explicit override, got %d", got)
	}
}

func TestCaptureAttestationPartialOverrideJSONAndValidation(t *testing.T) {
	base := Default()
	base.Capture.Backend = SourceDisabled
	payload, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatal(err)
	}
	raw["suppression"].(map[string]any)["sideband_uid"] = 1000
	raw["capture_attestation"] = map[string]any{
		"enabled":              true,
		"recorder_instance_id": "rec-02",
	}
	dir := t.TempDir()
	write := func(name string, value map[string]any) Config {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("load %s: %v", name, err)
		}
		return cfg
	}
	fallback := write("fallback.json", raw)
	if got := fallback.CaptureAttestationUID(); got != 1000 {
		t.Fatalf("partial JSON override must fall back to sideband_uid=1000, got %d", got)
	}
	raw["capture_attestation"] = map[string]any{
		"enabled": true,
		"uid":     4321,
	}
	explicit := write("explicit.json", raw)
	if got := explicit.CaptureAttestationUID(); got != 4321 {
		t.Fatalf("explicit JSON uid must win over sideband_uid, got %d", got)
	}
	raw["capture_attestation"] = map[string]any{
		"enabled": true,
		"uid":     0,
	}
	zero := write("zero.json", raw)
	if got := zero.CaptureAttestationUID(); got != 0 {
		t.Fatalf("explicit JSON uid=0 must be preserved, got %d", got)
	}

	// capture_attestation enabled must require probe_id/iface even with S1 off.
	missingProbe := Default()
	missingProbe.Suppression.ProbeID = ""
	if err := missingProbe.Validate(); err == nil || !strings.Contains(err.Error(), "probe_id") {
		t.Fatalf("enabled capture_attestation without probe_id must fail Validate, got %v", err)
	}
	missingIface := Default()
	missingIface.Suppression.Iface = ""
	if err := missingIface.Validate(); err == nil || !strings.Contains(err.Error(), "iface") {
		t.Fatalf("enabled capture_attestation without iface must fail Validate, got %v", err)
	}
}
