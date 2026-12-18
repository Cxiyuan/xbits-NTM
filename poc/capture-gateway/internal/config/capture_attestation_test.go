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
	if example.Suppression.SidebandUID != 1000 || example.CaptureAttestation.UID != 1000 {
		t.Fatalf("deploy example sideband/capture_attestation UID=%d/%d want 1000/1000",
			example.Suppression.SidebandUID, example.CaptureAttestation.UID)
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

func TestCaptureAttestationUIDNeverFallsBackToSuppression(t *testing.T) {
	cfg := Default()
	cfg.Capture = Default().Capture
	cfg.Capture.Backend = SourceDisabled
	cfg.Suppression.SidebandUID = 2001
	cfg.CaptureAttestation.UID = 0
	cfg.CaptureAttestation.TrustedUID = nil
	cfg.CaptureAttestation.Enabled = true
	if got := cfg.CaptureAttestationUID(); got != 0 {
		t.Fatalf("capture_attestation UID=%d must not fall back to suppression.sideband_uid", got)
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "capture_attestation.uid or trusted_uid") {
		t.Fatalf("missing capture_attestation UID must fail closed, got %v", err)
	}

	trusted := 3001
	cfg.CaptureAttestation.TrustedUID = &trusted
	if got := cfg.CaptureAttestationUID(); got != trusted {
		t.Fatalf("trusted_uid=%d must win, got %d", trusted, got)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit trusted_uid must validate: %v", err)
	}

	zero := 0
	cfg.CaptureAttestation.TrustedUID = &zero
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "trusted_uid") {
		t.Fatalf("trusted_uid=0 must fail closed, got %v", err)
	}
}
