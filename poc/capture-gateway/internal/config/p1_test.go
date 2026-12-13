package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestP1CaptureValidationRequiresSourceInputs(t *testing.T) {
	cfg := Default()
	cfg.Capture.Backend = SourcePCAP
	if err := cfg.Validate(); err == nil {
		t.Fatal("pcap backend without replay_path was accepted")
	}
	cfg.Capture.ReplayPath = "/tmp/fixed.pcap"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("pcap backend with replay_path: %v", err)
	}

	cfg = Default()
	cfg.Capture.Backend = SourceAFPacket
	if err := cfg.Validate(); err == nil {
		t.Fatal("af_packet backend without interface was accepted")
	}
	cfg.Capture.Interface = "lo"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("af_packet backend with interface: %v", err)
	}

	cfg = Default()
	cfg.Capture.ReplayPPS = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("negative replay_pps was accepted")
	}
	cfg = Default()
	cfg.Capture.ConsumerPPS = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("negative consumer_pps was accepted")
	}
}

func TestUnsupportedProfileIsExplicit(t *testing.T) {
	for _, value := range []string{"8p", "auto", "unknown"} {
		cfg := Default()
		cfg.Deployment.RequestedProfile = value
		err := cfg.Validate()
		if err == nil || !errors.Is(err, ErrUnsupportedProfile) {
			t.Fatalf("profile %q error = %v, want ErrUnsupportedProfile", value, err)
		}
	}
}

func TestLoadRejectsLegacyProfileFile(t *testing.T) {
	for _, value := range []string{"8p", "auto"} {
		cfg := Default()
		cfg.Deployment.RequestedProfile = value
		payload, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		_, err = Load(path)
		if err == nil || !errors.Is(err, ErrUnsupportedProfile) {
			t.Fatalf("load profile %q error = %v, want ErrUnsupportedProfile", value, err)
		}
	}
}
