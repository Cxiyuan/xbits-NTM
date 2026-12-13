package config

import "testing"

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
