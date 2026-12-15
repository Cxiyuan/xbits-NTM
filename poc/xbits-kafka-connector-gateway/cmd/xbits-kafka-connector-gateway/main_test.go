package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/queue"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	cfg := DefaultConfig()
	cfg.ProbeID = "probe-review-01"
	cfg.Iface = "eth0"
	cfg.SocketDir = filepath.Join(root, "sockets")
	cfg.ReadyRoot = root
	cfg.CheckpointRoot = root
	cfg.RequireTmpfs = false
	cfg.SidebandSocket = filepath.Join(root, "sideband", "capture-attest.sock")
	cfg.InitialEpoch = 7
	cfg.Bindings = []routing.SourceBinding{{
		SourceID:             "suri-alert-src",
		ProbeID:              "probe-review-01",
		Iface:                "eth0",
		Engine:               "suricata",
		Stream:               "alert",
		PayloadSchemaVersion: "suricata.eve.v8",
		InstanceID:           "suri-01",
		CapturePointID:       "cp-review-01",
		RunID:                "run-review-20261214",
		Framing:              routing.FramingNewline,
		SocketPath:           filepath.Join(root, "sockets", "suricata-suri-01-alert.sock"),
		PeerUID:              1001,
	}}
	return cfg
}

func TestConfigValidation(t *testing.T) {
	cfg := testConfig(t)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if _, err := newGateway(cfg); err != nil {
		t.Fatalf("newGateway valid config: %v", err)
	}

	badWindow := testConfig(t)
	badWindow.SidebandWindowMS = 5
	if err := badWindow.Validate(); err == nil {
		t.Fatal("bad sideband window must fail")
	}
	badLimits := testConfig(t)
	badLimits.QueueLimits = map[string]queue.Limits{queue.LaneSuricata: {MaxBytes: 0, MaxItems: 10}}
	if err := badLimits.Validate(); err == nil {
		t.Fatal("zero queue limit must fail")
	}
	noBindings := testConfig(t)
	noBindings.Bindings = nil
	if err := noBindings.Validate(); err == nil {
		t.Fatal("empty bindings must fail for service startup")
	}
	outsideSocket := testConfig(t)
	outsideSocket.Bindings[0].SocketPath = filepath.Join(t.TempDir(), "outside.sock")
	if err := outsideSocket.Validate(); err == nil {
		t.Fatal("socket path outside socket_dir must fail")
	}
	wrongProbe := testConfig(t)
	wrongProbe.Bindings[0].ProbeID = "other-probe"
	if err := wrongProbe.Validate(); err == nil {
		t.Fatal("binding probe_id mismatch must fail")
	}
	badStream := testConfig(t)
	badStream.Bindings[0].Stream = "weird"
	if err := badStream.Validate(); err == nil {
		t.Fatal("stream not allowed for engine must fail")
	}
	duplicateScope := testConfig(t)
	second := duplicateScope.Bindings[0]
	second.SourceID = "suri-alert-src-2"
	second.SocketPath = filepath.Join(t.TempDir(), "another.sock")
	// Keep socket path under socket_dir.
	second.SocketPath = filepath.Join(duplicateScope.SocketDir, "dup-scope.sock")
	duplicateScope.Bindings = append(duplicateScope.Bindings, second)
	if err := duplicateScope.Validate(); err == nil {
		t.Fatal("duplicate scope must fail")
	}
}

func TestLoadConfigRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t)
	cfg.SocketDir = "/run/xbits/sockets"
	cfg.Bindings[0].SocketPath = "/run/xbits/sockets/suricata-suri-01-alert.sock"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(validPath)
	if err != nil {
		t.Fatalf("load valid config: %v", err)
	}
	if loaded.ProbeID != "probe-review-01" || len(loaded.Bindings) != 1 || loaded.Bindings[0].PeerUID != 1001 {
		t.Fatalf("loaded config mismatch: %+v", loaded)
	}
	invalidPath := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(invalidPath, []byte(`{"schema_version":1,"unknown_field":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(invalidPath); err == nil {
		t.Fatal("unknown config field must be rejected")
	}
}

func TestPathWithin(t *testing.T) {
	if !pathWithin("/run/xbits/sockets", "/run/xbits/sockets/a.sock") {
		t.Fatal("direct child should be within")
	}
	if pathWithin("/run/xbits/sockets", "/run/xbits/other/a.sock") {
		t.Fatal("sibling path must be outside")
	}
	if pathWithin("/run/xbits/sockets", "/run/xbits/sockets") {
		t.Fatal("identical path is not a socket child")
	}
}
