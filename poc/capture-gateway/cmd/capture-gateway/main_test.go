package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/gateway"
)

func TestRunSuricataStaticGateMissingDefaultIsFailClosed(t *testing.T) {
	originalDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(originalDir) })
	t.Setenv("XBITS_SURICATA_CONFIG", "")
	if err := runSuricataStaticGate(""); err == nil {
		t.Fatal("missing default deploy/suricata.yaml must fail closed")
	} else if !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("unexpected error: %v", err)
	}

	// Missing config must never be skipped by any env/flag escape hatch.
	t.Setenv("XBITS_ALLOW_MISSING_SURICATA_CONFIG", "1")
	if err := runSuricataStaticGate(""); err == nil {
		t.Fatal("missing config must still fail closed when dev override env is set")
	}
}

func TestRunSuricataStaticGateExplicitMissingOrInvalidFailsClosed(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-suricata.yaml")
	if err := runSuricataStaticGate(missing); err == nil {
		t.Fatal("explicit missing XBITS_SURICATA_CONFIG must fail closed")
	}
	t.Setenv("XBITS_SURICATA_CONFIG", missing)
	if err := runSuricataStaticGate(""); err == nil {
		t.Fatal("env XBITS_SURICATA_CONFIG missing must fail closed")
	}
	t.Setenv("XBITS_SURICATA_CONFIG", "")

	invalidPath := filepath.Join(t.TempDir(), "invalid-suricata.yaml")
	if err := os.WriteFile(invalidPath, []byte("outputs: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runSuricataStaticGate(invalidPath); err == nil {
		t.Fatal("invalid explicit Suricata config must fail closed")
	}
}

func TestCaptureAttestationSidebandStartsWhenSuppressionDisabled(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("peer-credential sideband test requires a non-root runner")
	}
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceDisabled
	cfg.Recording.Directory = filepath.Join(dir, "recordings")
	cfg.Suppression.Enabled = false
	cfg.Suppression.ProbeID = "probe-review-01"
	cfg.Suppression.Iface = "eth0"
	cfg.CaptureAttestation.Enabled = true
	cfg.CaptureAttestation.SocketPath = filepath.Join(dir, "sideband", "capture-attest.sock")
	cfg.CaptureAttestation.UID = os.Getuid()
	cfg.CaptureAttestation.RecorderInstanceID = "rec-01"

	table, err := buildSuppressionTable(cfg)
	if err != nil {
		t.Fatalf("build suppression table: %v", err)
	}
	if table == nil {
		t.Fatal("capture_attestation=true must build the recorder evidence table even with suppression=false")
	}
	service, err := gateway.New(gateway.Options{Config: cfg, SourceMode: config.SourceDisabled, SuppressionTable: table})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := service.Start(ctx); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer service.Stop()

	server, err := gateway.NewSidebandServer(service, gateway.SidebandOptions{
		SocketPath:         cfg.CaptureAttestationSocketPath(),
		TrustedUID:         cfg.CaptureAttestationUID(),
		ProbeID:            cfg.Suppression.ProbeID,
		Iface:              cfg.Suppression.Iface,
		RecorderInstanceID: cfg.CaptureAttestationRecorderInstanceID(),
	})
	if err != nil {
		t.Fatalf("new sideband server: %v", err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatalf("start sideband server: %v", err)
	}
	defer func() { _ = server.Close() }()

	conn, err := net.Dial("unix", cfg.CaptureAttestationSocketPath())
	if err != nil {
		t.Fatalf("dial sideband: %v", err)
	}
	defer func() { _ = conn.Close() }()

	header, _ := json.Marshal(gateway.SidebandCaptureRequest{
		Schema:                "xbits.capture.request.v1",
		TransportConnectionID: "conn-e2e-1",
		CorrelationID:         "corr-capture-attestation",
		ProbeID:               cfg.Suppression.ProbeID,
		Iface:                 cfg.Suppression.Iface,
		RecorderInstanceID:    "rec-01",
		PcapState:             "pending",
	})
	payload := []byte(`{"timestamp":"2026-12-14T10:00:00.500000+0000","event_type":"alert","src_ip":"10.0.0.10","src_port":54321,"dest_ip":"10.0.0.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2100101,"rev":1,"signature":"test alert","category":"test","severity":1}}`)
	frame := make([]byte, 4+len(header)+4+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(header)))
	copy(frame[4:4+len(header)], header)
	binary.BigEndian.PutUint32(frame[4+len(header):8+len(header)], uint32(len(payload)))
	copy(frame[8+len(header):], payload)
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write sideband request: %v", err)
	}
	reader := bufio.NewReader(conn)
	var length [4]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		t.Fatalf("read attest length: %v", err)
	}
	data := make([]byte, binary.BigEndian.Uint32(length[:]))
	if _, err := io.ReadFull(reader, data); err != nil {
		t.Fatalf("read attest: %v", err)
	}
	var attest gateway.SidebandCaptureAttest
	if err := json.Unmarshal(data, &attest); err != nil {
		t.Fatalf("decode attest %s: %v", data, err)
	}
	if !attest.Accepted || attest.Disposition != "accepted" || attest.PcapState == nil {
		t.Fatalf("attestation with suppression disabled should be accepted: %+v", attest)
	}
}
