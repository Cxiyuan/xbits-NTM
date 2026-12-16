package gateway

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func newSidebandTestService(t *testing.T) *Gateway {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceDisabled
	cfg.Recording.Directory = filepath.Join(dir, "recordings")
	cfg.Suppression.ProbeID = "probe-sideband"
	cfg.Suppression.Iface = "eth0"
	table := suppress.NewTable(suppress.Options{
		Scope:      suppress.Scope{Engine: "recorder", ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface},
		MaxEntries: 64,
	})
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled, SuppressionTable: table})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	return service
}

func sidebandAlertRequest(correlation string) SidebandCaptureRequest {
	return SidebandCaptureRequest{
		Schema:                sidebandRequestSchemaV1,
		TransportConnectionID: "conn-idle",
		CorrelationID:         correlation,
		ProbeID:               "probe-sideband",
		Iface:                 "eth0",
		RecorderInstanceID:    "rec-01",
		PcapState:             "pending",
	}
}

func sidebandTestAlert(srcPort int) []byte {
	payload, _ := json.Marshal(map[string]any{
		"timestamp": "2026-12-16T00:00:00.500000+0000", "event_type": "alert",
		"src_ip": "10.0.0.10", "src_port": srcPort,
		"dest_ip": "10.0.0.20", "dest_port": 443, "proto": "TCP",
		"alert": map[string]any{"signature_id": 2100101, "rev": 1},
	})
	return payload
}

func TestSidebandServerRejectsUntrustedPeerUID(t *testing.T) {
	service := newSidebandTestService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socketPath := filepath.Join(t.TempDir(), "sideband.sock")
	server, err := NewSidebandServer(service, SidebandOptions{
		SocketPath: socketPath, TrustedUID: os.Getuid() + 1,
		ProbeID: "probe-sideband", Iface: "eth0", RecorderInstanceID: "rec-01",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(2 * time.Second)
	for service.EvidenceAuditCounters()["capture_attest_forged_total"] == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := service.EvidenceAuditCounters()["capture_attest_forged_total"]; got != 1 {
		t.Fatalf("forged peer counter=%d want 1", got)
	}
	if stats := server.Stats(); stats["rejected"] != int64(1) {
		t.Fatalf("server stats=%+v want rejected=1", stats)
	}
}

func TestSidebandServerCloseUnblocksIdlePeer(t *testing.T) {
	service := newSidebandTestService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socketPath := filepath.Join(t.TempDir(), "sideband.sock")
	server, err := NewSidebandServer(service, SidebandOptions{
		SocketPath: socketPath, TrustedUID: os.Getuid(),
		ProbeID: "probe-sideband", Iface: "eth0", RecorderInstanceID: "rec-01",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	time.Sleep(50 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- server.Close() }()
	select {
	case closeErr := <-done:
		if closeErr != nil {
			t.Fatalf("SidebandServer.Close: %v", closeErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SidebandServer.Close hung with an idle peer")
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle peer still readable after server close")
	}
}

func TestSidebandIdleConnectionSurvivesThirtySecondBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("long idle regression test skipped in -short mode")
	}
	service := newSidebandTestService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socketPath := filepath.Join(t.TempDir(), "sideband.sock")
	server, err := NewSidebandServer(service, SidebandOptions{
		SocketPath: socketPath, TrustedUID: os.Getuid(),
		ProbeID: "probe-sideband", Iface: "eth0", RecorderInstanceID: "rec-01",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	for _, port := range []uint16{54321, 54322} {
		frame := testTCPFrame(t, "10.0.0.10", "10.0.0.20", port, 443)
		tuple := filter.Decode(frame)
		service.recordRecentEvidenceFrame("eth0", tuple, recording.EvidenceFrame{Timestamp: now, Data: frame})
	}
	first := sendSidebandRequest(t, conn, sidebandAlertRequest("corr-idle-1"), sidebandTestAlert(54321))
	if !first.Accepted || first.PcapState == nil || *first.PcapState != "captured" {
		t.Fatalf("first attestation=%+v", first)
	}
	// The old server set a 30s per-read deadline and closed the connection,
	// turning normal idle time into CAPTURE_ATTEST_REJECTED i/o timeout.
	time.Sleep(31 * time.Second)
	second := sendSidebandRequest(t, conn, sidebandAlertRequest("corr-idle-2"), sidebandTestAlert(54322))
	if !second.Accepted || second.PcapState == nil || *second.PcapState != "captured" {
		t.Fatalf("second attestation after idle=%+v", second)
	}
	if got := service.EvidenceAuditCounters()["capture_attest_rejected_total"]; got != 0 {
		t.Fatalf("capture_attest_rejected_total=%d want 0", got)
	}
}
