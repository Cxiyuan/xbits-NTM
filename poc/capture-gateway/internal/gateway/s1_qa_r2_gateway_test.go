package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func r2RealEVEFixture(t *testing.T) []string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "tests", "suricata", "fixtures", "real-suricata-8.0.8-alert-excerpt.jsonl")
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open real 8.0.8 EVE fixture %s: %v", path, err)
	}
	defer func() { _ = file.Close() }()
	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(lines) < 2 {
		t.Fatalf("real EVE fixture lines=%d want >=2", len(lines))
	}
	return lines
}

func TestB3RealSuricata808EVEAlertParsingICMPAndTimestamp(t *testing.T) {
	lines := r2RealEVEFixture(t)
	offer, eventTime, err := parseSuricataAlert([]byte(lines[0]))
	if err != nil {
		t.Fatalf("parse real 8.0.8 EVE alert: %v", err)
	}
	wantTime := time.Date(2026, 12, 13, 16, 9, 45, 0, time.UTC)
	if !eventTime.Equal(wantTime) {
		t.Fatalf("eventTime=%s want %s", eventTime, wantTime)
	}
	if offer.SID != 9000001 || offer.Rev != 1 || offer.Tuple.Protocol != suppress.ProtoICMP ||
		offer.Tuple.SrcIP != "10.0.0.1" || offer.Tuple.DstIP != "192.0.2.2" ||
		!offer.Tuple.SrcPort.Null || !offer.Tuple.DstPort.Null || offer.EventTime == "" {
		t.Fatalf("real EVE offer=%+v event_time=%s", offer, offer.EventTime)
	}
	reverse, reverseTime, err := parseSuricataAlert([]byte(lines[1]))
	if err != nil {
		t.Fatalf("parse reverse real 8.0.8 EVE alert: %v", err)
	}
	if !reverseTime.Equal(wantTime.Add(time.Millisecond)) || reverse.Tuple.SrcIP != "192.0.2.2" ||
		reverse.Tuple.DstIP != "10.0.0.1" || !reverse.Tuple.SrcPort.Null || !reverse.Tuple.DstPort.Null {
		t.Fatalf("reverse EVE parsed wrong: offer=%+v time=%s", reverse, reverseTime)
	}
	// Old fake dst_ip/dst_port shape must no longer parse.
	fake := []byte(`{"timestamp":"2026-12-13T16:09:45.000000+0000","event_type":"alert","src_ip":"10.0.0.1","src_port":1234,"dst_ip":"192.0.2.2","dst_port":80,"proto":"TCP","alert":{"signature_id":9000001,"rev":1}}`)
	if _, _, err := parseSuricataAlert(fake); err == nil {
		t.Fatal("fake dst_ip/dst_port EVE shape must be rejected")
	}
}

func TestB3RealEVEThroughSidebandHitMissSuppression(t *testing.T) {
	lines := r2RealEVEFixture(t)
	dir := t.TempDir()
	recordingDir := filepath.Join(dir, "recordings")
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceDisabled
	cfg.Recording.Directory = recordingDir
	cfg.Suppression.ProbeID = "probe-review-01"
	cfg.Suppression.Iface = "eth0"
	cfg.Suppression.RecorderInstanceID = "recorder-01"
	cfg.Suppression.SidebandSocket = filepath.Join(dir, "sideband.sock")
	cfg.Suppression.SidebandUID = os.Getuid()
	table := suppress.NewTable(suppress.Options{
		Scope:      suppress.Scope{Engine: "recorder", ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface},
		MaxEntries: 4096,
	})
	icmpTuple := suppress.Tuple{
		SrcIP: "10.0.0.1", SrcPort: suppress.NullablePort{Set: true, Null: true},
		DstIP: "192.0.2.2", DstPort: suppress.NullablePort{Set: true, Null: true}, Protocol: suppress.ProtoICMP,
	}
	if err := table.SeedActive([]suppress.Entry{{
		SuppressionID: "44444444-4444-4444-8444-444444444444", Unit: suppress.UnitRuleTuple,
		SID: 9000001, Rev: 1, Tuple: icmpTuple, State: "active",
		ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER", MonoDeadline: int64(3600) * int64(time.Second),
	}}); err != nil {
		t.Fatalf("seed active: %v", err)
	}
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled, SuppressionTable: table})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	forwardFrame := recording.EvidenceFrame{Timestamp: time.Date(2026, 12, 13, 16, 9, 45, 0, time.UTC), Data: bytes.Repeat([]byte{0x11}, 60)}
	reverseFrame := recording.EvidenceFrame{Timestamp: time.Date(2026, 12, 13, 16, 9, 45, 0, time.UTC), Data: bytes.Repeat([]byte{0x22}, 60)}
	service.recordRecentEvidenceFrame("eth0", filter.Tuple{
		Source: netip.MustParseAddr("10.0.0.1"), Destination: netip.MustParseAddr("192.0.2.2"), Protocol: "icmp",
	}, forwardFrame)
	service.recordRecentEvidenceFrame("eth0", filter.Tuple{
		Source: netip.MustParseAddr("192.0.2.2"), Destination: netip.MustParseAddr("10.0.0.1"), Protocol: "icmp",
	}, reverseFrame)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := service.Start(ctx); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer service.Stop()
	server, err := NewSidebandServer(service, SidebandOptions{
		SocketPath: cfg.Suppression.SidebandSocket, TrustedUID: cfg.Suppression.SidebandUID,
		ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface, RecorderInstanceID: "recorder-01",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	conn, err := net.Dial("unix", cfg.Suppression.SidebandSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	request := func(correlation string) SidebandCaptureRequest {
		return SidebandCaptureRequest{
			Schema: sidebandRequestSchemaV1, TransportConnectionID: "conn-real-eve",
			CorrelationID: correlation, ProbeID: cfg.Suppression.ProbeID,
			Iface: cfg.Suppression.Iface, RecorderInstanceID: "recorder-01", PcapState: "pending",
		}
	}
	// 1) Suppression hit on the real forward ICMP tuple.
	attSuppressed := sendSidebandRequest(t, conn, request("corr-real-suppressed"), []byte(lines[0]))
	if !attSuppressed.Accepted || attSuppressed.PcapState == nil || *attSuppressed.PcapState != "pcap_suppressed" ||
		attSuppressed.SuppressionID == nil || *attSuppressed.SuppressionID != "44444444-4444-4444-8444-444444444444" {
		t.Fatalf("real EVE suppression hit attestation=%+v", attSuppressed)
	}
	if strings.HasPrefix(attSuppressed.AuditReceipt, "audit:capture:reject:") {
		t.Fatalf("synthesized reject receipt leaked: %+v", attSuppressed)
	}
	// 2) Same real tuple, another rule is not suppressed -> hit/captured.
	var alt map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &alt); err != nil {
		t.Fatal(err)
	}
	altAlert := alt["alert"].(map[string]any)
	altAlert["signature_id"] = 9000002
	altBytes, _ := json.Marshal(alt)
	attOther := sendSidebandRequest(t, conn, request("corr-real-other-rule"), altBytes)
	if !attOther.Accepted || attOther.PcapState == nil || *attOther.PcapState != "captured" || attOther.SuppressionID != nil {
		t.Fatalf("real EVE unsuppressed rule attestation=%+v", attOther)
	}
	// 3) Reverse-direction ICMP tuple is a miss (directional tuple) -> captured.
	attMiss := sendSidebandRequest(t, conn, request("corr-real-miss"), []byte(lines[1]))
	if !attMiss.Accepted || attMiss.PcapState == nil || *attMiss.PcapState != "captured" || attMiss.SuppressionID != nil {
		t.Fatalf("real EVE reverse-tuple miss attestation=%+v", attMiss)
	}
	if _, err := os.Stat(filepath.Join(recordingDir, "evidence", "corr-real-suppressed.pcapng")); !os.IsNotExist(err) {
		t.Fatalf("suppressed real EVE alert produced pcap: %v", err)
	}
	for _, name := range []string{"corr-real-other-rule", "corr-real-miss"} {
		if _, err := os.Stat(filepath.Join(recordingDir, "evidence", name+".pcapng")); err != nil {
			t.Fatalf("captured real EVE alert %s pcap missing: %v", name, err)
		}
	}
	audits := service.evidence.Audits()
	if len(audits) != 3 {
		t.Fatalf("real EVE audits=%d want 3: %+v", len(audits), audits)
	}
	foundEventTime := false
	for _, audit := range audits {
		if audit.EventTime == "2026-12-13T16:09:45Z" || strings.HasPrefix(audit.EventTime, "2026-12-13T16:09:45") {
			foundEventTime = true
		}
		if audit.CorrelationID == "" || audit.Counter == "" || audit.OutcomeCode == "" {
			t.Fatalf("real EVE audit incomplete: %+v", audit)
		}
	}
	if !foundEventTime {
		t.Fatalf("real EVE event time not propagated into evidence audit: %+v", audits)
	}
	if counts := service.EvidenceAuditCounters(); counts["accepted"] != 3 {
		t.Fatalf("real EVE audit counters=%v", counts)
	}
	if events := service.EvidenceEvents(); len(events) != 0 {
		t.Fatalf("capture-gateway must not forge event envelopes: %d", len(events))
	}
}

func r2SidebandTestGateway(t *testing.T, dir string) (*Gateway, *SidebandServer, config.Config) {
	t.Helper()
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceDisabled
	cfg.Recording.Directory = filepath.Join(dir, "recordings")
	cfg.Suppression.ProbeID = "probe-review-01"
	cfg.Suppression.Iface = "eth0"
	cfg.Suppression.RecorderInstanceID = "recorder-01"
	cfg.Suppression.SidebandSocket = filepath.Join(dir, "sideband.sock")
	cfg.Suppression.SidebandUID = os.Getuid()
	table := suppress.NewTable(suppress.Options{
		Scope:      suppress.Scope{Engine: "recorder", ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface},
		MaxEntries: 4096,
	})
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled, SuppressionTable: table})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	ctx := context.Background()
	if err := service.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Stop)
	server, err := NewSidebandServer(service, SidebandOptions{
		SocketPath: cfg.Suppression.SidebandSocket, TrustedUID: cfg.Suppression.SidebandUID,
		ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface, RecorderInstanceID: "recorder-01",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return service, server, cfg
}

func TestB3SidebandRejectPathsPersistStructuredAuditAndCounters(t *testing.T) {
	dir := t.TempDir()
	service, _, cfg := r2SidebandTestGateway(t, dir)
	conn, err := net.Dial("unix", cfg.Suppression.SidebandSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	base := SidebandCaptureRequest{
		Schema: sidebandRequestSchemaV1, TransportConnectionID: "conn-reject",
		ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface,
		RecorderInstanceID: "recorder-01", PcapState: "pending",
	}
	// 1) probe_id mismatch
	badProbe := base
	badProbe.CorrelationID = "corr-reject-probe"
	badProbe.ProbeID = "other-probe"
	att1 := sendSidebandRequest(t, conn, badProbe, []byte(`{}`))
	// 2) invalid request schema
	badSchema := base
	badSchema.CorrelationID = "corr-reject-schema"
	badSchema.Schema = "xbits.capture.request.v0"
	att2 := sendSidebandRequest(t, conn, badSchema, []byte(`{}`))
	// 3) real EVE parse failure (legacy fake dst_ip)
	badEVE := base
	badEVE.CorrelationID = "corr-reject-eve"
	att3 := sendSidebandRequest(t, conn, badEVE, []byte(`{"timestamp":"2026-12-13T16:09:45.000000+0000","event_type":"alert","src_ip":"10.0.0.1","src_port":1,"dst_ip":"192.0.2.2","dst_port":2,"proto":"TCP","alert":{"signature_id":1,"rev":1}}`))
	for i, att := range []SidebandCaptureAttest{att1, att2, att3} {
		if att.Disposition != "rejected" || att.Accepted {
			t.Fatalf("reject %d attestation=%+v", i, att)
		}
		if strings.HasPrefix(att.AuditReceipt, "audit:capture:reject:") || att.AuditReceipt == "" {
			t.Fatalf("reject %d must carry persistent audit receipt, got %q", i, att.AuditReceipt)
		}
	}
	audits := service.evidence.Audits()
	if len(audits) != 3 {
		t.Fatalf("reject audits=%d want 3: %+v", len(audits), audits)
	}
	seenCorr := map[string]bool{}
	for _, audit := range audits {
		if audit.Counter != "capture_attest_rejected_total" || audit.OutcomeCode != "CAPTURE_ATTEST_REJECTED" ||
			audit.CorrelationID == "" || audit.Detail == "" || audit.AuditReceipt == "" {
			t.Fatalf("reject audit incomplete: %+v", audit)
		}
		seenCorr[audit.CorrelationID] = true
	}
	for _, corr := range []string{"corr-reject-probe", "corr-reject-schema", "corr-reject-eve"} {
		if !seenCorr[corr] {
			t.Fatalf("missing reject audit for %s: %+v", corr, audits)
		}
	}
	counters := service.EvidenceAuditCounters()
	if counters["capture_attest_rejected_total"] != 3 {
		t.Fatalf("reject counters=%v want rejected=3", counters)
	}
	data, err := os.ReadFile(service.evidence.AuditPath())
	if err != nil {
		t.Fatalf("persistent reject audit file missing: %v", err)
	}
	for _, corr := range []string{"corr-reject-probe", "corr-reject-schema", "corr-reject-eve"} {
		if !strings.Contains(string(data), corr) {
			t.Fatalf("persistent audit missing %s: %s", corr, data)
		}
	}
	metrics := service.EvidenceMetrics()
	attestationCounters, ok := metrics["capture_attestation"].(map[string]int64)
	if !ok || attestationCounters["capture_attest_rejected_total"] != 3 {
		t.Fatalf("metrics capture_attestation counters=%v", metrics["capture_attestation"])
	}
}
