package gateway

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
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func qaFrame(src [4]byte, srcPort uint16, dst [4]byte, dstPort uint16, marker byte) []byte {
	frame := make([]byte, 14+20+20+16)
	copy(frame[0:6], []byte{0, 1, 2, 3, 4, 5})
	copy(frame[6:12], []byte{0, 1, 2, 3, 4, 6})
	frame[12], frame[13] = 0x08, 0x00
	ip := frame[14:34]
	ip[0] = 0x45
	total := uint16(20 + 20 + 16)
	ip[2], ip[3] = byte(total>>8), byte(total)
	ip[8] = 64
	ip[9] = 6 // tcp
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	tcp := frame[34:54]
	tcp[0], tcp[1] = byte(srcPort>>8), byte(srcPort)
	tcp[2], tcp[3] = byte(dstPort>>8), byte(dstPort)
	tcp[12] = 0x50
	for i := 54; i < len(frame); i++ {
		frame[i] = marker
	}
	return frame
}

func writeQAPCAP(t *testing.T, path string, frames [][]byte) {
	t.Helper()
	var data []byte
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 65535)
	binary.LittleEndian.PutUint32(header[20:24], 1)
	data = append(data, header...)
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	for index, frame := range frames {
		rec := make([]byte, 16)
		ts := base.Add(time.Duration(index) * time.Millisecond)
		binary.LittleEndian.PutUint32(rec[0:4], uint32(ts.Unix()))
		binary.LittleEndian.PutUint32(rec[4:8], uint32(ts.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(frame)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(frame)))
		data = append(data, rec...)
		data = append(data, frame...)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write pcap: %v", err)
	}
}

func qaAlertJSON(sid, rev uint32, srcIP string, srcPort int, dstIP string, dstPort int) []byte {
	payload, _ := json.Marshal(map[string]any{
		"timestamp":  "2026-12-14T10:00:00.500000+0000",
		"event_type": "alert",
		"src_ip":     srcIP,
		"src_port":   srcPort,
		"dest_ip":    dstIP,
		"dest_port":  dstPort,
		"proto":      "TCP",
		"alert": map[string]any{
			"signature_id": sid,
			"rev":          rev,
			"signature":    "ET QA test rule",
			"category":     "test",
			"severity":     1,
		},
	})
	return payload
}

func sendSidebandRequest(t *testing.T, conn net.Conn, req SidebandCaptureRequest, payload []byte) SidebandCaptureAttest {
	t.Helper()
	header, _ := json.Marshal(req)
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
	var attest SidebandCaptureAttest
	if err := json.Unmarshal(data, &attest); err != nil {
		t.Fatalf("decode attest %s: %v", data, err)
	}
	return attest
}

func TestS1EvidenceRuntimeE2EThroughSideband(t *testing.T) {
	dir := t.TempDir()
	recordingDir := filepath.Join(dir, "recordings")
	pcapPath := filepath.Join(dir, "input.pcap")
	frameA := qaFrame([4]byte{10, 0, 0, 10}, 54321, [4]byte{10, 0, 0, 20}, 443, 0xAA)
	frameB := qaFrame([4]byte{10, 0, 0, 11}, 54322, [4]byte{10, 0, 0, 20}, 443, 0xBB)
	writeQAPCAP(t, pcapPath, [][]byte{frameA, frameA, frameB, frameB})

	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = pcapPath
	cfg.Capture.ConsumerStopped = false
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
	tupleA := suppress.Tuple{
		SrcIP: "10.0.0.10", SrcPort: suppress.NullablePort{Set: true, Value: 54321},
		DstIP: "10.0.0.20", DstPort: suppress.NullablePort{Set: true, Value: 443}, Protocol: suppress.ProtoTCP,
	}
	if err := table.SeedActive([]suppress.Entry{{
		SuppressionID: "22222222-2222-4222-8222-222222222222", Unit: suppress.UnitRuleTuple,
		SID: 2100101, Rev: 1, Tuple: tupleA, State: "active",
		ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER", MonoDeadline: int64(3600) * int64(time.Second),
	}}); err != nil {
		t.Fatalf("seed active: %v", err)
	}
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP, SuppressionTable: table})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := service.Start(ctx); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer service.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for len(service.recentFramesForTuple(tupleA)) < 2 || len(service.recentFramesForTuple(suppress.Tuple{
		SrcIP: "10.0.0.11", SrcPort: suppress.NullablePort{Set: true, Value: 54322},
		DstIP: "10.0.0.20", DstPort: suppress.NullablePort{Set: true, Value: 443}, Protocol: suppress.ProtoTCP,
	})) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("pcap replay frames were not recorded into recent evidence ring")
		}
		time.Sleep(10 * time.Millisecond)
	}

	server, err := NewSidebandServer(service, SidebandOptions{
		SocketPath: cfg.Suppression.SidebandSocket, TrustedUID: cfg.Suppression.SidebandUID,
		ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface, RecorderInstanceID: cfg.Suppression.RecorderInstanceID,
	})
	if err != nil {
		t.Fatalf("new sideband server: %v", err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatalf("start sideband server: %v", err)
	}
	defer func() { _ = server.Close() }()

	conn, err := net.Dial("unix", cfg.Suppression.SidebandSocket)
	if err != nil {
		t.Fatalf("dial sideband: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// 1) Suppressed R1 on tuple A: no pcap, event capture block pcap_suppressed.
	req1 := SidebandCaptureRequest{
		Schema: sidebandRequestSchemaV1, TransportConnectionID: "conn-e2e-1", CorrelationID: "corr-suppressed",
		ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface, RecorderInstanceID: "recorder-01", PcapState: "pending",
	}
	att1 := sendSidebandRequest(t, conn, req1, qaAlertJSON(2100101, 1, "10.0.0.10", 54321, "10.0.0.20", 443))
	if att1.Disposition != "accepted" || !att1.Accepted || att1.PcapState == nil || *att1.PcapState != "pcap_suppressed" ||
		att1.SuppressionID == nil || *att1.SuppressionID != "22222222-2222-4222-8222-222222222222" ||
		att1.ReasonCode == nil || *att1.ReasonCode != "R_FALSE_POSITIVE_WEB_SCANNER" {
		t.Fatalf("suppressed attestation=%+v", att1)
	}
	if _, err := os.Stat(filepath.Join(recordingDir, "evidence", "corr-suppressed.pcapng")); !os.IsNotExist(err) {
		t.Fatalf("suppressed alert produced pcap: %v", err)
	}

	// 2) R2 same tuple other rule still captures.
	req2 := SidebandCaptureRequest{
		Schema: sidebandRequestSchemaV1, TransportConnectionID: "conn-e2e-1", CorrelationID: "corr-r2",
		ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface, RecorderInstanceID: "recorder-01", PcapState: "pending",
	}
	att2 := sendSidebandRequest(t, conn, req2, qaAlertJSON(2100102, 4, "10.0.0.10", 54321, "10.0.0.20", 443))
	if att2.Disposition != "accepted" || att2.PcapState == nil || *att2.PcapState != "captured" || att2.SuppressionID != nil {
		t.Fatalf("r2 attestation=%+v", att2)
	}
	if _, err := os.Stat(filepath.Join(recordingDir, "evidence", "corr-r2.pcapng")); err != nil {
		t.Fatalf("r2 captured pcap missing: %v", err)
	}

	// 3) Normal unsuppressed tuple B captures.
	req3 := SidebandCaptureRequest{
		Schema: sidebandRequestSchemaV1, TransportConnectionID: "conn-e2e-1", CorrelationID: "corr-normal",
		ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface, RecorderInstanceID: "recorder-01", PcapState: "pending",
	}
	att3 := sendSidebandRequest(t, conn, req3, qaAlertJSON(2100103, 1, "10.0.0.11", 54322, "10.0.0.20", 443))
	if att3.Disposition != "accepted" || att3.PcapState == nil || *att3.PcapState != "captured" {
		t.Fatalf("normal attestation=%+v", att3)
	}
	if _, err := os.Stat(filepath.Join(recordingDir, "evidence", "corr-normal.pcapng")); err != nil {
		t.Fatalf("normal captured pcap missing: %v", err)
	}

	counts, err := service.evidence.Counts()
	if err != nil {
		t.Fatalf("evidence counts invalid: %v", err)
	}
	if counts.EvidenceOffered != 3 || counts.EvidenceCaptured != 2 || counts.EvidenceSuppressed != 1 || counts.EvidenceFailed != 0 ||
		counts.EvidenceOffered != counts.EvidenceCaptured+counts.EvidenceSuppressed+counts.EvidenceFailed {
		t.Fatalf("evidence counts=%+v", counts)
	}
	if counts.AlertsOffered != 3 || counts.AlertsEmitted != 3 || counts.AlertsFailed != 0 {
		t.Fatalf("alert counts=%+v", counts)
	}
	metrics := service.EvidenceMetrics()
	if metrics["conservation_ok"] != true {
		t.Fatalf("metrics not conserved: %+v", metrics)
	}
	// capture-gateway no longer fabricates xbits.event.v1 envelopes; the
	// Kafka connector gateway owns epoch/seq/event_id/ts assignment. The
	// recorder side keeps persistent structured audit + §6.1 counters.
	if events := service.EvidenceEvents(); len(events) != 0 {
		t.Fatalf("capture-gateway must not fabricate event envelopes: %d", len(events))
	}
	audits := service.evidence.Audits()
	if len(audits) != 3 {
		t.Fatalf("evidence audits=%d want 3: %+v", len(audits), audits)
	}
	for _, audit := range audits {
		if audit.CorrelationID == "" || audit.Counter == "" || audit.OutcomeCode == "" {
			t.Fatalf("audit missing correlation/counter/outcome: %+v", audit)
		}
	}
	if counts := service.EvidenceAuditCounters(); counts["accepted"] != 3 {
		t.Fatalf("capture attestation counters=%v want accepted=3", counts)
	}
	auditData, err := os.ReadFile(service.evidence.AuditPath())
	if err != nil {
		t.Fatalf("persistent capture audit file missing: %v", err)
	}
	if !strings.Contains(string(auditData), "corr-suppressed") || !strings.Contains(string(auditData), "R_FALSE_POSITIVE_WEB_SCANNER") {
		t.Fatalf("persistent capture audit missing records: %s", auditData)
	}
	t.Logf("E2E suppressed: no pcap; attestation pcap_state=%s suppression_id=%s reason=%s at=%s receipt=%s",
		*att1.PcapState, *att1.SuppressionID, *att1.ReasonCode, att1.PairedAt, att1.AuditReceipt)
	t.Logf("E2E same-tuple other rule R2: pcap_state=%s pcap=corr-r2.pcapng", *att2.PcapState)
	t.Logf("E2E normal unsuppressed: pcap_state=%s pcap=corr-normal.pcapng", *att3.PcapState)
	t.Logf("E2E counts: offered=%d captured=%d suppressed=%d failed=%d alerts_offered=%d emitted=%d conservation_ok=%v",
		counts.EvidenceOffered, counts.EvidenceCaptured, counts.EvidenceSuppressed, counts.EvidenceFailed,
		counts.AlertsOffered, counts.AlertsEmitted, metrics["conservation_ok"])
}

func TestB4GatewayReloadSuccessAndFailureTouchSuppressionTable(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceDisabled
	cfg.Recording.Directory = filepath.Join(dir, "recordings")
	cfg.Suppression.ProbeID = "probe-review-01"
	cfg.Suppression.Iface = "eth0"
	table := suppress.NewTable(suppress.Options{
		Scope:      suppress.Scope{Engine: "recorder", ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface},
		MaxEntries: 4096,
	})
	tuple := suppress.Tuple{
		SrcIP: "10.0.0.10", SrcPort: suppress.NullablePort{Set: true, Value: 54321},
		DstIP: "10.0.0.20", DstPort: suppress.NullablePort{Set: true, Value: 443}, Protocol: suppress.ProtoTCP,
	}
	if err := table.SeedActive([]suppress.Entry{{
		SuppressionID: "22222222-2222-4222-8222-222222222222", Unit: suppress.UnitRuleTuple,
		SID: 2100101, Rev: 1, Tuple: tuple, State: "active",
		ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER", MonoDeadline: int64(3600) * int64(time.Second),
	}}); err != nil {
		t.Fatalf("seed active: %v", err)
	}
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled, StateDir: dir, SuppressionTable: table})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	next := cfg
	next.Revision = cfg.Revision + 1
	if err := service.Reload(context.Background(), next); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if table.ActiveCount() != 0 || table.Counter("ruleset_reload_fail_open") != 1 {
		t.Fatalf("successful reload did not fail-open table: active=%d counters=%v", table.ActiveCount(), table.Counters())
	}
	if len(table.AuditEvents()) == 0 {
		t.Fatal("successful reload produced no fail_open_cleared audit")
	}

	// Failure reload (invalid config) also clears and counts.
	if err := table.SeedActive([]suppress.Entry{{
		SuppressionID: "33333333-3333-4333-8333-333333333333", Unit: suppress.UnitRuleTuple,
		SID: 2100102, Rev: 4, Tuple: tuple, State: "active",
		ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER", MonoDeadline: int64(3600) * int64(time.Second),
	}}); err != nil {
		t.Fatalf("reseed: %v", err)
	}
	bad := next
	bad.Revision = next.Revision - 1
	if err := service.Reload(context.Background(), bad); err == nil {
		t.Fatal("stale revision reload unexpectedly succeeded")
	}
	if table.ActiveCount() != 0 || table.Counter("ruleset_reload_fail_open") != 2 {
		t.Fatalf("failed reload did not fail-open table: active=%d counters=%v", table.ActiveCount(), table.Counters())
	}
	t.Logf("reload fail-open: counters=%v audit_events=%d", table.Counters(), len(table.AuditEvents()))
}

var _ = recording.EvidenceFrame{}
