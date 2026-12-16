package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/envelope"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ingress"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/queue"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/sideband"
)

func r2KafkaRealEVEFixture(t *testing.T) []string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "tests", "suricata", "fixtures", "real-suricata-8.0.8-alert-excerpt.jsonl")
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open real EVE fixture %s: %v", path, err)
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
		t.Fatalf("real EVE fixture lines=%d", len(lines))
	}
	return lines
}

type r2FakeRecorder struct {
	activeSuppressionID string
	activeReason        string
}

func (f *r2FakeRecorder) serve(t *testing.T, listener net.Listener) {
	t.Helper()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer func() { _ = conn.Close() }()
			for {
				req, payload, err := sideband.DecodeRequest(conn)
				if err != nil {
					return
				}
				var eve struct {
					SrcIP  string `json:"src_ip"`
					DestIP string `json:"dest_ip"`
					Proto  string `json:"proto"`
					Alert  struct {
						SignatureID int `json:"signature_id"`
						Rev         int `json:"rev"`
					} `json:"alert"`
				}
				_ = json.Unmarshal(payload, &eve)
				pcapState := "captured"
				var suppID, reason *string
				if strings.EqualFold(eve.Proto, "ICMP") && eve.SrcIP == "10.0.0.1" && eve.DestIP == "192.0.2.2" &&
					eve.Alert.SignatureID == 9000001 && eve.Alert.Rev == 1 && f.activeSuppressionID != "" {
					state := "pcap_suppressed"
					pcapState = state
					id := f.activeSuppressionID
					rc := f.activeReason
					suppID = &id
					reason = &rc
				}
				state := pcapState
				att := sideband.CaptureAttest{
					Schema: sideband.AttestSchemaV1, TransportConnectionID: req.TransportConnectionID,
					CorrelationID: req.CorrelationID, Disposition: "accepted",
					OutcomeCode: "CAPTURE_ATTEST_ACCEPTED", Accepted: true,
					PcapState: &state, SuppressionID: suppID, ReasonCode: reason,
					PairedAt: time.Now().UTC().Format(time.RFC3339Nano), Detail: nil,
					AuditReceipt: "audit:capture:e2e",
				}
				frame, err := sideband.EncodeAttest(att)
				if err != nil {
					return
				}
				if _, err := conn.Write(frame); err != nil {
					return
				}
			}
		}(conn)
	}
}

func TestB3RealEVEToKafkaEnvelopeGatewayAssignedFieldsAndCapture(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("SO_PEERCRED exact non-zero UID integration test requires non-root UID")
	}
	lines := r2KafkaRealEVEFixture(t)
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 50
	cfg.SidebandUID = uint32(os.Getuid())
	// Source bindings are not dialed in this in-process test; keep their
	// registered peer UIDs distinct from the real sideband peer UID (the test
	// runner UID) so config validation cannot collide on CI runners.
	bindingPeerBase := uint32(os.Getuid()) + 10000
	cfg.Bindings[0].PeerUID = bindingPeerBase
	cfg.Bindings = append(cfg.Bindings, routing.SourceBinding{
		SourceID:             "recorder-suppress-audit",
		ProbeID:              cfg.ProbeID,
		Iface:                cfg.Iface,
		Engine:               "recorder",
		Stream:               "suppress_audit",
		PayloadSchemaVersion: "xbits.suppress_audit.v1",
		InstanceID:           "rec-01",
		CapturePointID:       "cp-review-01",
		Framing:              routing.FramingLengthPrefixU32BE,
		SocketPath:           filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"),
		PeerUID:              bindingPeerBase + 1,
	})
	if err := os.MkdirAll(filepath.Dir(cfg.SidebandSocket), 0o750); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", cfg.SidebandSocket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	recorder := &r2FakeRecorder{activeSuppressionID: "22222222-2222-4222-8222-222222222222", activeReason: "R_FALSE_POSITIVE_WEB_SCANNER"}
	go recorder.serve(t, listener)

	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("newGateway: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	gw.startSidebandLoop(ctx)
	defer func() {
		cancel()
		gw.stop()
	}()
	deadline := time.Now().Add(2 * time.Second)
	for !gw.sideband.Connected() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !gw.sideband.Connected() {
		t.Fatal("gateway sideband client did not connect")
	}

	// Feed the recorder/suppress_audit applied record so the gateway active
	// suppression table is populated from the real control stream.
	recBinding := cfg.Bindings[1]
	prepareAdmission(t, gw, recBinding, "recorder-conn")
	appliedAudit := []byte(`{"schema":"xbits.suppress_audit.v1","audit_id":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeee01","event":"applied","action":"applied","timestamp":"2026-12-14T10:00:00Z","probe_id":"probe-review-01","iface":"eth0","outcome_code":"S1_APPLIED","audit_receipt":"audit:test:applied","request_id":"11111111-1111-4111-8111-111111111111","suppression_id":"22222222-2222-4222-8222-222222222222","epoch":7,"seq":101,"reason_code":"R_FALSE_POSITIVE_WEB_SCANNER","analysis_conclusion_ref":"conclusion:test","sid":2100101,"rev":1,"tuple":{"src_ip":"10.0.0.1","src_port":null,"dst_ip":"192.0.2.2","dst_port":null,"protocol":"icmp"},"ttl_s":3600,"key_id":"review-key","ruleset_sha256":"75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e","outcome":"applied"}`)
	if err := gw.admitFrame(ctx, &recBinding, &ingress.Frame{Payload: appliedAudit}, "recorder-conn"); err != nil {
		t.Fatalf("admit suppress_audit: %v", err)
	}
	if _, ok := gw.queues.Dequeue(queue.LaneControl); !ok {
		t.Fatal("suppress_audit control item missing")
	}
	if gw.pairer.ActiveSuppressionCount() != 1 {
		t.Fatalf("active suppression table not populated: %d", gw.pairer.ActiveSuppressionCount())
	}

	// Admit three real 8.0.8 EVE alerts through the real queue pipeline:
	// 1) forward ICMP tuple suppression hit, 2) reverse tuple miss, 3) same
	// tuple another rule (unsuppressed).
	alertBinding := cfg.Bindings[0]
	prepareAdmission(t, gw, alertBinding, "suri-conn")
	var alt map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &alt); err != nil {
		t.Fatal(err)
	}
	alt["alert"].(map[string]any)["signature_id"] = 9000002
	altBytes, _ := json.Marshal(alt)

	frames := []struct {
		name string
		line string
		want string
	}{
		{"suppressed", lines[0], "pcap_suppressed"},
		{"miss", lines[1], "captured"},
		{"other-rule", string(altBytes), "captured"},
	}
	before := time.Now().UTC()
	for index, tc := range frames {
		if err := gw.admitFrame(ctx, &alertBinding, &ingress.Frame{Payload: []byte(tc.line)}, "suri-conn"); err != nil {
			t.Fatalf("admit %s: %v", tc.name, err)
		}
		item, ok := gw.queues.Dequeue(queue.LaneSuricata)
		if !ok {
			t.Fatalf("%s alert not enqueued", tc.name)
		}
		if item.Topic != "xbits.suri.alert" || item.Priority != routing.PriorityHigh {
			t.Fatalf("%s item route mismatch: %+v", tc.name, item)
		}
		event, err := envelope.ParseEvent(item.Payload)
		if err != nil {
			t.Fatalf("%s envelope invalid: %v payload=%s", tc.name, err, item.Payload)
		}
		// Gateway-assigned envelope fields (never capture-gateway fabricated).
		if event.Engine != "suricata" || event.Stream != "alert" ||
			event.Epoch != 7 || event.Seq != int64(index+1) ||
			event.ProbeID != cfg.ProbeID || event.Iface != cfg.Iface ||
			event.Keys.EngineInstanceID != "suri-01" {
			t.Fatalf("%s gateway envelope fields wrong: %+v", tc.name, event)
		}
		if !strings.Contains(event.EventID, "-") || len(event.EventID) != 36 {
			t.Fatalf("%s event_id not gateway UUID: %q", tc.name, event.EventID)
		}
		ts, err := time.Parse(time.RFC3339Nano, event.TS)
		if err != nil {
			t.Fatalf("%s ts invalid: %v", tc.name, err)
		}
		if ts.Before(before.Add(-time.Second)) {
			t.Fatalf("%s ts must be gateway processing time near now, got %s", tc.name, event.TS)
		}
		// Exact real EVE bytes/timestamp preserved in payload; never reserialized.
		if event.Payload != tc.line {
			t.Fatalf("%s payload bytes changed", tc.name)
		}
		if !strings.Contains(event.Payload, `"timestamp":"2026-12-13T16:09:45.000000+0000"`) &&
			!strings.Contains(event.Payload, `"timestamp":"2026-12-13T16:09:45.001000+0000"`) {
			t.Fatalf("%s real EVE timestamp not preserved in payload: %s", tc.name, event.Payload)
		}
		if event.Capture == nil || event.Capture.PcapState != tc.want {
			t.Fatalf("%s capture block=%+v want %s", tc.name, event.Capture, tc.want)
		}
		if tc.want == "pcap_suppressed" {
			if event.Capture.SuppressionID == nil || *event.Capture.SuppressionID != "22222222-2222-4222-8222-222222222222" ||
				event.Capture.ReasonCode == nil || *event.Capture.ReasonCode != "R_FALSE_POSITIVE_WEB_SCANNER" {
				t.Fatalf("suppressed capture metadata wrong: %+v", event.Capture)
			}
		} else if event.Capture.SuppressionID != nil || event.Capture.ReasonCode != nil {
			t.Fatalf("%s captured must not carry suppression metadata: %+v", tc.name, event.Capture)
		}
	}
	snapshot := gw.pairer.Snapshot()
	if snapshot.Counters["accepted"] != 3 {
		t.Fatalf("pairer counters=%v want accepted=3", snapshot.Counters)
	}
	if len(snapshot.Audits) < 3 {
		t.Fatalf("pairer snapshot audits=%d", len(snapshot.Audits))
	}
	// SetOnAudit structured audit lands in the gateway audit stream.
	foundStructured := false
	for _, event := range gw.recentAuditEvents(64) {
		if event["event"] == "capture_attest_audit" {
			if event["counter"] == "accepted" && event["outcome_code"] == "CAPTURE_ATTEST_ACCEPTED" && event["audit_id"] != "" {
				foundStructured = true
			}
		}
	}
	if !foundStructured {
		t.Fatalf("structured capture_attest_audit missing: %+v", gw.recentAuditEvents(64))
	}
}

func TestB3PairAlertCaptureDoesNotBlockSourceReadLoop(t *testing.T) {
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 100
	cfg.Bindings = []routing.SourceBinding{cfg.Bindings[0]}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	binding := cfg.Bindings[0]
	key := scopeKeyForBinding(binding)
	initializeTestGateway(t, gw)
	if _, err := gw.scopes.OpenScope(key, 7, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	serverConn, clientConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Deterministically hold pairing open on a test hook. Two admitted alert
	// frames must both reach async pairing (with both seqs consumed) while the
	// first pairing is still held, without any wall-clock threshold.
	pairingStarted := make(chan struct{}, 2)
	releasePairing := make(chan struct{})
	gw.pairAlertHook = func() {
		pairingStarted <- struct{}{}
		<-releasePairing
	}
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			close(releasePairing)
			cancel()
			_ = clientConn.Close()
			_ = serverConn.Close()
		})
	}
	defer cleanup()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = gw.handleConnection(ctx, &binding, serverConn)
	}()
	go func() {
		_, _ = clientConn.Write([]byte(`{"event_type":"alert","payload":"one"}` + "\n"))
		_, _ = clientConn.Write([]byte(`{"event_type":"alert","payload":"two"}` + "\n"))
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-pairingStarted:
		case <-time.After(2 * time.Second):
			t.Fatalf("source read loop was blocked by pairAlertCapture: only %d/2 frames reached async pairing", i)
		}
	}
	cleanup()
	<-done
	var seqs []int64
	for len(seqs) < 2 {
		item, ok := gw.queues.Dequeue(queue.LaneSuricata)
		if !ok {
			t.Fatalf("alert enqueue missing after pairing release: seqs=%v", seqs)
		}
		seqs = append(seqs, item.Seq)
	}
	if len(seqs) != 2 || seqs[0] != 1 || seqs[1] != 2 {
		t.Fatalf("alert enqueue order/seq mismatch: %v", seqs)
	}
}

func TestCaptureAttestationConfigDefaultsEnabledAndExplicitFalse(t *testing.T) {
	cfg := testConfig(t)
	cfg.SocketDir = "/run/xbits/sockets"
	cfg.Bindings[0].SocketPath = "/run/xbits/sockets/suricata-suri-01-alert.sock"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	delete(raw, "capture_attestation")
	omitted, _ := json.Marshal(raw)
	dir := t.TempDir()
	omittedPath := filepath.Join(dir, "omitted.json")
	if err := os.WriteFile(omittedPath, omitted, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(omittedPath)
	if err != nil {
		t.Fatalf("load omitted capture_attestation: %v", err)
	}
	if !loaded.CaptureAttestationEnabled() {
		t.Fatal("omitting capture_attestation must keep enabled=true")
	}
	raw["capture_attestation"] = map[string]any{"enabled": false}
	disabledJSON, _ := json.Marshal(raw)
	disabledPath := filepath.Join(dir, "disabled.json")
	if err := os.WriteFile(disabledPath, disabledJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	disabled, err := loadConfig(disabledPath)
	if err != nil {
		t.Fatalf("load explicit disabled capture_attestation: %v", err)
	}
	if disabled.CaptureAttestationEnabled() {
		t.Fatal("explicit capture_attestation.enabled=false must disable it")
	}
}
