package sideband

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func r3PackageDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_R3_PACKAGE")
	if dir == "" {
		dir = "/root/xbits-NTM/local-docs/research/item105-v0.7-dataplane-batch1-review-r3"
	}
	if _, err := os.Stat(filepath.Join(dir, "xbits.capture.request.v1.schema.json")); err != nil {
		t.Skipf("r3 package not available at %s: %v", dir, err)
	}
	return dir
}

func strPtr(value string) *string { return &value }

func TestR3CaptureRequestAndAttestExamplesAndNegatives(t *testing.T) {
	r3 := r3PackageDir(t)
	var req CaptureRequest
	if err := json.Unmarshal(readFileBytes(t, filepath.Join(r3, "examples", "capture-request-suppressed.json")), &req); err != nil {
		t.Fatalf("decode request example: %v", err)
	}
	if err := ValidateRequest(req); err != nil {
		t.Fatalf("request example invalid: %v", err)
	}
	var att CaptureAttest
	if err := json.Unmarshal(readFileBytes(t, filepath.Join(r3, "examples", "capture-attest-accepted.json")), &att); err != nil {
		t.Fatalf("decode accepted attest example: %v", err)
	}
	if err := ValidateAttest(att); err != nil {
		t.Fatalf("accepted attest example invalid: %v", err)
	}
	var rejected CaptureAttest
	if err := json.Unmarshal(readFileBytes(t, filepath.Join(r3, "examples", "capture-attest-rejected.json")), &rejected); err != nil {
		t.Fatalf("decode rejected attest example: %v", err)
	}
	if err := ValidateAttest(rejected); err != nil {
		t.Fatalf("rejected attest example invalid: %v", err)
	}
	for _, name := range []string{
		"capture-request-captured-with-suppression.json", "capture-request-invalid-pcap-state.json",
		"capture-request-missing-correlation.json", "capture-request-missing-recorder-instance.json",
		"capture-request-suppressed-missing-id.json",
	} {
		var invalid CaptureRequest
		if err := json.Unmarshal(readFileBytes(t, filepath.Join(r3, "fixtures", "negative", name)), &invalid); err != nil {
			continue
		}
		if err := ValidateRequest(invalid); err == nil {
			t.Fatalf("%s must fail request validation: %+v", name, invalid)
		}
	}
	for _, name := range []string{
		"capture-attest-accepted-false.json", "capture-attest-accepted-missing-audit.json",
		"capture-attest-disposition-outcome-mismatch.json", "capture-attest-invalid-disposition.json",
		"capture-attest-rejected-null-detail.json", "capture-attest-suppressed-missing-id.json",
	} {
		var invalid CaptureAttest
		if err := json.Unmarshal(readFileBytes(t, filepath.Join(r3, "fixtures", "negative", name)), &invalid); err != nil {
			continue
		}
		if err := ValidateAttest(invalid); err == nil {
			t.Fatalf("%s must fail attest validation: %+v", name, invalid)
		}
	}
}

func TestR3CaptureFramingRoundTrip(t *testing.T) {
	req := CaptureRequest{
		Schema: RequestSchemaV1, TransportConnectionID: "conn-1", CorrelationID: "corr-1",
		ProbeID: "probe-review-01", Iface: "eth0", RecorderInstanceID: "rec-01",
		PcapState:     "pcap_suppressed",
		SuppressionID: strPtr("22222222-2222-4222-8222-222222222222"),
		ReasonCode:    strPtr("R_FALSE_POSITIVE_WEB_SCANNER"),
	}
	payload := []byte(`{"raw":"bytes-untouched"}`)
	frame, err := EncodeRequest(req, payload)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	decodedReq, decodedPayload, err := DecodeRequest(bytes.NewReader(frame))
	if err != nil || !bytes.Equal(decodedPayload, payload) || decodedReq.CorrelationID != "corr-1" {
		t.Fatalf("decode request req=%+v payload=%q err=%v", decodedReq, decodedPayload, err)
	}
	att := CaptureAttest{
		Schema: AttestSchemaV1, TransportConnectionID: "conn-1", CorrelationID: "corr-1",
		Disposition: "accepted", OutcomeCode: "CAPTURE_ATTEST_ACCEPTED", Accepted: true,
		PcapState: strPtr("captured"), SuppressionID: nil, ReasonCode: nil,
		PairedAt: "2026-12-14T10:00:01.000Z", Detail: nil, AuditReceipt: "audit:capture:1",
	}
	attFrame, err := EncodeAttest(att)
	if err != nil {
		t.Fatalf("encode attest: %v", err)
	}
	decodedAtt, err := DecodeAttest(bytes.NewReader(attFrame))
	if err != nil || decodedAtt.Disposition != "accepted" {
		t.Fatalf("decode attest=%+v err=%v", decodedAtt, err)
	}
}

type scenarioFile struct {
	Recorder struct {
		PeerUID  int      `json:"peer_uid"`
		Bindings []string `json:"registered_bindings"`
		WindowMS struct {
			Default int `json:"default"`
			Min     int `json:"min"`
			Max     int `json:"max"`
		} `json:"window_ms"`
	} `json:"recorder"`
	ActiveSuppressions []ActiveSuppression `json:"active_suppressions"`
	Cases              []struct {
		ID     string `json:"id"`
		Frames []struct {
			Admitted              bool      `json:"admitted"`
			Engine                string    `json:"engine"`
			Stream                string    `json:"stream"`
			TransportConnectionID string    `json:"transport_connection_id"`
			CorrelationID         string    `json:"correlation_id"`
			AdmittedAtMS          int       `json:"admitted_at_ms"`
			AlertKey              *AlertKey `json:"alert_key"`
		} `json:"frames"`
		Steps []struct {
			Kind    string         `json:"kind"`
			AtMS    int            `json:"at_ms"`
			PeerUID int            `json:"peer_uid"`
			Binding string         `json:"binding"`
			Attest  *CaptureAttest `json:"attest"`
		} `json:"steps"`
		Expected struct {
			Counters      map[string]int            `json:"counters"`
			Frames        map[string]map[string]any `json:"frames"`
			AuditCounters []string                  `json:"audit_counters"`
		} `json:"expected"`
	} `json:"cases"`
}

func TestR3AttestationScenarioFixture(t *testing.T) {
	r3 := r3PackageDir(t)
	var scenarios scenarioFile
	if err := json.Unmarshal(readFileBytes(t, filepath.Join(r3, "fixtures", "policy", "capture-attestation-scenarios.json")), &scenarios); err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	if len(scenarios.Cases) != 15 {
		t.Fatalf("r3 capture-attestation scenarios count=%d want 15", len(scenarios.Cases))
	}
	if scenarios.Recorder.WindowMS.Default != 50 || scenarios.Recorder.WindowMS.Min != 10 || scenarios.Recorder.WindowMS.Max != 100 {
		t.Fatalf("unexpected r3 window config: %+v", scenarios.Recorder.WindowMS)
	}
	if _, err := NewEngine(scenarios.Recorder.PeerUID, scenarios.Recorder.Bindings, 9, nil); !errors.Is(err, ErrInvalidWindow) {
		t.Fatalf("window below min must error: %v", err)
	}
	if _, err := NewEngine(scenarios.Recorder.PeerUID, scenarios.Recorder.Bindings, 101, nil); !errors.Is(err, ErrInvalidWindow) {
		t.Fatalf("window above max must error: %v", err)
	}
	for _, testCase := range scenarios.Cases {
		engine, err := NewEngine(scenarios.Recorder.PeerUID, scenarios.Recorder.Bindings, scenarios.Recorder.WindowMS.Default, scenarios.ActiveSuppressions)
		if err != nil {
			t.Fatal(err)
		}
		engine.SetCaseID(testCase.ID)
		for _, frame := range testCase.Frames {
			engine.RegisterFrame(frame.TransportConnectionID, frame.CorrelationID, frame.Admitted, frame.Engine, frame.Stream, frame.AdmittedAtMS, frame.AlertKey)
		}
		for _, step := range testCase.Steps {
			if step.Kind == "advance" {
				engine.Advance(step.AtMS)
				continue
			}
			if step.Kind != "attest" || step.Attest == nil {
				t.Fatalf("%s unknown step kind %q", testCase.ID, step.Kind)
			}
			engine.Deliver(AttestStep{PeerUID: step.PeerUID, Binding: step.Binding, Attest: *step.Attest}, step.AtMS)
		}
		counters, auditOrder, audits, frames := engine.Snapshot()
		if !reflect.DeepEqual(counters, testCase.Expected.Counters) {
			t.Fatalf("%s counters=%v want %v", testCase.ID, counters, testCase.Expected.Counters)
		}
		if len(auditOrder) != len(audits) {
			t.Fatalf("%s audit/order length mismatch", testCase.ID)
		}
		if len(testCase.Expected.AuditCounters) > 0 && !reflect.DeepEqual(auditOrder, testCase.Expected.AuditCounters) {
			t.Fatalf("%s audit_counters=%v want %v", testCase.ID, auditOrder, testCase.Expected.AuditCounters)
		}
		for frameKey, expected := range testCase.Expected.Frames {
			actual, ok := frames[frameKey]
			if !ok {
				t.Fatalf("%s expected frame %s missing", testCase.ID, frameKey)
			}
			actualFields := map[string]any{
				"status":         actual.Status,
				"pcap_state":     stringPtrAny(actual.PcapState),
				"suppression_id": stringPtrAny(actual.SuppressionID),
				"reason_code":    stringPtrAny(actual.ReasonCode),
			}
			for field, want := range expected {
				if !reflect.DeepEqual(actualFields[field], want) {
					t.Fatalf("%s frame %s.%s=%#v want %#v", testCase.ID, frameKey, field, actualFields[field], want)
				}
			}
		}
		for _, audit := range audits {
			if audit.AuditID == "" || audit.AuditReceipt == "" || audit.OutcomeCode == "" {
				t.Fatalf("%s malformed audit=%+v", testCase.ID, audit)
			}
		}
	}
}

func stringPtrAny(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func TestSidebandClientDialVerifiesExactPeerUID(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "capture-attest.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	client, err := NewClient(socketPath, uint32(os.Getuid()), DefaultWindow)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Dial(context.Background()); err != nil {
		t.Fatalf("dial matching UID: %v", err)
	}
	_ = client.Close()
	wrong, _ := NewClient(socketPath, uint32(os.Getuid())+1, DefaultWindow)
	if err := wrong.Dial(context.Background()); err == nil {
		t.Fatal("dial wrong UID must fail")
	}
}

func readFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}
