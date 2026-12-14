package sideband

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testRequestHeader(correlationID string, payload []byte) RequestHeader {
	eventTS := "2026-12-14T10:00:01.100000000Z"
	sum := sha256.Sum256(payload)
	return RequestHeader{
		V:             RequestSchemaV1,
		CorrelationID: correlationID,
		Scope: Scope{
			ProbeID:    "probe-review-01",
			Iface:      "eth0",
			Engine:     "suricata",
			InstanceID: "suri-01",
		},
		PayloadEncoding: "json",
		PayloadBytes:    len(payload),
		PayloadSHA256:   hex.EncodeToString(sum[:]),
		CaptureTS:       "2026-12-14T10:00:01.099873000Z",
		TimestampSource: "SW",
		CaptureTSMeta: &CaptureTSMeta{
			Origin:          "tp_status_ts_software",
			Timezone:        "UTC",
			Precision:       "ns",
			SourcePrecision: "ns",
			Normalization:   "floor_to_ns",
		},
		EventTS:   &eventTS,
		SourceSeq: 1,
	}
}

func TestRequestFramingPreservesPayloadAndHashesPayloadOnly(t *testing.T) {
	payload := []byte(`{"event_type":"alert","timestamp":"2026-12-14T10:00:01.100000+0000"}`)
	header := testRequestHeader("44444444-4444-4444-8444-444444444444", payload)
	frame, err := EncodeRequest(header, payload)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	decodedHeader, decodedPayload, err := DecodeRequest(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if !bytes.Equal(decodedPayload, payload) {
		t.Fatalf("payload changed in sideband framing")
	}
	if decodedHeader.PayloadBytes != len(payload) || decodedHeader.PayloadSHA256 != header.PayloadSHA256 {
		t.Fatalf("payload bytes/sha mismatch: %+v", decodedHeader)
	}
	if decodedHeader.CaptureTS != header.CaptureTS || decodedHeader.TimestampSource != "SW" || decodedHeader.Scope.InstanceID != "suri-01" {
		t.Fatalf("timeline/scope fields mismatch: %+v", decodedHeader)
	}
}

func TestAttestFramingAndValidation(t *testing.T) {
	validAttest := Attest{
		V:             AttestSchemaV1,
		CorrelationID: "44444444-4444-4444-8444-444444444444",
		Capture: Capture{
			PcapState:     "pcap_suppressed",
			SuppressionID: "22222222-2222-4222-8222-222222222222",
			ReasonCode:    "R_FALSE_POSITIVE_WEB_SCANNER",
		},
	}
	frame, err := EncodeAttest(validAttest)
	if err != nil {
		t.Fatalf("encode attest: %v", err)
	}
	decoded, err := DecodeAttest(bytes.NewReader(frame))
	if err != nil || decoded.Capture != validAttest.Capture {
		t.Fatalf("decode attest: %+v err=%v", decoded, err)
	}

	// Fixture-style attest uses "schema" instead of "v"; accept both.
	fixtureJSON := `{"schema":"xbits.capture.attest.v1","correlation_id":"44444444-4444-4444-8444-444444444444","capture":{"pcap_state":"pcap_suppressed","suppression_id":"22222222-2222-4222-8222-222222222222","reason_code":"R_FALSE_POSITIVE_WEB_SCANNER"}}`
	var fixtureFrame bytes.Buffer
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(fixtureJSON)))
	fixtureFrame.Write(length[:])
	fixtureFrame.WriteString(fixtureJSON)
	if _, err := DecodeAttest(&fixtureFrame); err != nil {
		t.Fatalf("fixture schema variant rejected: %v", err)
	}

	invalid := []Capture{
		{PcapState: "pcap_suppressed", SuppressionID: "22222222-2222-4222-8222-222222222222"},
		{PcapState: "pcap_suppressed", ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER"},
		{PcapState: "capture_failed", SuppressionID: "22222222-2222-4222-8222-222222222222", ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER"},
		{PcapState: "capture_failed"},
		{PcapState: "captured", SuppressionID: "22222222-2222-4222-8222-222222222222"},
		{PcapState: "captured", ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER"},
		{PcapState: "pending", ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER"},
		{PcapState: "bogus"},
	}
	for _, capture := range invalid {
		if err := ValidateCapture(capture); err == nil {
			t.Fatalf("invalid capture accepted: %+v", capture)
		}
	}
	for _, capture := range []Capture{
		{PcapState: "captured"},
		{PcapState: "pending"},
		{PcapState: "capture_failed", ReasonCode: "R_CAPTURE_WRITER_FAILED"},
	} {
		if err := ValidateCapture(capture); err != nil {
			t.Fatalf("valid capture rejected %+v: %v", capture, err)
		}
	}
}

func TestMatcherOutOfOrderTimeoutLateOrphanForged(t *testing.T) {
	matcher, err := NewMatcher(0)
	if err != nil || matcher.Window() != 50*time.Millisecond {
		t.Fatalf("default window: matcher=%+v err=%v", matcher, err)
	}
	if _, err := NewMatcher(5 * time.Millisecond); !errors.Is(err, ErrInvalidWindow) {
		t.Fatalf("window below range must fail: %v", err)
	}
	if _, err := NewMatcher(101 * time.Millisecond); !errors.Is(err, ErrInvalidWindow) {
		t.Fatalf("window above range must fail: %v", err)
	}
	if _, err := NewMatcher(100 * time.Millisecond); err != nil {
		t.Fatalf("max window must be accepted: %v", err)
	}

	id1, _ := NewCorrelationID()
	id2, _ := NewCorrelationID()
	if id1 == id2 || !uuidPattern.MatchString(id1) || !uuidPattern.MatchString(id2) {
		t.Fatalf("correlation ids invalid: %s %s", id1, id2)
	}
	t0 := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	pending1, err := matcher.Register(id1, t0)
	if err != nil {
		t.Fatal(err)
	}
	pending2, err := matcher.Register(id2, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := matcher.Register(id1, t0); !errors.Is(err, ErrDuplicatePending) {
		t.Fatalf("duplicate correlation registration must fail: %v", err)
	}

	attestFor := func(id string, capture Capture) *Attest {
		return &Attest{V: AttestSchemaV1, CorrelationID: id, Capture: capture}
	}
	// Deliver id2 first (out of order).
	if status := matcher.Deliver(attestFor(id2, Capture{PcapState: "captured"}), t0.Add(20*time.Millisecond)); status != DeliveryPaired {
		t.Fatalf("id2 delivery=%s", status)
	}
	select {
	case capture := <-pending2.ResultChan():
		if capture.PcapState != "captured" {
			t.Fatalf("id2 capture=%+v", capture)
		}
	default:
		t.Fatal("id2 capture not delivered")
	}
	// Duplicate delivery is orphan.
	if status := matcher.Deliver(attestFor(id2, Capture{PcapState: "captured"}), t0.Add(25*time.Millisecond)); status != DeliveryOrphan {
		t.Fatalf("duplicate delivery=%s", status)
	}
	// Deliver id1.
	if status := matcher.Deliver(attestFor(id1, Capture{PcapState: "pcap_suppressed", SuppressionID: "22222222-2222-4222-8222-222222222222", ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER"}), t0.Add(30*time.Millisecond)); status != DeliveryPaired {
		t.Fatalf("id1 delivery=%s", status)
	}
	if capture := <-pending1.ResultChan(); capture.PcapState != "pcap_suppressed" {
		t.Fatalf("id1 capture=%+v", capture)
	}

	// Forged shape and unknown correlation id.
	if status := matcher.Deliver(attestFor("99999999-9999-4999-8999-999999999999", Capture{PcapState: "captured"}), t0); status != DeliveryOrphan {
		t.Fatalf("unknown correlation=%s", status)
	}
	if status := matcher.Deliver(attestFor("77777777-7777-4777-8777-777777777777", Capture{PcapState: "captured", SuppressionID: "22222222-2222-4222-8222-222222222222"}), t0); status != DeliveryForged {
		t.Fatalf("forged capture=%s", status)
	}
	if status := matcher.Deliver(&Attest{V: "xbits.capture.attest.v99", CorrelationID: id1, Capture: Capture{PcapState: "captured"}}, t0); status != DeliveryForged {
		t.Fatalf("wrong version=%s", status)
	}

	// Timeout then late delivery: timeout counted once, late dropped.
	id3, _ := NewCorrelationID()
	pending3, err := matcher.Register(id3, t0)
	if err != nil {
		t.Fatal(err)
	}
	if timedOut := matcher.Sweep(t0.Add(50 * time.Millisecond)); timedOut != 1 {
		t.Fatalf("sweep timed out %d, want 1", timedOut)
	}
	if timedOut := matcher.Sweep(t0.Add(51 * time.Millisecond)); timedOut != 0 {
		t.Fatalf("sweep must be idempotent, timed out %d", timedOut)
	}
	if status := matcher.Deliver(attestFor(id3, Capture{PcapState: "captured"}), t0.Add(60*time.Millisecond)); status != DeliveryLate {
		t.Fatalf("late delivery=%s", status)
	}
	select {
	case capture := <-pending3.ResultChan():
		t.Fatalf("late attest must not pair/synthesize capture: %+v", capture)
	default:
	}
	if matcher.TimeoutTotal != 1 || matcher.LateTotal != 1 || matcher.OrphanTotal != 2 || matcher.ForgedTotal != 2 {
		t.Fatalf("matcher counters: timeout=%d late=%d orphan=%d forged=%d",
			matcher.TimeoutTotal, matcher.LateTotal, matcher.OrphanTotal, matcher.ForgedTotal)
	}
}

func TestClientDialVerifiesExactPeerUID(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "capture-attest.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()
	client, err := NewClient(socketPath, uint32(os.Getuid()), DefaultWindow)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Dial(context.Background()); err != nil {
		t.Fatalf("dial with matching UID: %v", err)
	}
	_ = client.Close()

	wrong, err := NewClient(socketPath, uint32(os.Getuid())+1, DefaultWindow)
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.Dial(context.Background()); err == nil {
		t.Fatal("dial with wrong peer UID must fail")
	}
}

func TestRequestFixtureShapeDecodes(t *testing.T) {
	payload := []byte(`{"timestamp":"2026-12-14T10:00:01.100000+0000","event_type":"alert"}`)
	header := testRequestHeader("44444444-4444-4444-8444-444444444444", payload)
	// Legacy fixture uses "schema" instead of "v"; EncodeRequest normalizes to v.
	header.V = ""
	header.Schema = RequestSchemaV1
	frame, err := EncodeRequest(header, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeRequest(bytes.NewReader(frame)); err != nil {
		t.Fatalf("decoded request with schema variant failed: %v", err)
	}
	// Check header JSON is valid and does not contain payload bytes inside header.
	var metaLenHeader [4]byte
	copy(metaLenHeader[:], frame[:4])
	headerLen := binary.BigEndian.Uint32(metaLenHeader[:])
	var headerObject map[string]any
	if err := json.Unmarshal(frame[4:4+headerLen], &headerObject); err != nil {
		t.Fatal(err)
	}
	if _, ok := headerObject["payload"]; ok {
		t.Fatal("sideband request header must not embed payload")
	}
}
