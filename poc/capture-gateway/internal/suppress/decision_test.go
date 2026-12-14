package suppress

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type decisionVectors struct {
	ReasonCode string `json:"reason_code"`
	Offers     []struct {
		OfferID  string         `json:"offer_id"`
		SID      uint32         `json:"sid"`
		Rev      uint32         `json:"rev"`
		Tuple    Tuple          `json:"tuple"`
		State    string         `json:"state"`
		Expected map[string]any `json:"expected"`
	} `json:"offers"`
}

func decisionCaptureMap(t *testing.T, decision Decision) map[string]any {
	t.Helper()
	if decision.Capture == nil {
		return nil
	}
	encoded, err := json.Marshal(decision.Capture)
	if err != nil {
		t.Fatalf("marshal capture: %v", err)
	}
	var result map[string]any
	if err := json.Unmarshal(encoded, &result); err != nil {
		t.Fatalf("unmarshal capture: %v", err)
	}
	return result
}

func assertDecisionExpected(t *testing.T, offerID string, decision Decision, expected map[string]any) {
	t.Helper()
	actual := map[string]any{
		"new_pcap":        decision.NewPcap,
		"alert_forwarded": decision.AlertForwarded,
		"evidence_bucket": decision.EvidenceBucket,
		"pcap_producer":   decision.PcapProducer,
		"duplicate_pcap":  decision.DuplicatePcap,
		"capture_absent":  decision.CaptureAbsent,
	}
	if capture := decisionCaptureMap(t, decision); capture != nil {
		actual["capture"] = capture
	}
	if decision.AuditEvent != "" {
		actual["audit_event"] = decision.AuditEvent
	}
	for key, want := range expected {
		if key == "note" {
			continue
		}
		got, ok := actual[key]
		if !ok {
			t.Fatalf("%s expected key %q missing in actual %+v", offerID, key, actual)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s key %q: got %#v want %#v", offerID, key, got, want)
		}
	}
}

func TestDecisionVectors(t *testing.T) {
	dir := fixtureDir(t)
	vectors := readJSON[decisionVectors](t, filepath.Join(dir, "decision-vectors.json"))
	table := newTestTable(t, dir, DefaultMaxExpandedEntries, 7)

	suppressRaw := readBytes(t, filepath.Join(dir, "suppress-rule-tuple.json"))
	ack := table.ProcessCommand(suppressRaw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "applied" {
		t.Fatalf("suppress apply failed: %+v", ack)
	}

	expiredAuditCount := 0
	for _, offer := range vectors.Offers {
		monoNow := int64(100) * int64(time.Second)
		if offer.State == "expired_lazy_on_offer" {
			monoNow = int64(3601) * int64(time.Second)
		}
		input := Offer{
			OfferID: offer.OfferID,
			SID:     offer.SID,
			Rev:     offer.Rev,
			Tuple:   offer.Tuple,
			State:   offer.State,
		}
		if offer.State == "writer_error" {
			input.ErrorReasonCode = vectors.ReasonCode
			if capture, ok := offer.Expected["capture"].(map[string]any); ok {
				if reason, ok := capture["reason_code"].(string); ok {
					input.ErrorReasonCode = reason
				}
			}
		}
		decision := table.DecideOffer(input, monoNow, testNow())
		assertDecisionExpected(t, offer.OfferID, decision, offer.Expected)
		if decision.EvidenceBucket == "unresolved" && decision.Capture != nil {
			t.Fatalf("%s unresolved offer must not synthesize a capture block", offer.OfferID)
		}
	}
	for _, event := range table.AuditEvents() {
		if event.Event == "expired" {
			expiredAuditCount++
		}
	}
	if expiredAuditCount != 1 {
		t.Fatalf("expired audit events = %d, want 1", expiredAuditCount)
	}

	// A second offer after expiry must stay captured and must not emit a
	// duplicate expired audit event.
	again := table.DecideOffer(Offer{
		OfferID: "offer-after-expiry",
		SID:     2100101,
		Rev:     1,
		Tuple:   vectors.Offers[0].Tuple,
		State:   "active",
	}, int64(3602)*int64(time.Second), testNow())
	if again.Capture == nil || again.Capture.PcapState != "captured" || !again.NewPcap {
		t.Fatalf("post-expiry offer should be captured: %+v", again)
	}
	expiredAuditCount = 0
	for _, event := range table.AuditEvents() {
		if event.Event == "expired" {
			expiredAuditCount++
		}
	}
	if expiredAuditCount != 1 {
		t.Fatalf("expired audit must be idempotent, got %d", expiredAuditCount)
	}
}

func TestR2SameTupleCapturedAndDirectionalTuple(t *testing.T) {
	dir := fixtureDir(t)
	table := newTestTable(t, dir, DefaultMaxExpandedEntries, 7)
	raw := readBytes(t, filepath.Join(dir, "suppress-rule-tuple.json"))
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("apply: %+v", ack)
	}
	tuple := Tuple{
		SrcIP: "10.0.0.10", SrcPort: NullablePort{Set: true, Value: 54321},
		DstIP: "10.0.0.20", DstPort: NullablePort{Set: true, Value: 443},
		Protocol: ProtoTCP,
	}
	r2 := table.DecideOffer(Offer{OfferID: "r2", SID: 2100102, Rev: 4, Tuple: tuple, State: "active"}, int64(100)*int64(time.Second), testNow())
	if r2.Capture == nil || r2.Capture.PcapState != "captured" || !r2.NewPcap {
		t.Fatalf("same tuple other rule R2 must still capture: %+v", r2)
	}
	reverse := tuple
	reverse.SrcIP, reverse.DstIP = tuple.DstIP, tuple.SrcIP
	reverse.SrcPort, reverse.DstPort = tuple.DstPort, tuple.SrcPort
	reversed := table.DecideOffer(Offer{OfferID: "reverse", SID: 2100101, Rev: 1, Tuple: reverse, State: "active"}, int64(100)*int64(time.Second), testNow())
	if reversed.Capture == nil || reversed.Capture.PcapState != "captured" || !reversed.NewPcap {
		t.Fatalf("reverse-direction tuple must not match directional rule: %+v", reversed)
	}
}

func TestTTLUsesMonotonicClockNotWallClock(t *testing.T) {
	dir := fixtureDir(t)
	table := newTestTable(t, dir, DefaultMaxExpandedEntries, 7)
	raw := readBytes(t, filepath.Join(dir, "suppress-rule-tuple.json"))
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("apply: %+v", ack)
	}
	offer := Offer{
		OfferID: "offer",
		SID:     2100101,
		Rev:     1,
		Tuple: Tuple{
			SrcIP: "10.0.0.10", SrcPort: NullablePort{Set: true, Value: 54321},
			DstIP: "10.0.0.20", DstPort: NullablePort{Set: true, Value: 443},
			Protocol: ProtoTCP,
		},
		State: "active",
	}
	// Wall clock jumps far forward; monotonic clock still before deadline.
	forward := table.DecideOffer(offer, int64(100)*int64(time.Second), time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	if forward.Capture == nil || forward.Capture.PcapState != "pcap_suppressed" {
		t.Fatalf("wall clock jump must not expire active suppression: %+v", forward)
	}
	// Monotonic deadline reached, even if wall clock jumps backward.
	backward := table.DecideOffer(offer, int64(3600)*int64(time.Second), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	if backward.Capture == nil || backward.Capture.PcapState != "captured" || !backward.NewPcap {
		t.Fatalf("monotonic deadline must expire suppression: %+v", backward)
	}
	if backward.AuditEvent != "expired" {
		// Audit event is emitted on the table; the offer itself captures after expiry.
		found := false
		for _, event := range table.AuditEvents() {
			if event.Event == "expired" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected expired audit event")
		}
	}
}
