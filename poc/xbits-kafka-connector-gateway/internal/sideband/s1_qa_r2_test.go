package sideband

import (
	"testing"
	"time"
)

func TestB3RuntimePairerValidatesActiveSuppressionTable(t *testing.T) {
	pairer, err := NewRuntimePairer(50*time.Millisecond, 2001, []string{"rec-01"})
	if err != nil {
		t.Fatal(err)
	}
	var audits []AttestAudit
	pairer.SetOnAudit(func(audit AttestAudit) {
		audits = append(audits, audit)
	})
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	supp := "22222222-2222-4222-8222-222222222222"
	reason := "R_FALSE_POSITIVE_WEB_SCANNER"
	pairer.SetActiveSuppressions([]ActiveSuppression{{
		SuppressionID: supp, ReasonCode: reason,
		Tuple: Tuple{SrcIP: "10.0.0.10", SrcPort: 54321, DstIP: "10.0.0.20", DstPort: 443, Protocol: "tcp"},
	}})
	if pairer.ActiveSuppressionCount() != 1 {
		t.Fatalf("active suppressions=%d", pairer.ActiveSuppressionCount())
	}
	// Known matching suppression pairs.
	okCh := pairer.Register("conn-1", "corr-ok", true, "suricata", "alert", base)
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01",
		Attest: validAcceptedAttest("conn-1", "corr-ok", "pcap_suppressed", &supp, &reason)}, base.Add(10*time.Millisecond))
	if result := <-okCh; result.Status != "paired" || result.Capture == nil || result.Capture.PcapState != "pcap_suppressed" {
		t.Fatalf("known suppression result=%+v", result)
	}
	// Duplicate attestation is counted, not overwritten.
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01",
		Attest: validAcceptedAttest("conn-1", "corr-ok", "pcap_suppressed", &supp, &reason)}, base.Add(11*time.Millisecond))
	// Unknown suppression id must not pair.
	unknown := "33333333-3333-4333-8333-333333333333"
	unknownCh := pairer.Register("conn-1", "corr-unknown", true, "suricata", "alert", base)
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01",
		Attest: validAcceptedAttest("conn-1", "corr-unknown", "pcap_suppressed", &unknown, &reason)}, base.Add(12*time.Millisecond))
	if result := <-unknownCh; result.Status != "mismatched" || result.Capture != nil {
		t.Fatalf("unknown suppression result=%+v", result)
	}
	// Mismatched reason code must not pair.
	badReason := "R_CAPTURE_LOSS"
	mismatchCh := pairer.Register("conn-1", "corr-mismatch", true, "suricata", "alert", base)
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01",
		Attest: validAcceptedAttest("conn-1", "corr-mismatch", "pcap_suppressed", &supp, &badReason)}, base.Add(13*time.Millisecond))
	if result := <-mismatchCh; result.Status != "mismatched" || result.Capture != nil {
		t.Fatalf("mismatched reason result=%+v", result)
	}
	snapshot := pairer.Snapshot()
	if snapshot.Counters["accepted"] != 1 ||
		snapshot.Counters["capture_attest_duplicate_total"] != 1 ||
		snapshot.Counters["capture_attest_suppression_mismatch_total"] != 2 {
		t.Fatalf("pairer counters=%v", snapshot.Counters)
	}
	if len(snapshot.Audits) != 4 || len(audits) != 4 {
		t.Fatalf("snapshot audits=%d callbacks=%d", len(snapshot.Audits), len(audits))
	}
	for _, audit := range audits {
		if audit.AuditID == "" || audit.Counter == "" || audit.OutcomeCode == "" {
			t.Fatalf("unstructured audit: %+v", audit)
		}
	}
}
