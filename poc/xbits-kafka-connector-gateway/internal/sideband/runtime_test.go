package sideband

import (
	"testing"
	"time"
)

func validAcceptedAttest(conn, corr, pcapState string, suppressionID, reasonCode *string) CaptureAttest {
	return CaptureAttest{
		Schema: AttestSchemaV1, TransportConnectionID: conn, CorrelationID: corr,
		Disposition: "accepted", OutcomeCode: "CAPTURE_ATTEST_ACCEPTED", Accepted: true,
		PcapState: &pcapState, SuppressionID: suppressionID, ReasonCode: reasonCode,
		PairedAt: "2026-12-14T10:00:01.000Z", Detail: nil, AuditReceipt: "audit:capture:1",
	}
}

func TestRuntimePairerAcceptedCaptureAndTimeoutBoundary(t *testing.T) {
	pairer, err := NewRuntimePairer(50*time.Millisecond, 2001, []string{"rec-01"})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	ch := pairer.Register("conn-1", "corr-1", true, "suricata", "alert", base)
	supp := "22222222-2222-4222-8222-222222222222"
	reason := "R_FALSE_POSITIVE_WEB_SCANNER"
	pairer.SetActiveSuppressions([]ActiveSuppression{{
		SuppressionID: supp, ReasonCode: reason,
		Tuple: Tuple{SrcIP: "10.0.0.10", SrcPort: 54321, DstIP: "10.0.0.20", DstPort: 443, Protocol: "tcp"},
	}})
	att := validAcceptedAttest("conn-1", "corr-1", "pcap_suppressed", &supp, &reason)
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: att}, base.Add(20*time.Millisecond))
	result := <-ch
	if result.Status != "paired" || result.Capture == nil || result.Capture.PcapState != "pcap_suppressed" ||
		result.Capture.SuppressionID == nil || *result.Capture.SuppressionID != supp {
		t.Fatalf("paired result=%+v", result)
	}

	// At exactly the window boundary the frame is still pairable; strictly
	// after the window it times out and forwards without capture.
	boundary := pairer.Register("conn-1", "corr-boundary", true, "suricata", "alert", base)
	pairer.Expire(base.Add(50 * time.Millisecond))
	select {
	case premature := <-boundary:
		t.Fatalf("frame timed out at exact window boundary: %+v", premature)
	default:
	}
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-boundary", "captured", nil, nil)}, base.Add(49*time.Millisecond))
	if result := <-boundary; result.Status != "paired" || result.Capture == nil || result.Capture.PcapState != "captured" {
		t.Fatalf("boundary result=%+v", result)
	}

	timeoutCh := pairer.Register("conn-1", "corr-timeout", true, "suricata", "alert", base)
	pairer.Expire(base.Add(51 * time.Millisecond))
	result = <-timeoutCh
	if result.Status != "timed_out" || result.Capture != nil {
		t.Fatalf("timeout result=%+v", result)
	}
	counters := pairer.Snapshot().Counters
	if counters["capture_attest_timeout_total"] != 1 || counters["accepted"] != 2 {
		t.Fatalf("counters=%v", counters)
	}
}

func TestRuntimePairerTerminalStatesAndCounters(t *testing.T) {
	pairer, err := NewRuntimePairer(50*time.Millisecond, 2001, []string{"rec-01"})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	ch := pairer.Register("conn-1", "corr-dup", true, "suricata", "alert", base)
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-dup", "captured", nil, nil)}, base.Add(10*time.Millisecond))
	<-ch
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-dup", "captured", nil, nil)}, base.Add(15*time.Millisecond))

	// Rejected frame: first accepted attestation after rejection cannot pair.
	rejectedCh := pairer.Register("conn-1", "corr-rejected", true, "suricata", "alert", base)
	rejectedAtt := CaptureAttest{
		Schema: AttestSchemaV1, TransportConnectionID: "conn-1", CorrelationID: "corr-rejected",
		Disposition: "rejected", OutcomeCode: "CAPTURE_ATTEST_REJECTED", Accepted: false,
		PairedAt: "2026-12-14T10:00:01.000Z", Detail: strPtr("rejected by recorder"), AuditReceipt: "audit:capture:rej",
	}
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: rejectedAtt}, base.Add(10*time.Millisecond))
	if result := <-rejectedCh; result.Status != "rejected" || result.Capture != nil {
		t.Fatalf("rejected result=%+v", result)
	}
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-rejected", "captured", nil, nil)}, base.Add(20*time.Millisecond))

	// Orphan, forged UID, wrong connection, unknown/rejected frame.
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-orphan", "captured", nil, nil)}, base.Add(20*time.Millisecond))
	forgedCh := pairer.Register("conn-1", "corr-forged", true, "suricata", "alert", base)
	_ = forgedCh
	pairer.Deliver(AttestStep{PeerUID: 9999, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-forged", "captured", nil, nil)}, base.Add(20*time.Millisecond))
	pairer.Register("conn-1", "corr-wrong", true, "suricata", "alert", base)
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-2", "corr-wrong", "captured", nil, nil)}, base.Add(20*time.Millisecond))
	notAdmitted := pairer.Register("conn-1", "corr-not-admitted", false, "suricata", "alert", base)
	<-notAdmitted
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-not-admitted", "captured", nil, nil)}, base.Add(20*time.Millisecond))

	counters := pairer.Snapshot().Counters
	for name, want := range map[string]int64{
		"accepted": 1, "capture_attest_duplicate_total": 1, "capture_attest_rejected_total": 1,
		"capture_attest_unknown_rejected_total": 2, "capture_attest_orphan_total": 1,
		"capture_attest_forged_total": 1, "capture_attest_wrong_connection_total": 1,
	} {
		if counters[name] != want {
			t.Fatalf("counter %s=%d want %d (all=%v)", name, counters[name], want, counters)
		}
	}
	for _, audit := range pairer.Snapshot().Audits {
		if audit.AuditID == "" || audit.OutcomeCode == "" || audit.Counter == "" {
			t.Fatalf("malformed audit: %+v", audit)
		}
		if audit.AuditReceipt != "" {
			t.Fatalf("runtime pairer must not synthesize local audit_receipt: %+v", audit)
		}
	}
}
