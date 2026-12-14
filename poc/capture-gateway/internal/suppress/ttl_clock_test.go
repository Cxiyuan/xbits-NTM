package suppress

import (
	"testing"
	"time"
)

// TestTTLExpiryFakeMonotonicClock verifies:
//   - before the monotonic deadline an offer stays suppressed;
//   - at/after the deadline the entry expires, capture resumes, and exactly one
//     expired audit event is emitted (idempotent);
//   - wall-clock jumps forward/backward neither extend nor revive suppression.
func TestTTLExpiryFakeMonotonicClock(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	baseMono := int64(1_000_000_000)
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000006001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	// TTL=3600s from fixture helper command. Fake monotonic clock starts at baseMono.
	ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: baseMono})
	if ack.Disposition != "applied" {
		t.Fatalf("apply ack=%+v", ack)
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
	deadline := baseMono + int64(3600)*int64(time.Second)

	// Before deadline: still suppressed, no expired audit.
	before := table.DecideOffer(offer, deadline-1, testNow())
	if before.Capture == nil || before.Capture.PcapState != "pcap_suppressed" || before.NewPcap {
		t.Fatalf("before deadline offer=%+v", before)
	}
	if countAuditEvent(table, "expired") != 0 {
		t.Fatalf("expired audit emitted before deadline")
	}

	// Wall clock jumps far forward while monotonic clock is still before deadline:
	// suppression must remain active (TTL uses monotonic clock).
	wallForward := table.DecideOffer(offer, deadline-1, time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC))
	if wallForward.Capture == nil || wallForward.Capture.PcapState != "pcap_suppressed" {
		t.Fatalf("wall clock forward jump must not expire suppression: %+v", wallForward)
	}

	// Exactly at deadline: lazy expiry recovers capture and audits expired once.
	atDeadline := table.DecideOffer(offer, deadline, testNow())
	if atDeadline.Capture == nil || atDeadline.Capture.PcapState != "captured" || !atDeadline.NewPcap {
		t.Fatalf("at deadline offer should be captured: %+v", atDeadline)
	}
	if atDeadline.EvidenceBucket != "evidence_captured" || atDeadline.AlertForwarded != true {
		t.Fatalf("at deadline decision fields: %+v", atDeadline)
	}
	if countAuditEvent(table, "expired") != 1 {
		t.Fatalf("expired audit count=%d want 1", countAuditEvent(table, "expired"))
	}

	// Wall clock jumps backward after expiry must not revive suppression, and
	// repeated offers must not duplicate the expired audit.
	after := table.DecideOffer(offer, deadline+int64(time.Second), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	if after.Capture == nil || after.Capture.PcapState != "captured" || !after.NewPcap {
		t.Fatalf("after deadline offer should stay captured: %+v", after)
	}
	if countAuditEvent(table, "expired") != 1 {
		t.Fatalf("expired audit must be idempotent, count=%d", countAuditEvent(table, "expired"))
	}
}

// TestTTLExpiresAtWindowShrinksMonotonicDeadline verifies expires_at and ttl_s
// both bound the deadline: accepting a command partway through its wall-clock
// validity window sets the monotonic deadline to the shorter remaining window
// (TODO r3: confirm the final clock_skew/acceptance window thresholds).
func TestTTLExpiresAtWindowShrinksMonotonicDeadline(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000006002", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	baseMono := int64(50_000_000_000)
	// Command not_before=10:00:00Z, expires_at=11:00:00Z, ttl_s=3600. Accept at
	// wall clock 10:10:00Z -> remaining wall window is 3000s, shorter than ttl_s.
	acceptWall := testNow().Add(10 * time.Minute)
	ack := table.ProcessCommand(raw, ProcessOptions{Now: acceptWall, MonoNow: baseMono})
	if ack.Disposition != "applied" {
		t.Fatalf("apply ack=%+v", ack)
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
	deadline := baseMono + int64(3000)*int64(time.Second)
	if decision := table.DecideOffer(offer, deadline-1, acceptWall); decision.Capture == nil || decision.Capture.PcapState != "pcap_suppressed" {
		t.Fatalf("just before expires_at-derived deadline should suppress: %+v", decision)
	}
	decision := table.DecideOffer(offer, deadline, acceptWall.Add(50*time.Minute))
	if decision.Capture == nil || decision.Capture.PcapState != "captured" || !decision.NewPcap {
		t.Fatalf("at expires_at-derived deadline should capture: %+v", decision)
	}
	if countAuditEvent(table, "expired") != 1 {
		t.Fatalf("expired audit count=%d want 1", countAuditEvent(table, "expired"))
	}
}

func TestTTLRejectsExpiredOrNotYetValidCommandWithoutChangingTable(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	seed := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000006003", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	if ack := table.ProcessCommand(seed, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seed ack=%+v", ack)
	}
	before := sortedActive(table.ActiveEntries())

	// not_before is in the future beyond clock skew (5s placeholder) -> reject.
	future := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000006004", 7, 102,
		"33333333-3333-4333-8333-333333333333", 2100102, 4, 54322, 80)
	// Synthetic helper defaults not_before=10:00:00Z; submit at 09:59:00Z.
	ack := table.ProcessCommand(future, ProcessOptions{Now: testNow().Add(-time.Minute), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_TIME_ORDER_INVALID" {
		t.Fatalf("not_before future ack=%+v", ack)
	}
	if after := sortedActive(table.ActiveEntries()); !reflectActiveEqual(before, after) {
		t.Fatalf("not_before rejection changed active table")
	}
	if table.Counter("not_before_rejected_total") != 1 {
		t.Fatalf("not_before_rejected_total=%d", table.Counter("not_before_rejected_total"))
	}

	// Command already past expires_at at acceptance time -> rejected, no effect.
	past := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000006005", 7, 102,
		"33333333-3333-4333-8333-333333333333", 2100102, 4, 54322, 80)
	ack = table.ProcessCommand(past, ProcessOptions{Now: testNow().Add(2 * time.Hour), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_TIME_ORDER_INVALID" {
		t.Fatalf("expired-at-acceptance ack=%+v", ack)
	}
	if after := sortedActive(table.ActiveEntries()); !reflectActiveEqual(before, after) {
		t.Fatalf("expired command rejection changed active table")
	}
}
