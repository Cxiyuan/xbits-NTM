package suppress

import (
	"path/filepath"
	"testing"
)

func TestReplayGuardStrictSequence(t *testing.T) {
	guard := NewReplayGuard(7)
	if result := guard.Evaluate(7, 1, "req-1", "digest-1"); result.Status != ReplayAccept {
		t.Fatalf("seq 1 should accept, got %+v", result)
	}
	ack := Ack{Schema: SchemaAckV1, RequestID: "req-1", Disposition: "applied", OutcomeCode: "SUP_APPLIED", Epoch: 7, Seq: 1, ActiveEntries: 1}
	guard.RecordApplied("req-1", 7, 1, "digest-1", ack)

	duplicate := guard.Evaluate(7, 1, "req-1", "digest-1")
	if duplicate.Status != ReplayDuplicate || duplicate.ExistingAck == nil || duplicate.ExistingAck.Disposition != "duplicate" || duplicate.ExistingAck.OutcomeCode != "SUP_DUPLICATE_ACK" {
		t.Fatalf("canonical-digest-identical retry must duplicate-ack: %+v", duplicate)
	}
	if result := guard.Evaluate(7, 1, "req-1", "digest-2"); result.Status != ReplayRequestDigestConflict {
		t.Fatalf("same request_id with different canonical digest must reject: %+v", result)
	}
	if result := guard.Evaluate(7, 1, "req-2", "digest-x"); result.Status != ReplaySeqReplay {
		t.Fatalf("replayed seq with new request_id must reject: %+v", result)
	}
	if result := guard.Evaluate(7, 3, "req-3", "digest-3"); result.Status != ReplaySeqOutOfOrder {
		t.Fatalf("out-of-order jump (no window) must reject: %+v", result)
	}
	if result := guard.Evaluate(6, 2, "req-3", "digest-3"); result.Status != ReplayEpochMismatch {
		t.Fatalf("stale epoch must reject: %+v", result)
	}
	if result := guard.Evaluate(7, 2, "req-2", "digest-2"); result.Status != ReplayAccept {
		t.Fatalf("seq 2 should accept, got %+v", result)
	}
	// New epoch resets seq scope.
	guard.BeginEpoch(8)
	if guard.LastAppliedSeq() != 0 {
		t.Fatalf("new epoch must reset last_applied_seq")
	}
	if result := guard.Evaluate(8, 1, "req-1", "digest-1"); result.Status != ReplayAccept {
		t.Fatalf("new epoch seq 1 should accept, got %+v", result)
	}
}

func TestReplayStateFixtureLoad(t *testing.T) {
	dir := fixtureDir(t)
	state := readJSON[ReplayState](t, filepath.Join(dir, "s1-review-state.json"))
	guard := NewReplayGuard(7)
	guard.LoadAppliedState(state.CurrentEpoch, state.LastAppliedSeq, state.AppliedRequests)
	if guard.LastAppliedSeq() != 104 {
		t.Fatalf("last_applied_seq=%d", guard.LastAppliedSeq())
	}
	if result := guard.Evaluate(7, 101, state.AppliedRequests[0].RequestID, state.AppliedRequests[0].DigestSHA256); result.Status != ReplayDuplicate {
		t.Fatalf("recorded request should duplicate-ack: %+v", result)
	}
	if result := guard.Evaluate(7, 105, "new-request", "new-digest"); result.Status != ReplayAccept {
		t.Fatalf("next seq should accept: %+v", result)
	}
	if result := guard.Evaluate(6, 100, "old-epoch", "digest"); result.Status != ReplayEpochMismatch {
		t.Fatalf("old epoch should mismatch: %+v", result)
	}
}

// PM decision: idempotency compares JCS canonical bytes including sig (modeled
// here by DigestSHA256 of CanonicalWithSig). Raw whitespace/key-order variants
// share the same digest and must be treated as the same command.
func TestReplayGuardCanonicalDigestIdempotency(t *testing.T) {
	dir := fixtureDir(t)
	raw := readBytes(t, filepath.Join(dir, "suppress-rule-tuple.json"))
	canonicalCmd, err := ParseCommand(raw)
	if err != nil {
		t.Fatalf("parse canonical command: %v", err)
	}
	// Emit a valid JSON variant with different whitespace/key order; the
	// canonical bytes and digest stay identical.
	variantRaw := jsonWithReorderedKeysAndWhitespace(t, raw)
	variantCmd, err := ParseCommand(variantRaw)
	if err != nil {
		t.Fatalf("parse variant command: %v", err)
	}
	if string(canonicalCmd.RawWire) == string(variantCmd.RawWire) {
		t.Fatal("variant raw bytes should differ from fixture bytes")
	}
	if canonicalCmd.DigestSHA256 != variantCmd.DigestSHA256 {
		t.Fatalf("canonical digest must be equal: %s != %s", canonicalCmd.DigestSHA256, variantCmd.DigestSHA256)
	}

	guard := NewReplayGuard(7)
	ack := Ack{Schema: SchemaAckV1, RequestID: canonicalCmd.RequestID, Disposition: "applied", OutcomeCode: "SUP_APPLIED", Epoch: 7, Seq: 101, ActiveEntries: 1}
	guard.RecordApplied(canonicalCmd.RequestID, canonicalCmd.Epoch, canonicalCmd.Seq, canonicalCmd.DigestSHA256, ack)
	if result := guard.Evaluate(7, 101, variantCmd.RequestID, variantCmd.DigestSHA256); result.Status != ReplayDuplicate {
		t.Fatalf("canonical-identical raw variant must duplicate-ack: %+v", result)
	}
	if result := guard.Evaluate(7, 101, variantCmd.RequestID, "different-canonical-digest"); result.Status != ReplayRequestDigestConflict {
		t.Fatalf("different canonical digest must reject as replay: %+v", result)
	}
}
