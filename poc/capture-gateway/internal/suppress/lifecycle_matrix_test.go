package suppress

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

func TestResumeAllRepeatsAndReSuppress(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)

	// seq 101: suppress one rule_tuple.
	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000101", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "applied" || ack.ActiveEntries != 1 {
		t.Fatalf("suppress ack=%+v", ack)
	}

	// seq 102: resume_all clears the table.
	ack = table.ProcessCommand(syntheticResumeAll(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000102", 7, 102), ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "resumed" || ack.ActiveEntries != 0 || table.ActiveCount() != 0 {
		t.Fatalf("resume_all #1 ack=%+v active=%d", ack, table.ActiveCount())
	}

	// seq 103: repeated resume_all on an already-empty table is allowed.
	ack = table.ProcessCommand(syntheticResumeAll(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000103", 7, 103), ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "resumed" || ack.OutcomeCode != "S1_RESUMED" || table.ActiveCount() != 0 {
		t.Fatalf("repeated resume_all ack=%+v active=%d", ack, table.ActiveCount())
	}

	// seq 104: suppress again after resume_all requires the next seq and works.
	raw = syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000104", 7, 104,
		"33333333-3333-4333-8333-333333333333", 2100102, 4, 54321, 443)
	ack = table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "applied" || table.ActiveCount() != 1 {
		t.Fatalf("resuppress after resume ack=%+v active=%d", ack, table.ActiveCount())
	}

	// seq 105: resume_all again.
	ack = table.ProcessCommand(syntheticResumeAll(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000105", 7, 105), ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "resumed" || table.ActiveCount() != 0 {
		t.Fatalf("resume_all #2 ack=%+v active=%d", ack, table.ActiveCount())
	}
	if table.ReplayGuard().LastAppliedSeq() != 105 {
		t.Fatalf("last_applied_seq=%d want 105", table.ReplayGuard().LastAppliedSeq())
	}
	auditCounts := map[string]int{}
	for _, event := range table.AuditEvents() {
		auditCounts[event.Event]++
	}
	if auditCounts["applied"] != 2 || auditCounts["resumed"] != 3 || auditCounts["rejected"] != 0 {
		t.Fatalf("audit counts=%+v", auditCounts)
	}
}

func TestStrictSequenceNoOutOfOrderWindow(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)

	// Jump ahead: seq 102 with last_applied_seq=100 is out-of-order.
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000202", 7, 102,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_OUT_OF_ORDER" {
		t.Fatalf("seq jump ack=%+v", ack)
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("seq jump must fail-open clear table, active=%d", table.ActiveCount())
	}
	lastAudit, _ := table.LastAuditEvent()
	if lastAudit.Event != "fail_open_cleared" || lastAudit.FailureClass != "seq_out_of_order" {
		t.Fatalf("seq jump audit=%+v", lastAudit)
	}
	if table.ReplayGuard().LastAppliedSeq() != 100 || table.ReplayGuard().CurrentEpoch() != 7 {
		t.Fatalf("security failure must retain epoch/last_seq: epoch=%d last_seq=%d",
			table.ReplayGuard().CurrentEpoch(), table.ReplayGuard().LastAppliedSeq())
	}

	// Sequence replay with a new request_id: seq 100 with last_applied_seq=100.
	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	raw = syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000100", 7, 100,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	ack = table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_REPLAY" {
		t.Fatalf("seq replay ack=%+v", ack)
	}

	// Strict +1: apply seq 101, then replay/duplicate-seq with new content and
	// jump seq 103 must both be rejected (no out-of-order window).
	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	raw101 := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000101", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	if ack := table.ProcessCommand(raw101, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seq 101 ack=%+v", ack)
	}
	reusedSeq := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000199", 7, 101,
		"44444444-4444-4444-8444-444444444444", 2100102, 4, 54322, 80)
	if ack := table.ProcessCommand(reusedSeq, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_REPLAY" {
		t.Fatalf("reused seq ack=%+v", ack)
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("replay must clear table")
	}
	if table.ReplayGuard().LastAppliedSeq() != 101 || table.ReplayGuard().CurrentEpoch() != 7 {
		t.Fatalf("replay security failure must retain epoch/last_seq: epoch=%d last_seq=%d",
			table.ReplayGuard().CurrentEpoch(), table.ReplayGuard().LastAppliedSeq())
	}

	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	if ack := table.ProcessCommand(raw101, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seq 101 ack=%+v", ack)
	}
	jump := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000203", 7, 103,
		"44444444-4444-4444-8444-444444444444", 2100102, 4, 54322, 80)
	if ack := table.ProcessCommand(jump, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_OUT_OF_ORDER" {
		t.Fatalf("out-of-order jump ack=%+v", ack)
	}
	if table.ReplayGuard().LastAppliedSeq() != 101 || table.ActiveCount() != 0 {
		t.Fatalf("out-of-order jump guard/table: last_seq=%d active=%d",
			table.ReplayGuard().LastAppliedSeq(), table.ActiveCount())
	}
	next := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000102", 7, 102,
		"44444444-4444-4444-8444-444444444444", 2100102, 4, 54322, 80)
	if ack := table.ProcessCommand(next, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("strict next seq ack=%+v", ack)
	}
}

// jsonWithReorderedKeysAndWhitespace re-emits a valid JSON object with keys in
// reverse sorted order and non-compact whitespace. The semantic content and
// canonical JCS bytes are unchanged, so a signed command remains valid.
func jsonWithReorderedKeysAndWhitespace(t *testing.T, raw []byte) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("decode raw command: %v", err)
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(keys)))
	var buffer bytes.Buffer
	buffer.WriteString("{\n")
	for index, key := range keys {
		if index > 0 {
			buffer.WriteString(",\n")
		}
		encodedKey, _ := json.Marshal(key)
		buffer.WriteString("  ")
		buffer.Write(encodedKey)
		buffer.WriteString(" :  ")
		buffer.Write(fields[key])
	}
	buffer.WriteString("\n}\n")
	return buffer.Bytes()
}

func TestIdempotentJCSCanonicalBytesIncludingSig(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)

	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000001001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	firstCmd, err := ParseCommand(raw)
	if err != nil {
		t.Fatalf("parse first: %v", err)
	}
	first := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if first.Disposition != "applied" || first.OutcomeCode != "S1_APPLIED" {
		t.Fatalf("first ack=%+v", first)
	}
	auditAfterFirst := appliedAuditCount(table)
	activeAfterFirst := sortedActive(table.ActiveEntries())
	if table.ReplayGuard().LastAppliedSeq() != 101 {
		t.Fatalf("last seq=%d", table.ReplayGuard().LastAppliedSeq())
	}

	// 1) Exact same raw bytes retry -> duplicate ACK, no table/audit change.
	duplicate := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if duplicate.Disposition != "duplicate" || duplicate.OutcomeCode != "SUP_DUPLICATE_ACK" || duplicate.AuditReceipt == "" {
		t.Fatalf("exact raw retry ack=%+v first=%+v", duplicate, first)
	}
	if appliedAuditCount(table) != auditAfterFirst {
		t.Fatalf("duplicate retry changed applied state audit: %d -> %d", auditAfterFirst, appliedAuditCount(table))
	}
	if !reflect.DeepEqual(activeAfterFirst, sortedActive(table.ActiveEntries())) {
		t.Fatalf("duplicate retry changed active table")
	}
	if table.ReplayGuard().LastAppliedSeq() != 101 {
		t.Fatalf("duplicate retry advanced last_seq=%d", table.ReplayGuard().LastAppliedSeq())
	}
	if table.Counter("duplicate_ack") != 1 {
		t.Fatalf("duplicate_ack counter=%d", table.Counter("duplicate_ack"))
	}

	// 2) Same canonical bytes but different raw whitespace/key order (and
	// different raw bytes) -> still idempotent duplicate ACK.
	variant := jsonWithReorderedKeysAndWhitespace(t, raw)
	if bytes.Equal(variant, raw) {
		t.Fatal("test variant must differ in raw bytes")
	}
	variantCmd, err := ParseCommand(variant)
	if err != nil {
		t.Fatalf("parse reordered variant: %v", err)
	}
	if !bytes.Equal(firstCmd.CanonicalWithSig, variantCmd.CanonicalWithSig) {
		t.Fatalf("variant canonical bytes differ:\n%s\n%s", firstCmd.CanonicalWithSig, variantCmd.CanonicalWithSig)
	}
	if firstCmd.DigestSHA256 != variantCmd.DigestSHA256 {
		t.Fatalf("variant canonical digest differs")
	}
	reorderedAck := table.ProcessCommand(variant, ProcessOptions{Now: testNow(), MonoNow: 0})
	if reorderedAck.Disposition != "duplicate" || reorderedAck.OutcomeCode != "SUP_DUPLICATE_ACK" || reorderedAck.AuditReceipt == "" {
		t.Fatalf("canonical-identical raw-variant ack=%+v", reorderedAck)
	}
	if appliedAuditCount(table) != auditAfterFirst {
		t.Fatalf("canonical-identical variant added applied audit event")
	}
	if table.ReplayGuard().LastAppliedSeq() != 101 {
		t.Fatalf("canonical-identical variant changed last_seq=%d", table.ReplayGuard().LastAppliedSeq())
	}

	// Canonical differences (content, sig or seq changes) are covered by
	// TestIdempotentCanonicalDifferenceRejectedByReplayRules and the strict seq
	// tests below.
}

func TestIdempotentCanonicalDifferenceRejectedByReplayRules(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	rawA := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000002001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	if ack := table.ProcessCommand(rawA, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("rawA ack=%+v", ack)
	}
	cmdA, _ := ParseCommand(rawA)
	// Same request_id/epoch/seq, different canonical content, valid signature.
	rawB := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000002001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100102, 4, 54321, 443)
	cmdB, err := ParseCommand(rawB)
	if err != nil {
		t.Fatalf("parse rawB: %v", err)
	}
	if cmdA.DigestSHA256 == cmdB.DigestSHA256 {
		t.Fatal("canonical digests should differ for different signed content")
	}
	ack := table.ProcessCommand(rawB, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_REQUEST_DIGEST_CONFLICT" {
		t.Fatalf("canonical-different same request_id/seq ack=%+v", ack)
	}
	if table.ReplayGuard().AppliedCount() != 0 {
		t.Fatalf("security failure did not clear applied ledger: %d", table.ReplayGuard().AppliedCount())
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("canonical-different retry must fail-open clear table")
	}
	// Security failure clears table but retains epoch and last_seq.
	if table.ReplayGuard().LastAppliedSeq() != 101 || table.ReplayGuard().CurrentEpoch() != 7 {
		t.Fatalf("security failure changed guard: epoch=%d last_seq=%d",
			table.ReplayGuard().CurrentEpoch(), table.ReplayGuard().LastAppliedSeq())
	}
	lastAudit, _ := table.LastAuditEvent()
	if lastAudit.Event != "fail_open_cleared" || lastAudit.FailureClass != "digest_conflict" {
		t.Fatalf("canonical-different retry audit=%+v", lastAudit)
	}

	// Changing sig (still schema-valid but invalid signature) takes the
	// signature security-failure path.
	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	if ack := table.ProcessCommand(rawA, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("rawA fresh ack=%+v", ack)
	}
	var object map[string]any
	if err := json.Unmarshal(rawA, &object); err != nil {
		t.Fatal(err)
	}
	object["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	tampered, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	ack = table.ProcessCommand(tampered, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" {
		t.Fatalf("tampered sig ack=%+v", ack)
	}
	if table.ActiveCount() != 0 || table.ReplayGuard().LastAppliedSeq() != 101 || table.ReplayGuard().CurrentEpoch() != 7 {
		t.Fatalf("tampered sig state: active=%d last_seq=%d epoch=%d",
			table.ActiveCount(), table.ReplayGuard().LastAppliedSeq(), table.ReplayGuard().CurrentEpoch())
	}
}

func TestBusinessRejectionKeepsSeqAndSameSeqResendSucceeds(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)

	// Apply seq 101 successfully.
	seed := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000007001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	if ack := table.ProcessCommand(seed, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seed ack=%+v", ack)
	}
	activeBefore := sortedActive(table.ActiveEntries())

	// Signed seq 102 command with not_before in the future (10:05:00Z).
	object := syntheticCommandObject(signer, OpSuppress, "aaaaaaaa-aaaa-4aaa-8aaa-000000007002", 7, 102)
	object["issued_at"] = "2026-12-14T10:05:00Z"
	object["not_before"] = "2026-12-14T10:05:00Z"
	object["expires_at"] = "2026-12-14T11:05:00Z"
	object["ruleset_version"] = "et-open-review-2026-12-14"
	object["ruleset_sha256"] = "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
	object["rules"] = []any{syntheticRuleTuple("33333333-3333-4333-8333-333333333333", 2100102, 4, 54322, 80)}
	retryable := signSyntheticCommand(t, signer, object)

	// At 10:00:00Z -> business rejection (not_before in future); last_applied_seq
	// unchanged, active table unchanged, same signed bytes remain retryable.
	ack := table.ProcessCommand(retryable, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_NOT_YET_VALID" {
		t.Fatalf("future not_before ack=%+v", ack)
	}
	if table.ReplayGuard().LastAppliedSeq() != 101 {
		t.Fatalf("business rejection advanced last_seq=%d want 101", table.ReplayGuard().LastAppliedSeq())
	}
	if after := sortedActive(table.ActiveEntries()); !reflect.DeepEqual(activeBefore, after) {
		t.Fatalf("business rejection changed active table")
	}
	lastAudit, _ := table.LastAuditEvent()
	if lastAudit.Event != "rejected" || countAuditEvent(table, "fail_open_cleared") != 0 {
		t.Fatalf("business rejection audit=%+v", lastAudit)
	}

	// Condition fixed (clock now reaches not_before): resend the SAME signed
	// command with SAME seq 102 -> applied successfully, seq advances to 102.
	ack = table.ProcessCommand(retryable, ProcessOptions{Now: time.Date(2026, 12, 14, 10, 5, 0, 0, time.UTC), MonoNow: 0})
	if ack.Disposition != "applied" || ack.OutcomeCode != "S1_APPLIED" || ack.Seq != 102 {
		t.Fatalf("same-seq resend after condition fixed ack=%+v", ack)
	}
	if table.ReplayGuard().LastAppliedSeq() != 102 {
		t.Fatalf("successful resend last_seq=%d want 102", table.ReplayGuard().LastAppliedSeq())
	}
	if table.ActiveCount() != 2 {
		t.Fatalf("same-seq resend active=%d want 2", table.ActiveCount())
	}

	// A different command reusing already-applied seq 102 is seq replay security
	// failure, clearing table but preserving epoch/last_seq.
	reused := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000007003", 7, 102,
		"44444444-4444-4444-8444-444444444444", 2100201, 2, 54323, 443)
	ack = table.ProcessCommand(reused, ProcessOptions{Now: time.Date(2026, 12, 14, 10, 5, 0, 0, time.UTC), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_REPLAY" {
		t.Fatalf("reused applied seq ack=%+v", ack)
	}
	if table.ActiveCount() != 0 || table.ReplayGuard().LastAppliedSeq() != 102 || table.ReplayGuard().CurrentEpoch() != 7 {
		t.Fatalf("replay state: active=%d last_seq=%d epoch=%d",
			table.ActiveCount(), table.ReplayGuard().LastAppliedSeq(), table.ReplayGuard().CurrentEpoch())
	}
}

func TestSecurityFailureClearsTableButRetainsEpochAndLastSeq(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	applySeed := func(t *testing.T, table *Table) {
		t.Helper()
		raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000008001", 7, 101,
			"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
		if ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
			t.Fatalf("seed ack=%+v", ack)
		}
		if table.ActiveCount() != 1 || table.ReplayGuard().LastAppliedSeq() != 101 {
			t.Fatalf("seed state active=%d last_seq=%d", table.ActiveCount(), table.ReplayGuard().LastAppliedSeq())
		}
	}
	assertGuardRetainedAndNextSeqWorks := func(t *testing.T, table *Table) {
		t.Helper()
		if table.ActiveCount() != 0 {
			t.Fatalf("security failure did not clear table: active=%d", table.ActiveCount())
		}
		if table.ReplayGuard().CurrentEpoch() != 7 || table.ReplayGuard().LastAppliedSeq() != 101 {
			t.Fatalf("security failure changed guard: epoch=%d last_seq=%d",
				table.ReplayGuard().CurrentEpoch(), table.ReplayGuard().LastAppliedSeq())
		}
		next := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000008002", 7, 102,
			"33333333-3333-4333-8333-333333333333", 2100102, 4, 54322, 80)
		ack := table.ProcessCommand(next, ProcessOptions{Now: testNow(), MonoNow: 0})
		if ack.Disposition != "applied" || ack.Seq != 102 || table.ReplayGuard().LastAppliedSeq() != 102 {
			t.Fatalf("next seq after security failure ack=%+v last_seq=%d", ack, table.ReplayGuard().LastAppliedSeq())
		}
	}

	// 1) seq replay (different command reuses applied seq 101).
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	applySeed(t, table)
	replay := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000008101", 7, 101,
		"44444444-4444-4444-8444-444444444444", 2100102, 4, 54322, 80)
	ack := table.ProcessCommand(replay, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_REPLAY" {
		t.Fatalf("seq replay ack=%+v", ack)
	}
	lastAudit, _ := table.LastAuditEvent()
	if lastAudit.Event != "fail_open_cleared" || lastAudit.FailureClass != "seq_replay" {
		t.Fatalf("seq replay audit=%+v", lastAudit)
	}
	assertGuardRetainedAndNextSeqWorks(t, table)

	// 2) signature failure (valid schema, bad signature bytes).
	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	applySeed(t, table)
	badSigRaw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000008201", 7, 102,
		"44444444-4444-4444-8444-444444444444", 2100102, 4, 54322, 80)
	var obj map[string]any
	if err := json.Unmarshal(badSigRaw, &obj); err != nil {
		t.Fatal(err)
	}
	obj["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	badSigRaw, _ = json.Marshal(obj)
	ack = table.ProcessCommand(badSigRaw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SIGNATURE_INVALID" {
		t.Fatalf("bad signature ack=%+v", ack)
	}
	lastAudit, _ = table.LastAuditEvent()
	if lastAudit.Event != "fail_open_cleared" || lastAudit.FailureClass != "signature_invalid" {
		t.Fatalf("signature failure audit=%+v", lastAudit)
	}
	assertGuardRetainedAndNextSeqWorks(t, table)

	// 3) epoch mismatch (validly signed command from old epoch 6).
	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	applySeed(t, table)
	stale := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000008301", 6, 102,
		"44444444-4444-4444-8444-444444444444", 2100102, 4, 54322, 80)
	ack = table.ProcessCommand(stale, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_EPOCH_MISMATCH" {
		t.Fatalf("stale epoch ack=%+v", ack)
	}
	assertGuardRetainedAndNextSeqWorks(t, table)

	// 4) illegal frame (malformed JSON) clears table but retains guard.
	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	applySeed(t, table)
	ack = table.ProcessCommand([]byte(`{"broken":`), ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_MALFORMED_FRAME" {
		t.Fatalf("illegal frame ack=%+v", ack)
	}
	lastAudit, _ = table.LastAuditEvent()
	if lastAudit.Event != "fail_open_cleared" || lastAudit.FailureClass != "malformed_frame" {
		t.Fatalf("illegal frame audit=%+v", lastAudit)
	}
	assertGuardRetainedAndNextSeqWorks(t, table)
}

func TestFullTableRejectsNewWithoutEviction(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)

	table := newSignedTable(t, dir, signer, 2, 7, 100, nil)
	raw1 := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000003001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	raw2 := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000003002", 7, 102,
		"33333333-3333-4333-8333-333333333333", 2100102, 4, 54322, 80)
	for _, raw := range [][]byte{raw1, raw2} {
		if ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
			t.Fatalf("fill table ack=%+v", ack)
		}
	}
	before := sortedActive(table.ActiveEntries())
	if len(before) != 2 {
		t.Fatalf("expected 2 active entries, got %d", len(before))
	}

	// Table is full: new suppression is rejected business-wise and existing
	// entries are not evicted or partially modified.
	third := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000003003", 7, 103,
		"44444444-4444-4444-8444-444444444444", 2100201, 2, 54323, 443)
	ack := table.ProcessCommand(third, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_CAPACITY_FULL" || ack.ActiveEntries != 2 {
		t.Fatalf("full table ack=%+v", ack)
	}
	if after := sortedActive(table.ActiveEntries()); !reflect.DeepEqual(before, after) {
		t.Fatalf("full table rejection evicted/changed entries: before=%+v after=%+v", before, after)
	}
	if table.Counter("capacity_rejected") != 1 {
		t.Fatalf("capacity_rejected counter=%d", table.Counter("capacity_rejected"))
	}
	lastAudit, _ := table.LastAuditEvent()
	if lastAudit.Event != "rejected" {
		t.Fatalf("capacity rejection audit=%+v", lastAudit)
	}
	// PM decision: business rejection does not consume/advance last_applied_seq.
	if table.ReplayGuard().LastAppliedSeq() != 102 {
		t.Fatalf("last_applied_seq=%d want 102 after business rejection", table.ReplayGuard().LastAppliedSeq())
	}

	// Protected rule is rejected and leaves the active table untouched.
	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	seedRaw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000004001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	if ack := table.ProcessCommand(seedRaw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seed ack=%+v", ack)
	}
	before = sortedActive(table.ActiveEntries())
	protected := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000004002", 7, 102,
		"55555555-5555-4555-8555-555555555555", 2000001, 1, 54321, 443)
	ack = table.ProcessCommand(protected, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_PROTECTED_RULE" {
		t.Fatalf("protected rule ack=%+v", ack)
	}
	if after := sortedActive(table.ActiveEntries()); !reflect.DeepEqual(before, after) {
		t.Fatalf("protected rule rejection changed existing active table")
	}
	if table.Counter("protected_reject_total") != 1 {
		t.Fatalf("protected_reject_total=%d", table.Counter("protected_reject_total"))
	}
}

func TestRuleGroupPathCapacityAndProtectedExpansion(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	ruleset, err := LoadRulesetSnapshot(readBytes(t, filepath.Join(dir, "ruleset-snapshot.json")))
	if err != nil {
		t.Fatal(err)
	}
	if len(ruleset.RuleGroups) == 0 {
		t.Fatal("fixture ruleset has no rule_group")
	}
	group := ruleset.RuleGroups[0]

	// Positive rule_group path expands members into active entries.
	table := newSignedTable(t, dir, signer, 4096, 7, 100, ruleset)
	groupCmd := syntheticSuppressGroup(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000005001", 7, 101,
		"66666666-6666-4666-8666-666666666666", group.RuleGroupID, group.RuleGroupSHA256, 54322, 80)
	ack := table.ProcessCommand(groupCmd, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "applied" || ack.ActiveEntries != len(group.Members) {
		t.Fatalf("group apply ack=%+v", ack)
	}
	active := table.ActiveEntries()
	if len(active) != len(group.Members) {
		t.Fatalf("group expansion active=%d want %d", len(active), len(group.Members))
	}
	for _, entry := range active {
		if entry.Unit != UnitRuleGroup || entry.RuleGroupID != group.RuleGroupID || entry.RuleGroupSHA256 != group.RuleGroupSHA256 || entry.State != "active" {
			t.Fatalf("unexpected group entry: %+v", entry)
		}
	}

	// Group expansion exceeding remaining capacity rejects atomically (no
	// partial entries created).
	table = newSignedTable(t, dir, signer, 1, 7, 100, ruleset)
	ack = table.ProcessCommand(groupCmd, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_CAPACITY_FULL" {
		t.Fatalf("group capacity ack=%+v", ack)
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("group capacity rejection partially applied entries: %d", table.ActiveCount())
	}

	// Group expansion containing a protected member rejects the whole command.
	protectedRuleset := *ruleset
	protectedRuleset.ProtectedRules = append(append([]RuleDef(nil), ruleset.ProtectedRules...), group.Members[0])
	protectedRuleset.index()
	table = newSignedTable(t, dir, signer, 4096, 7, 100, &protectedRuleset)
	ack = table.ProcessCommand(groupCmd, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_PROTECTED_RULE" {
		t.Fatalf("protected group expansion ack=%+v", ack)
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("protected group rejection partially applied entries: %d", table.ActiveCount())
	}
	if table.Counter("protected_reject_total") != 1 {
		t.Fatalf("protected_reject_total=%d", table.Counter("protected_reject_total"))
	}

	// Unknown group sha rejects as unknown rule.
	table = newSignedTable(t, dir, signer, 4096, 7, 100, ruleset)
	unknownGroup := syntheticSuppressGroup(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000005002", 7, 101,
		"77777777-7777-4777-8777-777777777777", group.RuleGroupID, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 54322, 80)
	ack = table.ProcessCommand(unknownGroup, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_UNKNOWN_RULE" {
		t.Fatalf("unknown group ack=%+v", ack)
	}
}

func TestReleaseFixtureStillWorks(t *testing.T) {
	dir := fixtureDir(t)
	table := newTestTable(t, dir, 4096, 7)
	state := readJSON[ReplayState](t, filepath.Join(dir, "s1-review-state.json"))
	table.ReplayGuard().LoadAppliedState(7, 100, nil)
	// seq 101 apply tuple, seq 102 apply group, seq 103 release tuple id.
	for _, name := range []string{"suppress-rule-tuple.json", "suppress-rule-group.json", "release.json"} {
		raw := readBytes(t, filepath.Join(dir, name))
		if name == "release.json" {
			// release.json fixture has seq 103; after applying 101/102 it is valid.
		}
		ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
		if ack.Disposition == "rejected" {
			t.Fatalf("%s rejected: %+v", name, ack)
		}
	}
	if table.ReplayGuard().LastAppliedSeq() != 103 || table.ActiveCount() != 2 {
		t.Fatalf("after release: last_seq=%d active=%d (state last_seq=%d)",
			table.ReplayGuard().LastAppliedSeq(), table.ActiveCount(), state.LastAppliedSeq)
	}
}

func appliedAuditCount(table *Table) int {
	count := 0
	for _, event := range table.AuditEvents() {
		if event.Action == "applied" {
			count++
		}
	}
	return count
}
