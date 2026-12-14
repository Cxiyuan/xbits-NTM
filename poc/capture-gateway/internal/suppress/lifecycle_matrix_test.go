package suppress

import (
	"path/filepath"
	"reflect"
	"testing"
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
	if ack.Disposition != "resumed" || ack.OutcomeCode != "SUP_RESUMED" || table.ActiveCount() != 0 {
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

	// Jump ahead: seq 102 with last_applied_seq=100 must be rejected.
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000202", 7, 102,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_REPLAY" {
		t.Fatalf("seq jump ack=%+v", ack)
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("seq jump must fail-open clear table, active=%d", table.ActiveCount())
	}
	lastAudit, _ := table.LastAuditEvent()
	if lastAudit.Event != "fail_open_cleared" || lastAudit.Reason != "seq_replay" {
		t.Fatalf("seq jump audit=%+v", lastAudit)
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

	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	if ack := table.ProcessCommand(raw101, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seq 101 ack=%+v", ack)
	}
	jump := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000203", 7, 103,
		"44444444-4444-4444-8444-444444444444", 2100102, 4, 54322, 80)
	if ack := table.ProcessCommand(jump, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_REPLAY" {
		t.Fatalf("out-of-order jump ack=%+v", ack)
	}
	next := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000102", 7, 102,
		"44444444-4444-4444-8444-444444444444", 2100102, 4, 54322, 80)
	if ack := table.ProcessCommand(next, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("strict next seq ack=%+v", ack)
	}
}

func TestIdempotentExactBytesVsDifferentBytesOrContent(t *testing.T) {
	dir := fixtureDir(t)
	signer := newTestSigner(t)
	table := newSignedTable(t, dir, signer, 4096, 7, 100, nil)

	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000001001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	first := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if first.Disposition != "applied" || first.OutcomeCode != "SUP_APPLIED" {
		t.Fatalf("first ack=%+v", first)
	}
	auditAfterFirst := len(table.AuditEvents())
	activeAfterFirst := sortedActive(table.ActiveEntries())
	if table.ReplayGuard().LastAppliedSeq() != 101 {
		t.Fatalf("last seq=%d", table.ReplayGuard().LastAppliedSeq())
	}

	// Exact same bytes retry with same request_id/epoch/seq -> duplicate ACK,
	// no table change, no extra state audit.
	duplicate := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if duplicate.Disposition != "duplicate" || duplicate.OutcomeCode != "SUP_DUPLICATE_ACK" {
		t.Fatalf("duplicate ack=%+v", duplicate)
	}
	if len(table.AuditEvents()) != auditAfterFirst {
		t.Fatalf("duplicate retry changed audit count: %d -> %d", auditAfterFirst, len(table.AuditEvents()))
	}
	if !reflect.DeepEqual(activeAfterFirst, sortedActive(table.ActiveEntries())) {
		t.Fatalf("duplicate retry changed active table")
	}
	if table.Counter("duplicate_ack") != 1 {
		t.Fatalf("duplicate_ack counter=%d", table.Counter("duplicate_ack"))
	}

	// Byte-different retry with same request_id/epoch/seq (same canonical JSON
	// and signature, extra trailing newline) must be rejected, not treated as
	// idempotent.
	byteDifferent := append(append([]byte(nil), raw...), '\n')
	ack := table.ProcessCommand(byteDifferent, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_REPLAY" {
		t.Fatalf("byte-different retry ack=%+v", ack)
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("byte-different retry must fail-open clear table")
	}
	lastAudit, _ := table.LastAuditEvent()
	if lastAudit.Event != "fail_open_cleared" || lastAudit.Reason != "seq_replay" {
		t.Fatalf("byte-different retry audit=%+v", lastAudit)
	}

	// Same request_id/epoch/seq with different signed content is also rejected.
	table = newSignedTable(t, dir, signer, 4096, 7, 100, nil)
	rawA := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000002001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	if ack := table.ProcessCommand(rawA, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("rawA ack=%+v", ack)
	}
	rawB := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000002001", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100102, 4, 54321, 443)
	ack = table.ProcessCommand(rawB, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_SEQ_REPLAY" {
		t.Fatalf("content-different same request_id/seq ack=%+v", ack)
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("content-different retry must fail-open clear table")
	}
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
	// Business rejection keeps last_applied_seq unchanged (TODO r3 confirm
	// whether rejected commands consume seq).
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
