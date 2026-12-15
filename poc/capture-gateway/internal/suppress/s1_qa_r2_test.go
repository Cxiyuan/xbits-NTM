package suppress

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func r2ApplyCommand(t *testing.T, signer *testSigner, suffix string, seq int64, suppSuffix string, sid, rev uint32, srcPort int) []byte {
	t.Helper()
	return syntheticSuppressTuple(t, signer,
		"aaaaaaaa-aaaa-4aaa-8aaa-"+suffix, 7, seq,
		"22222222-2222-4222-8222-"+suppSuffix, sid, rev, srcPort, 443)
}

func r2AssertLedgerFailOpenAck(t *testing.T, table *Table, ack Ack, lastSeq int64) {
	t.Helper()
	if ack.Disposition == "applied" || !ack.FailOpenCleared {
		t.Fatalf("ack must be rejected fail-open, got %+v", ack)
	}
	if ack.OutcomeCode != "SUP_LEDGER_UNAVAILABLE" && ack.OutcomeCode != "SUP_AUDIT_UNAVAILABLE" {
		t.Fatalf("unexpected fail-open outcome code %q", ack.OutcomeCode)
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("fail-open did not clear table: active=%d", table.ActiveCount())
	}
	if table.ReplayGuard().LastAppliedSeq() != lastSeq {
		t.Fatalf("fail-open advanced last_applied_seq=%d want %d", table.ReplayGuard().LastAppliedSeq(), lastSeq)
	}
	if table.Counter("fail_open_cleared") == 0 || table.Counter("audit_unavailable_fail_open") == 0 {
		t.Fatalf("fail-open counters missing: %v", table.Counters())
	}
	foundAlert := false
	for _, alert := range table.Alerts() {
		if alert.Type == "audit_unavailable" || alert.Type == "ledger_unavailable_fail_open" {
			foundAlert = true
		}
	}
	if !foundAlert {
		t.Fatalf("fail-open alert missing: %+v", table.Alerts())
	}
}

func TestB1AppendReverifiesLedgerBeforeEveryAppend(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, dir, path string)
	}{
		{
			name: "same_size_in_place_tamper",
			mutate: func(t *testing.T, _, path string) {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				replaced := strings.Replace(string(data), `"action":"applied"`, `"action":"applieX"`, 1)
				if replaced == string(data) {
					t.Fatal("mutation did not change ledger bytes")
				}
				if err := os.WriteFile(path, []byte(replaced), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "post_open_chmod_0644",
			mutate: func(t *testing.T, _, path string) {
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "rename_same_size_replacement",
			mutate: func(t *testing.T, dir, path string) {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				replacement := append([]byte(nil), data...)
				for i := range replacement {
					if replacement[i] == '"' {
						if i+1 < len(replacement) {
							replacement[i+1] = 'X'
						}
						break
					}
				}
				if len(replacement) != len(data) {
					t.Fatal("replacement size changed")
				}
				tmp := filepath.Join(dir, "replacement.jsonl")
				if err := os.WriteFile(tmp, replacement, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, path); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "symlink_replacement",
			mutate: func(t *testing.T, dir, path string) {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				target := filepath.Join(dir, "target.jsonl")
				if err := os.WriteFile(target, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "audit")
			path := filepath.Join(dir, "suppress-audit.jsonl")
			ledger, err := OpenFileAuditLedger(path)
			if err != nil {
				t.Fatalf("open ledger: %v", err)
			}
			defer func() { _ = ledger.Close() }()
			signer := newTestSigner(t)
			table := qaTable(t, signer, ledger, 4096)
			first := r2ApplyCommand(t, signer, "000000000101", 101, "000000000101", 2100101, 1, 54321)
			if ack := table.ProcessCommand(first, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
				t.Fatalf("seed apply ack=%+v", ack)
			}
			tc.mutate(t, dir, path)
			second := r2ApplyCommand(t, signer, "000000000102", 102, "000000000102", 2100102, 4, 54322)
			ack := table.ProcessCommand(second, ProcessOptions{Now: testNow(), MonoNow: 0})
			r2AssertLedgerFailOpenAck(t, table, ack, 101)
		})
	}
}

func TestB2ExpiredAndOverrideAuditFieldsFilled(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	// Seed an active entry with full command context.
	raw := r2ApplyCommand(t, signer, "000000000101", 101, "000000000101", 2100101, 1, 54321)
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("apply ack=%+v", ack)
	}
	// Expire via monotonic deadline.
	expiredAt := testNow().Add(3601 * time.Second)
	if n := table.ExpireDue(int64(3601*time.Second), expiredAt); n != 1 {
		t.Fatalf("expire count=%d want 1", n)
	}
	var expired AuditEvent
	foundExpired := false
	for _, event := range table.AuditEvents() {
		if event.Action == "expired" {
			expired = event
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatal("expired audit missing")
	}
	if expired.ProbeID != "probe-review-01" || expired.Iface != "eth0" ||
		expired.SID != 2100101 || expired.Rev != 1 || expired.Tuple == nil ||
		expired.ReasonCode != "R_FALSE_POSITIVE_WEB_SCANNER" ||
		expired.AnalysisConclusionRef != "conclusion:item140:s1-review#fp-001" ||
		expired.TTLSeconds != 3600 || expired.KeyID != "ephemeral-test-key" ||
		expired.RulesetSHA256 != "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e" {
		t.Fatalf("expired audit §7 fields incomplete: %+v", expired)
	}

	// Override on/off events carry scope/context and epoch/seq fallback.
	if err := table.SetCaptureAllOverrideAt(true, testNow(), "qa_override"); err != nil {
		t.Fatalf("override on: %v", err)
	}
	event, _ := table.LastAuditEvent()
	if event.Action != "capture_all_override_on" || event.ProbeID != "probe-review-01" || event.Iface != "eth0" ||
		event.ReasonCode != ReasonFieldNotApplicable || event.RulesetSHA256 == "" || event.KeyID == "" ||
		event.Epoch < 1 || event.Seq < 1 || event.OverrideReason != "qa_override" || event.OverrideInterval == "" {
		t.Fatalf("override on audit fields incomplete: %+v", event)
	}
	if err := table.SetCaptureAllOverrideAt(false, testNow().Add(time.Minute), "qa_override"); err != nil {
		t.Fatalf("override off: %v", err)
	}
	event, _ = table.LastAuditEvent()
	if event.Action != "capture_all_override_off" || event.ProbeID != "probe-review-01" || event.Iface != "eth0" ||
		event.ReasonCode != ReasonFieldNotApplicable || event.Epoch < 1 || event.Seq < 1 || !strings.Contains(event.OverrideInterval, "end=") {
		t.Fatalf("override off audit fields incomplete: %+v", event)
	}
}

func TestB2MultiRuleCommandAuditsEveryRule(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	object := syntheticCommandObject(signer, OpSuppress, "aaaaaaaa-aaaa-4aaa-8aaa-000000000121", 7, 101)
	object["ruleset_version"] = "et-open-review-2026-12-14"
	object["ruleset_sha256"] = "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
	rule2 := syntheticRuleTuple("22222222-2222-4222-8222-000000000122", 2100102, 4, 54322, 80)
	object["rules"] = []any{
		syntheticRuleTuple("22222222-2222-4222-8222-000000000121", 2100101, 1, 54321, 443),
		rule2,
	}
	raw := signSyntheticCommand(t, signer, object)
	ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "applied" || ack.ActiveEntries != 2 {
		t.Fatalf("multi-rule ack=%+v", ack)
	}
	seen := map[uint32]uint32{}
	for _, event := range table.AuditEvents() {
		if event.Action != "applied" {
			continue
		}
		if event.RequestID != "aaaaaaaa-aaaa-4aaa-8aaa-000000000121" {
			continue
		}
		if event.Tuple == nil || event.ProbeID == "" || event.KeyID == "" || event.RulesetSHA256 == "" {
			t.Fatalf("multi-rule audit missing fields: %+v", event)
		}
		seen[event.SID] = event.Rev
	}
	if seen[2100101] != 1 || seen[2100102] != 4 || len(seen) != 2 {
		t.Fatalf("multi-rule applied audit did not cover all rules: %v events=%+v", seen, table.AuditEvents())
	}
}

func TestB2NonCommandAuditFailureFailsOpenConsistently(t *testing.T) {
	signer := newTestSigner(t)
	ledger := &qaFailingLedger{}
	table := qaTable(t, signer, ledger, 4096)
	raw := r2ApplyCommand(t, signer, "000000000101", 101, "000000000101", 2100101, 1, 54321)
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seed apply ack=%+v", ack)
	}
	ledger.mu.Lock()
	ledger.fail = true
	ledger.mu.Unlock()
	// Expiry path: audit write failure must clear + count + alert, not only emergency.
	if n := table.ExpireDue(int64(3601*time.Second), testNow().Add(3601*time.Second)); n != 1 {
		t.Fatalf("expire count=%d", n)
	}
	if table.ActiveCount() != 0 || table.ReplayGuard().AppliedCount() != 0 {
		t.Fatalf("non-control audit failure did not clear state: active=%d applied=%d", table.ActiveCount(), table.ReplayGuard().AppliedCount())
	}
	if table.Counter("fail_open_cleared") == 0 || table.Counter("audit_unavailable_fail_open") == 0 {
		t.Fatalf("non-control fail-open counters missing: %v", table.Counters())
	}
	if table.Counter("alert_audit_unavailable_total") == 0 {
		t.Fatalf("non-control fail-open alert missing: %v", table.Alerts())
	}
	// Override path returns error (never success) and still fails open.
	if err := table.SetCaptureAllOverrideAt(true, testNow().Add(time.Minute), "qa_override_fail"); err == nil {
		t.Fatal("override audit failure must return error")
	}
	if table.Counter("audit_unavailable_fail_open") < 2 {
		t.Fatalf("override failure did not fail open: %v", table.Counters())
	}
}

func TestB4RateLimitAfterAuthPerSubjectAndInvalidSignatureDoesNotConsumeBudget(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096, func(o *Options) {
		o.CommandRatePerSecond = 1
		o.CommandRateBurst = 2
		o.Now = func() time.Time { return testNow() }
	})
	// 100 invalid signatures must not consume the legitimate subject bucket.
	for i := 0; i < 100; i++ {
		object := syntheticCommandObject(signer, OpSuppress,
			"aaaaaaaa-aaaa-4aaa-8aaa-10000000010"+string(rune('0'+(i%10))), 7, 101)
		object["ruleset_version"] = "et-open-review-2026-12-14"
		object["ruleset_sha256"] = "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
		object["rules"] = []any{syntheticRuleTuple("22222222-2222-4222-8222-000000000101", 2100101, 1, 54321, 443)}
		object["sig"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
		raw, _ := json.Marshal(object)
		ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
		if ack.OutcomeCode != "SUP_SIGNATURE_INVALID" {
			t.Fatalf("invalid signature %d ack=%+v", i, ack)
		}
	}
	if table.Counter("rate_limited_total") != 0 {
		t.Fatalf("invalid signatures consumed rate budget: %v", table.Counters())
	}
	valid1 := r2ApplyCommand(t, signer, "000000000101", 101, "000000000101", 2100101, 1, 54321)
	if ack := table.ProcessCommand(valid1, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("valid command after 100 invalid signatures was not applied: %+v", ack)
	}
	valid2 := r2ApplyCommand(t, signer, "000000000102", 102, "000000000102", 2100102, 4, 54322)
	if ack := table.ProcessCommand(valid2, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("second valid command within burst ack=%+v", ack)
	}
	valid3 := r2ApplyCommand(t, signer, "000000000103", 103, "000000000103", 2100103, 1, 54323)
	if ack := table.ProcessCommand(valid3, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.OutcomeCode != "SUP_RATE_LIMITED" {
		t.Fatalf("same subject over-speed must be rate limited: %+v", ack)
	}
	if table.Counter("rate_limited_total") == 0 {
		t.Fatalf("rate_limited_total missing: %v", table.Counters())
	}
	// A different authenticated subject has its own bucket and is not squeezed.
	other := newTestSigner(t)
	other.keyID = "other-key"
	if err := table.Verifier().AddPublicKey(other.keyID, other.pub); err != nil {
		t.Fatal(err)
	}
	otherRaw := r2ApplyCommand(t, other, "000000000104", 103, "000000000104", 2100104, 1, 54324)
	if ack := table.ProcessCommand(otherRaw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("other subject bucket was squeezed: %+v", ack)
	}
}

var _ = errors.Is

func TestB2UnifiedSeventhSchemaAcrossEventTypes(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096, func(o *Options) {
		o.Now = func() time.Time { return testNow() }
	})
	// applied multi-rule
	object := syntheticCommandObject(signer, OpSuppress, "aaaaaaaa-aaaa-4aaa-8aaa-000000000131", 7, 101)
	object["ruleset_version"] = "et-open-review-2026-12-14"
	object["ruleset_sha256"] = "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
	object["rules"] = []any{
		syntheticRuleTuple("22222222-2222-4222-8222-000000000131", 2100101, 1, 54321, 443),
		syntheticRuleTuple("22222222-2222-4222-8222-000000000132", 2100102, 4, 54322, 80),
	}
	if ack := table.ProcessCommand(signSyntheticCommand(t, signer, object), ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("applied multi-rule ack=%+v", ack)
	}
	// expired
	if n := table.ExpireDue(int64(3601*time.Second), testNow().Add(3601*time.Second)); n != 2 {
		t.Fatalf("expire count=%d", n)
	}
	// override on/off
	if err := table.SetCaptureAllOverrideAt(true, testNow().Add(2*time.Hour), "qa_override"); err != nil {
		t.Fatal(err)
	}
	if err := table.SetCaptureAllOverrideAt(false, testNow().Add(2*time.Hour+time.Minute), "qa_override"); err != nil {
		t.Fatal(err)
	}
	// fail-open security failure (no rules)
	table.FailOpen("SUP_MALFORMED_FRAME", "malformed_frame", "malformed frame")
	// command business rejection
	table2 := qaTable(t, signer, NewMemoryAuditLedger(), 4096, func(o *Options) {
		o.Now = func() time.Time { return testNow() }
	})
	object2 := syntheticCommandObject(signer, OpResumeAll, "aaaaaaaa-aaaa-4aaa-8aaa-000000000141", 7, 101)
	resume := signSyntheticCommand(t, signer, object2)
	if ack := table2.ProcessCommand(resume, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "resumed" {
		t.Fatalf("resume ack=%+v", ack)
	}
	// duplicate resume is business rejection path
	// (business rejection with no rules also needs unified unavailable reasons)
	objectBad := syntheticCommandObject(signer, OpResumeAll, "aaaaaaaa-aaaa-4aaa-8aaa-000000000142", 7, 102)
	objectBad["reason_code"] = "R_HEADER_REDACTION_FAILED" // retired -> business rejection
	bad := signSyntheticCommand(t, signer, objectBad)
	if ack := table2.ProcessCommand(bad, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.OutcomeCode != "SUP_REASON_CODE_RETIRED" {
		t.Fatalf("retired reason ack=%+v", ack)
	}
	for _, events := range [][]AuditEvent{table.AuditEvents(), table2.AuditEvents()} {
		if len(events) == 0 {
			t.Fatal("no audit events")
		}
		for _, event := range events {
			if err := ValidateAuditEvent(event); err != nil {
				t.Fatalf("unified §7 validation failed: %v event=%+v", err, event)
			}
			for field, code := range event.UnavailableReasons {
				if DefaultReasonRegistry().Check(code) != ReasonActive {
					t.Fatalf("unavailable_reasons[%s]=%q is not an active registry code", field, code)
				}
			}
		}
	}
}
