package suppress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type qaFailingLedger struct {
	mu       sync.Mutex
	fail     bool
	appended int
}

func (l *qaFailingLedger) Append(event AuditEvent) (AuditReceipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return AuditReceipt{}, errors.New("injected audit ledger write failure")
	}
	l.appended++
	return AuditReceipt{Receipt: fmt.Sprintf("audit:qa:%06d", l.appended), AuditID: event.AuditID, LedgerSeq: int64(l.appended)}, nil
}
func (l *qaFailingLedger) ReadAll() ([]AuditEvent, error) { return nil, nil }
func (l *qaFailingLedger) Verify() error                  { return nil }
func (l *qaFailingLedger) Stats() AuditLedgerStats        { return AuditLedgerStats{} }

func qaRuleset() *Ruleset {
	return &Ruleset{
		Schema:         "xbits.ruleset-snapshot.v1",
		RulesetVersion: "et-open-review-2026-12-14",
		RulesetSHA256:  "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e",
		Rules: []RuleDef{
			{SID: 2100101, Rev: 1}, {SID: 2100102, Rev: 4}, {SID: 2100103, Rev: 1},
			{SID: 2100104, Rev: 1}, {SID: 2100105, Rev: 1}, {SID: 2100106, Rev: 1},
			{SID: 2100107, Rev: 1}, {SID: 2100108, Rev: 1}, {SID: 2100109, Rev: 1},
			{SID: 2100110, Rev: 1},
		},
		ProtectedRules: []RuleDef{{SID: 2000001, Rev: 1}},
	}
}

func qaTable(t *testing.T, signer *testSigner, ledger AuditLedger, maxEntries int, opts ...func(*Options)) *Table {
	t.Helper()
	options := Options{
		Scope:        Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"},
		MaxEntries:   maxEntries,
		Ruleset:      qaRuleset(),
		Verifier:     signer.verifier(),
		ReasonCodes:  DefaultReasonRegistry(),
		CurrentEpoch: 7,
		ClockSkew:    5 * time.Second,
		AuditLedger:  ledger,
		Now:          func() time.Time { return testNow() },
	}
	for _, mutate := range opts {
		mutate(&options)
	}
	table := NewTable(options)
	table.ReplayGuard().LoadAppliedState(7, 100, nil)
	return table
}

func qaSuppressRaw(t *testing.T, signer *testSigner, requestSuffix string, seq int64, suppSuffix string, sid, rev uint32, srcPort int) []byte {
	return syntheticSuppressTuple(t, signer,
		fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012s", requestSuffix), 7, seq,
		fmt.Sprintf("22222222-2222-4222-8222-%012s", suppSuffix), sid, rev, srcPort, 443)
}

func TestB1FileAuditLedgerPersistsReceiptAndRestarts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	path := filepath.Join(dir, "suppress-audit.jsonl")
	ledger, err := OpenFileAuditLedger(path)
	if err != nil {
		t.Fatalf("open file ledger: %v", err)
	}
	defer func() { _ = ledger.Close() }()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat ledger: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger file mode=%o want 0600", info.Mode().Perm())
	}
	dirInfo, _ := os.Stat(dir)
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("ledger dir mode=%o want 0700", dirInfo.Mode().Perm())
	}

	signer := newTestSigner(t)
	table := qaTable(t, signer, ledger, 4096)
	raw := qaSuppressRaw(t, signer, "000000000101", 101, "000000000101", 2100101, 1, 54321)
	ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "applied" || ack.OutcomeCode != "S1_APPLIED" || ack.AuditReceipt == "" {
		t.Fatalf("apply ack=%+v", ack)
	}
	events, err := ledger.ReadAll()
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if len(events) != 1 || events[0].AuditReceipt != ack.AuditReceipt || events[0].Action != "applied" {
		t.Fatalf("ledger events=%+v ack receipt=%s", events, ack.AuditReceipt)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("verify ledger: %v", err)
	}
	if strings.Contains(string(mustRead(t, path)), `"payload"`) {
		t.Fatal("control-plane audit ledger must not contain payload bytes")
	}
	// Restart: a new ledger handle continues the chain and still reads old records.
	_ = ledger.Close()
	restarted, err := OpenFileAuditLedger(path)
	if err != nil {
		t.Fatalf("reopen ledger: %v", err)
	}
	defer func() { _ = restarted.Close() }()
	events, err = restarted.ReadAll()
	if err != nil || len(events) != 1 || events[0].AuditReceipt != ack.AuditReceipt {
		t.Fatalf("restart read ledger events=%+v err=%v", events, err)
	}
	// Tampering is detected.
	data := mustRead(t, path)
	tampered := strings.Replace(string(data), `"action":"applied"`, `"action":"tampered"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileAuditLedger(path); err == nil {
		t.Fatal("tampered ledger must fail verification on reopen")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestB1LedgerPermissionsAndSymlinkRejected(t *testing.T) {
	base := t.TempDir()
	tooOpen := filepath.Join(base, "open")
	if err := os.Mkdir(tooOpen, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tooOpen, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileAuditLedger(filepath.Join(tooOpen, "audit.jsonl")); err == nil {
		t.Fatal("0755 ledger directory must be rejected")
	}
	readOnly := filepath.Join(base, "readonly")
	if err := os.Mkdir(readOnly, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readOnly, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileAuditLedger(filepath.Join(readOnly, "audit.jsonl")); err == nil {
		t.Fatal("read-only ledger directory must be rejected")
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Mkdir(linkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(linkDir, "target.jsonl")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(linkDir, "audit.jsonl")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileAuditLedger(linkPath); !errors.Is(err, ErrAuditLedgerSymlink) {
		t.Fatalf("symlink ledger error=%v want ErrAuditLedgerSymlink", err)
	}
}

func TestB1AuditFailureFailsOpenWithoutAppliedAck(t *testing.T) {
	signer := newTestSigner(t)
	ledger := &qaFailingLedger{}
	table := qaTable(t, signer, ledger, 4096)
	// Seed one active entry and one applied request so fail-open clear is visible.
	seed := qaSuppressRaw(t, signer, "000000000101", 101, "000000000101", 2100101, 1, 54321)
	if ack := table.ProcessCommand(seed, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seed ack=%+v", ack)
	}
	if table.ActiveCount() != 1 || table.ReplayGuard().LastAppliedSeq() != 101 {
		t.Fatalf("seed state active=%d seq=%d", table.ActiveCount(), table.ReplayGuard().LastAppliedSeq())
	}
	ledger.mu.Lock()
	ledger.fail = true
	ledger.mu.Unlock()
	second := qaSuppressRaw(t, signer, "000000000102", 102, "000000000102", 2100102, 4, 54322)
	ack := table.ProcessCommand(second, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition == "applied" || ack.OutcomeCode != "SUP_AUDIT_UNAVAILABLE" || !ack.FailOpenCleared {
		t.Fatalf("audit failure ack=%+v", ack)
	}
	if ack.AuditReceipt == "" {
		t.Fatal("rejected fail-open ACK must still carry a non-empty receipt")
	}
	if table.ActiveCount() != 0 {
		t.Fatalf("audit failure must clear table, active=%d", table.ActiveCount())
	}
	if table.ReplayGuard().LastAppliedSeq() != 101 {
		t.Fatalf("audit failure advanced last_applied_seq=%d", table.ReplayGuard().LastAppliedSeq())
	}
	if table.Counter("fail_open_cleared") == 0 || table.Counter("audit_unavailable_fail_open") == 0 {
		t.Fatalf("counters missing fail-open observability: %v", table.Counters())
	}
	last, ok := table.LastAuditEvent()
	if !ok || last.Action != "fail_open_cleared" || last.OutcomeCode != "SUP_AUDIT_UNAVAILABLE" || last.FailureClass != "audit_unavailable" {
		t.Fatalf("last audit=%+v ok=%v", last, ok)
	}
	if table.StatusSnapshot().PendingAudit == 0 {
		t.Fatalf("emergency pending audit queue not observable: %+v", table.StatusSnapshot())
	}
	// Recovery replays queued emergency audit records into the ledger.
	ledger.mu.Lock()
	ledger.fail = false
	ledger.mu.Unlock()
	ack = table.ProcessCommand(second, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "applied" {
		t.Fatalf("post-recovery apply ack=%+v", ack)
	}
	if table.StatusSnapshot().PendingAudit != 0 {
		t.Fatalf("pending audit not drained after recovery: %d", table.StatusSnapshot().PendingAudit)
	}
}

func TestB2AuditFieldsUseInjectedClockAndFullSchema(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	raw := qaSuppressRaw(t, signer, "000000000101", 101, "000000000101", 2100101, 1, 54321)
	ack := table.ProcessCommand(raw, ProcessOptions{Now: now, MonoNow: 0})
	if ack.Disposition != "applied" {
		t.Fatalf("ack=%+v", ack)
	}
	event, ok := table.LastAuditEvent()
	if !ok {
		t.Fatal("missing applied audit event")
	}
	if event.At != now.Format(time.RFC3339) || event.Timestamp != now.Format(time.RFC3339) {
		t.Fatalf("audit clock at=%s ts=%s want injected %s", event.At, event.Timestamp, now.Format(time.RFC3339))
	}
	encoded, _ := json.Marshal(event)
	var fields map[string]any
	_ = json.Unmarshal(encoded, &fields)
	for _, required := range []string{
		"probe_id", "iface", "sid", "rev", "rule_group_id", "tuple", "reason_code",
		"analysis_conclusion_ref", "ttl_s", "key_id", "ruleset_sha256",
	} {
		if _, ok := fields[required]; !ok {
			t.Fatalf("audit JSON missing required field %q: %s", required, encoded)
		}
	}
	if fields["sid"].(float64) != 2100101 || fields["rev"].(float64) != 1 ||
		fields["probe_id"] != "probe-review-01" || fields["iface"] != "eth0" ||
		fields["reason_code"] != "R_FALSE_POSITIVE_WEB_SCANNER" ||
		fields["ttl_s"].(float64) != 3600 {
		t.Fatalf("audit field values wrong: %s", encoded)
	}
}

func TestB2IdempotentRetryReturnsSameReceiptNoNewAudioAndOnlyDuplicateCounter(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	raw := qaSuppressRaw(t, signer, "000000000101", 101, "000000000101", 2100101, 1, 54321)
	first := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if first.Disposition != "applied" {
		t.Fatalf("first=%+v", first)
	}
	auditBefore := len(table.AuditEvents())
	duplicate := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if duplicate.Disposition != "duplicate" || duplicate.OutcomeCode != "SUP_DUPLICATE_ACK" {
		t.Fatalf("duplicate=%+v", duplicate)
	}
	if duplicate.AuditReceipt != first.AuditReceipt {
		t.Fatalf("duplicate receipt=%s want same %s", duplicate.AuditReceipt, first.AuditReceipt)
	}
	if len(table.AuditEvents()) != auditBefore {
		t.Fatalf("duplicate retry appended state audit: %d -> %d", auditBefore, len(table.AuditEvents()))
	}
	if table.Counter("duplicate_ack") != 1 || table.Counter("duplicate_ack_total") != 1 {
		t.Fatalf("duplicate counters=%v", table.Counters())
	}
	if table.ReplayGuard().LastAppliedSeq() != 101 {
		t.Fatalf("duplicate advanced seq=%d", table.ReplayGuard().LastAppliedSeq())
	}
}

func TestB2HighRiskTTLProducesAuditAndAlert(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	object := syntheticCommandObject(signer, OpSuppress, "aaaaaaaa-aaaa-4aaa-8aaa-000000000111", 7, 101)
	object["issued_at"] = "2026-12-14T10:00:00Z"
	object["not_before"] = "2026-12-14T10:00:00Z"
	object["expires_at"] = "2026-12-15T11:00:00Z"
	object["ttl_s"] = 90000
	object["ruleset_version"] = "et-open-review-2026-12-14"
	object["ruleset_sha256"] = "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
	object["rules"] = []any{syntheticRuleTuple("22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)}
	longTTL := signSyntheticCommand(t, signer, object)
	ack := table.ProcessCommand(longTTL, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "applied" {
		t.Fatalf("ack=%+v", ack)
	}
	actions := map[string]int{}
	for _, event := range table.AuditEvents() {
		actions[event.Action]++
	}
	if actions["applied"] != 1 || actions["high_risk_ttl"] != 1 {
		t.Fatalf("high-risk audit actions=%v", actions)
	}
	if table.Counter("high_risk_ttl_total") != 1 {
		t.Fatalf("high-risk counter=%v", table.Counters())
	}
	found := false
	for _, alert := range table.Alerts() {
		if alert.Type == "high_risk_ttl" {
			found = true
		}
	}
	if !found {
		t.Fatalf("high-risk alert missing: %+v", table.Alerts())
	}
}

func TestB2AlertConditionsEachEmitCountersAndAlerts(t *testing.T) {
	signer := newTestSigner(t)
	now := testNow()

	// 1) repeated suppression from same host.
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	for index := 0; index < 3; index++ {
		raw := qaSuppressRaw(t, signer, fmt.Sprintf("10000000010%d", index), int64(101+index),
			fmt.Sprintf("10000000010%d", index), 2100101, 1, 54321+index)
		if ack := table.ProcessCommand(raw, ProcessOptions{Now: now, MonoNow: 0}); ack.Disposition != "applied" {
			t.Fatalf("repeated suppress %d ack=%+v", index, ack)
		}
	}
	assertAlert(t, table, "repeated_suppression")

	// 2) other-rule high-risk alert on a suppressed tuple.
	table = qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	raw := qaSuppressRaw(t, signer, "200000000101", 101, "200000000101", 2100101, 1, 54321)
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: now, MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seed ack=%+v", ack)
	}
	entryTuple := Tuple{SrcIP: "10.0.0.10", SrcPort: NullablePort{Set: true, Value: 54321},
		DstIP: "10.0.0.20", DstPort: NullablePort{Set: true, Value: 443}, Protocol: ProtoTCP}
	decision := table.DecideOffer(Offer{OfferID: "r2-offer", SID: 2100102, Rev: 4, Tuple: entryTuple, State: "active"}, 0, now)
	if decision.Capture == nil || decision.Capture.PcapState != "captured" {
		t.Fatalf("other rule same tuple must capture: %+v", decision)
	}
	assertAlert(t, table, "other_rule_on_suppressed_tuple")

	// 3) table near capacity.
	table = qaTable(t, signer, NewMemoryAuditLedger(), 2)
	for index := 0; index < 2; index++ {
		rev := uint32(1)
		if index == 1 {
			rev = 4
		}
		raw := qaSuppressRaw(t, signer, fmt.Sprintf("30000000010%d", index), int64(101+index),
			fmt.Sprintf("30000000010%d", index), uint32(2100101+index), rev, 54321+index)
		if ack := table.ProcessCommand(raw, ProcessOptions{Now: now, MonoNow: 0}); ack.Disposition != "applied" {
			t.Fatalf("near capacity apply %d ack=%+v", index, ack)
		}
	}
	assertAlert(t, table, "table_near_capacity")

	// 4) capacity rejection.
	table = qaTable(t, signer, NewMemoryAuditLedger(), 1)
	raw = qaSuppressRaw(t, signer, "400000000101", 101, "400000000101", 2100101, 1, 54321)
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: now, MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("capacity seed ack=%+v", ack)
	}
	raw = qaSuppressRaw(t, signer, "400000000102", 102, "400000000102", 2100102, 4, 54322)
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: now, MonoNow: 0}); ack.OutcomeCode != "SUP_CAPACITY_FULL" {
		t.Fatalf("capacity reject ack=%+v", ack)
	}
	assertAlert(t, table, "capacity_rejected")

	// 5) consecutive signature failures.
	table = qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	for index := 0; index < 3; index++ {
		raw := qaSuppressRaw(t, signer, fmt.Sprintf("50000000010%d", index), int64(101+index),
			fmt.Sprintf("50000000010%d", index), 2100101, 1, 54321)
		var object map[string]any
		_ = json.Unmarshal(raw, &object)
		object["sig"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
		bad, _ := json.Marshal(object)
		ack := table.ProcessCommand(bad, ProcessOptions{Now: now, MonoNow: 0})
		if ack.OutcomeCode != "SUP_SIGNATURE_INVALID" {
			t.Fatalf("bad sig ack=%+v", ack)
		}
	}
	assertAlert(t, table, "consecutive_signature_failures")
	if table.Counter("signature_rejected_total") != 3 {
		t.Fatalf("signature_rejected_total=%v", table.Counters())
	}

	// 5b) consecutive replay/epoch failures.
	table = qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	for index := 0; index < 3; index++ {
		// seq 150 is out-of-order from last_seq 100.
		stale := syntheticSuppressTuple(t, signer, fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", 510+index), 7, 150+int64(index),
			fmt.Sprintf("22222222-2222-4222-8222-%012d", 510+index), 2100101, 1, 54321, 443)
		ack := table.ProcessCommand(stale, ProcessOptions{Now: now, MonoNow: 0})
		if ack.OutcomeCode != "SUP_SEQ_OUT_OF_ORDER" {
			t.Fatalf("replay ack=%+v", ack)
		}
	}
	assertAlert(t, table, "consecutive_replay_failures")
	if table.Counter("replay_rejected_total") != 3 {
		t.Fatalf("replay_rejected_total=%v", table.Counters())
	}

	// 6) ruleset reload fail-open.
	table = qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	table.ApplyRulesetReload()
	assertAlert(t, table, "ruleset_reload_fail_open")
	if table.Counter("ruleset_reload_fail_open") != 1 {
		t.Fatalf("ruleset_reload_fail_open=%v", table.Counters())
	}

	// 7) control channel long disconnect.
	table = qaTable(t, signer, NewMemoryAuditLedger(), 4096, func(o *Options) {
		o.Now = func() time.Time { return now }
		o.ControlDisconnectAlertAfter = 10 * time.Second
	})
	table.ApplyControlDisconnect()
	if table.Counter("control_disconnect_total") != 1 {
		t.Fatalf("control_disconnect_total=%v", table.Counters())
	}
	table.ExpireDue(0, now.Add(11*time.Second))
	assertAlert(t, table, "control_disconnect_long")

	// 8) audit uplink failure.
	table = qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	table.RecordAuditUplinkFailure("mirror unreachable", now)
	assertAlert(t, table, "audit_uplink_failure")
	if table.Counter("audit_uplink_failed_total") != 1 {
		t.Fatalf("audit_uplink_failed_total=%v", table.Counters())
	}
}

func assertAlert(t *testing.T, table *Table, kind string) {
	t.Helper()
	for _, alert := range table.Alerts() {
		if alert.Type == kind {
			if table.Counter(alert.Counter) == 0 {
				t.Fatalf("alert %s counter %s not incremented", kind, alert.Counter)
			}
			return
		}
	}
	t.Fatalf("alert %q missing; alerts=%+v", kind, table.Alerts())
}

func TestB4CommandRateLimitBurstAndRefill(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096, func(o *Options) {
		o.CommandRatePerSecond = 10
		o.CommandRateBurst = 5
		o.Now = func() time.Time { return testNow() }
	})
	applied := 0
	limited := 0
	for index := 0; index < 8; index++ {
		raw := qaSuppressRaw(t, signer, fmt.Sprintf("60000000010%d", index), int64(101+index),
			fmt.Sprintf("60000000010%d", index), 2100101, 1, 54321+index)
		ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
		switch {
		case ack.Disposition == "applied":
			applied++
		case ack.OutcomeCode == "SUP_RATE_LIMITED":
			limited++
		default:
			t.Fatalf("unexpected ack=%+v", ack)
		}
	}
	if applied != 5 || limited != 3 {
		t.Fatalf("burst limit applied=%d limited=%d counters=%v", applied, limited, table.Counters())
	}
	if table.Counter("rate_limited_total") != 3 {
		t.Fatalf("rate_limited_total=%v", table.Counters())
	}
	// After one second, 10 tokens refill (capped by burst=5); next command works.
	next := qaSuppressRaw(t, signer, "600000000199", 106, "600000000199", 2100101, 1, 60000)
	ack := table.ProcessCommand(next, ProcessOptions{Now: testNow().Add(time.Second), MonoNow: 0})
	if ack.Disposition != "applied" {
		t.Fatalf("post-refill ack=%+v", ack)
	}
}

func TestB4CaptureAllOverrideClearsStateRecordsReasonIntervalAndCounts(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	raw := qaSuppressRaw(t, signer, "700000000101", 101, "700000000101", 2100101, 1, 54321)
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seed ack=%+v", ack)
	}
	if table.ReplayGuard().AppliedCount() != 1 {
		t.Fatalf("seed applied=%d", table.ReplayGuard().AppliedCount())
	}
	if err := table.SetCaptureAllOverrideAt(true, testNow(), "qa_emergency_switch"); err != nil {
		t.Fatalf("override on: %v", err)
	}
	if table.ActiveCount() != 0 || table.ReplayGuard().AppliedCount() != 0 {
		t.Fatalf("override did not clear entries/applied: active=%d applied=%d", table.ActiveCount(), table.ReplayGuard().AppliedCount())
	}
	if table.ReplayGuard().LastAppliedSeq() != 101 {
		t.Fatalf("override changed last_seq=%d", table.ReplayGuard().LastAppliedSeq())
	}
	if table.Counter("capture_all_override") != 1 {
		t.Fatalf("capture_all_override counter=%v", table.Counters())
	}
	event, _ := table.LastAuditEvent()
	if event.Action != "capture_all_override_on" || event.OverrideReason != "qa_emergency_switch" || event.OverrideInterval == "" {
		t.Fatalf("override audit=%+v", event)
	}
	encoded, _ := json.Marshal(event)
	if !strings.Contains(string(encoded), `"override_reason"`) || !strings.Contains(string(encoded), `"override_interval"`) {
		t.Fatalf("override audit JSON missing reason/interval: %s", encoded)
	}
	if err := table.SetCaptureAllOverrideAt(false, testNow().Add(time.Minute), "qa_emergency_switch"); err != nil {
		t.Fatalf("override off: %v", err)
	}
	if table.ActiveCount() != 0 {
		t.Fatal("turning override off must not restore old entries")
	}
	event, _ = table.LastAuditEvent()
	if event.Action != "capture_all_override_off" || !strings.Contains(event.OverrideInterval, "end=") {
		t.Fatalf("override off audit=%+v", event)
	}
}

func TestB4HandshakeFailureCountsAndAuditObservable(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096)
	raw := qaSuppressRaw(t, signer, "800000000101", 101, "800000000101", 2100101, 1, 54321)
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("seed ack=%+v", ack)
	}
	outcome := table.FailOpen("SUP_AUTH_INVALID", "auth_invalid", "tls handshake failed: no client cert")
	if outcome.Counter != "signature_rejected_total" {
		t.Fatalf("outcome=%+v", outcome)
	}
	if table.ActiveCount() != 0 {
		t.Fatal("handshake failure must clear table")
	}
	if table.Counter("auth_invalid_total") == 0 || table.Counter("signature_rejected_total") == 0 || table.Counter("fail_open_cleared") == 0 {
		t.Fatalf("handshake failure counters=%v", table.Counters())
	}
	if table.LastAuditEventOrZero().FailureClass != "auth_invalid" {
		t.Fatalf("handshake audit=%+v", table.LastAuditEventOrZero())
	}
}

func (t *Table) LastAuditEventOrZero() AuditEvent {
	event, _ := t.LastAuditEvent()
	return event
}

// ensure context import is used by the fake sink compile check below.
var _ = context.Background

func TestB1ServerAuditFailureReturns503FailOpenWithoutAppliedAck(t *testing.T) {
	signer := newTestSigner(t)
	ledger := &qaFailingLedger{}
	table := qaTable(t, signer, ledger, 4096)
	material := newTestTLSMaterial(t)
	now := testNow()
	server, err := NewServer(ServerOptions{
		Table: table, Listen: "127.0.0.1:0",
		CertFile: material.serverCert, KeyFile: material.serverKey, ClientCAFile: material.clientCAFile,
		KeyBindings: []KeyBinding{{KeyID: "ephemeral-test-key", ClientCertSHA256: material.clientAPrint}},
		AuditSink:   NewMemoryAuditQueue(32), Now: func() time.Time { return now }, MonoNow: func() int64 { return 0 },
		ExpireInterval: time.Hour, OverridePollInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := server.Start(ctx)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	ledger.mu.Lock()
	ledger.fail = true
	ledger.mu.Unlock()
	client := mtlsHTTPClient(t, material, material.clientA)
	raw := qaSuppressRaw(t, signer, "900000000101", 101, "900000000101", 2100101, 1, 54321)
	status, ack, _ := postSuppress(t, client, "https://"+addr.String(), raw)
	if status != 503 || ack.Disposition == "applied" || ack.OutcomeCode != "SUP_AUDIT_UNAVAILABLE" || !ack.FailOpenCleared {
		t.Fatalf("audit failure HTTP=%d ack=%+v", status, ack)
	}
	if table.ActiveCount() != 0 || table.ReplayGuard().LastAppliedSeq() != 100 {
		t.Fatalf("audit failure state active=%d last_seq=%d", table.ActiveCount(), table.ReplayGuard().LastAppliedSeq())
	}
	if table.Counter("fail_open_cleared") == 0 || table.Counter("audit_unavailable_fail_open") == 0 {
		t.Fatalf("audit failure counters=%v", table.Counters())
	}
}
