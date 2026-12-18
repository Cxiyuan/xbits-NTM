package suppress

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestB5UnifiedSection7ValidatorRejectsMissingFieldsAndBogusReasons(t *testing.T) {
	sink, err := NewGatewayAuditSink(t.TempDir()+"/absent.sock", 128)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	base := sampleGatewayAuditEvent("audit-§7-negative")
	mutations := []struct {
		name   string
		mutate func(*AuditEvent)
	}{
		{"missing_request_id", func(e *AuditEvent) { e.RequestID = "" }},
		{"missing_probe_id", func(e *AuditEvent) { e.ProbeID = "" }},
		{"missing_iface", func(e *AuditEvent) { e.Iface = "" }},
		{"missing_action", func(e *AuditEvent) { e.Action = "" }},
		{"missing_outcome", func(e *AuditEvent) { e.Outcome = "" }},
		{"missing_outcome_code", func(e *AuditEvent) { e.OutcomeCode = "" }},
		{"missing_timestamp", func(e *AuditEvent) { e.Timestamp = ""; e.At = "" }},
		{"non_utc_timestamp", func(e *AuditEvent) { e.Timestamp = "2026-12-14T10:00:00+08:00"; e.At = e.Timestamp }},
		{"missing_audit_receipt", func(e *AuditEvent) { e.AuditReceipt = "" }},
		{"missing_rule_identity", func(e *AuditEvent) {
			e.SID = 0
			e.Rev = 0
			e.RuleGroupID = ""
			e.RuleGroupSHA256 = ""
		}},
		{"missing_sid", func(e *AuditEvent) { e.SID = 0 }},
		{"missing_rule_group_id", func(e *AuditEvent) {
			e.SID = 0
			e.Rev = 0
			e.RuleGroupID = ""
			e.RuleGroupSHA256 = strings.Repeat("a", 64)
		}},
		{"missing_rule_group_sha256", func(e *AuditEvent) {
			e.SID = 0
			e.Rev = 0
			e.RuleGroupID = "rg-001"
			e.RuleGroupSHA256 = ""
		}},
		{"missing_tuple", func(e *AuditEvent) { e.Tuple = nil }},
		{"missing_reason_code", func(e *AuditEvent) { e.ReasonCode = "" }},
		{"missing_ttl_s", func(e *AuditEvent) { e.TTLSeconds = 0 }},
		{"missing_key_id", func(e *AuditEvent) { e.KeyID = "" }},
		{"missing_ruleset_sha256", func(e *AuditEvent) { e.RulesetSHA256 = "" }},
		{"retired_unavailable_reason", func(e *AuditEvent) {
			e.RequestID = ""
			e.UnavailableReasons = map[string]string{"request_id": "R_HEADER_REDACTION_FAILED"}
		}},
		{"unknown_unavailable_reason", func(e *AuditEvent) {
			e.RequestID = ""
			e.UnavailableReasons = map[string]string{"request_id": "R_SELF_INVENTED"}
		}},
		{"retired_reason_on_present_field", func(e *AuditEvent) {
			e.UnavailableReasons = map[string]string{"tuple": "R_FILE_CONTENT_DECISION_PENDING"}
		}},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			event := base
			beforeDrop := sink.Stats().Dropped
			beforeReject := sink.Stats().Rejected
			beforePublished := sink.Stats().Published
			mutation.mutate(&event)
			if err := sink.Publish(context.Background(), event); err == nil {
				t.Fatalf("%s: invalid §7 event must be rejected", mutation.name)
			}
			stats := sink.Stats()
			if sink.Len() != 0 {
				t.Fatalf("%s: rejected event was queued", mutation.name)
			}
			if stats.Dropped != beforeDrop+1 || stats.Rejected != beforeReject+1 || stats.Published != beforePublished {
				t.Fatalf("%s: rejection not observable in dropped/rejected counters: before drop=%d reject=%d pub=%d after=%+v",
					mutation.name, beforeDrop, beforeReject, beforePublished, stats)
			}
		})
	}

	// Active registry reason codes explicitly satisfy genuinely unavailable
	// fields; retired and invented codes never do.
	t.Run("active_reason_satisfies_unavailable_field", func(t *testing.T) {
		event := sampleGatewayAuditEvent("audit-§7-active-reason")
		event.Tuple = nil
		event.UnavailableReasons = map[string]string{"tuple": "R_FIELD_NOT_APPLICABLE"}
		if err := validateAuditEvent(event); err != nil {
			t.Fatalf("active registry unavailable reason rejected: %v", err)
		}
		if err := sink.Publish(context.Background(), event); err != nil {
			t.Fatalf("publish with active unavailable reason: %v", err)
		}
	})
	t.Run("active_reason_satisfies_audit_receipt_unavailable", func(t *testing.T) {
		event := sampleGatewayAuditEvent("audit-§7-receipt-unavailable")
		event.AuditReceipt = ""
		event.UnavailableReasons = map[string]string{"audit_receipt": "R_FIELD_NOT_APPLICABLE"}
		if err := validateAuditEvent(event); err != nil {
			t.Fatalf("explicit audit_receipt unavailable reason rejected: %v", err)
		}
	})
	t.Run("rule_group_identity_positive", func(t *testing.T) {
		event := sampleGatewayAuditEvent("audit-§7-rule-group")
		event.SID = 0
		event.Rev = 0
		event.RuleGroupID = "rg-review-001"
		event.RuleGroupSHA256 = strings.Repeat("b", 64)
		if err := validateAuditEvent(event); err != nil {
			t.Fatalf("rule_group identity must satisfy §7 rule requirement: %v", err)
		}
	})
	t.Run("missing_rule_group_sha256_negative", func(t *testing.T) {
		event := sampleGatewayAuditEvent("audit-§7-rule-group-missing-sha")
		event.SID = 0
		event.Rev = 0
		event.RuleGroupID = "rg-review-001"
		event.RuleGroupSHA256 = ""
		if err := validateAuditEvent(event); err == nil {
			t.Fatal("incomplete rule_group identity must be rejected")
		}
	})
}

type flakyAuditSink struct {
	mu        sync.Mutex
	calls     int
	failCall  int
	published []AuditEvent
}

func (s *flakyAuditSink) Publish(_ context.Context, event AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.failCall > 0 && s.calls == s.failCall {
		return errors.New("injected audit publish failure")
	}
	s.published = append(s.published, event)
	return nil
}

func (s *flakyAuditSink) setFailCall(call int) {
	s.mu.Lock()
	s.failCall = call
	s.mu.Unlock()
}

func (s *flakyAuditSink) deliveredIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.published))
	for _, event := range s.published {
		ids = append(ids, event.AuditID)
	}
	return ids
}

func TestB5FlushAuditFailureDoesNotAdvanceCursorAndRetryDoesNotLoseEvidence(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096, func(o *Options) {
		o.Now = func() time.Time { return testNow() }
	})
	// Produce several events: applied + expired + override + fail-open.
	rd := qaSuppressRaw(t, signer, "000000000101", 101, "000000000101", 2100101, 1, 54321)
	if ack := table.ProcessCommand(rd, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("apply ack=%+v", ack)
	}
	if n := table.ExpireDue(int64(3601*time.Second), testNow().Add(3601*time.Second)); n != 1 {
		t.Fatalf("expire count=%d", n)
	}
	if err := table.SetCaptureAllOverrideAt(true, testNow().Add(2*time.Hour), "qa_override"); err != nil {
		t.Fatalf("override on: %v", err)
	}
	table.FailOpen("SUP_MALFORMED_FRAME", "malformed_frame", "malformed frame")
	events := table.AuditEvents()
	if len(events) < 4 {
		t.Fatalf("expected >=4 audit events, got %d: %+v", len(events), events)
	}

	sink := &flakyAuditSink{failCall: 2} // first event succeeds, second fails
	server := &ControlRuntime{table: table, opts: ControlRuntimeOptions{AuditSink: sink}, nowFn: func() time.Time { return testNow() }}
	server.flushAudit()
	if server.auditCursor != 1 {
		t.Fatalf("cursor advanced over failed event: cursor=%d want 1", server.auditCursor)
	}
	if server.auditPublished != 1 || server.auditFailed != 1 {
		t.Fatalf("flush counters published=%d failed=%d want 1/1", server.auditPublished, server.auditFailed)
	}
	if table.Counter("audit_uplink_failed_total") != 1 {
		t.Fatalf("audit uplink failure not recorded: %v", table.Counters())
	}
	if got := sink.deliveredIDs(); len(got) != 1 || got[0] != events[0].AuditID {
		t.Fatalf("first flush delivered=%v want only %s", got, events[0].AuditID)
	}

	// Retry succeeds and delivers every remaining event exactly once in order.
	sink.setFailCall(0)
	server.flushAudit()
	if server.auditCursor != len(events) {
		t.Fatalf("cursor=%d want %d after successful retry", server.auditCursor, len(events))
	}
	if server.auditPublished != uint64(len(events)) || server.auditFailed != 1 {
		t.Fatalf("retry counters published=%d failed=%d want %d/1", server.auditPublished, server.auditFailed, len(events))
	}
	got := sink.deliveredIDs()
	if len(got) != len(events) {
		t.Fatalf("delivered=%d events=%d (evidence lost/duplicated)", len(got), len(events))
	}
	for index, event := range events {
		if got[index] != event.AuditID {
			t.Fatalf("delivery order mismatch at %d: got %s want %s", index, got[index], event.AuditID)
		}
	}
	// No extra events published on a further flush.
	beforeCalls := sink.calls
	server.flushAudit()
	if sink.calls != beforeCalls {
		t.Fatalf("empty flush republished events: calls %d -> %d", beforeCalls, sink.calls)
	}
}

func TestB5FlushAuditFirstEventFailureLeavesCursorAtZero(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096, func(o *Options) {
		o.Now = func() time.Time { return testNow() }
	})
	raw := qaSuppressRaw(t, signer, "000000000102", 101, "000000000102", 2100101, 1, 54321)
	if ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" {
		t.Fatalf("apply ack=%+v", ack)
	}
	sink := &flakyAuditSink{failCall: 1}
	server := &ControlRuntime{table: table, opts: ControlRuntimeOptions{AuditSink: sink}, nowFn: func() time.Time { return testNow() }}
	server.flushAudit()
	if server.auditCursor != 0 || server.auditFailed != 1 || server.auditPublished != 0 {
		t.Fatalf("first-event failure cursor=%d failed=%d published=%d", server.auditCursor, server.auditFailed, server.auditPublished)
	}
	sink.setFailCall(0)
	server.flushAudit()
	events := table.AuditEvents()
	if server.auditCursor != len(events) || server.auditPublished != uint64(len(events)) {
		t.Fatalf("retry after first-event failure cursor=%d published=%d want %d", server.auditCursor, server.auditPublished, len(events))
	}
}

func TestB5RealTableEventsPassSection7AndPublishAfterGatewayAck(t *testing.T) {
	signer := newTestSigner(t)
	table := qaTable(t, signer, NewMemoryAuditLedger(), 4096, func(o *Options) {
		o.Now = func() time.Time { return testNow() }
	})
	// Multi-rule applied command (2 rules -> 2 per-rule audit events).
	object := syntheticCommandObject(signer, OpSuppress, "aaaaaaaa-aaaa-4aaa-8aaa-000000000201", 7, 101)
	object["ruleset_version"] = "et-open-review-2026-12-14"
	object["ruleset_sha256"] = "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
	object["rules"] = []any{
		syntheticRuleTuple("22222222-2222-4222-8222-000000000201", 2100101, 1, 54321, 443),
		syntheticRuleTuple("22222222-2222-4222-8222-000000000202", 2100102, 4, 54322, 80),
	}
	if ack := table.ProcessCommand(signSyntheticCommand(t, signer, object), ProcessOptions{Now: testNow(), MonoNow: 0}); ack.Disposition != "applied" || ack.ActiveEntries != 2 {
		t.Fatalf("multi-rule apply ack=%+v", ack)
	}
	// Expired events backfilled from the expired entries.
	if n := table.ExpireDue(int64(3601*time.Second), testNow().Add(3601*time.Second)); n != 2 {
		t.Fatalf("expire count=%d want 2", n)
	}
	// Override on/off non-command events.
	if err := table.SetCaptureAllOverrideAt(true, testNow().Add(2*time.Hour), "qa_override"); err != nil {
		t.Fatalf("override on: %v", err)
	}
	if err := table.SetCaptureAllOverrideAt(false, testNow().Add(2*time.Hour+time.Minute), "qa_override"); err != nil {
		t.Fatalf("override off: %v", err)
	}
	// Non-command fail-open event (no originating command).
	table.FailOpen("SUP_MALFORMED_FRAME", "malformed_frame", "malformed frame")

	events := table.AuditEvents()
	actionCounts := map[string]int{}
	for _, event := range events {
		actionCounts[event.Action]++
		if err := validateAuditEvent(event); err != nil {
			t.Fatalf("real Table audit event failed §7 validation: %v event=%+v", err, event)
		}
		for field, code := range event.UnavailableReasons {
			if DefaultReasonRegistry().Check(code) != ReasonActive {
				t.Fatalf("event %s unavailable_reasons[%s]=%q not active registry", event.AuditID, field, code)
			}
		}
	}
	if actionCounts["applied"] != 2 {
		t.Fatalf("multi-rule audit must emit per-rule events (2 applied), got %v", actionCounts)
	}
	if actionCounts["expired"] != 2 || actionCounts["capture_all_override_on"] != 1 ||
		actionCounts["capture_all_override_off"] != 1 || actionCounts["fail_open_cleared"] != 1 {
		t.Fatalf("expected event action coverage missing: %v", actionCounts)
	}
	// Per-rule applied events carry both rule identities and full §7 fields.
	seenSID := map[uint32]bool{}
	for _, event := range events {
		if event.Action == "applied" {
			seenSID[event.SID] = true
			if event.AuditReceipt == "" || event.RequestID == "" || event.ProbeID == "" || event.Iface == "" ||
				event.Tuple == nil || event.ReasonCode == "" || event.TTLSeconds <= 0 || event.KeyID == "" ||
				event.RulesetSHA256 == "" || event.OutcomeCode != "S1_APPLIED" || event.Epoch != 7 || event.Seq != 101 {
				t.Fatalf("applied audit missing §7 values: %+v", event)
			}
		}
		if event.Action == "expired" {
			if event.AuditReceipt == "" || event.RequestID == "" || event.ProbeID == "" || event.Iface == "" ||
				event.SID == 0 || event.Tuple == nil || event.ReasonCode == "" || event.TTLSeconds <= 0 ||
				event.KeyID == "" || event.RulesetSHA256 == "" || event.Timestamp == "" {
				t.Fatalf("expired audit not backfilled from entry: %+v", event)
			}
		}
		if event.Action == "capture_all_override_on" || event.Action == "capture_all_override_off" {
			if event.RequestID == "" || event.ProbeID == "" || event.Iface == "" || event.Action == "" ||
				event.Outcome == "" || event.OutcomeCode == "" || event.Timestamp == "" ||
				event.AuditReceipt == "" || event.Epoch < 1 || event.Seq < 1 || event.OverrideReason == "" || event.OverrideInterval == "" {
				t.Fatalf("override audit missing §7/override fields: %+v", event)
			}
		}
		if event.Action == "fail_open_cleared" {
			if event.RequestID == "" || event.ProbeID == "" || event.Iface == "" || event.AuditReceipt == "" ||
				event.Timestamp == "" || event.OutcomeCode == "" {
				t.Fatalf("fail-open audit missing core §7 fields: %+v", event)
			}
			for _, field := range []string{"tuple", "sid", "rev", "rule_group_id", "rule_group_sha256", "ttl_s"} {
				if event.UnavailableReasons[field] == "" {
					t.Fatalf("fail-open audit missing explicit unavailable_reasons[%s]: %+v", field, event)
				}
			}
		}
	}
	if !seenSID[2100101] || !seenSID[2100102] || len(seenSID) != 2 {
		t.Fatalf("multi-rule applied audit did not cover both rules: %v", seenSID)
	}

	// In-process real gateway protocol path (capability + framed JSON + ACK):
	// every real Table event validates, is ACKed and counted published.
	socketPath := shortAuditSocket(t)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	received := make(chan AuditEvent, len(events)+4)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		payload, withCap, readErr := acceptAuditFrameWithCapability(conn)
		if readErr != nil || !withCap {
			return
		}
		// acceptAuditFrameWithCapability consumed the capability and returned the
		// first audit frame; ACK it before reading subsequent frames.
		handle := func(frame []byte) {
			var decoded AuditEvent
			if json.Unmarshal(frame, &decoded) == nil {
				received <- decoded
			}
			_ = writeAuditAckFrame(conn, true, "")
		}
		handle(payload)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			frame, readErr := readAuditFrame(conn)
			if readErr != nil {
				select {
				case <-stop:
					return
				default:
					if netErr, ok := readErr.(net.Error); ok && netErr.Timeout() {
						continue
					}
					return
				}
			}
			handle(frame)
		}
	}()
	sink, err := NewGatewayAuditSink(socketPath, len(events)+4)
	if err != nil {
		t.Fatal(err)
	}
	for index, event := range events {
		if err := sink.Publish(context.Background(), event); err != nil {
			t.Fatalf("publish real event %d (%s): %v", index, event.Action, err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		stats := sink.Stats()
		if stats.Published == uint64(len(events)) && stats.Depth == 0 && stats.Dropped == 0 && stats.Rejected == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	stats := sink.Stats()
	if stats.Published != uint64(len(events)) || stats.Depth != 0 || stats.Dropped != 0 || stats.Rejected != 0 {
		t.Fatalf("real events not all ACKed/published: %+v want %d events", stats, len(events))
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("close sink: %v", err)
	}
	seenFrames := map[string]int{}
	receivedTotal := 0
	collectDeadline := time.After(2 * time.Second)
	for receivedTotal < len(events) {
		select {
		case frame := <-received:
			receivedTotal++
			seenFrames[frame.Action]++
			if frame.Action == "capture_all_override_on" && frame.OverrideReason != "qa_override" {
				t.Fatalf("gateway received override event without reason: %+v", frame)
			}
			if frame.Action == "applied" && frame.RequestID != "aaaaaaaa-aaaa-4aaa-8aaa-000000000201" {
				t.Fatalf("gateway received applied event with wrong request_id: %+v", frame)
			}
		case <-collectDeadline:
			t.Fatalf("gateway received %d/%d audit events: %v", receivedTotal, len(events), seenFrames)
		}
	}
	if seenFrames["applied"] != 2 || seenFrames["expired"] != 2 || seenFrames["capture_all_override_on"] != 1 ||
		seenFrames["capture_all_override_off"] != 1 || seenFrames["fail_open_cleared"] != 1 {
		t.Fatalf("gateway received action coverage mismatch: %v", seenFrames)
	}
}
