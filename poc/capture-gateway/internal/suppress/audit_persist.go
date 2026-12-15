package suppress

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	DefaultCommandRatePerSecond        = 20
	DefaultCommandRateBurst            = 100
	DefaultAlertConsecutiveThreshold   = 3
	DefaultAlertNearCapacityPercent    = 90
	DefaultControlDisconnectAlertAfter = 30 * time.Second
)

func (t *Table) nextAuditIDLocked() string {
	t.auditSequence++
	return fmt.Sprintf("s1-audit-%06d", t.auditSequence)
}

func auditFieldsFromCommand(event *AuditEvent, cmd *Command) {
	if cmd == nil {
		return
	}
	event.ProbeID = cmd.Scope.ProbeID
	event.Iface = cmd.Scope.Iface
	event.ReasonCode = cmd.ReasonCode
	event.AnalysisConclusionRef = cmd.AnalysisConclusionRef
	event.TTLSeconds = cmd.TTLSeconds
	event.KeyID = cmd.KeyID
	event.RulesetSHA256 = cmd.RulesetSHA256
	if len(cmd.Rules) > 0 {
		applyAuditRule(event, cmd.Rules[0])
	}
}

func applyAuditRule(event *AuditEvent, rule Rule) {
	event.RuleGroupID = rule.RuleGroupID
	event.RuleGroupSHA256 = rule.RuleGroupSHA256
	event.SID = 0
	event.Rev = 0
	if rule.SID != nil {
		event.SID = *rule.SID
	}
	if rule.Rev != nil {
		event.Rev = *rule.Rev
	}
	tupleCopy := rule.Tuple
	event.Tuple = &tupleCopy
}

func (t *Table) makeCommandAuditEventsLocked(cmd *Command, now time.Time, action, reason, requestID, suppressionID string, suppressionIDs []string, epoch, seq int64, outcomeCode string) []AuditEvent {
	if cmd == nil || len(cmd.Rules) == 0 {
		return []AuditEvent{t.makeAuditEventLocked(cmd, now, action, reason, requestID, suppressionID, suppressionIDs, epoch, seq, outcomeCode)}
	}
	events := make([]AuditEvent, 0, len(cmd.Rules))
	for _, rule := range cmd.Rules {
		event := t.makeAuditEventLocked(cmd, now, action, reason, requestID, rule.SuppressionID, suppressionIDs, epoch, seq, outcomeCode)
		applyAuditRule(&event, rule)
		event.SuppressionID = rule.SuppressionID
		events = append(events, event)
	}
	return events
}

func (t *Table) makeEntryAuditEventLocked(entry *Entry, now time.Time, action, reason string) AuditEvent {
	outcome := "expired"
	event := t.makeAuditEventLocked(nil, now, action, reason, entry.RequestID, entry.SuppressionID, []string{entry.SuppressionID}, entry.Epoch, entry.Seq, outcome)
	event.ProbeID = entry.ProbeID
	if event.ProbeID == "" {
		event.ProbeID = t.scope.ProbeID
	}
	event.Iface = entry.Iface
	if event.Iface == "" {
		event.Iface = t.scope.Iface
	}
	event.SID = entry.SID
	event.Rev = entry.Rev
	event.RuleGroupID = entry.RuleGroupID
	event.RuleGroupSHA256 = entry.RuleGroupSHA256
	tupleCopy := entry.Tuple
	event.Tuple = &tupleCopy
	event.ReasonCode = entry.ReasonCode
	event.AnalysisConclusionRef = entry.AnalysisConclusionRef
	event.TTLSeconds = entry.TTLSeconds
	event.KeyID = entry.KeyID
	event.RulesetSHA256 = entry.RulesetSHA256
	if event.RulesetSHA256 == "" && t.ruleset != nil {
		event.RulesetSHA256 = t.ruleset.RulesetSHA256
	}
	t.fillUnifiedAuditRequiredFields(&event, true)
	return event
}

func (t *Table) makeAuditEventLocked(cmd *Command, now time.Time, action, reason, requestID, suppressionID string, suppressionIDs []string, epoch, seq int64, outcomeCode string) AuditEvent {
	if now.IsZero() {
		now = t.nowLocked()
	}
	stamp := now.UTC().Format(time.RFC3339)
	auditID := t.nextAuditIDLocked()
	if requestID == "" {
		requestID = auditID
	}
	event := AuditEvent{
		Schema:         "xbits.suppress_audit.v1",
		AuditID:        auditID,
		Action:         action,
		Event:          action,
		Reason:         reason,
		RequestID:      requestID,
		SuppressionID:  suppressionID,
		SuppressionIDs: append([]string(nil), suppressionIDs...),
		Epoch:          epoch,
		Seq:            seq,
		Outcome:        outcomeCode,
		OutcomeCode:    outcomeCode,
		At:             stamp,
		Timestamp:      stamp,
	}
	auditFieldsFromCommand(&event, cmd)
	return event
}

const ReasonFieldNotApplicable = "R_FIELD_NOT_APPLICABLE"

func (event *AuditEvent) markUnavailable(field string) {
	if event == nil || field == "" {
		return
	}
	if event.UnavailableReasons == nil {
		event.UnavailableReasons = make(map[string]string)
	}
	if _, exists := event.UnavailableReasons[field]; !exists {
		event.UnavailableReasons[field] = ReasonFieldNotApplicable
	}
}

// fillUnifiedAuditRequiredFields backfills scope/ruleset context and records
// explicit R_* unavailable_reasons for fields genuinely not applicable to this
// event (unified §7 table shared with the Kafka gateway validator).
func (t *Table) fillUnifiedAuditRequiredFields(event *AuditEvent, nonCommand bool) {
	if event == nil {
		return
	}
	if event.RequestID == "" {
		event.RequestID = event.AuditID
	}
	if event.ProbeID == "" {
		event.ProbeID = t.scope.ProbeID
	}
	if event.Iface == "" {
		event.Iface = t.scope.Iface
	}
	if event.ProbeID == "" {
		event.markUnavailable("probe_id")
	}
	if event.Iface == "" {
		event.markUnavailable("iface")
	}
	if event.RulesetSHA256 == "" && t.ruleset != nil {
		event.RulesetSHA256 = t.ruleset.RulesetSHA256
	}
	if event.RulesetSHA256 == "" {
		event.markUnavailable("ruleset_sha256")
	}
	if event.KeyID == "" {
		event.markUnavailable("key_id")
	}
	if event.ReasonCode == "" {
		event.ReasonCode = ReasonFieldNotApplicable
		event.markUnavailable("reason_code")
	}
	if event.Tuple == nil {
		event.markUnavailable("tuple")
	}
	if event.SID == 0 && event.Rev == 0 {
		if event.RuleGroupID != "" && event.RuleGroupSHA256 != "" {
			// rule_group identity satisfies the §7 rule requirement.
		} else {
			event.markUnavailable("sid")
			event.markUnavailable("rev")
			event.markUnavailable("rule_group_id")
			event.markUnavailable("rule_group_sha256")
		}
	}
	if event.TTLSeconds <= 0 && nonCommand {
		event.markUnavailable("ttl_s")
	}
	if event.Action == "" {
		event.Action = event.Event
	}
	if event.Event == "" {
		event.Event = event.Action
	}
	if event.Outcome == "" {
		event.Outcome = event.OutcomeCode
	}
	if event.OutcomeCode == "" {
		event.OutcomeCode = event.Outcome
	}
	if event.Timestamp == "" {
		event.Timestamp = event.At
	}
	if event.At == "" {
		event.At = event.Timestamp
	}
}

// appendLedgerOnlyLocked appends one audit event to the synchronous local
// ledger and returns only after write+fsync and receipt. On failure it does not
// add the event to the in-memory audit trail.
func (t *Table) appendLedgerOnlyLocked(event *AuditEvent) (string, error) {
	t.fillUnifiedAuditRequiredFields(event, t.eventIsNonCommand(event))
	if t.ledger == nil {
		t.ledger = NewMemoryAuditLedger()
	}
	if err := t.flushPendingAuditLocked(); err != nil {
		return "", err
	}
	receipt, err := t.ledger.Append(*event)
	if err != nil {
		if t.ledgerErr == nil {
			t.ledgerErr = err
		}
		t.counters["audit_ledger_append_failed_total"]++
		return "", err
	}
	event.Schema = auditSchemaOrDefault(event.Schema)
	event.AuditReceipt = receipt.Receipt
	t.audit = append(t.audit, *event)
	t.ledgerErr = nil
	return receipt.Receipt, nil
}

func (t *Table) eventIsNonCommand(event *AuditEvent) bool {
	if event == nil {
		return false
	}
	switch event.Action {
	case "expired", "capture_all_override_on", "capture_all_override_off", "fail_open_cleared", "rejected":
		return event.RequestID == event.AuditID || event.Action == "expired" || event.Action == "capture_all_override_on" || event.Action == "capture_all_override_off"
	}
	return false
}

func (t *Table) flushPendingAuditLocked() error {
	if t.ledger == nil || len(t.pendingAudit) == 0 {
		return nil
	}
	for len(t.pendingAudit) > 0 {
		pending := t.pendingAudit[0]
		pending.AuditReceipt = ""
		receipt, err := t.ledger.Append(pending)
		if err != nil {
			return err
		}
		for index := range t.audit {
			if t.audit[index].AuditID == pending.AuditID {
				t.audit[index].AuditReceipt = receipt.Receipt
			}
		}
		t.pendingAudit = t.pendingAudit[1:]
	}
	return nil
}

func (t *Table) emergencyReceiptLocked(auditID string) string {
	return fmt.Sprintf("audit:emergency:%s", auditID)
}

// persistAuditOrEmergencyLocked is used for fail-open/emergency records: even
// when the ledger is unavailable the event is kept in the independent in-memory
// emergency queue for replay after recovery and returned with a non-empty
// emergency receipt.
func (t *Table) persistAuditOrEmergencyLocked(event *AuditEvent, now time.Time) (string, error) {
	receipt, err := t.appendLedgerOnlyLocked(event)
	if err == nil {
		return receipt, nil
	}
	emergency := t.emergencyReceiptLocked(event.AuditID)
	event.AuditReceipt = emergency
	if event.At == "" {
		event.At = now.UTC().Format(time.RFC3339)
		event.Timestamp = event.At
	}
	t.audit = append(t.audit, *event)
	pending := *event
	pending.AuditReceipt = ""
	t.pendingAudit = append(t.pendingAudit, pending)
	return emergency, err
}

func (t *Table) persistNonControlAuditLocked(event *AuditEvent, now time.Time) (string, error) {
	receipt, err := t.appendLedgerOnlyLocked(event)
	if err == nil {
		return receipt, nil
	}
	return "", t.handleNonControlAuditUnavailableLocked(event, now, err)
}

// handleNonControlAuditUnavailableLocked applies the same fail-open contract as
// the command path when a non-command audit write fails: clear entries and the
// applied-request ledger, count fail_open_cleared/audit_unavailable_fail_open,
// emit a critical alert, persist the original + fail_open records in the
// emergency queue, and return the failure to the caller (never success).
func (t *Table) handleNonControlAuditUnavailableLocked(original *AuditEvent, now time.Time, cause error) error {
	t.clearEntriesLocked()
	if t.guard != nil {
		t.guard.ClearAppliedState()
	}
	t.counters["fail_open_cleared"]++
	t.counters["audit_unavailable_fail_open"]++
	if t.ledgerErr == nil {
		t.ledgerErr = cause
	}
	_ = t.persistEmergencyForEventLocked(original, now)
	event := t.makeAuditEventLocked(nil, now, "fail_open_cleared", "audit ledger append failed: "+cause.Error(), "", "", nil, 0, 0, "SUP_AUDIT_UNAVAILABLE")
	event.FailureClass = "audit_unavailable"
	event.ProbeID = t.scope.ProbeID
	event.Iface = t.scope.Iface
	_ = t.persistEmergencyForEventLocked(&event, now)
	t.emitAlertLocked("audit_unavailable", "critical", "audit ledger append failed: "+cause.Error(), now)
	return cause
}

func (t *Table) persistEmergencyForEventLocked(event *AuditEvent, now time.Time) string {
	t.fillUnifiedAuditRequiredFields(event, t.eventIsNonCommand(event))
	event.AuditReceipt = t.emergencyReceiptLocked(event.AuditID)
	if event.At == "" {
		event.At = now.UTC().Format(time.RFC3339)
		event.Timestamp = event.At
	}
	t.audit = append(t.audit, *event)
	pending := *event
	pending.AuditReceipt = ""
	t.pendingAudit = append(t.pendingAudit, pending)
	return event.AuditReceipt
}

// handleAuditUnavailableLocked implements §4.4 audit-unavailable fail-open:
// clear entries + applied ledger, keep epoch/last_seq, never ACK applied or
// advance seq, persist/queue the fail-open event, count and alert observably.
func (t *Table) handleAuditUnavailableLocked(cmd *Command, now time.Time, cause error, attempted string) Ack {
	clearedEntries := t.activeCountLocked()
	clearedRequests := 0
	if t.guard != nil {
		clearedRequests = t.guard.ClearAppliedState()
	}
	t.clearEntriesLocked()
	t.counters["fail_open_cleared"]++
	integrityFailure := cause != nil && (errors.Is(cause, ErrAuditLedgerCorrupt) ||
		errors.Is(cause, ErrAuditLedgerPermissions) || errors.Is(cause, ErrAuditLedgerSymlink) ||
		strings.Contains(cause.Error(), "audit ledger unavailable") || strings.Contains(cause.Error(), "audit ledger changed externally"))
	t.counters["audit_unavailable_fail_open"]++
	if integrityFailure {
		t.counters["ledger_unavailable_fail_open"]++
	}
	if t.ledgerErr == nil {
		t.ledgerErr = cause
	}
	detail := "audit unavailable"
	outcomeCode := "SUP_AUDIT_UNAVAILABLE"
	failureClass := "audit_unavailable"
	alertKind := "audit_unavailable"
	if integrityFailure {
		detail = "audit ledger unavailable"
		outcomeCode = "SUP_LEDGER_UNAVAILABLE"
		failureClass = "ledger_unavailable"
		alertKind = "ledger_unavailable_fail_open"
	}
	if attempted != "" {
		detail += "; attempted " + attempted
	}
	if cause != nil {
		detail += ": " + cause.Error()
	}
	var event AuditEvent
	var requestID string
	var epoch, seq int64
	if cmd != nil {
		requestID = cmd.RequestID
		epoch = cmd.Epoch
		seq = cmd.Seq
	}
	event = t.makeAuditEventLocked(cmd, now, "fail_open_cleared", detail, requestID, "", nil, epoch, seq, outcomeCode)
	event.FailureClass = failureClass
	receipt, _ := t.persistAuditOrEmergencyLocked(&event, now)
	t.emitAlertLocked(alertKind, "critical", alertKind+" fail-open: "+detail, now)
	if requestID == "" {
		requestID = "00000000-0000-4000-8000-000000000000"
	}
	if epoch < 1 {
		epoch = 1
		if t.guard != nil && t.guard.CurrentEpoch() > 0 {
			epoch = t.guard.CurrentEpoch()
		}
	}
	if seq < 1 {
		seq = 1
		if t.guard != nil && t.guard.LastAppliedSeq() > 0 {
			seq = t.guard.LastAppliedSeq()
		}
	}
	reasonCopy := detail
	return Ack{
		Schema:          SchemaAckV1,
		RequestID:       requestID,
		Disposition:     "rejected",
		OutcomeCode:     outcomeCode,
		Epoch:           epoch,
		Seq:             seq,
		ActiveEntries:   t.activeCountLocked(),
		AppliedAt:       formatAppliedAt(now),
		AuditReceipt:    receipt,
		RejectionReason: &reasonCopy,
		FailOpenCleared: true,
		ClearedEntries:  clearedEntries,
		ClearedRequests: clearedRequests,
	}
}

type rateBucket struct {
	tokens float64
	last   time.Time
}

// allowRateLocked refills and consumes one token from the bucket scoped to the
// authenticated/verified subject (key_id). Invalid signatures and unauthenticated
// traffic never reach this point and cannot consume a legitimate subject's
// budget.
func (t *Table) allowRateLocked(principal string, now time.Time) bool {
	if t.rateBurst <= 0 || t.ratePerSecond <= 0 {
		return true
	}
	if principal == "" {
		principal = "anonymous"
	}
	if t.rateBuckets == nil {
		t.rateBuckets = make(map[string]*rateBucket)
	}
	bucket := t.rateBuckets[principal]
	if bucket == nil {
		bucket = &rateBucket{tokens: t.rateBurst, last: now}
		t.rateBuckets[principal] = bucket
	}
	if bucket.last.IsZero() {
		bucket.tokens = t.rateBurst
		bucket.last = now
	} else if now.After(bucket.last) {
		elapsed := now.Sub(bucket.last).Seconds()
		bucket.tokens += elapsed * t.ratePerSecond
		if bucket.tokens > t.rateBurst {
			bucket.tokens = t.rateBurst
		}
		bucket.last = now
	}
	if bucket.tokens < 1 {
		return false
	}
	bucket.tokens--
	return true
}
