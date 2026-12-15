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
		rule := cmd.Rules[0]
		event.RuleGroupID = rule.RuleGroupID
		event.RuleGroupSHA256 = rule.RuleGroupSHA256
		if rule.SID != nil {
			event.SID = *rule.SID
		}
		if rule.Rev != nil {
			event.Rev = *rule.Rev
		}
		tupleCopy := rule.Tuple
		event.Tuple = &tupleCopy
	}
}

func (t *Table) makeAuditEventLocked(cmd *Command, now time.Time, action, reason, requestID, suppressionID string, suppressionIDs []string, epoch, seq int64, outcomeCode string) AuditEvent {
	if now.IsZero() {
		now = t.nowLocked()
	}
	stamp := now.UTC().Format(time.RFC3339)
	auditID := t.nextAuditIDLocked()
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

// appendLedgerOnlyLocked appends one audit event to the synchronous local
// ledger and returns only after write+fsync and receipt. On failure it does not
// add the event to the in-memory audit trail.
func (t *Table) appendLedgerOnlyLocked(event *AuditEvent) (string, error) {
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

func (t *Table) persistNonControlAuditLocked(event *AuditEvent, now time.Time) string {
	receipt, err := t.appendLedgerOnlyLocked(event)
	if err == nil {
		return receipt
	}
	emergency := t.persistEmergencyForEventLocked(event, now)
	t.emitAlertLocked("audit_unavailable", "critical", "audit ledger append failed: "+err.Error(), now)
	return emergency
}

func (t *Table) persistEmergencyForEventLocked(event *AuditEvent, now time.Time) string {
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
	if integrityFailure {
		t.counters["ledger_unavailable_fail_open"]++
	} else {
		t.counters["audit_unavailable_fail_open"]++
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

func (t *Table) allowRateLocked(now time.Time) bool {
	if t.rateBurst <= 0 || t.ratePerSecond <= 0 {
		return true
	}
	if t.rateLast.IsZero() {
		t.rateTokens = t.rateBurst
		t.rateLast = now
	} else if now.After(t.rateLast) {
		elapsed := now.Sub(t.rateLast).Seconds()
		t.rateTokens += elapsed * t.ratePerSecond
		if t.rateTokens > t.rateBurst {
			t.rateTokens = t.rateBurst
		}
		t.rateLast = now
	}
	if t.rateTokens < 1 {
		return false
	}
	t.rateTokens--
	return true
}

// recordAuditLocked is the legacy non-command audit helper retained for
// expiry/decision paths; it uses the injected table clock and local ledger.
func (t *Table) recordAuditLocked(action, reason, requestID, suppressionID string, suppressionIDs []string, epoch, seq int64, outcomeCode string) string {
	now := t.nowLocked()
	event := t.makeAuditEventLocked(nil, now, action, reason, requestID, suppressionID, suppressionIDs, epoch, seq, outcomeCode)
	return t.persistNonControlAuditLocked(&event, now)
}
