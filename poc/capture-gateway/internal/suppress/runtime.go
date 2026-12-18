package suppress

import "time"

// StatusSnapshot is the runtime control/status view exposed by the S1 control
// status endpoint (current epoch, last applied seq, active entries/capacity,
// override switch, audit/counter health, alerts and ledger health).
type StatusSnapshot struct {
	CurrentEpoch       int64            `json:"current_epoch"`
	LastAppliedSeq     int64            `json:"last_applied_seq"`
	AppliedRequests    int              `json:"applied_requests"`
	ActiveEntries      int              `json:"active_entries"`
	MaxEntries         int              `json:"max_entries"`
	CaptureAllOverride bool             `json:"capture_all_override"`
	AuditEvents        int              `json:"audit_events"`
	Counters           map[string]int64 `json:"counters"`
	Alerts             int              `json:"alerts_total"`
	PendingAudit       int              `json:"pending_audit"`
	LedgerPath         string           `json:"audit_ledger_path,omitempty"`
	LedgerEntries      int64            `json:"audit_ledger_entries"`
	LedgerBytes        int64            `json:"audit_ledger_bytes"`
	LedgerLastError    string           `json:"audit_ledger_last_error,omitempty"`
}

// StatusSnapshot returns a consistent runtime snapshot for GET status.
func (t *Table) StatusSnapshot() StatusSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	counters := make(map[string]int64, len(t.counters))
	for key, value := range t.counters {
		counters[key] = value
	}
	applied := 0
	if t.guard != nil {
		applied = t.guard.AppliedCount()
	}
	var epoch, lastSeq int64
	if t.guard != nil {
		epoch = t.guard.CurrentEpoch()
		lastSeq = t.guard.LastAppliedSeq()
	}
	stats := AuditLedgerStats{}
	if t.ledger != nil {
		stats = t.ledger.Stats()
	}
	if t.ledgerErr != nil && stats.LastError == "" {
		stats.LastError = t.ledgerErr.Error()
	}
	return StatusSnapshot{
		CurrentEpoch:       epoch,
		LastAppliedSeq:     lastSeq,
		AppliedRequests:    applied,
		ActiveEntries:      t.activeCountLocked(),
		MaxEntries:         t.maxEntries,
		CaptureAllOverride: t.captureAllOverride,
		AuditEvents:        len(t.audit),
		Counters:           counters,
		Alerts:             len(t.alerts),
		PendingAudit:       len(t.pendingAudit),
		LedgerPath:         stats.Path,
		LedgerEntries:      stats.Entries,
		LedgerBytes:        stats.Bytes,
		LedgerLastError:    stats.LastError,
	}
}

// CaptureAllOverride returns the local capture-all emergency switch state.
func (t *Table) CaptureAllOverride() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.captureAllOverride
}

// ExpireDue applies monotonic-clock TTL expiry and returns the number of
// entries expired. Wall-clock jumps never extend or revive suppression.
func (t *Table) ExpireDue(monoNow int64, now time.Time) int {
	if now.IsZero() {
		now = t.nowLocked()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	expired := t.lazyExpireLocked(monoNow, now)
	if !t.controlDisconnectedSince.IsZero() && !t.controlDisconnectAlerted &&
		now.Sub(t.controlDisconnectedSince) >= t.controlDisconnectAlertAfter {
		t.controlDisconnectAlerted = true
		t.emitAlertLocked("control_disconnect_long", "critical",
			"control channel disconnected beyond threshold", now)
	}
	return expired
}

// AuditEventsSince returns audit events after cursor and the new cursor.
func (t *Table) AuditEventsSince(cursor int) ([]AuditEvent, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(t.audit) {
		cursor = len(t.audit)
	}
	events := make([]AuditEvent, len(t.audit)-cursor)
	copy(events, t.audit[cursor:])
	return events, len(t.audit)
}

// RecordAuditUplinkFailure records an asynchronous Kafka suppress_audit mirror
// failure (r3 §7 audit uplink alert condition). The synchronous local ledger
// already succeeded; this only updates counters/health/alerts.
func (t *Table) RecordAuditUplinkFailure(detail string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now.IsZero() {
		now = t.nowLocked()
	}
	t.counters["audit_uplink_failed_total"]++
	t.emitAlertLocked("audit_uplink_failure", "high", "suppress_audit asynchronous uplink failed: "+detail, now)
}

// FailOpen records a control-plane security failure outside command parsing
// (for example transport/auth identity or control disconnect): clear entries and
// applied_requests, preserve epoch/last_applied_seq, audit fail_open_cleared.
func (t *Table) FailOpen(code, failureClass, detail string) Outcome {
	outcome := makeSecurityOutcome(code, failureClass)
	t.mu.Lock()
	defer t.mu.Unlock()
	outcome, _, _, _ = t.applySecurityFailureLocked(outcome, "", 0, 0, detail)
	return outcome
}
