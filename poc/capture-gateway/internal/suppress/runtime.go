package suppress

import "time"

// StatusSnapshot is the runtime control/status view exposed by the S1 mTLS
// status endpoint (current epoch, last applied seq, active entries/capacity,
// override switch, audit/counter health).
type StatusSnapshot struct {
	CurrentEpoch       int64            `json:"current_epoch"`
	LastAppliedSeq     int64            `json:"last_applied_seq"`
	AppliedRequests    int              `json:"applied_requests"`
	ActiveEntries      int              `json:"active_entries"`
	MaxEntries         int              `json:"max_entries"`
	CaptureAllOverride bool             `json:"capture_all_override"`
	AuditEvents        int              `json:"audit_events"`
	Counters           map[string]int64 `json:"counters"`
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
	return StatusSnapshot{
		CurrentEpoch:       epoch,
		LastAppliedSeq:     lastSeq,
		AppliedRequests:    applied,
		ActiveEntries:      t.activeCountLocked(),
		MaxEntries:         t.maxEntries,
		CaptureAllOverride: t.captureAllOverride,
		AuditEvents:        len(t.audit),
		Counters:           counters,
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
		now = time.Now().UTC()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lazyExpireLocked(monoNow, now)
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

// FailOpen records a control-plane security failure outside command parsing
// (for example mTLS/auth identity or control disconnect): clear entries and
// applied_requests, preserve epoch/last_applied_seq, audit fail_open_cleared.
func (t *Table) FailOpen(code, failureClass, detail string) Outcome {
	outcome := makeSecurityOutcome(code, failureClass)
	t.mu.Lock()
	defer t.mu.Unlock()
	outcome, _, _, _ = t.applySecurityFailureLocked(outcome, "", 0, 0, detail)
	return outcome
}
