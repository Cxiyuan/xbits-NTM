package suppress

import (
	"fmt"
	"time"
)

const SchemaAlertV1 = "xbits.suppress_alert.v1"

// Alert is one structured r3 §7 suppression alert output record.
type Alert struct {
	Schema    string `json:"schema"`
	AlertID   string `json:"alert_id"`
	Type      string `json:"type"`
	Condition string `json:"condition"`
	Severity  string `json:"severity"`
	Counter   string `json:"counter"`
	Message   string `json:"message"`
	At        string `json:"at"`
	ProbeID   string `json:"probe_id"`
	Iface     string `json:"iface"`
}

func (t *Table) emitAlertLocked(kind, severity, message string, now time.Time) Alert {
	if now.IsZero() {
		now = t.nowLocked()
	}
	t.alertSequence++
	counter := "alert_" + kind + "_total"
	t.counters[counter]++
	alert := Alert{
		Schema:    SchemaAlertV1,
		AlertID:   fmt.Sprintf("s1-alert-%06d", t.alertSequence),
		Type:      kind,
		Condition: kind,
		Severity:  severity,
		Counter:   counter,
		Message:   message,
		At:        now.UTC().Format(time.RFC3339),
		ProbeID:   t.scope.ProbeID,
		Iface:     t.scope.Iface,
	}
	t.alerts = append(t.alerts, alert)
	return alert
}

// Alerts returns a copy of all structured alerts emitted by the runtime.
func (t *Table) Alerts() []Alert {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Alert, len(t.alerts))
	copy(out, t.alerts)
	return out
}

// AlertCount returns the number of emitted alerts.
func (t *Table) AlertCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.alerts)
}
