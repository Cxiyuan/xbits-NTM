package suppress

import (
	"errors"
	"fmt"
)

const SchemaCountsV1 = "xbits.s1-counts/v1"

// Counts is the evidence/alert conservation snapshot shape
// (xbits.s1-counts/v1) used by counters-green.json / counters-red.json.
type Counts struct {
	Schema                  string `json:"schema"`
	Epoch                   int64  `json:"epoch"`
	Scope                   Scope  `json:"scope"`
	Window                  string `json:"window,omitempty"`
	EvidenceOffered         int64  `json:"evidence_offered"`
	EvidenceCaptured        int64  `json:"evidence_captured"`
	EvidenceSuppressed      int64  `json:"evidence_suppressed"`
	EvidenceFailed          int64  `json:"evidence_failed"`
	AlertsOffered           int64  `json:"alerts_offered"`
	AlertsEmitted           int64  `json:"alerts_emitted"`
	AlertsFailed            int64  `json:"alerts_failed"`
	ActiveEntries           int64  `json:"active_entries"`
	MaxEntries              int64  `json:"max_entries"`
	Evictions               int64  `json:"evictions"`
	ProtectedRuleSuppressed int64  `json:"protected_rule_suppressed"`
}

// ConservationError reports a non-zero residual in the draft conservation
// identities.
type ConservationError struct {
	EvidenceResidual int64
	AlertResidual    int64
	Detail           string
}

func (e *ConservationError) Error() string {
	return fmt.Sprintf("conservation violation: evidence_residual=%d alert_residual=%d %s",
		e.EvidenceResidual, e.AlertResidual, e.Detail)
}

// NewCounts creates an empty counts snapshot for one scope/epoch.
func NewCounts(scope Scope, epoch, maxEntries int64) *Counts {
	return &Counts{
		Schema:     SchemaCountsV1,
		Epoch:      epoch,
		Scope:      scope,
		MaxEntries: maxEntries,
	}
}

// RecordEvidence classifies one offer into exactly one of captured,
// suppressed or failed. The caller must apply offer-idempotency before calling;
// each call increments evidence_offered once.
func (c *Counts) RecordEvidence(bucket string) error {
	switch bucket {
	case "evidence_captured", "captured":
		c.EvidenceOffered++
		c.EvidenceCaptured++
	case "evidence_suppressed", "suppressed":
		c.EvidenceOffered++
		c.EvidenceSuppressed++
	case "evidence_failed", "failed":
		c.EvidenceOffered++
		c.EvidenceFailed++
	default:
		return fmt.Errorf("unknown evidence bucket %q", bucket)
	}
	return nil
}

// RecordAlert records one alert offer and whether it was emitted or failed.
// Suppression never decrements alerts.
func (c *Counts) RecordAlert(emitted bool) {
	c.AlertsOffered++
	if emitted {
		c.AlertsEmitted++
	} else {
		c.AlertsFailed++
	}
}

// SetActiveEntries updates the active table gauge snapshot.
func (c *Counts) SetActiveEntries(active int64) {
	c.ActiveEntries = active
}

// EvidenceResidual returns offered - (captured + suppressed + failed).
func (c *Counts) EvidenceResidual() int64 {
	return c.EvidenceOffered - (c.EvidenceCaptured + c.EvidenceSuppressed + c.EvidenceFailed)
}

// AlertResidual returns alerts_offered - (alerts_emitted + alerts_failed).
func (c *Counts) AlertResidual() int64 {
	return c.AlertsOffered - (c.AlertsEmitted + c.AlertsFailed)
}

// Validate checks the draft conservation identities and invariant bounds.
func (c *Counts) Validate() error {
	if c == nil {
		return errors.New("nil counts")
	}
	return ValidateCounts(*c)
}

// ValidateCounts validates a counts snapshot fixture or runtime snapshot.
func ValidateCounts(c Counts) error {
	if c.EvidenceOffered < 0 || c.EvidenceCaptured < 0 || c.EvidenceSuppressed < 0 || c.EvidenceFailed < 0 ||
		c.AlertsOffered < 0 || c.AlertsEmitted < 0 || c.AlertsFailed < 0 {
		return &ConservationError{Detail: "negative counter value"}
	}
	evidenceResidual := c.EvidenceOffered - (c.EvidenceCaptured + c.EvidenceSuppressed + c.EvidenceFailed)
	alertResidual := c.AlertsOffered - (c.AlertsEmitted + c.AlertsFailed)
	if evidenceResidual != 0 || alertResidual != 0 {
		return &ConservationError{
			EvidenceResidual: evidenceResidual,
			AlertResidual:    alertResidual,
			Detail:           "offered == captured + suppressed + failed and alerts_offered == alerts_emitted + alerts_failed",
		}
	}
	if c.MaxEntries <= 0 {
		return &ConservationError{Detail: "max_entries must be positive"}
	}
	if c.ActiveEntries < 0 || c.ActiveEntries > c.MaxEntries {
		return &ConservationError{Detail: "active_entries outside 0..max_entries"}
	}
	if c.Evictions != 0 {
		return &ConservationError{Detail: "evictions must remain zero (no LRU/LFU eviction)"}
	}
	if c.ProtectedRuleSuppressed != 0 {
		return &ConservationError{Detail: "protected_rule_suppressed must remain zero"}
	}
	return nil
}
