package suppress

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestCountsConservationGreenRedMatrix(t *testing.T) {
	dir := fixtureDir(t)
	green := readJSON[Counts](t, filepath.Join(dir, "counters-green.json"))
	if green.EvidenceOffered != green.EvidenceCaptured+green.EvidenceSuppressed+green.EvidenceFailed {
		t.Fatalf("green fixture identity does not hold: %+v", green)
	}
	if green.AlertsOffered != green.AlertsEmitted+green.AlertsFailed {
		t.Fatalf("green alert identity does not hold: %+v", green)
	}
	if err := ValidateCounts(green); err != nil {
		t.Fatalf("green fixture must pass: %v", err)
	}

	red := readJSON[Counts](t, filepath.Join(dir, "counters-red.json"))
	if red.EvidenceOffered == red.EvidenceCaptured+red.EvidenceSuppressed+red.EvidenceFailed {
		t.Fatal("red fixture is expected to violate evidence conservation")
	}
	err := ValidateCounts(red)
	var conservation *ConservationError
	if !errors.As(err, &conservation) {
		t.Fatalf("red fixture must return ConservationError, got %T: %v", err, err)
	}
	if conservation.EvidenceResidual != 1 {
		t.Fatalf("red fixture residual=%d want 1", conservation.EvidenceResidual)
	}
	if conservation.AlertResidual != 0 {
		t.Fatalf("red fixture alert residual=%d want 0", conservation.AlertResidual)
	}

	// Mutating each operand of the identity must turn a green snapshot red.
	mutations := []struct {
		name     string
		mutate   func(*Counts)
		residual int64
	}{
		{"offered+1", func(c *Counts) { c.EvidenceOffered++ }, 1},
		{"captured-1", func(c *Counts) { c.EvidenceCaptured-- }, 1},
		{"suppressed+1", func(c *Counts) { c.EvidenceSuppressed++ }, -1},
		{"failed+1", func(c *Counts) { c.EvidenceFailed++ }, -1},
	}
	for _, tc := range mutations {
		candidate := green
		tc.mutate(&candidate)
		err := ValidateCounts(candidate)
		var cErr *ConservationError
		if !errors.As(err, &cErr) || cErr.EvidenceResidual != tc.residual {
			t.Fatalf("%s: err=%v residual want %d", tc.name, err, tc.residual)
		}
	}

	// Alert conservation and invariant bounds.
	alertMismatch := green
	alertMismatch.AlertsOffered++
	if err := ValidateCounts(alertMismatch); err == nil {
		t.Fatal("alert offered mismatch must fail conservation")
	}
	withEvictions := green
	withEvictions.Evictions = 1
	if err := ValidateCounts(withEvictions); err == nil {
		t.Fatal("non-zero evictions must fail validation")
	}
	withProtected := green
	withProtected.ProtectedRuleSuppressed = 1
	if err := ValidateCounts(withProtected); err == nil {
		t.Fatal("protected_rule_suppressed must remain zero")
	}
	badMax := green
	badMax.MaxEntries = 0
	if err := ValidateCounts(badMax); err == nil {
		t.Fatal("max_entries must be positive")
	}
	negative := green
	negative.EvidenceFailed = -1
	if err := ValidateCounts(negative); err == nil {
		t.Fatal("negative counters must fail validation")
	}

	// Recorder increment path keeps conservation balanced across all three buckets.
	counts := NewCounts(Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"}, 7, 4096)
	for _, bucket := range []string{"captured", "suppressed", "failed", "suppressed"} {
		if err := counts.RecordEvidence(bucket); err != nil {
			t.Fatal(err)
		}
	}
	counts.RecordAlert(true)
	counts.RecordAlert(true)
	if counts.EvidenceOffered != 4 || counts.EvidenceCaptured != 1 || counts.EvidenceSuppressed != 2 || counts.EvidenceFailed != 1 {
		t.Fatalf("unexpected counters: %+v", counts)
	}
	if counts.EvidenceResidual() != 0 || counts.AlertResidual() != 0 {
		t.Fatalf("residuals evidence=%d alert=%d", counts.EvidenceResidual(), counts.AlertResidual())
	}
	if err := counts.Validate(); err != nil {
		t.Fatalf("recorder counts should conserve: %v", err)
	}
}
