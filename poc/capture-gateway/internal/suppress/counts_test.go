package suppress

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestCountersGreenRedFixtures(t *testing.T) {
	dir := fixtureDir(t)
	green := readJSON[Counts](t, filepath.Join(dir, "counters-green.json"))
	if err := ValidateCounts(green); err != nil {
		t.Fatalf("green counters must pass conservation: %v", err)
	}
	red := readJSON[Counts](t, filepath.Join(dir, "counters-red.json"))
	err := ValidateCounts(red)
	if err == nil {
		t.Fatalf("red counters must fail conservation")
	}
	var conservation *ConservationError
	if !errors.As(err, &conservation) {
		t.Fatalf("expected ConservationError, got %T: %v", err, err)
	}
	if conservation.EvidenceResidual != 1 || conservation.AlertResidual != 0 {
		t.Fatalf("unexpected red residual: %+v", conservation)
	}
}

func TestCountsRecorderConservation(t *testing.T) {
	counts := NewCounts(Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"}, 7, 4096)
	if err := counts.RecordEvidence("captured"); err != nil {
		t.Fatal(err)
	}
	if err := counts.RecordEvidence("suppressed"); err != nil {
		t.Fatal(err)
	}
	if err := counts.RecordEvidence("failed"); err != nil {
		t.Fatal(err)
	}
	if err := counts.RecordEvidence("bogus"); err == nil {
		t.Fatal("unknown evidence bucket must error")
	}
	counts.RecordAlert(true)
	counts.RecordAlert(false)
	counts.SetActiveEntries(1)
	if err := counts.Validate(); err != nil {
		t.Fatalf("counts should conserve: %v", err)
	}
	if counts.EvidenceResidual() != 0 || counts.AlertResidual() != 0 {
		t.Fatalf("residuals: evidence=%d alert=%d", counts.EvidenceResidual(), counts.AlertResidual())
	}
	// Suppression never decrements alerts; creating a residual must be red.
	counts.AlertsOffered++
	if err := counts.Validate(); err == nil {
		t.Fatal("expected alert residual to fail validation")
	}
}
