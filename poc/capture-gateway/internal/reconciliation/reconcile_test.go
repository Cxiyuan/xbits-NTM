package reconciliation

import (
	"errors"
	"testing"
	"time"
)

func scope() Scope {
	return Scope{
		Interface:        "eth0",
		FilterHash:       "sha256:abc",
		Direction:        "forward",
		WindowStart:      time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
		WindowEnd:        time.Date(2026, 12, 13, 0, 1, 0, 0, time.UTC),
		SamplingInterval: time.Second,
	}
}

func pointer(value uint64) *uint64 { return &value }

func TestUnknownCounterIsIncompleteAndDeltaNull(t *testing.T) {
	result, err := Compare(nil, pointer(10), nil, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Delta != nil || result.Status != StatusIncomplete || result.Verdict != StatusIncomplete {
		t.Fatalf("result = %+v, want null/incomplete/incomplete", result)
	}
}

func TestObservedZeroIsReconciledZero(t *testing.T) {
	result, err := Compare(pointer(0), pointer(0), nil, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Delta == nil || *result.Delta != 0 || result.Status != StatusReconciled || result.Verdict != "pass" {
		t.Fatalf("result = %+v, want delta 0 reconciled/pass", result)
	}
}

func TestUnexplainedDifferenceIsMismatchNotDrop(t *testing.T) {
	result, err := Compare(pointer(100), pointer(90), []Loss{{Cause: "ring_drops", Count: 5}}, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Delta == nil || *result.Delta != 10 || result.Status != StatusMismatch || result.Verdict != StatusMismatch {
		t.Fatalf("result = %+v, want delta 10 mismatch", result)
	}
}

func TestExplainedDifferenceReconciles(t *testing.T) {
	result, err := Compare(pointer(100), pointer(90), []Loss{{Cause: "ring_drops", Count: 10}}, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Delta == nil || *result.Delta != 10 || result.Status != StatusReconciled || result.Verdict != "pass" {
		t.Fatalf("result = %+v, want delta 10 reconciled/pass", result)
	}
}

func TestScopeMismatchRefusesCalculation(t *testing.T) {
	gateway := scope()
	gateway.Direction = "bidirectional"
	result, err := Compare(pointer(100), pointer(90), nil, scope(), gateway)
	if !errors.Is(err, ErrScopeMismatch) {
		t.Fatalf("error = %v, want ErrScopeMismatch", err)
	}
	if result.Delta != nil || result.Status != StatusInvalidScope || result.Verdict != StatusIncomplete {
		t.Fatalf("result = %+v, want null/invalid_scope/incomplete", result)
	}
}
