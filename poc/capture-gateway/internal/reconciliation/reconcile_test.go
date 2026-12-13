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
	result, err := Compare(nil, pointer(10), nil, nil, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Delta != nil || result.Status != StatusIncomplete || result.Verdict != StatusIncomplete {
		t.Fatalf("result = %+v, want null/incomplete/incomplete", result)
	}
}

func TestObservedZeroIsReconciledZero(t *testing.T) {
	result, err := Compare(pointer(0), pointer(0), nil, nil, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Delta == nil || *result.Delta != 0 || result.Status != StatusReconciled || result.Verdict != "pass" {
		t.Fatalf("result = %+v, want delta 0 reconciled/pass", result)
	}
}

func TestUnexplainedDifferenceIsMismatchNotDrop(t *testing.T) {
	result, err := Compare(pointer(100), pointer(90), []Loss{{Cause: "ring_drops", Count: 5}}, nil, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Delta == nil || *result.Delta != 10 || result.Status != StatusMismatch || result.Verdict != StatusMismatch {
		t.Fatalf("result = %+v, want delta 10 mismatch", result)
	}
}

func TestExplainedDifferenceReconciles(t *testing.T) {
	result, err := Compare(pointer(100), pointer(90), []Loss{{Cause: "ring_drops", Count: 10}}, nil, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Delta == nil || *result.Delta != 10 || result.Status != StatusReconciled || result.Verdict != "pass" {
		t.Fatalf("result = %+v, want delta 10 reconciled/pass", result)
	}
}

func TestScopeMismatchRefusesCalculation(t *testing.T) {
	changes := map[string]func(*Scope){
		"interface":         func(s *Scope) { s.Interface = "eth1" },
		"filter_hash":       func(s *Scope) { s.FilterHash = "sha256:def" },
		"direction":         func(s *Scope) { s.Direction = "bidirectional" },
		"window_start":      func(s *Scope) { s.WindowStart = s.WindowStart.Add(time.Millisecond) },
		"window_end":        func(s *Scope) { s.WindowEnd = s.WindowEnd.Add(time.Millisecond) },
		"sampling_interval": func(s *Scope) { s.SamplingInterval = 2 * time.Second },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			gateway := scope()
			change(&gateway)
			result, err := Compare(pointer(100), pointer(90), nil, nil, scope(), gateway)
			if !errors.Is(err, ErrScopeMismatch) {
				t.Fatalf("error = %v, want ErrScopeMismatch", err)
			}
			if result.Delta != nil || result.Status != StatusInvalidScope || result.Verdict != StatusIncomplete {
				t.Fatalf("result = %+v, want null/invalid_scope/incomplete", result)
			}
		})
	}
}

func TestBoundedSurplusIsReconciled(t *testing.T) {
	rate := 100000.0
	result, err := Compare(pointer(100), pointer(105), nil, &rate, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Status != StatusReconciled || result.Surplus == nil || *result.Surplus != 5 || result.Allowance == nil || *result.Allowance != 100 {
		t.Fatalf("result = %+v, want surplus 5 allowance 100 reconciled", result)
	}
}

func TestSurplusAboveAllowanceIsMismatch(t *testing.T) {
	rate := 100000.0
	result, err := Compare(pointer(100), pointer(300), nil, &rate, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Status != StatusMismatch || result.Surplus == nil || *result.Surplus != 200 {
		t.Fatalf("result = %+v, want surplus 200 mismatch", result)
	}
}

func TestSurplusWithoutRateIsIncomplete(t *testing.T) {
	result, err := Compare(pointer(100), pointer(105), nil, nil, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Status != StatusIncomplete || result.Surplus != nil {
		t.Fatalf("result = %+v, want incomplete without rate", result)
	}
}

func TestDeficitStrictEquality(t *testing.T) {
	result, err := Compare(pointer(100), pointer(99), nil, nil, scope(), scope())
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if result.Status != StatusMismatch || result.Delta == nil || *result.Delta != 1 {
		t.Fatalf("result = %+v, want deficit 1 mismatch", result)
	}
}
