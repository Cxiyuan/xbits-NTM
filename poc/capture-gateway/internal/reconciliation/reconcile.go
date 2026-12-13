// Package reconciliation compares source-offered and source-delivered frame
// counts under one explicit observation boundary. It never invents a drop
// counter to explain an unexplained difference.
package reconciliation

import (
	"errors"
	"fmt"
	"time"
)

var ErrScopeMismatch = errors.New("reconciliation scopes differ")

type Scope struct {
	Interface        string
	FilterHash       string
	Direction        string
	WindowStart      time.Time
	WindowEnd        time.Time
	SamplingInterval time.Duration
}

func (s Scope) Equal(other Scope) bool {
	return s.Interface == other.Interface &&
		s.FilterHash == other.FilterHash &&
		s.Direction == other.Direction &&
		s.WindowStart.Equal(other.WindowStart) &&
		s.WindowEnd.Equal(other.WindowEnd) &&
		s.SamplingInterval == other.SamplingInterval
}

type Loss struct {
	Cause string
	Count uint64
}

const (
	StatusReconciled   = "reconciled"
	StatusMismatch     = "mismatch"
	StatusIncomplete   = "incomplete"
	StatusInvalidScope = "invalid_scope"
)

type Result struct {
	Delta     *uint64
	Surplus   *uint64
	Allowance *uint64
	Status    string
	Verdict   string
	Reason    string
}

// Compare computes n_sent - n_received only when both counters are observed
// under the same boundary. An unexplained positive difference is a
// reconciliation mismatch, not a drop increment.
func Compare(offered, delivered *uint64, losses []Loss, tickSendRateFPS *float64, sourceScope, gatewayScope Scope) (Result, error) {
	if offered == nil || delivered == nil {
		return Result{Status: StatusIncomplete, Verdict: StatusIncomplete, Reason: "n_sent or n_received is unobserved"}, nil
	}
	if !sourceScope.Equal(gatewayScope) {
		return Result{Status: StatusInvalidScope, Verdict: StatusIncomplete, Reason: "source and gateway observation scopes differ"}, fmt.Errorf("%w: source=%+v gateway=%+v", ErrScopeMismatch, sourceScope, gatewayScope)
	}
	if *delivered > *offered {
		surplus := *delivered - *offered
		if tickSendRateFPS == nil || *tickSendRateFPS <= 0 {
			return Result{Status: StatusIncomplete, Verdict: StatusIncomplete, Reason: "surplus exists but tick_send_rate_fps is unavailable"}, nil
		}
		allowance := uint64(*tickSendRateFPS * 0.001)
		result := Result{Surplus: &surplus, Allowance: &allowance}
		if surplus <= allowance {
			result.Status = StatusReconciled
			result.Verdict = "pass"
			result.Reason = fmt.Sprintf("surplus %d is within allowance %d", surplus, allowance)
			return result, nil
		}
		result.Status = StatusMismatch
		result.Verdict = StatusMismatch
		result.Reason = fmt.Sprintf("surplus %d exceeds allowance %d", surplus, allowance)
		return result, nil
	}
	delta := *offered - *delivered
	var explained uint64
	for _, loss := range losses {
		explained += loss.Count
	}
	result := Result{Delta: &delta, Status: StatusMismatch, Verdict: StatusMismatch}
	if delta == explained {
		result.Status = StatusReconciled
		result.Verdict = "pass"
		result.Reason = "difference is fully explained by defined loss counters"
		return result, nil
	}
	result.Reason = fmt.Sprintf("difference %d is not equal to defined loss total %d", delta, explained)
	return result, nil
}
