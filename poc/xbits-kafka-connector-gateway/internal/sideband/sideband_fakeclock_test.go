package sideband

import (
	"errors"
	"testing"
	"time"
)

type fakeClock struct {
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) advance(duration time.Duration) time.Time {
	c.now = c.now.Add(duration)
	return c.now
}

func TestSidebandFakeClockWindowTimeoutLateAndOutOfOrder(t *testing.T) {
	// Placeholder draft window bounds/default (TBD r3: confirm frozen values).
	if DefaultWindow != 50*time.Millisecond || MinWindow != 10*time.Millisecond || MaxWindow != 100*time.Millisecond {
		t.Fatalf("window constants changed: default=%v range=[%v,%v]", DefaultWindow, MinWindow, MaxWindow)
	}
	for _, window := range []time.Duration{DefaultWindow, MinWindow, MaxWindow} {
		matcher, err := NewMatcher(window)
		if err != nil {
			t.Fatalf("NewMatcher(%v): %v", window, err)
		}
		clock := newFakeClock()
		t0 := clock.now

		// Register three admitted frames and answer out of order within window.
		ids := []string{
			"44444444-4444-4444-8444-000000000001",
			"44444444-4444-4444-8444-000000000002",
			"44444444-4444-4444-8444-000000000003",
		}
		pending := make(map[string]*Pending)
		for _, id := range ids {
			p, err := matcher.Register(id, t0)
			if err != nil {
				t.Fatalf("register %s: %v", id, err)
			}
			pending[id] = p
		}
		order := []string{ids[2], ids[0], ids[1]}
		for index, id := range order {
			deliverAt := clock.advance(window / time.Duration(4))
			attest := &Attest{
				V:             AttestSchemaV1,
				CorrelationID: id,
				Capture: Capture{
					PcapState:     "pcap_suppressed",
					SuppressionID: "22222222-2222-4222-8222-222222222222",
					ReasonCode:    "R_FALSE_POSITIVE_WEB_SCANNER",
				},
			}
			_ = index
			if status := matcher.Deliver(attest, deliverAt); status != DeliveryPaired {
				t.Fatalf("window=%v id=%s deliver status=%s", window, id, status)
			}
			select {
			case capture := <-pending[id].ResultChan():
				if capture.PcapState != "pcap_suppressed" || capture.SuppressionID != "22222222-2222-4222-8222-222222222222" {
					t.Fatalf("window=%v id=%s capture=%+v", window, id, capture)
				}
			default:
				t.Fatalf("window=%v id=%s paired capture not delivered", window, id)
			}
		}
		// Duplicate of an already-paired correlation_id is orphan.
		if status := matcher.Deliver(&Attest{
			V: AttestSchemaV1, CorrelationID: ids[0],
			Capture: Capture{PcapState: "captured"},
		}, clock.now); status != DeliveryOrphan {
			t.Fatalf("duplicate delivery status=%s", status)
		}
		if matcher.OrphanTotal != 1 {
			t.Fatalf("orphan total=%d", matcher.OrphanTotal)
		}

		// Timeout: advance to exactly the deadline; Sweep counts timeout once.
		timeoutClock := newFakeClock()
		timeoutMatcher, _ := NewMatcher(window)
		timeoutID := "44444444-4444-4444-8444-000000000004"
		timeoutPending, err := timeoutMatcher.Register(timeoutID, timeoutClock.now)
		if err != nil {
			t.Fatal(err)
		}
		timeoutClock.advance(window - time.Nanosecond)
		if swept := timeoutMatcher.Sweep(timeoutClock.now); swept != 0 {
			t.Fatalf("window=%v swept before deadline: %d", window, swept)
		}
		timeoutClock.advance(time.Nanosecond) // exactly deadline
		if swept := timeoutMatcher.Sweep(timeoutClock.now); swept != 1 {
			t.Fatalf("window=%v swept at deadline: %d want 1", window, swept)
		}
		if swept := timeoutMatcher.Sweep(timeoutClock.now); swept != 0 {
			t.Fatalf("window=%v repeated sweep not idempotent: %d", window, swept)
		}
		// Late attest after timeout must be dropped and counted; never synthesize captured.
		lateClock := timeoutClock.now
		status := timeoutMatcher.Deliver(&Attest{
			V: AttestSchemaV1, CorrelationID: timeoutID,
			Capture: Capture{PcapState: "captured"},
		}, lateClock.Add(time.Nanosecond))
		if status != DeliveryLate {
			t.Fatalf("window=%v late delivery status=%s", window, status)
		}
		select {
		case capture := <-timeoutPending.ResultChan():
			t.Fatalf("window=%v timeout must not synthesize/emit capture: %+v", window, capture)
		default:
		}
		if timeoutMatcher.TimeoutTotal != 1 || timeoutMatcher.LateTotal != 1 {
			t.Fatalf("window=%v timeout=%d late=%d want 1/1", window, timeoutMatcher.TimeoutTotal, timeoutMatcher.LateTotal)
		}

		// Delivery after deadline without a prior Sweep is also late/timeout,
		// not paired.
		lateMatcher, _ := NewMatcher(window)
		lateID := "44444444-4444-4444-8444-000000000005"
		latePending, _ := lateMatcher.Register(lateID, t0)
		status = lateMatcher.Deliver(&Attest{
			V: AttestSchemaV1, CorrelationID: lateID,
			Capture: Capture{PcapState: "captured"},
		}, t0.Add(window))
		if status != DeliveryLate {
			t.Fatalf("window=%v delivery at deadline status=%s", window, status)
		}
		select {
		case capture := <-latePending.ResultChan():
			t.Fatalf("window=%v late-after-deadline synthesized capture: %+v", window, capture)
		default:
		}
		if lateMatcher.TimeoutTotal != 1 || lateMatcher.LateTotal != 1 {
			t.Fatalf("window=%v late-without-sweep timeout=%d late=%d", window, lateMatcher.TimeoutTotal, lateMatcher.LateTotal)
		}
	}
}

func TestSidebandFakeClockWindowBoundsAndForgedCounters(t *testing.T) {
	if _, err := NewMatcher(MinWindow - time.Nanosecond); !errors.Is(err, ErrInvalidWindow) {
		t.Fatalf("below min window must fail: %v", err)
	}
	if _, err := NewMatcher(MaxWindow + time.Nanosecond); !errors.Is(err, ErrInvalidWindow) {
		t.Fatalf("above max window must fail: %v", err)
	}
	matcher, err := NewMatcher(0)
	if err != nil || matcher.Window() != DefaultWindow {
		t.Fatalf("default window: matcher=%+v err=%v", matcher, err)
	}
	clock := newFakeClock()
	// Forged shape: captured with suppression_id must never be accepted/paired.
	id, _ := NewCorrelationID()
	if _, err := matcher.Register(id, clock.now); err != nil {
		t.Fatal(err)
	}
	status := matcher.Deliver(&Attest{
		V: AttestSchemaV1, CorrelationID: id,
		Capture: Capture{PcapState: "captured", SuppressionID: "22222222-2222-4222-8222-222222222222"},
	}, clock.advance(time.Millisecond))
	if status != DeliveryForged || matcher.ForgedTotal != 1 {
		t.Fatalf("forged delivery status=%s forged=%d", status, matcher.ForgedTotal)
	}
	// Unknown correlation_id with valid shape is orphan.
	status = matcher.Deliver(&Attest{
		V: AttestSchemaV1, CorrelationID: "99999999-9999-4999-8999-999999999999",
		Capture: Capture{PcapState: "captured"},
	}, clock.advance(time.Millisecond))
	if status != DeliveryOrphan || matcher.OrphanTotal != 1 {
		t.Fatalf("orphan delivery status=%s orphan=%d", status, matcher.OrphanTotal)
	}
}
