package feed

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBoundedQueueDropsWithoutBlocking(t *testing.T) {
	item, err := New("suricata", 1)
	if err != nil {
		t.Fatalf("new feed: %v", err)
	}
	if err := item.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := item.Ready(); err != nil {
		t.Fatalf("ready: %v", err)
	}
	started := time.Now()
	if err := item.Offer(Frame{Timestamp: time.Now(), Sequence: 1}); err != nil {
		t.Fatalf("first offer: %v", err)
	}
	if err := item.Offer(Frame{Timestamp: time.Now(), Sequence: 2}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("second offer = %v, want ErrQueueFull", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("full queue blocked for %s", elapsed)
	}
	snapshot := item.Snapshot()
	if snapshot.QueueDepth != 1 || snapshot.Drops != 1 {
		t.Fatalf("snapshot = %+v, want depth 1 drop 1", snapshot)
	}
	frame, err := item.Next(context.Background())
	if err != nil || frame.Sequence != 1 {
		t.Fatalf("next = %+v, %v", frame, err)
	}
}

func TestFailedFeedCannotStallAnotherFeed(t *testing.T) {
	failed, err := New("zeek", 1)
	if err != nil {
		t.Fatalf("new failed feed: %v", err)
	}
	healthy, err := New("ndpi", 1)
	if err != nil {
		t.Fatalf("new healthy feed: %v", err)
	}
	failed.Fail(errors.New("socket unavailable"))
	if err := healthy.Start(); err != nil {
		t.Fatalf("healthy start: %v", err)
	}
	if err := healthy.Ready(); err != nil {
		t.Fatalf("healthy ready: %v", err)
	}
	if err := failed.Offer(Frame{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("failed offer = %v, want ErrClosed", err)
	}
	if err := healthy.Offer(Frame{Timestamp: time.Now()}); err != nil {
		t.Fatalf("healthy offer: %v", err)
	}
}

func TestRestartAndGapCounters(t *testing.T) {
	item, err := New("recorder", 1)
	if err != nil {
		t.Fatalf("new feed: %v", err)
	}
	item.RecordRestart()
	item.RecordGap()
	snapshot := item.Snapshot()
	if snapshot.RestartCount != 1 || snapshot.GapCount != 1 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
}

// TestNoteFilteredAdvancesWithoutFabricatingGaps is the positive case: frames
// dropped by the data-plane filter advance the expectation silently.
func TestNoteFilteredAdvancesWithoutFabricatingGaps(t *testing.T) {
	item, err := New("suricata", 8)
	if err != nil {
		t.Fatalf("feed: %v", err)
	}
	// 12 frames, odd delivered, even filtered.
	for sequence := uint64(1); sequence <= 12; sequence++ {
		if sequence%2 == 1 {
			item.NoteDelivered(sequence)
		} else {
			item.NoteFiltered(sequence)
		}
	}
	snapshot := item.Snapshot()
	if snapshot.MissingSeq != 0 || snapshot.DupSeq != 0 || snapshot.GapCount != 0 {
		t.Fatalf("filtered frames produced continuity noise: %+v", snapshot)
	}
	if snapshot.FilteredSkip != 6 {
		t.Fatalf("expected_advanced_by_filter = %d, want 6", snapshot.FilteredSkip)
	}
}

// TestNoteDeliveredStillReportsRealGaps is the negative case: a frame that was
// neither delivered nor filtered must stay visible as a gap.
func TestNoteDeliveredStillReportsRealGaps(t *testing.T) {
	item, err := New("suricata", 8)
	if err != nil {
		t.Fatalf("feed: %v", err)
	}
	for _, sequence := range []uint64{1, 2, 4} {
		item.NoteDelivered(sequence)
	}
	snapshot := item.Snapshot()
	if snapshot.MissingSeq != 1 || snapshot.GapCount != 1 {
		t.Fatalf("real gap was swallowed: %+v", snapshot)
	}
	// expected is 5 after delivering 1, 2 and 4: filtering 5 and 6 is contiguous
	// and must not change the single real gap at 3.
	item.NoteFiltered(5)
	item.NoteFiltered(6)
	snapshot = item.Snapshot()
	if snapshot.MissingSeq != 1 || snapshot.GapCount != 1 {
		t.Fatalf("contiguous filtered frames changed the gap count: %+v", snapshot)
	}
}

func TestNoteMatchedDeliveryCountsOnlyDeliveredMatches(t *testing.T) {
	item, err := New("suricata", 8)
	if err != nil {
		t.Fatalf("feed: %v", err)
	}
	for index := 0; index < 3; index++ {
		item.NoteMatchedDelivery()
	}
	item.NoteFiltered(100)
	if got := item.Snapshot().MatchedDelivered; got != 3 {
		t.Fatalf("delivered_by_filter = %d, want 3", got)
	}
}
