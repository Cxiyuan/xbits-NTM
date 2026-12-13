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
