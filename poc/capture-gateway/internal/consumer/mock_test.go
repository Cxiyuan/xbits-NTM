package consumer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
)

func readyFeed(t *testing.T, capacity int) *feed.Feed {
	t.Helper()
	item, err := feed.New("suricata", capacity)
	if err != nil {
		t.Fatalf("new feed: %v", err)
	}
	if err := item.Start(); err != nil {
		t.Fatalf("start feed: %v", err)
	}
	if err := item.Ready(); err != nil {
		t.Fatalf("ready feed: %v", err)
	}
	return item
}

func TestConsumerOnlyCountsIngestedFrames(t *testing.T) {
	item, err := feed.New("suricata", 8)
	if err != nil {
		t.Fatalf("feed: %v", err)
	}
	if err := item.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := item.Ready(); err != nil {
		t.Fatalf("ready: %v", err)
	}
	consumer, err := New(item, Options{})
	if err != nil {
		t.Fatalf("consumer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go consumer.Run(ctx)
	for _, sequence := range []uint64{1, 2, 4} {
		if err := item.Offer(feed.Frame{Timestamp: time.Now().UTC(), Sequence: sequence}); err != nil {
			t.Fatalf("offer %d: %v", sequence, err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for {
		if stats := consumer.Snapshot(); stats.Ingested == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("consumer did not ingest three frames: %+v", consumer.Snapshot())
		}
		time.Sleep(2 * time.Millisecond)
	}
	stats := consumer.Snapshot()
	// Continuity moved to the feed: the consumer must not fabricate gaps or
	// duplicates from sequence jumps.
	if stats.Missing != 0 || stats.Duplicate != 0 || stats.Gaps != 0 {
		t.Fatalf("consumer invented continuity data: %+v", stats)
	}
}

func TestStoppedConsumerLeavesQueueToDropLocally(t *testing.T) {
	item := readyFeed(t, 1)
	c, err := New(item, Options{Stopped: true})
	if err != nil {
		t.Fatalf("new consumer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	for sequence := uint64(0); sequence < 2; sequence++ {
		_ = item.Offer(feed.Frame{Sequence: sequence, Timestamp: time.Now()})
	}
	time.Sleep(20 * time.Millisecond)
	if snapshot := item.Snapshot(); snapshot.Drops == 0 {
		t.Fatalf("stopped consumer did not cause local drops: %+v", snapshot)
	}
	if err := c.SetOptions(Options{}); err != nil {
		t.Fatalf("resume: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for c.Snapshot().Ingested == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if c.Snapshot().Ingested == 0 {
		t.Fatal("consumer did not resume after stopped=false")
	}
}

func TestConsumerRejectsNegativePPS(t *testing.T) {
	item := readyFeed(t, 1)
	if _, err := New(item, Options{PPS: -1}); !errors.Is(err, ErrInvalidPPS) {
		t.Fatalf("error = %v, want ErrInvalidPPS", err)
	}
}
