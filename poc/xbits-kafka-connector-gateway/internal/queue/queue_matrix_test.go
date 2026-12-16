package queue

import (
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/scope"
)

func TestQueueBoundedPerLaneDropCounters(t *testing.T) {
	manager, err := NewManager(map[string]Limits{
		LaneSuricata: {MaxBytes: 100, MaxItems: 2},
		LaneZeek:     {MaxBytes: 100, MaxItems: 2},
		LaneNDPI:     {MaxBytes: 100, MaxItems: 2},
		LaneControl:  {MaxBytes: 100, MaxItems: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	lanes := []struct {
		lane     string
		engine   string
		stream   string
		priority routing.Priority
	}{
		{LaneSuricata, "suricata", "alert", routing.PriorityHigh},
		{LaneZeek, "zeek", "meta", routing.PriorityNormal},
		{LaneNDPI, "ndpi", "hint", routing.PriorityLow},
		{LaneControl, "gateway", "control_metric", routing.PriorityNormal},
	}
	for _, tc := range lanes {
		item := func(seq int64) Item {
			return Item{Engine: tc.engine, Stream: tc.stream, Priority: tc.priority, Seq: seq, Payload: []byte("1234567890")}
		}
		if ok, err := manager.Enqueue(tc.lane, item(1)); err != nil || !ok {
			t.Fatalf("%s seq1: ok=%v err=%v", tc.lane, ok, err)
		}
		if ok, err := manager.Enqueue(tc.lane, item(2)); err != nil || !ok {
			t.Fatalf("%s seq2: ok=%v err=%v", tc.lane, ok, err)
		}
		if ok, err := manager.Enqueue(tc.lane, item(3)); err != nil || ok {
			t.Fatalf("%s seq3 should be rejected on full bounded queue: ok=%v err=%v", tc.lane, ok, err)
		}
		snapshot, ok := manager.Snapshot(tc.lane)
		if !ok {
			t.Fatalf("%s missing snapshot", tc.lane)
		}
		if snapshot.Depth != 2 || snapshot.Bytes != 20 || snapshot.Limits.MaxItems != 2 || snapshot.Limits.MaxBytes != 100 {
			t.Fatalf("%s snapshot=%+v", tc.lane, snapshot)
		}
		dropKey := DropKey{Engine: tc.engine, Stream: tc.stream, Priority: tc.priority, Reason: "queue_full"}
		if snapshot.DroppedTotal != 1 || snapshot.Dropped[dropKey] != 1 {
			t.Fatalf("%s drop counters=%+v total=%d", tc.lane, snapshot.Dropped, snapshot.DroppedTotal)
		}
		// FIFO within same priority; no blocking.
		first, ok := manager.Dequeue(tc.lane)
		if !ok || first.Seq != 1 {
			t.Fatalf("%s first dequeue=%+v ok=%v", tc.lane, first, ok)
		}
		second, ok := manager.Dequeue(tc.lane)
		if !ok || second.Seq != 2 {
			t.Fatalf("%s second dequeue=%+v ok=%v", tc.lane, second, ok)
		}
	}
}

func TestQueueFullDropsLowestPriorityAndNeverQueuedHigher(t *testing.T) {
	// "queue_full" is the local draft drop reason label; r3 queue_policy defines
	// dropped_total{engine,stream,priority,reason} without a closed reason enum.
	manager, err := NewManager(map[string]Limits{
		LaneSuricata: {MaxBytes: 1000, MaxItems: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	low := func(seq int64) Item {
		return Item{Engine: "suricata", Stream: "eve", Priority: routing.PriorityLow, Seq: seq, Payload: []byte("low")}
	}
	normal := func(seq int64) Item {
		return Item{Engine: "suricata", Stream: "eve", Priority: routing.PriorityNormal, Seq: seq, Payload: []byte("normal")}
	}
	high := func(seq int64) Item {
		return Item{Engine: "suricata", Stream: "alert", Priority: routing.PriorityHigh, Seq: seq, Payload: []byte("high")}
	}
	for _, item := range []Item{low(1), normal(2), low(3)} {
		if ok, err := manager.Enqueue(LaneSuricata, item); err != nil || !ok {
			t.Fatalf("initial enqueue %+v: ok=%v err=%v", item, ok, err)
		}
	}
	// Incoming high-priority alert evicts the oldest lowest-priority queued item.
	if ok, err := manager.Enqueue(LaneSuricata, high(4)); err != nil || !ok {
		t.Fatalf("high enqueue: ok=%v err=%v", ok, err)
	}
	snapshot, _ := manager.Snapshot(LaneSuricata)
	lowDropKey := DropKey{Engine: "suricata", Stream: "eve", Priority: routing.PriorityLow, Reason: "queue_full"}
	if snapshot.Depth != 3 || snapshot.DroppedTotal != 1 || snapshot.Dropped[lowDropKey] != 1 {
		t.Fatalf("after high eviction snapshot=%+v", snapshot)
	}

	// Incoming low-priority frame cannot evict any already-queued frame; it is
	// dropped and counted, existing high/normal/low entries remain untouched.
	if ok, err := manager.Enqueue(LaneSuricata, low(5)); err != nil || ok {
		t.Fatalf("low incoming on full queue should drop: ok=%v err=%v", ok, err)
	}
	snapshot, _ = manager.Snapshot(LaneSuricata)
	if snapshot.Depth != 3 || snapshot.DroppedTotal != 2 || snapshot.Dropped[lowDropKey] != 2 {
		t.Fatalf("after low drop snapshot=%+v", snapshot)
	}
	// High and normal frames were never dropped; dequeue order is high then normal then low.
	wantOrder := []int64{4, 2, 3}
	for _, wantSeq := range wantOrder {
		item, ok := manager.Dequeue(LaneSuricata)
		if !ok || item.Seq != wantSeq {
			t.Fatalf("dequeue=%+v want seq %d", item, wantSeq)
		}
	}
	if _, ok := manager.Dequeue(LaneSuricata); ok {
		t.Fatal("queue should be empty")
	}
}

func TestQueueEnqueueDoesNotBlock(t *testing.T) {
	manager, err := NewManager(map[string]Limits{
		LaneNDPI: {MaxBytes: 64, MaxItems: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 500; i++ {
			_, _ = manager.Enqueue(LaneNDPI, Item{
				Engine: "ndpi", Stream: "hint", Priority: routing.PriorityLow,
				Seq: int64(i + 1), Payload: []byte("ndpi-hint-payload-longer-than-limit-0123456789"),
			})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Enqueue blocked under queue pressure")
	}
	snapshot, _ := manager.Snapshot(LaneNDPI)
	if snapshot.Depth > 2 || snapshot.Bytes > 64 {
		t.Fatalf("queue exceeded bounds: %+v", snapshot)
	}
	if snapshot.DroppedTotal == 0 {
		t.Fatalf("expected drops to be counted: %+v", snapshot)
	}
}

func TestAdmissionSeqConsumedOnQueueDropNotReused(t *testing.T) {
	root := t.TempDir()
	scopeManager, err := scope.NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	key := scope.ScopeKey{ProbeID: "probe-review-01", Iface: "eth0", Engine: "suricata", InstanceID: "suri-01", Stream: "eve"}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if err := scopeManager.Initialize(now); err != nil {
		t.Fatal(err)
	}
	if _, err := scopeManager.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := scopeManager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	queueManager, err := NewManager(map[string]Limits{
		LaneSuricata: {MaxBytes: 100, MaxItems: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	var allocated []int64
	allocate := func() int64 {
		t.Helper()
		_, seq, err := scopeManager.NextSeq(key, "conn-1", now)
		if err != nil {
			t.Fatalf("NextSeq: %v", err)
		}
		allocated = append(allocated, seq)
		return seq
	}

	seq1 := allocate()
	if ok, err := queueManager.Enqueue(LaneSuricata, Item{
		Engine: "suricata", Stream: "eve", Priority: routing.PriorityLow, Seq: seq1, Payload: []byte("low1"),
	}); err != nil || !ok {
		t.Fatalf("enqueue seq1: ok=%v err=%v", ok, err)
	}
	seq2 := allocate()
	// High-priority item evicts low seq1; both seq1 (dropped) and seq2 (queued)
	// were already consumed at admission and must not be reused.
	if ok, err := queueManager.Enqueue(LaneSuricata, Item{
		Engine: "suricata", Stream: "alert", Priority: routing.PriorityHigh, Seq: seq2, Payload: []byte("high2"),
	}); err != nil || !ok {
		t.Fatalf("enqueue seq2: ok=%v err=%v", ok, err)
	}
	seq3 := allocate()
	// Queue is full with high seq2: low seq3 is dropped after admission; its seq
	// is consumed and must not be reused either.
	if ok, err := queueManager.Enqueue(LaneSuricata, Item{
		Engine: "suricata", Stream: "eve", Priority: routing.PriorityLow, Seq: seq3, Payload: []byte("low3"),
	}); err != nil || ok {
		t.Fatalf("enqueue seq3 should be dropped: ok=%v err=%v", ok, err)
	}
	seq4 := allocate()

	if want := []int64{1, 2, 3, 4}; len(allocated) != len(want) || allocated[0] != 1 || allocated[1] != 2 || allocated[2] != 3 || allocated[3] != 4 {
		t.Fatalf("allocated seqs=%v want %v", allocated, want)
	}
	if seq4 != 4 {
		t.Fatalf("seq4=%d", seq4)
	}
	status, _ := scopeManager.Status(key)
	if status.LastSeq != 4 {
		t.Fatalf("checkpoint last_seq=%d want 4", status.LastSeq)
	}
	snapshot, _ := queueManager.Snapshot(LaneSuricata)
	if snapshot.Depth != 1 || snapshot.Bytes != int64(len("high2")) {
		t.Fatalf("queue snapshot=%+v", snapshot)
	}
	if snapshot.DroppedTotal != 2 {
		t.Fatalf("dropped_total=%d want 2 (evicted seq1 + rejected seq3)", snapshot.DroppedTotal)
	}
	item, ok := queueManager.Dequeue(LaneSuricata)
	if !ok || item.Seq != seq2 || item.Priority != routing.PriorityHigh {
		t.Fatalf("queued high item=%+v ok=%v", item, ok)
	}
}
