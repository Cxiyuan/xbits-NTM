package queue

import (
	"errors"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

func TestDefaultLimitsAndInvalidLimits(t *testing.T) {
	defaults := DefaultLimits()
	if defaults[LaneSuricata].MaxBytes != 16777216 || defaults[LaneSuricata].MaxItems != 8192 ||
		defaults[LaneZeek].MaxBytes != 16777216 || defaults[LaneZeek].MaxItems != 8192 ||
		defaults[LaneNDPI].MaxBytes != 4194304 || defaults[LaneNDPI].MaxItems != 2048 ||
		defaults[LaneControl].MaxBytes != 2097152 || defaults[LaneControl].MaxItems != 1024 {
		t.Fatalf("unexpected defaults: %+v", defaults)
	}
	for _, bad := range []Limits{{MaxBytes: 0, MaxItems: 1}, {MaxBytes: 1, MaxItems: 0}, {MaxBytes: -1, MaxItems: 1}} {
		if _, err := NewManager(map[string]Limits{LaneSuricata: bad}); err == nil {
			t.Fatalf("invalid limits accepted: %+v", bad)
		}
	}
}

func TestPriorityEvictionAndRejectIncoming(t *testing.T) {
	manager, err := NewManager(map[string]Limits{
		LaneSuricata: {MaxBytes: 100, MaxItems: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	lowItem := func(seq int64) Item {
		return Item{Engine: "suricata", Stream: "eve", Priority: routing.PriorityLow, Seq: seq, Payload: []byte("1234567890")}
	}
	// Fill queue with two low-priority frames.
	if ok, err := manager.Enqueue(LaneSuricata, lowItem(1)); err != nil || !ok {
		t.Fatalf("enqueue low1: ok=%v err=%v", ok, err)
	}
	if ok, err := manager.Enqueue(LaneSuricata, lowItem(2)); err != nil || !ok {
		t.Fatalf("enqueue low2: ok=%v err=%v", ok, err)
	}
	// High-priority alert evicts oldest low-priority frame.
	high := Item{Engine: "suricata", Stream: "alert", Priority: routing.PriorityHigh, Seq: 3, Payload: []byte("alert")}
	if ok, err := manager.Enqueue(LaneSuricata, high); err != nil || !ok {
		t.Fatalf("enqueue high: ok=%v err=%v", ok, err)
	}
	snapshot, _ := manager.Snapshot(LaneSuricata)
	if snapshot.Depth != 2 || snapshot.DroppedTotal != 1 || snapshot.Evictions != 1 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	dropKey := DropKey{Engine: "suricata", Stream: "eve", Priority: routing.PriorityLow, Reason: "queue_full"}
	if snapshot.Dropped[dropKey] != 1 {
		t.Fatalf("missing drop breakdown: %+v", snapshot.Dropped)
	}
	// A low-priority incoming frame cannot evict the retained low/high frames.
	if ok, err := manager.Enqueue(LaneSuricata, lowItem(4)); err != nil || ok {
		t.Fatalf("low incoming should be rejected: ok=%v err=%v", ok, err)
	}
	snapshot, _ = manager.Snapshot(LaneSuricata)
	if snapshot.Depth != 2 || snapshot.Dropped[DropKey{Engine: "suricata", Stream: "eve", Priority: routing.PriorityLow, Reason: "queue_full"}] != 2 {
		t.Fatalf("low rejection not counted: %+v", snapshot)
	}
	// Dequeue order: high before low, FIFO within priority.
	first, ok := manager.Dequeue(LaneSuricata)
	if !ok || first.Seq != 3 || first.Priority != routing.PriorityHigh {
		t.Fatalf("first dequeue=%+v ok=%v", first, ok)
	}
	second, ok := manager.Dequeue(LaneSuricata)
	if !ok || second.Seq != 2 {
		t.Fatalf("second dequeue=%+v ok=%v", second, ok)
	}
	if _, ok := manager.Dequeue(LaneSuricata); ok {
		t.Fatal("queue should be empty")
	}
}

func TestByteLimitAndControlLaneAuditProtection(t *testing.T) {
	manager, err := NewManager(map[string]Limits{
		LaneNDPI:    {MaxBytes: 100, MaxItems: 10},
		LaneControl: {MaxBytes: 200, MaxItems: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Control metric normal fills first slot, then suppress_audit high.
	metric := Item{Engine: "gateway", Stream: "control_metric", Priority: routing.PriorityNormal, Seq: 1, Payload: []byte("metric")}
	audit1 := Item{Engine: "recorder", Stream: "suppress_audit", Priority: routing.PriorityHigh, Seq: 2, Payload: []byte("audit1")}
	audit2 := Item{Engine: "recorder", Stream: "suppress_audit", Priority: routing.PriorityHigh, Seq: 3, Payload: []byte("audit2")}
	if ok, err := manager.Enqueue(LaneControl, metric); err != nil || !ok {
		t.Fatalf("metric enqueue: ok=%v err=%v", ok, err)
	}
	if ok, err := manager.Enqueue(LaneControl, audit1); err != nil || !ok {
		t.Fatalf("audit1 enqueue: ok=%v err=%v", ok, err)
	}
	// High audit can evict lower-priority control_metric.
	if ok, err := manager.Enqueue(LaneControl, audit2); err != nil || !ok {
		t.Fatalf("audit2 enqueue: ok=%v err=%v", ok, err)
	}
	snapshot, _ := manager.Snapshot(LaneControl)
	if snapshot.Depth != 2 || snapshot.Dropped[DropKey{Engine: "gateway", Stream: "control_metric", Priority: routing.PriorityNormal, Reason: "queue_full"}] != 1 {
		t.Fatalf("audit should evict control_metric: %+v", snapshot)
	}
	// Third audit cannot be accepted and must return audit_acked=false style error.
	audit3 := Item{Engine: "recorder", Stream: "suppress_audit", Priority: routing.PriorityHigh, Seq: 4, Payload: []byte("audit3")}
	ok, err := manager.Enqueue(LaneControl, audit3)
	if ok || !errors.Is(err, ErrAuditNotAccepted) {
		t.Fatalf("full control audit: ok=%v err=%v", ok, err)
	}
	if manager.AuditRejectedTotal() != 1 {
		t.Fatalf("audit rejected total=%d", manager.AuditRejectedTotal())
	}
	// control_metric cannot evict suppress_audit.
	metric2 := Item{Engine: "gateway", Stream: "control_metric", Priority: routing.PriorityNormal, Seq: 5, Payload: []byte("metric2")}
	if ok, err := manager.Enqueue(LaneControl, metric2); err != nil || ok {
		t.Fatalf("metric2 should be rejected: ok=%v err=%v", ok, err)
	}
	// Engine data flood never evicts control lane items.
	for i := 0; i < 20; i++ {
		_, _ = manager.Enqueue(LaneNDPI, Item{Engine: "ndpi", Stream: "hint", Priority: routing.PriorityLow, Seq: int64(100 + i), Payload: []byte("ndpi-hint-payload-that-is-fairly-long-0123456789")})
	}
	controlSnapshot, _ := manager.Snapshot(LaneControl)
	if controlSnapshot.Depth != 2 {
		t.Fatalf("control lane evicted by data: %+v", controlSnapshot)
	}
	ndpiSnapshot, _ := manager.Snapshot(LaneNDPI)
	if ndpiSnapshot.DroppedTotal == 0 {
		t.Fatalf("ndpi flood should count drops: %+v", ndpiSnapshot)
	}
	if manager.DroppedTotal() != controlSnapshot.DroppedTotal+ndpiSnapshot.DroppedTotal {
		t.Fatalf("dropped_total mismatch: %d", manager.DroppedTotal())
	}
}

func TestB4AuditNotAcceptedCountsDropBeforeReturn(t *testing.T) {
	manager, err := NewManager(map[string]Limits{LaneControl: {MaxBytes: 64, MaxItems: 1}})
	if err != nil {
		t.Fatal(err)
	}
	audit := Item{Engine: "recorder", Stream: "suppress_audit", Priority: routing.PriorityHigh, Seq: 1, Payload: []byte("audit-1")}
	if ok, err := manager.Enqueue(LaneControl, audit); err != nil || !ok {
		t.Fatalf("first audit enqueue ok=%v err=%v", ok, err)
	}
	second := audit
	second.Seq = 2
	if ok, err := manager.Enqueue(LaneControl, second); ok || !errors.Is(err, ErrAuditNotAccepted) {
		t.Fatalf("second audit ok=%v err=%v", ok, err)
	}
	snapshot, _ := manager.Snapshot(LaneControl)
	key := DropKey{Engine: "recorder", Stream: "suppress_audit", Priority: routing.PriorityHigh, Reason: "queue_full"}
	if snapshot.DroppedTotal != 1 || snapshot.Dropped[key] != 1 {
		t.Fatalf("ErrAuditNotAccepted must count dropped_total/dropped_by_reason before returning: %+v", snapshot)
	}
	if manager.AuditRejectedTotal() != 1 {
		t.Fatalf("AuditRejectedTotal=%d", manager.AuditRejectedTotal())
	}
}
