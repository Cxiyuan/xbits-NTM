package queue

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestR3QueueDefaultsAndPriorityThresholds(t *testing.T) {
	r3 := os.Getenv("XBITS_R3_PACKAGE")
	if r3 == "" {
		r3 = "/root/xbits-NTM/local-docs/research/item105-v0.7-dataplane-batch1-review-r3"
	}
	data, err := os.ReadFile(filepath.Join(r3, "gateway-routing-v0.7.json"))
	if err != nil {
		t.Skipf("r3 package not available: %v", err)
	}
	var doc struct {
		QueuePolicy struct {
			SuggestedDefaults  map[string]Limits `json:"suggested_defaults"`
			PriorityThresholds struct {
				High        []string `json:"high"`
				Normal      []string `json:"normal"`
				Low         []string `json:"low"`
				ControlLane string   `json:"control_lane_priority"`
			} `json:"priority_thresholds"`
		} `json:"queue_policy"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	defaults := DefaultLimits()
	for lane, want := range doc.QueuePolicy.SuggestedDefaults {
		if defaults[lane] != want {
			t.Fatalf("queue default %s=%+v want %+v", lane, defaults[lane], want)
		}
	}
	if len(doc.QueuePolicy.SuggestedDefaults) != 4 {
		t.Fatalf("r3 queue lanes=%d want 4", len(doc.QueuePolicy.SuggestedDefaults))
	}
	// Control lane: suppress_audit high outranks control_metric normal.
	if doc.QueuePolicy.PriorityThresholds.ControlLane != "suppress_audit above control_metric; control lane never evicted by engine data" {
		t.Fatalf("control lane priority text drift: %q", doc.QueuePolicy.PriorityThresholds.ControlLane)
	}
	manager, err := NewManager(map[string]Limits{LaneControl: {MaxBytes: 1000, MaxItems: 1}})
	if err != nil {
		t.Fatal(err)
	}
	metric := Item{Engine: "gateway", Stream: "control_metric", Priority: "normal", Seq: 1, Payload: []byte("metric")}
	audit := Item{Engine: "recorder", Stream: "suppress_audit", Priority: "high", Seq: 2, Payload: []byte("audit")}
	if ok, err := manager.Enqueue(LaneControl, metric); err != nil || !ok {
		t.Fatalf("metric enqueue ok=%v err=%v", ok, err)
	}
	if ok, err := manager.Enqueue(LaneControl, audit); err != nil || !ok {
		t.Fatalf("audit should evict lower-priority control_metric: ok=%v err=%v", ok, err)
	}
	item, ok := manager.Dequeue(LaneControl)
	if !ok || item.Stream != "suppress_audit" {
		t.Fatalf("control lane priority order broken: %+v", item)
	}
}
