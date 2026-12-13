package metrics

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestUnknownCounterMarshalsNull(t *testing.T) {
	payload, err := json.Marshal(struct {
		Value Counter `json:"value"`
	}{Value: Unknown()})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(payload) != `{"value":null}` {
		t.Fatalf("unknown counter = %s, want null", payload)
	}
}

func TestKnownZeroCounterMarshalsZero(t *testing.T) {
	payload, err := json.Marshal(struct {
		Value Counter `json:"value"`
	}{Value: Known(0)})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(payload) != `{"value":0}` {
		t.Fatalf("known zero counter = %s, want 0", payload)
	}
}

func TestCaptureSnapshotPreservesUnknownFields(t *testing.T) {
	snapshot := Snapshot{
		SchemaVersion: 1,
		GeneratedAt:   "2026-12-13T00:00:00Z",
		Capture: Capture{
			NSent:    Known(10),
			NWritten: Unknown(),
		},
		RuleRevision:      nil,
		CaptureContinuity: "UNKNOWN",
	}
	payload, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	text := string(payload)
	if !strings.Contains(text, `"n_sent":10`) {
		t.Fatalf("known counter missing from %s", text)
	}
	if !strings.Contains(text, `"n_written":null`) {
		t.Fatalf("unknown counter was not null: %s", text)
	}
	if !strings.Contains(text, `"rule_revision":null`) {
		t.Fatalf("unknown revision was not null: %s", text)
	}
}

func TestCounterAddStartsKnownAtDelta(t *testing.T) {
	counter := Unknown()
	counter.Add(3)
	if !counter.IsKnown() || counter.Value() != 3 {
		t.Fatalf("counter = known:%v value:%d, want known:true value:3", counter.IsKnown(), counter.Value())
	}
}
