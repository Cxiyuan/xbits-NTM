package envelope

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func r3Dir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_R3_PACKAGE")
	if dir == "" {
		dir = "/root/xbits-NTM/local-docs/research/item105-v0.7-impl-acceptance-pack-v1"
	}
	if _, err := os.Stat(filepath.Join(dir, "xbits.event.v1.schema.json")); err != nil {
		t.Skipf("r3 package not available at %s: %v", dir, err)
	}
	return dir
}

func TestB9CaptureNullAndNonObjectRejected(t *testing.T) {
	input := buildTestInput("suricata", "alert")
	input.Payload = []byte(`{"event_type":"alert"}`)
	event, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := Encode(event)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]any
	if err := json.Unmarshal(encoded, &top); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  any
	}{
		{"null", nil},
		{"array", []any{}},
		{"string", "captured"},
		{"number", 1},
	} {
		top["capture"] = tc.raw
		data, _ := json.Marshal(top)
		if _, err := ParseEvent(data); err == nil {
			t.Fatalf("capture:%s must be rejected", tc.name)
		}
	}
	// Object missing required pcap_state must be rejected.
	top["capture"] = map[string]any{"suppression_id": "22222222-2222-4222-8222-222222222222"}
	data, _ := json.Marshal(top)
	if _, err := ParseEvent(data); err == nil || !strings.Contains(err.Error(), "pcap_state") {
		t.Fatalf("capture missing pcap_state err=%v", err)
	}
	// Positive: valid capture object still parses.
	top["capture"] = map[string]any{"pcap_state": "captured"}
	data, _ = json.Marshal(top)
	if _, err := ParseEvent(data); err != nil {
		t.Fatalf("valid capture object rejected: %v", err)
	}
	// Non-alert routes still forbid capture even when null.
	meta := buildTestInput("zeek", "meta")
	meta.Payload = []byte(`{"event_type":"meta"}`)
	metaEvent, err := Build(meta)
	if err != nil {
		t.Fatal(err)
	}
	metaEncoded, _ := Encode(metaEvent)
	var metaTop map[string]any
	_ = json.Unmarshal(metaEncoded, &metaTop)
	metaTop["capture"] = nil
	data, _ = json.Marshal(metaTop)
	if _, err := ParseEvent(data); err == nil {
		t.Fatal("capture:null on zeek/meta must be rejected")
	}
}

func TestR3EventExamplesAndSchemaNegatives(t *testing.T) {
	r3 := r3Dir(t)
	examples, err := filepath.Glob(filepath.Join(r3, "examples", "event-*.json"))
	if err != nil || len(examples) == 0 {
		t.Fatalf("event examples missing: %v %v", examples, err)
	}
	if len(examples) != 10 {
		t.Fatalf("r3 event examples count=%d want 10", len(examples))
	}
	for _, path := range examples {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseEvent(data)
		if filepath.Base(path) == "event-suricata-eve.json" {
			// The second Suricata EVE stream/topic was removed; the frozen
			// contract example is intentionally no longer allowlisted.
			if err == nil || !strings.Contains(err.Error(), "allowlisted") {
				t.Fatalf("removed suricata/eve example must be rejected by allowlist, got %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s rejected: %v", filepath.Base(path), err)
		}
	}

	var manifest struct {
		Cases []struct {
			ID     string `json:"id"`
			Kind   string `json:"kind"`
			File   string `json:"file"`
			Schema string `json:"schema"`
		} `json:"cases"`
	}
	manifestData, err := os.ReadFile(filepath.Join(r3, "fixtures", "negative", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	schemaCases := 0
	for _, testCase := range manifest.Cases {
		if testCase.Schema != "xbits.event.v1.schema.json" || testCase.Kind != "schema" {
			continue
		}
		schemaCases++
		data, err := os.ReadFile(filepath.Join(r3, filepath.FromSlash(testCase.File)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseEvent(data); err == nil {
			t.Fatalf("%s schema negative unexpectedly parsed/validated", testCase.ID)
		}
	}
	if schemaCases == 0 {
		t.Fatal("no r3 event schema negative cases found")
	}
	// Semantic capture reason registry negatives are also enforced by our validator.
	for _, name := range []string{"event-capture-reason-unknown.json", "event-capture-reason-retired.json", "event-capture-reason-retired-file-content.json", "event-capture-reason-not-allowed.json"} {
		data, err := os.ReadFile(filepath.Join(r3, "fixtures", "negative", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseEvent(data); err == nil {
			t.Fatalf("%s must be rejected by reason registry/capture_failed allowlist", name)
		}
	}
	// Payload byte-exactness: malformed/incorrect payload bytes or sha fail.
	var ev map[string]any
	exampleData, _ := os.ReadFile(filepath.Join(r3, "examples", "event-zeek-meta.json"))
	_ = json.Unmarshal(exampleData, &ev)
	ev["payload_bytes"] = float64(1)
	mutated, _ := json.Marshal(ev)
	if _, err := ParseEvent(mutated); err == nil || !strings.Contains(err.Error(), "payload_bytes") {
		t.Fatalf("payload_bytes mismatch must reject, got %v", err)
	}
}
