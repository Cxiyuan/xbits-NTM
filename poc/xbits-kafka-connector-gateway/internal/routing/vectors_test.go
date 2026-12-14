package routing

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type routingFixtureCase struct {
	ID            string `json:"id"`
	SourceBinding struct {
		Engine               string `json:"engine"`
		Stream               string `json:"stream"`
		PayloadSchemaVersion string `json:"payload_schema_version"`
		InstanceID           string `json:"instance_id"`
		CapturePointID       string `json:"capture_point_id"`
		PayloadEncoding      string `json:"payload_encoding"`
	} `json:"source_binding"`
	Expected struct {
		Result          string `json:"result"`
		Topic           string `json:"topic"`
		Priority        string `json:"priority"`
		PayloadEncoding string `json:"payload_encoding"`
		Reason          string `json:"reason"`
		Restricted      *bool  `json:"restricted"`
	} `json:"expected"`
}

type routingFixture struct {
	Cases       []routingFixtureCase      `json:"cases"`
	Topics      map[string]map[string]any `json:"topics"`
	QueuePolicy struct {
		PriorityThresholds struct {
			High   []string `json:"high"`
			Normal []string `json:"normal"`
			Low    []string `json:"low"`
		} `json:"priority_thresholds"`
	} `json:"queue_policy"`
}

func a2KafkaFixtureDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_A2_KAFKA_FIXTURES")
	if dir == "" {
		dir = "/root/xbits-notes/fixtures/a2-kafka"
	}
	if _, err := os.Stat(filepath.Join(dir, "routing-vectors.json")); err != nil {
		t.Skipf("a2-kafka fixtures not available at %s: %v", dir, err)
	}
	return dir
}

func framingForRoutingVector(engine, stream string) Framing {
	switch engine {
	case "suricata":
		if stream == "eve" {
			return FramingDatagram // draft binding fixture eve transport is unix_dgram_alternate
		}
		return FramingNewline
	case "zeek", "ndpi", "recorder", "gateway":
		return FramingLengthPrefixU32BE
	default:
		return FramingNewline
	}
}

func bindingForRoutingCase(testCase routingFixtureCase) SourceBinding {
	engine := testCase.SourceBinding.Engine
	stream := testCase.SourceBinding.Stream
	instanceID := testCase.SourceBinding.InstanceID
	capturePointID := testCase.SourceBinding.CapturePointID
	if capturePointID == "" {
		capturePointID = "cp-review-01"
	}
	return SourceBinding{
		SourceID:             "src-" + testCase.ID,
		ProbeID:              "probe-review-01",
		Iface:                "eth0",
		Engine:               engine,
		Stream:               stream,
		PayloadSchemaVersion: testCase.SourceBinding.PayloadSchemaVersion,
		InstanceID:           instanceID,
		CapturePointID:       capturePointID,
		Framing:              framingForRoutingVector(engine, stream),
		SocketPath:           fmt.Sprintf("/run/xbits/sockets/%s-%s-%s.sock", engine, instanceID, stream),
		PeerUID:              1001,
		PayloadEncoding:      testCase.SourceBinding.PayloadEncoding,
	}
}

func containsAnyString(values []any, want string) bool {
	for _, raw := range values {
		if text, ok := raw.(string); ok && text == want {
			return true
		}
	}
	return false
}

func TestRoutingVectorsFixtureMapping(t *testing.T) {
	dir := a2KafkaFixtureDir(t)
	data, err := os.ReadFile(filepath.Join(dir, "routing-vectors.json"))
	if err != nil {
		t.Fatalf("read routing-vectors.json: %v", err)
	}
	var fixture routingFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("decode routing-vectors.json: %v", err)
	}
	if len(fixture.Cases) == 0 {
		t.Fatal("routing-vectors fixture has no cases")
	}

	table := NewTable()
	admitted := 0
	routingRejected := 0
	for _, testCase := range fixture.Cases {
		binding := bindingForRoutingCase(testCase)
		switch testCase.Expected.Result {
		case "admitted":
			if err := ValidateBinding(binding, DefaultRoutes()); err != nil {
				t.Fatalf("%s admitted binding rejected: %v", testCase.ID, err)
			}
			route, ok := table.LookupRoute(binding.Engine, binding.Stream)
			if !ok {
				t.Fatalf("%s route %s/%s missing", testCase.ID, binding.Engine, binding.Stream)
			}
			if testCase.Expected.Topic != "" && route.Topic != testCase.Expected.Topic {
				t.Fatalf("%s topic=%q want %q", testCase.ID, route.Topic, testCase.Expected.Topic)
			}
			if testCase.Expected.Priority != "" && string(route.Priority) != testCase.Expected.Priority {
				t.Fatalf("%s priority=%q want %q", testCase.ID, route.Priority, testCase.Expected.Priority)
			}
			if testCase.Expected.PayloadEncoding != "" && route.PayloadEncoding != testCase.Expected.PayloadEncoding {
				t.Fatalf("%s encoding=%q want %q", testCase.ID, route.PayloadEncoding, testCase.Expected.PayloadEncoding)
			}
			if testCase.Expected.Restricted != nil && route.Restricted != *testCase.Expected.Restricted {
				t.Fatalf("%s restricted=%v want %v", testCase.ID, route.Restricted, *testCase.Expected.Restricted)
			}
			if !table.AllowsTopic(route.Topic) {
				t.Fatalf("%s route topic %q not allowlisted", testCase.ID, route.Topic)
			}
			// Cross-check with the fixture's topic metadata.
			if topicMeta, ok := fixture.Topics[route.Topic]; ok {
				if engines, ok := topicMeta["engines"].([]any); ok && len(engines) > 0 && !containsAnyString(engines, binding.Engine) {
					t.Fatalf("%s topic %q fixture engines %v missing %q", testCase.ID, route.Topic, engines, binding.Engine)
				}
				if streams, ok := topicMeta["streams"].([]any); ok && len(streams) > 0 && !containsAnyString(streams, binding.Stream) {
					t.Fatalf("%s topic %q fixture streams %v missing %q", testCase.ID, route.Topic, streams, binding.Stream)
				}
				if encoding, ok := topicMeta["payload_encoding"].(string); ok && encoding != route.PayloadEncoding {
					// xbits.control has a single json encoding; other topics too.
					t.Fatalf("%s topic %q fixture encoding=%q route=%q", testCase.ID, route.Topic, encoding, route.PayloadEncoding)
				}
				if lane, ok := topicMeta["queue_lane"].(string); ok && lane != route.QueueLane {
					t.Fatalf("%s topic %q fixture lane=%q route=%q", testCase.ID, route.Topic, lane, route.QueueLane)
				}
				switch priority := topicMeta["priority"].(type) {
				case string:
					if priority != string(route.Priority) {
						t.Fatalf("%s topic %q fixture priority=%q route=%q", testCase.ID, route.Topic, priority, route.Priority)
					}
				case map[string]any:
					if value, ok := priority[binding.Engine+"/"+binding.Stream].(string); ok && value != string(route.Priority) {
						t.Fatalf("%s topic %q fixture priority map=%q route=%q", testCase.ID, route.Topic, value, route.Priority)
					}
				}
			}
			admitted++
		case "rejected":
			reason := testCase.Expected.Reason
			switch reason {
			case "schema_major_unknown", "schema_version_missing", "stream_not_allowed_for_engine", "payload_encoding_mismatch":
				err := ValidateBinding(binding, DefaultRoutes())
				var validation *ValidationError
				if !errors.As(err, &validation) || validation.Reason != reason {
					t.Fatalf("%s expected reject reason %q, got %v", testCase.ID, reason, err)
				}
				routingRejected++
			default:
				// Non-routing boundary rejections (capture/keys/ingress meta) are
				// covered by ingress/sideband tests; skip here.
			}
		default:
			// rejected_by_schema cases are out of routing scope.
		}
	}
	if admitted == 0 || routingRejected == 0 {
		t.Fatalf("fixture coverage too low: admitted=%d rejected=%d", admitted, routingRejected)
	}

	// Verify priority_thresholds exactly describe our draft route table.
	thresholds := fixture.QueuePolicy.PriorityThresholds
	bands := []struct {
		name  string
		items []string
	}{
		{"high", thresholds.High},
		{"normal", thresholds.Normal},
		{"low", thresholds.Low},
	}
	seen := map[string]bool{}
	for _, band := range bands {
		for _, item := range band.items {
			parts := strings.SplitN(item, "/", 2)
			if len(parts) != 2 {
				t.Fatalf("invalid priority threshold entry %q", item)
			}
			route, ok := table.LookupRoute(parts[0], parts[1])
			if !ok {
				t.Fatalf("priority threshold route %q missing from routing table", item)
			}
			if string(route.Priority) != band.name {
				t.Fatalf("route %q priority=%q want band %q", item, route.Priority, band.name)
			}
			seen[item] = true
		}
	}
	for key := range DefaultRoutes() {
		if !seen[key] {
			t.Fatalf("route %q not present in fixture priority_thresholds", key)
		}
	}

	// Control lane inner priority: suppress_audit high above control_metric normal.
	auditRoute, ok := table.LookupRoute("recorder", "suppress_audit")
	if !ok || auditRoute.Priority != PriorityHigh || auditRoute.QueueLane != "control" {
		t.Fatalf("recorder/suppress_audit route=%+v ok=%v", auditRoute, ok)
	}
	metricRoute, ok := table.LookupRoute("gateway", "control_metric")
	if !ok || metricRoute.Priority != PriorityNormal || metricRoute.QueueLane != "control" {
		t.Fatalf("gateway/control_metric route=%+v ok=%v", metricRoute, ok)
	}

	// Topic allowlist: reserved raw namespaces are not provisioned and
	// xbits.zeek.weird must not exist.
	for topic := range fixture.Topics {
		if topic == "xbits.zeek.weird" {
			t.Fatal("fixture contains forbidden xbits.zeek.weird topic")
		}
		if topic == "xbits.raw.suricata" || topic == "xbits.raw.ndpi" {
			if table.AllowsTopic(topic) {
				t.Fatalf("reserved raw topic %q must not be allowlisted", topic)
			}
		}
	}
}
