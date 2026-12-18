package routing

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func r3PackageDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_R3_PACKAGE")
	if dir == "" {
		dir = "/root/xbits-NTM/local-docs/research/item105-v0.7-impl-acceptance-pack-v1"
	}
	if _, err := os.Stat(filepath.Join(dir, "gateway-routing-v0.7.json")); err != nil {
		t.Skipf("r3 package not available at %s: %v", dir, err)
	}
	return dir
}

func TestR3GatewayRoutingContractMapping(t *testing.T) {
	dir := r3PackageDir(t)
	var doc struct {
		Version       string `json:"version"`
		SourceStreams map[string]map[string]struct {
			Topic               string `json:"topic"`
			Priority            string `json:"priority"`
			PayloadEncoding     string `json:"payload_encoding"`
			PayloadSchemaPrefix string `json:"payload_schema_prefix"`
			Restricted          bool   `json:"restricted"`
			QueueLane           string `json:"queue_lane"`
		} `json:"source_streams"`
		Topics map[string]struct {
			RetentionClass string   `json:"retention_class"`
			Restricted     bool     `json:"restricted"`
			ConsumerRoles  []string `json:"consumer_roles"`
			DirectAccess   bool     `json:"direct_analyst_or_llm_access"`
		} `json:"topics"`
		RawTopicPolicy struct {
			Provisioned            []string `json:"provisioned_in_v1"`
			ReservedNotProvisioned []string `json:"reserved_not_provisioned"`
		} `json:"raw_topic_policy"`
		QueuePolicy struct {
			PriorityThresholds struct {
				High                []string `json:"high"`
				Normal              []string `json:"normal"`
				Low                 []string `json:"low"`
				ControlLanePriority string   `json:"control_lane_priority"`
			} `json:"priority_thresholds"`
		} `json:"queue_policy"`
		EngineOutputPaths struct {
			Suricata struct {
				SuricataEVENonAlertTypes []string `json:"suricata_eve_non_alert_types"`
				PcapLogEnabled           bool     `json:"pcap_log_enabled"`
			} `json:"suricata"`
		} `json:"engine_output_paths"`
		SourceIngressContract struct {
			NoIngressJSONWrapper bool   `json:"no_ingress_json_wrapper"`
			WireFormat           string `json:"wire_format"`
			Limits               struct {
				MaxPayloadBytes     int64 `json:"max_payload_bytes"`
				MaxFrameBytes       int64 `json:"max_frame_bytes"`
				MaxKafkaRecordBytes int64 `json:"max_kafka_record_bytes"`
			} `json:"limits"`
		} `json:"source_ingress_contract"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "gateway-routing-v0.7.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode r3 gateway-routing: %v", err)
	}
	// Aligned to item105-v0.7-impl-acceptance-pack-v1 (manifest 1e663d56...);
	// the superseded r3 review draft version remains accepted for fallback runs.
	if doc.Version != "0.7.0-impl-acceptance-pack-v1" && doc.Version != "0.7.0-batch1-review-r3" {
		t.Fatalf("unexpected r3 routing version %q", doc.Version)
	}
	table := NewTable()
	routeCount := 0
	for engine, streams := range doc.SourceStreams {
		for stream, expected := range streams {
			if engine == "suricata" && stream == "eve" {
				if _, ok := table.LookupRoute(engine, stream); ok {
					t.Fatal("removed suricata/eve route must not exist")
				}
				continue
			}
			route, ok := table.LookupRoute(engine, stream)
			if !ok {
				t.Fatalf("missing route %s/%s", engine, stream)
			}
			routeCount++
			if route.Topic != expected.Topic || string(route.Priority) != expected.Priority ||
				route.PayloadEncoding != expected.PayloadEncoding || route.PayloadSchemaPrefix != expected.PayloadSchemaPrefix ||
				route.Restricted != expected.Restricted || route.QueueLane != expected.QueueLane {
				t.Fatalf("route %s/%s=%+v expected=%+v", engine, stream, route, expected)
			}
			topicMeta, exists := doc.Topics[expected.Topic]
			if !exists {
				t.Fatalf("r3 topic missing for %s/%s: %s", engine, stream, expected.Topic)
			}
			if route.RetentionClass != topicMeta.RetentionClass {
				t.Fatalf("%s/%s retention=%q want %q", engine, stream, route.RetentionClass, topicMeta.RetentionClass)
			}
			if route.Restricted != topicMeta.Restricted {
				t.Fatalf("%s/%s topic restricted mismatch", engine, stream)
			}
			if len(topicMeta.ConsumerRoles) > 0 && !reflect.DeepEqual(route.ConsumerRoles, topicMeta.ConsumerRoles) {
				t.Fatalf("%s/%s consumer roles=%v want %v", engine, stream, route.ConsumerRoles, topicMeta.ConsumerRoles)
			}
		}
	}
	if routeCount != len(DefaultRoutes()) {
		t.Fatalf("r3 source_streams route count=%d local routes=%d", routeCount, len(DefaultRoutes()))
	}
	for topic := range doc.Topics {
		if topic == "xbits.suri.eve" {
			if table.AllowsTopic(topic) {
				t.Fatalf("removed topic %q must not be allowlisted", topic)
			}
			continue
		}
		if !table.AllowsTopic(topic) {
			t.Fatalf("r3 topic %q not allowlisted", topic)
		}
	}
	for _, topic := range doc.RawTopicPolicy.Provisioned {
		if !table.AllowsTopic(topic) {
			t.Fatalf("provisioned raw topic %q not allowlisted", topic)
		}
	}
	for _, topic := range doc.RawTopicPolicy.ReservedNotProvisioned {
		if table.AllowsTopic(topic) {
			t.Fatalf("reserved raw topic %q must not be allowlisted", topic)
		}
	}
	if table.AllowsTopic("xbits.zeek.weird") {
		t.Fatal("xbits.zeek.weird must not exist")
	}

	bands := map[string][]string{
		"high":   doc.QueuePolicy.PriorityThresholds.High,
		"normal": doc.QueuePolicy.PriorityThresholds.Normal,
		"low":    doc.QueuePolicy.PriorityThresholds.Low,
	}
	seen := map[string]bool{}
	for band, items := range bands {
		for _, item := range items {
			parts := strings.SplitN(item, "/", 2)
			if parts[0] == "suricata" && parts[1] == "eve" {
				continue
			}
			route, ok := table.LookupRoute(parts[0], parts[1])
			if !ok || string(route.Priority) != band {
				t.Fatalf("priority threshold %q band %s route=%+v ok=%v", item, band, route, ok)
			}
			seen[item] = true
		}
	}
	for key := range DefaultRoutes() {
		if !seen[key] {
			t.Fatalf("local route %q missing from r3 priority_thresholds", key)
		}
	}
	if !strings.Contains(doc.QueuePolicy.PriorityThresholds.ControlLanePriority, "suppress_audit above control_metric") {
		t.Fatalf("control lane priority wording mismatch: %q", doc.QueuePolicy.PriorityThresholds.ControlLanePriority)
	}

	if doc.SourceIngressContract.NoIngressJSONWrapper != true || !strings.Contains(doc.SourceIngressContract.WireFormat, "raw framed payload bytes only") {
		t.Fatalf("r3 ingress no-wrapper/wire format mismatch: %+v", doc.SourceIngressContract)
	}
	if doc.SourceIngressContract.Limits.MaxPayloadBytes != DefaultMaxPayloadBytes ||
		doc.SourceIngressContract.Limits.MaxFrameBytes != DefaultMaxFrameBytes ||
		doc.SourceIngressContract.Limits.MaxKafkaRecordBytes != MaxKafkaRecordBytes {
		t.Fatalf("r3 ingress limits mismatch: %+v", doc.SourceIngressContract.Limits)
	}
	if doc.EngineOutputPaths.Suricata.PcapLogEnabled {
		t.Fatal("r3 requires suricata pcap-log disabled")
	}
	// Owner decision: only the alert EVE output remains. The external r3
	// package may still describe the removed 17 non-alert types; the local
	// drift guard must accept alert-only and reject any second EVE type.
	if err := ValidateSuricataEVETypes([]string{"alert"}); err != nil {
		t.Fatalf("alert-only suricata eve types drift: %v", err)
	}
	if err := ValidateSuricataEVETypes([]string{"alert", "tls"}); err == nil {
		t.Fatal("extra non-alert eve type must fail drift guard")
	}
}

func TestDeriveInstanceIDR3Formula(t *testing.T) {
	got := DeriveInstanceID("probe-review-01", "eth0", "zeek", "meta")
	if !strings.HasPrefix(got, "inst_") || len(got) != len("inst_")+16 {
		t.Fatalf("derived instance id shape invalid: %q", got)
	}
	expected := DeriveInstanceID("probe-review-01", "eth0", "zeek", "meta")
	if got != expected {
		t.Fatal("derivation must be deterministic")
	}
	if got == DeriveInstanceID("probe-review-01", "eth0", "zeek", "raw") {
		t.Fatal("derivation must include stream")
	}
}
