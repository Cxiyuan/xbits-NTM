package envelope

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

func buildTestInput(engineName, stream string) BuildInput {
	route, _ := routing.NewTable().LookupRoute(engineName, stream)
	binding := routing.SourceBinding{
		SourceID: "src", ProbeID: "probe-review-01", Iface: "eth0",
		Engine: engineName, Stream: stream, PayloadSchemaVersion: route.PayloadSchemaPrefix + ".v" + majorForTest(route),
		InstanceID: engineName + "-01", CapturePointID: "cp-review-01", RunID: "run-1",
		Framing: routing.FramingNewline,
	}
	return BuildInput{
		Binding: binding, Route: route, Epoch: 7, Seq: 41,
		Now: time.Date(2026, 12, 14, 10, 0, 1, 123456000, time.UTC),
	}
}

func majorForTest(route routing.Route) string {
	if len(route.KnownMajorVersions) > 0 {
		return map[int]string{1: "1", 6: "6", 8: "8", 9: "9"}[route.KnownMajorVersions[0]]
	}
	return "1"
}

func TestBuildEncodeJSONPayloadByteLossless(t *testing.T) {
	payload := []byte("{\n  \"b\": 2, \"a\": 1, \"html\": \"<tag>&\\u0041\" }")
	input := buildTestInput("suricata", "alert")
	input.Payload = payload
	event, err := Build(input)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if event.PayloadBytes != len(payload) || event.Payload != string(payload) {
		t.Fatalf("payload changed: bytes=%d payload=%q", event.PayloadBytes, event.Payload)
	}
	if event.Capture != nil {
		t.Fatal("capture must be omitted without accepted attestation")
	}
	encoded, err := Encode(event)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	parsed, err := ParseEvent(encoded)
	if err != nil {
		t.Fatalf("parse generated event: %v", err)
	}
	if parsed.Payload != string(payload) || !bytes.Equal([]byte(parsed.Payload), payload) {
		t.Fatalf("json payload not byte-lossless after round trip")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &top); err != nil {
		t.Fatal(err)
	}
	if len(top) != 16 {
		t.Fatalf("top-level field count=%d want 16", len(top))
	}
	for _, forbidden := range []string{"capture_ts", "timestamp_source", "precision", "event_ts", "process_ts_utc_ns", "delivery_ts_utc_ns", "community_id"} {
		if _, exists := top[forbidden]; exists {
			t.Fatalf("timeline field %s must not appear in envelope", forbidden)
		}
	}
}

func TestBuildEncodeRawBase64AndCapture(t *testing.T) {
	raw := []byte{0x00, 0xff, 0x0a, 0x0d, 'G', 'E', 'T', ' ', 0x80}
	input := buildTestInput("zeek", "raw")
	input.Payload = raw
	event, err := Build(input)
	if err != nil {
		t.Fatalf("build raw: %v", err)
	}
	if event.Payload != base64.StdEncoding.EncodeToString(raw) {
		t.Fatalf("raw payload not canonical base64: %q", event.Payload)
	}
	if event.PayloadBytes != len(raw) {
		t.Fatalf("payload_bytes=%d want %d", event.PayloadBytes, len(raw))
	}
	encoded, err := Encode(event)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEvent(encoded)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(parsed.Payload)
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatalf("raw decoded mismatch: %x err=%v", decoded, err)
	}

	alert := buildTestInput("suricata", "alert")
	alert.Payload = []byte(`{"event_type":"alert"}`)
	suppressionID := "22222222-2222-4222-8222-222222222222"
	reason := "R_FALSE_POSITIVE_WEB_SCANNER"
	alert.Capture = CaptureFromAttest("pcap_suppressed", &suppressionID, &reason)
	alertEvent, err := Build(alert)
	if err != nil {
		t.Fatalf("build with capture: %v", err)
	}
	alertEncoded, err := Encode(alertEvent)
	if err != nil {
		t.Fatal(err)
	}
	parsedAlert, err := ParseEvent(alertEncoded)
	if err != nil {
		t.Fatal(err)
	}
	if parsedAlert.Capture == nil || parsedAlert.Capture.PcapState != "pcap_suppressed" ||
		parsedAlert.Capture.SuppressionID == nil || *parsedAlert.Capture.SuppressionID != suppressionID ||
		parsedAlert.Capture.ReasonCode == nil || *parsedAlert.Capture.ReasonCode != reason {
		t.Fatalf("capture block mismatch: %+v", parsedAlert.Capture)
	}
	// capture is forbidden on non-alert routes.
	meta := buildTestInput("suricata", "eve")
	meta.Payload = []byte(`{"event_type":"eve"}`)
	meta.Capture = CaptureFromAttest("captured", nil, nil)
	if _, err := Build(meta); err == nil {
		t.Fatal("capture on suricata/eve must be rejected")
	}
}

func TestBuildRejectsInvalidUTF8JSONAndUnknownMajor(t *testing.T) {
	input := buildTestInput("suricata", "eve")
	input.Payload = []byte{0xff, 0xfe}
	if _, err := Build(input); err == nil {
		t.Fatal("invalid UTF-8 json payload must be rejected")
	}
	badMajor := buildTestInput("suricata", "eve")
	badMajor.Binding.PayloadSchemaVersion = "suricata.eve.v99"
	badMajor.Payload = []byte(`{}`)
	if _, err := Build(badMajor); err == nil {
		t.Fatal("unknown schema major must be rejected")
	}
	badBindingEncoding := buildTestInput("zeek", "raw")
	badBindingEncoding.Binding.PayloadEncoding = "json"
	badBindingEncoding.Payload = []byte("raw")
	if _, err := Build(badBindingEncoding); err == nil {
		t.Fatal("binding/route encoding mismatch must be rejected")
	}
}

func TestEventSchemaSHA256Frozen(t *testing.T) {
	dir := r3Dir(t)
	data, err := os.ReadFile(filepath.Join(dir, "xbits.event.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	// The envelope schema standard properties must stay frozen.
	var schema struct {
		Required   []string               `json:"required"`
		Properties map[string]interface{} `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != "e853c21a6c2ed60a4b2b492a5517841b97d9d1d6551de9418dcae025aa2027d7" {
		t.Fatalf("event.v1 schema sha=%s want frozen e853c21a...", got)
	}
	want := []string{"v", "engine", "stream", "payload_schema_version", "payload_encoding", "payload_bytes", "payload_sha256", "epoch", "seq", "event_id", "priority", "ts", "probe_id", "iface", "keys", "payload"}
	if !reflect.DeepEqual(schema.Required, want) {
		t.Fatalf("schema required fields=%v want %v", schema.Required, want)
	}
	for _, forbidden := range []string{"capture_ts", "timestamp_source", "precision", "event_ts", "process_ts_utc_ns", "delivery_ts_utc_ns", "community_id"} {
		if _, exists := schema.Properties[forbidden]; exists {
			t.Fatalf("schema property %s must not exist", forbidden)
		}
	}
}
