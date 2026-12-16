// Package envelope implements the r3 xbits.event.v1 (16 required fields,
// schema sha e853c21a...) builder, encoder and strict validator. The gateway
// never parses payload JSON;
// payload_bytes/payload_sha256 are computed over exact source bytes. r3 keeps
// the legacy envelope unchanged and does not add timeline fields to Kafka.
package envelope

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

const SchemaV1 = "xbits.event.v1"

var (
	uuidPattern          = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	schemaVersionPattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]+\.v[1-9][0-9]*$`)
	sha256Pattern        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	probePattern         = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
	ifacePattern         = regexp.MustCompile(`^[A-Za-z0-9_.:@+-]+$`)
	utcStampPattern      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)
	base64Pattern        = regexp.MustCompile(`^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)
	reasonPattern        = regexp.MustCompile(`^R_[A-Z0-9_]+$`)
)

var r3ActiveReasons = map[string]struct{}{
	"R_PROTOCOL_OUT_OF_SCOPE": {}, "R_PROTOCOL_DEFERRED": {}, "R_ANALYZER_UNAVAILABLE": {},
	"R_ANALYZER_RECORD_MISSING": {}, "R_ENCRYPTED_CONTENT": {}, "R_REASSEMBLY_INCOMPLETE": {},
	"R_CAPTURE_LOSS": {}, "R_MALFORMED_RECORD": {}, "R_FIELD_STRUCTURALLY_ABSENT": {},
	"R_FIELD_NOT_APPLICABLE": {}, "R_OBJECT_PENDING": {}, "R_OBJECT_UPLOAD_FAILED": {},
	"R_OBJECT_MISSING": {}, "R_OBJECT_TRUNCATED": {}, "R_OBJECT_BACKPRESSURE": {},
	"R_MATCH_SPAN_UNAVAILABLE": {}, "R_MATCH_SPAN_AMBIGUOUS": {}, "R_RAW_CREDENTIAL_ACCESS": {},
	"R_C20_TRUNCATED_NOT_APPLICABLE": {}, "R_C20_MALFORMED_NOT_APPLICABLE": {},
	"R_C20_ENCRYPTED_NOT_APPLICABLE": {}, "R_C20_ANALYZER_UNAVAILABLE_NOT_APPLICABLE": {},
	"R_FIELD_ENUM_UNKNOWN": {}, "R_FIELD_DECODE_UNSUPPORTED": {}, "R_FALSE_POSITIVE_WEB_SCANNER": {},
}
var r3RetiredReasons = map[string]struct{}{"R_HEADER_REDACTION_FAILED": {}, "R_FILE_CONTENT_DECISION_PENDING": {}}
var r3CaptureFailedAllowed = map[string]struct{}{
	"R_CAPTURE_LOSS": {}, "R_OBJECT_BACKPRESSURE": {}, "R_OBJECT_UPLOAD_FAILED": {},
	"R_OBJECT_MISSING": {}, "R_OBJECT_TRUNCATED": {},
}

// Keys is the strict keys object (only capture_point_id, engine_instance_id,
// optional run_id; protocol keys/credentials forbidden).
type Keys struct {
	CapturePointID   string `json:"capture_point_id"`
	EngineInstanceID string `json:"engine_instance_id"`
	RunID            string `json:"run_id,omitempty"`
}

// Capture is the optional suricata/alert capture block (no correlation_id).
type Capture struct {
	PcapState     string  `json:"pcap_state"`
	SuppressionID *string `json:"suppression_id,omitempty"`
	ReasonCode    *string `json:"reason_code,omitempty"`
}

// Event is the r3 xbits.event.v1 16-field envelope.
type Event struct {
	V                    string           `json:"v"`
	Engine               string           `json:"engine"`
	Stream               string           `json:"stream"`
	PayloadSchemaVersion string           `json:"payload_schema_version"`
	PayloadEncoding      string           `json:"payload_encoding"`
	PayloadBytes         int              `json:"payload_bytes"`
	PayloadSHA256        string           `json:"payload_sha256"`
	Epoch                int64            `json:"epoch"`
	Seq                  int64            `json:"seq"`
	EventID              string           `json:"event_id"`
	Priority             routing.Priority `json:"priority"`
	TS                   string           `json:"ts"`
	ProbeID              string           `json:"probe_id"`
	Iface                string           `json:"iface"`
	Keys                 Keys             `json:"keys"`
	Capture              *Capture         `json:"capture,omitempty"`
	Payload              string           `json:"payload"`
}

// ParseEvent strictly parses and validates one r3 xbits.event.v1 envelope.
func ParseEvent(data []byte) (*Event, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("event envelope is not valid UTF-8 JSON")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, err
	}
	requiredTop := []string{"v", "engine", "stream", "payload_schema_version", "payload_encoding", "payload_bytes", "payload_sha256", "epoch", "seq", "event_id", "priority", "ts", "probe_id", "iface", "keys", "payload"}
	allowedTop := map[string]bool{"v": true, "engine": true, "stream": true, "payload_schema_version": true, "payload_encoding": true, "payload_bytes": true, "payload_sha256": true, "epoch": true, "seq": true, "event_id": true, "priority": true, "ts": true, "probe_id": true, "iface": true, "keys": true, "capture": true, "payload": true}
	for _, field := range requiredTop {
		if _, ok := top[field]; !ok {
			return nil, fmt.Errorf("missing required field %s", field)
		}
	}
	for key := range top {
		if !allowedTop[key] {
			return nil, fmt.Errorf("unexpected top-level property %s", key)
		}
	}
	var ev Event
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&ev); err != nil {
		return nil, err
	}
	if err := ValidateEvent(&ev, top); err != nil {
		return nil, err
	}
	return &ev, nil
}

// ValidateEvent validates the r3 16-field envelope and optional capture/keys rules.
func ValidateEvent(ev *Event, rawTop map[string]json.RawMessage) error {
	if ev == nil {
		return errors.New("nil event")
	}
	if ev.V != SchemaV1 {
		return errors.New("event v must be xbits.event.v1")
	}
	route, ok := routing.DefaultRoutes()[ev.Engine+"/"+ev.Stream]
	if !ok {
		return fmt.Errorf("engine/stream not allowlisted: %s/%s", ev.Engine, ev.Stream)
	}
	// payload_schema_version: explicit, format and known major per route.
	if len(ev.PayloadSchemaVersion) == 0 || len(ev.PayloadSchemaVersion) > 128 || !schemaVersionPattern.MatchString(ev.PayloadSchemaVersion) {
		return fmt.Errorf("payload_schema_version invalid: %q", ev.PayloadSchemaVersion)
	}
	if err := routing.ValidatePayloadSchemaVersion(ev.PayloadSchemaVersion, route); err != nil {
		return err
	}
	if ev.PayloadEncoding != route.PayloadEncoding {
		return fmt.Errorf("payload_encoding %q != route %q", ev.PayloadEncoding, route.PayloadEncoding)
	}
	if ev.Priority != route.Priority {
		return fmt.Errorf("priority %q != route %q", ev.Priority, route.Priority)
	}
	if ev.PayloadBytes < 0 || ev.PayloadBytes > routing.DefaultMaxPayloadBytes {
		return errors.New("payload_bytes out of range")
	}
	if !sha256Pattern.MatchString(ev.PayloadSHA256) {
		return errors.New("payload_sha256 must be 64 lowercase hex")
	}
	var exact []byte
	switch ev.PayloadEncoding {
	case "json":
		if !utf8.ValidString(ev.Payload) {
			return errors.New("json payload must be lossless UTF-8 string")
		}
		exact = []byte(ev.Payload)
	case "raw_base64":
		if !base64Pattern.MatchString(ev.Payload) {
			return errors.New("raw_base64 payload must be canonical padded base64")
		}
		decoded, err := base64.StdEncoding.DecodeString(ev.Payload)
		if err != nil {
			return errors.New("raw_base64 payload decode failed")
		}
		exact = decoded
	}
	if len(exact) != ev.PayloadBytes {
		return fmt.Errorf("payload_bytes=%d != exact payload bytes %d", ev.PayloadBytes, len(exact))
	}
	sum := sha256.Sum256(exact)
	if hex.EncodeToString(sum[:]) != ev.PayloadSHA256 {
		return errors.New("payload_sha256 does not match exact payload bytes")
	}
	if ev.Epoch < 1 || ev.Seq < 1 || ev.Epoch > 9007199254740991 || ev.Seq > 9007199254740991 {
		return errors.New("epoch/seq out of range")
	}
	if !uuidPattern.MatchString(ev.EventID) {
		return errors.New("event_id must be UUID")
	}
	if !utcStampPattern.MatchString(ev.TS) {
		return errors.New("ts must be UTC timestamp")
	}
	if _, err := time.Parse(time.RFC3339Nano, ev.TS); err != nil {
		return errors.New("ts invalid date-time")
	}
	if len(ev.ProbeID) < 1 || len(ev.ProbeID) > 128 || !probePattern.MatchString(ev.ProbeID) {
		return errors.New("probe_id invalid")
	}
	if len(ev.Iface) < 1 || len(ev.Iface) > 64 || !ifacePattern.MatchString(ev.Iface) {
		return errors.New("iface invalid")
	}
	// keys shape: only capture_point_id, engine_instance_id, optional run_id.
	if rawTop != nil {
		var rawKeys map[string]json.RawMessage
		if err := json.Unmarshal(rawTop["keys"], &rawKeys); err != nil {
			return errors.New("keys must be object")
		}
		for key := range rawKeys {
			if key != "capture_point_id" && key != "engine_instance_id" && key != "run_id" {
				return fmt.Errorf("keys additional property forbidden: %s", key)
			}
		}
		if _, ok := rawKeys["capture_point_id"]; !ok {
			return errors.New("keys missing capture_point_id")
		}
		if _, ok := rawKeys["engine_instance_id"]; !ok {
			return errors.New("keys missing engine_instance_id")
		}
	}
	for name, value := range map[string]string{
		"capture_point_id": ev.Keys.CapturePointID, "engine_instance_id": ev.Keys.EngineInstanceID, "run_id": ev.Keys.RunID,
	} {
		if value == "" && name == "run_id" {
			continue
		}
		if len(value) < 1 || len(value) > 128 || !probePattern.MatchString(value) {
			return fmt.Errorf("keys.%s invalid", name)
		}
	}
	// capture optional only on suricata/alert; correlation_id forbidden.
	// When present in JSON it must be an object with required pcap_state;
	// capture:null and non-object values are rejected (never skipped).
	if ev.Engine != "suricata" || ev.Stream != "alert" {
		if ev.Capture != nil {
			return errors.New("capture only allowed on suricata/alert")
		}
		if rawTop != nil {
			if _, exists := rawTop["capture"]; exists {
				return errors.New("capture only allowed on suricata/alert")
			}
		}
	} else {
		var rawCapture map[string]json.RawMessage
		if rawTop != nil {
			if rawCaptureJSON, exists := rawTop["capture"]; exists {
				trimmed := bytes.TrimSpace(rawCaptureJSON)
				if len(trimmed) == 0 || trimmed[0] != '{' {
					return errors.New("capture must be object")
				}
				if err := json.Unmarshal(trimmed, &rawCapture); err != nil || rawCapture == nil {
					return errors.New("capture must be object")
				}
				for key := range rawCapture {
					if key != "pcap_state" && key != "suppression_id" && key != "reason_code" {
						return fmt.Errorf("capture additional property forbidden: %s", key)
					}
				}
				if _, ok := rawCapture["pcap_state"]; !ok {
					return errors.New("capture missing pcap_state")
				}
				if ev.Capture == nil {
					return errors.New("capture must be object")
				}
			}
		}
		if ev.Capture != nil {
			if err := ValidateCapture(ev.Capture, rawCapture); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateCapture validates the optional capture block shape and r3 reason
// registry/allowlist rules.
func ValidateCapture(capture *Capture, rawCapture map[string]json.RawMessage) error {
	if capture == nil {
		if rawCapture != nil {
			return errors.New("capture must be object")
		}
		return nil
	}
	hasSupp := capture.SuppressionID != nil
	hasReason := capture.ReasonCode != nil
	if rawCapture != nil {
		_, hasSupp = rawCapture["suppression_id"]
		_, hasReason = rawCapture["reason_code"]
	}
	switch capture.PcapState {
	case "pcap_suppressed":
		if !hasSupp || capture.SuppressionID == nil || !uuidPattern.MatchString(*capture.SuppressionID) {
			return errors.New("pcap_suppressed requires suppression_id string UUID")
		}
		if !hasReason || capture.ReasonCode == nil || !reasonPattern.MatchString(*capture.ReasonCode) || len(*capture.ReasonCode) > 96 {
			return errors.New("pcap_suppressed requires reason_code")
		}
		if _, retired := r3RetiredReasons[*capture.ReasonCode]; retired {
			return errors.New("capture reason_code retired")
		}
		if _, active := r3ActiveReasons[*capture.ReasonCode]; !active {
			return errors.New("capture reason_code unknown")
		}
	case "capture_failed":
		if hasSupp {
			return errors.New("capture_failed forbids suppression_id")
		}
		if !hasReason || capture.ReasonCode == nil || !reasonPattern.MatchString(*capture.ReasonCode) || len(*capture.ReasonCode) > 96 {
			return errors.New("capture_failed requires reason_code")
		}
		if _, retired := r3RetiredReasons[*capture.ReasonCode]; retired {
			return errors.New("capture_failed reason_code retired")
		}
		if _, active := r3ActiveReasons[*capture.ReasonCode]; !active {
			return errors.New("capture_failed reason_code unknown")
		}
		if _, ok := r3CaptureFailedAllowed[*capture.ReasonCode]; !ok {
			return errors.New("capture_failed reason_code not in allowed set")
		}
	case "captured", "pending":
		if hasSupp || hasReason {
			return errors.New("captured/pending forbid suppression_id and reason_code")
		}
	default:
		return fmt.Errorf("capture pcap_state invalid: %q", capture.PcapState)
	}
	return nil
}
