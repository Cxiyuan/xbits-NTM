package envelope

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

// BuildInput carries the protected source-binding metadata, gateway-assigned
// sequencing fields and exact raw payload bytes used to construct one
// xbits.event.v1 envelope. Payload is never parsed or reserialized.
type BuildInput struct {
	Binding routing.SourceBinding
	Route   routing.Route
	Epoch   int64
	Seq     int64
	EventID string
	Now     time.Time
	Payload []byte
	Capture *Capture
}

// NewEventID returns a gateway-generated RFC 4122 UUIDv4 string.
func NewEventID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate event_id: %w", err)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

// ValidateRawPayload checks the admission-time encoding rules without parsing
// or rewriting the payload. For payload_encoding=json the bytes must be valid
// UTF-8; raw_base64 accepts arbitrary bytes.
func ValidateRawPayload(payload []byte, encoding string) error {
	if int64(len(payload)) > routing.DefaultMaxPayloadBytes {
		return fmt.Errorf("payload %d bytes exceeds max_payload_bytes", len(payload))
	}
	switch encoding {
	case "json":
		if !utf8.Valid(payload) {
			return errors.New("json payload must be well-formed UTF-8")
		}
	case "raw_base64":
		// Arbitrary bytes are valid and later represented as canonical padded
		// standard base64.
	default:
		return fmt.Errorf("payload_encoding not allowlisted: %q", encoding)
	}
	return nil
}

// Build constructs one validated r3 xbits.event.v1 envelope. payload_bytes and
// payload_sha256 are computed over the exact source payload bytes. The capture
// block is only legal for suricata/alert and is copied from a trusted sideband
// attestation without inspecting the payload.
func Build(in BuildInput) (*Event, error) {
	if err := ValidateRawPayload(in.Payload, in.Route.PayloadEncoding); err != nil {
		return nil, err
	}
	if in.Binding.PayloadEncoding != "" && in.Binding.PayloadEncoding != in.Route.PayloadEncoding {
		return nil, fmt.Errorf("binding payload_encoding %q != route %q", in.Binding.PayloadEncoding, in.Route.PayloadEncoding)
	}
	if err := routing.ValidatePayloadSchemaVersion(in.Binding.PayloadSchemaVersion, in.Route); err != nil {
		return nil, err
	}
	if in.Seq < 1 || in.Epoch < 1 {
		return nil, errors.New("epoch and seq must be >= 1")
	}
	eventID := in.EventID
	if eventID == "" {
		generated, err := NewEventID()
		if err != nil {
			return nil, err
		}
		eventID = generated
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var encodedPayload string
	switch in.Route.PayloadEncoding {
	case "json":
		encodedPayload = string(in.Payload)
	case "raw_base64":
		encodedPayload = base64.StdEncoding.EncodeToString(in.Payload)
	default:
		return nil, fmt.Errorf("unsupported payload_encoding %q", in.Route.PayloadEncoding)
	}
	sum := sha256.Sum256(in.Payload)
	event := &Event{
		V:                    SchemaV1,
		Engine:               in.Binding.Engine,
		Stream:               in.Binding.Stream,
		PayloadSchemaVersion: in.Binding.PayloadSchemaVersion,
		PayloadEncoding:      in.Route.PayloadEncoding,
		PayloadBytes:         len(in.Payload),
		PayloadSHA256:        hex.EncodeToString(sum[:]),
		Epoch:                in.Epoch,
		Seq:                  in.Seq,
		EventID:              eventID,
		Priority:             in.Route.Priority,
		TS:                   now.UTC().Format("2006-01-02T15:04:05.000000Z"),
		ProbeID:              in.Binding.ProbeID,
		Iface:                in.Binding.Iface,
		Keys: Keys{
			CapturePointID:   in.Binding.CapturePointID,
			EngineInstanceID: in.Binding.InstanceID,
			RunID:            in.Binding.RunID,
		},
		Capture: in.Capture,
		Payload: encodedPayload,
	}
	if err := ValidateEvent(event, nil); err != nil {
		return nil, err
	}
	return event, nil
}

// Encode marshals one validated Event into compact UTF-8 JSON without HTML
// escaping so exact payload bytes survive a decode round-trip.
func Encode(event *Event) ([]byte, error) {
	if event == nil {
		return nil, errors.New("nil event")
	}
	if err := ValidateEvent(event, nil); err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(event); err != nil {
		return nil, err
	}
	data := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	if int64(len(data)) > routing.MaxKafkaRecordBytes {
		return nil, fmt.Errorf("encoded event %d bytes exceeds max_kafka_record_bytes", len(data))
	}
	if _, err := ParseEvent(data); err != nil {
		return nil, fmt.Errorf("encoded event failed strict validation: %w", err)
	}
	return data, nil
}

// CaptureFromAttest converts an accepted attestation into the optional event
// capture block. Non-accepted attestations yield nil and never synthesize
// captured state.
func CaptureFromAttest(pcapState string, suppressionID, reasonCode *string) *Capture {
	capture := &Capture{PcapState: pcapState}
	switch pcapState {
	case "pcap_suppressed":
		if suppressionID != nil {
			value := *suppressionID
			capture.SuppressionID = &value
		}
		if reasonCode != nil {
			value := *reasonCode
			capture.ReasonCode = &value
		}
	case "capture_failed":
		if reasonCode != nil {
			value := *reasonCode
			capture.ReasonCode = &value
		}
	case "captured", "pending":
	}
	return capture
}
