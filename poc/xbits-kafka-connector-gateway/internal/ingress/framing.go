// Package ingress implements the draft Unix-socket ingress for
// xbits-kafka-connector-gateway: SO_PEERCRED exact UID check, newline and
// length_prefix_u32be payload framing, and the transport-local
// xbits.ingress.meta.v1 capture metadata header cross-checked against the
// protected source binding. Payload bytes are never parsed or rewritten.
package ingress

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

const (
	MetaSchemaV1   = "xbits.ingress.meta.v1"
	DefaultMaxMeta = 1 << 20 // TODO(r3): confirm the meta-header size limit.
)

var canonicalUTCNSPattern = []byte("0001-01-01T00:00:00.000000000Z")

// CaptureTSMeta records capture timestamp provenance and precision.
type CaptureTSMeta struct {
	Origin          string `json:"origin"`
	Timezone        string `json:"timezone"`
	Precision       string `json:"precision"`
	SourcePrecision string `json:"source_precision"`
	Normalization   string `json:"normalization"`
}

// MetaSource identifies the local source. It must match the protected binding.
type MetaSource struct {
	Engine         string `json:"engine"`
	Stream         string `json:"stream"`
	InstanceID     string `json:"instance_id"`
	CapturePointID string `json:"capture_point_id"`
}

// Meta is the transport-local xbits.ingress.meta.v1 header. It is stripped by
// the gateway and never forwarded to Kafka or included in payload_bytes/sha256.
type Meta struct {
	V               string        `json:"v"`
	CaptureTS       string        `json:"capture_ts"`
	TimestampSource string        `json:"timestamp_source"`
	CaptureTSMeta   CaptureTSMeta `json:"capture_ts_meta"`
	EventTS         *string       `json:"event_ts"`
	Source          MetaSource    `json:"source"`
	SourceSeq       uint64        `json:"source_seq"`
}

// MetaError carries the gateway rejection reason label.
type MetaError struct {
	Reason string
	Detail string
}

func (e *MetaError) Error() string {
	if e.Detail == "" {
		return e.Reason
	}
	return e.Reason + ": " + e.Detail
}

// ParseMetaJSON parses the xbits.ingress.meta.v1 JSON header and checks
// required field presence including explicit null event_ts. JSON payload bytes
// are not touched.
func ParseMetaJSON(data []byte) (*Meta, error) {
	if len(data) == 0 {
		return nil, &MetaError{Reason: "illegal_frame", Detail: "empty meta header"}
	}
	if !utf8.Valid(data) {
		return nil, &MetaError{Reason: "illegal_frame", Detail: "meta header is not valid UTF-8"}
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, &MetaError{Reason: "illegal_frame", Detail: err.Error()}
	}
	required := []string{"v", "capture_ts", "timestamp_source", "capture_ts_meta", "event_ts", "source", "source_seq"}
	for _, field := range required {
		if _, ok := object[field]; !ok {
			return nil, &MetaError{Reason: "illegal_frame", Detail: "missing required meta field " + field}
		}
	}
	allowed := map[string]struct{}{"v": {}, "capture_ts": {}, "timestamp_source": {}, "capture_ts_meta": {}, "event_ts": {}, "source": {}, "source_seq": {}}
	for key := range object {
		if _, ok := allowed[key]; !ok {
			return nil, &MetaError{Reason: "illegal_frame", Detail: "unexpected meta field " + key}
		}
	}

	var meta Meta
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&meta); err != nil {
		return nil, &MetaError{Reason: "illegal_frame", Detail: err.Error()}
	}
	// event_ts is required but may be null; a missing field was checked above.
	if raw, ok := object["event_ts"]; ok {
		if strings.TrimSpace(string(raw)) == "null" {
			meta.EventTS = nil
		} else if _, err := time.Parse("2006-01-02T15:04:05.000000000Z", strings.Trim(string(raw), `"`)); err != nil {
			return nil, &MetaError{Reason: "capture_ts_invalid", Detail: "event_ts is not canonical UTC ns"}
		}
	}
	return &meta, nil
}

// ValidateMeta cross-checks the local meta header against the protected source
// binding. Source mismatch and capture timestamp invalidity have distinct
// rejection reasons and never allocate a seq.
func ValidateMeta(meta *Meta, binding *routing.SourceBinding) error {
	if meta == nil || binding == nil {
		return &MetaError{Reason: "illegal_frame", Detail: "nil meta or binding"}
	}
	if meta.V != MetaSchemaV1 {
		return &MetaError{Reason: "illegal_frame", Detail: "meta v must be " + MetaSchemaV1}
	}
	if meta.Source.Engine != binding.Engine ||
		meta.Source.Stream != binding.Stream ||
		meta.Source.InstanceID != binding.InstanceID ||
		meta.Source.CapturePointID != binding.CapturePointID {
		return &MetaError{
			Reason: "source_meta_mismatch",
			Detail: fmt.Sprintf("meta source %+v != binding %s/%s/%s/%s",
				meta.Source, binding.Engine, binding.Stream, binding.InstanceID, binding.CapturePointID),
		}
	}
	if !isCanonicalUTCNanos(meta.CaptureTS) {
		return &MetaError{Reason: "capture_ts_invalid", Detail: "capture_ts must be canonical UTC ns"}
	}
	switch meta.TimestampSource {
	case "SW", "HW", "fallback":
	default:
		return &MetaError{Reason: "capture_ts_invalid", Detail: "timestamp_source must be SW, HW or fallback"}
	}
	if err := validateCaptureTSMeta(meta.CaptureTSMeta); err != nil {
		return err
	}
	if meta.EventTS != nil && !isCanonicalUTCNanos(*meta.EventTS) {
		return &MetaError{Reason: "capture_ts_invalid", Detail: "event_ts must be null or canonical UTC ns"}
	}
	return nil
}

func validateCaptureTSMeta(meta CaptureTSMeta) error {
	switch meta.Origin {
	case "tp_status_ts_software", "tp_status_raw_hardware", "ktime_get_real_ts64", "pcap_pkthdr", "control_clock":
	default:
		return &MetaError{Reason: "capture_ts_invalid", Detail: "capture_ts_meta.origin invalid"}
	}
	if meta.Timezone != "UTC" {
		return &MetaError{Reason: "capture_ts_invalid", Detail: "capture_ts_meta.timezone must be UTC"}
	}
	if meta.Precision != "ns" {
		return &MetaError{Reason: "capture_ts_invalid", Detail: "capture_ts_meta.precision must be ns"}
	}
	switch meta.SourcePrecision {
	case "ns", "us", "ms":
	default:
		return &MetaError{Reason: "capture_ts_invalid", Detail: "capture_ts_meta.source_precision invalid"}
	}
	if meta.Normalization != "floor_to_ns" {
		return &MetaError{Reason: "capture_ts_invalid", Detail: "capture_ts_meta.normalization must be floor_to_ns"}
	}
	return nil
}

func isCanonicalUTCNanos(value string) bool {
	if len(value) != len(canonicalUTCNSPattern) {
		return false
	}
	if value[4] != '-' || value[7] != '-' || value[10] != 'T' || value[13] != ':' || value[16] != ':' || value[19] != '.' || value[29] != 'Z' {
		return false
	}
	if !numberRange(value[0:4]) || !numberRange(value[5:7]) || !numberRange(value[8:10]) ||
		!numberRange(value[11:13]) || !numberRange(value[14:16]) || !numberRange(value[17:19]) ||
		!numberRange(value[20:29]) {
		return false
	}
	_, err := time.Parse("2006-01-02T15:04:05.000000000Z", value)
	return err == nil
}

func numberRange(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

// Limits bounds payload, frame and meta header bytes.
type Limits struct {
	MaxPayloadBytes int64
	MaxFrameBytes   int64
	MaxMetaBytes    int64
}

// DefaultLimits returns the draft ingress limits.
func DefaultLimits() Limits {
	return Limits{
		MaxPayloadBytes: routing.DefaultMaxPayloadBytes,
		MaxFrameBytes:   routing.DefaultMaxFrameBytes,
		MaxMetaBytes:    DefaultMaxMeta,
	}
}

func effectiveLimits(limits Limits, binding *routing.SourceBinding) Limits {
	if limits.MaxPayloadBytes <= 0 {
		limits.MaxPayloadBytes = routing.DefaultMaxPayloadBytes
	}
	if limits.MaxFrameBytes <= 0 {
		limits.MaxFrameBytes = routing.DefaultMaxFrameBytes
	}
	if limits.MaxMetaBytes <= 0 {
		limits.MaxMetaBytes = DefaultMaxMeta
	}
	if binding != nil {
		bindingLimits := binding.EffectiveLimits()
		if bindingLimits.MaxPayloadBytes < limits.MaxPayloadBytes {
			limits.MaxPayloadBytes = bindingLimits.MaxPayloadBytes
		}
		if bindingLimits.MaxFrameBytes < limits.MaxFrameBytes {
			limits.MaxFrameBytes = bindingLimits.MaxFrameBytes
		}
	}
	return limits
}

// Frame is one admitted payload frame with its local meta header stripped.
type Frame struct {
	Meta          *Meta
	Payload       []byte
	PayloadBytes  int
	PayloadSHA256 string
	Framing       routing.Framing
	FrameBytes    int
}

// FrameError carries the gateway rejection reason label for framing/size
// failures. Rejected frames never get an epoch/seq.
type FrameError struct {
	Reason string
	Detail string
}

func (e *FrameError) Error() string {
	if e.Detail == "" {
		return e.Reason
	}
	return e.Reason + ": " + e.Detail
}

// ReadFrameWithMeta reads one outer local frame:
// u32be meta_len | meta JSON UTF-8 | payload_frame.
// The payload_frame is decoded using binding.Framing and payload bytes are
// returned untouched.
func ReadFrameWithMeta(reader *bufio.Reader, binding *routing.SourceBinding, limits Limits) (*Frame, error) {
	if reader == nil || binding == nil {
		return nil, errors.New("ingress reader and binding are required")
	}
	limits = effectiveLimits(limits, binding)
	var metaLenBytes [4]byte
	if _, err := io.ReadFull(reader, metaLenBytes[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, &FrameError{Reason: "truncated_frame", Detail: "short meta length header"}
		}
		return nil, err
	}
	metaLen := uint64(metaLenBytes[0])<<24 | uint64(metaLenBytes[1])<<16 | uint64(metaLenBytes[2])<<8 | uint64(metaLenBytes[3])
	if metaLen == 0 || int64(metaLen) > limits.MaxMetaBytes {
		return nil, &FrameError{Reason: "oversized_frame", Detail: fmt.Sprintf("meta_len=%d", metaLen)}
	}
	metaBytes := make([]byte, metaLen)
	if _, err := io.ReadFull(reader, metaBytes); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, &FrameError{Reason: "truncated_frame", Detail: "short meta header"}
		}
		return nil, err
	}
	meta, err := ParseMetaJSON(metaBytes)
	if err != nil {
		var metaErr *MetaError
		if errors.As(err, &metaErr) {
			return nil, &FrameError{Reason: metaErr.Reason, Detail: metaErr.Detail}
		}
		return nil, err
	}
	if err := ValidateMeta(meta, binding); err != nil {
		var metaErr *MetaError
		if errors.As(err, &metaErr) {
			return nil, &FrameError{Reason: metaErr.Reason, Detail: metaErr.Detail}
		}
		return nil, err
	}
	payload, err := ReadPayloadFrame(reader, binding.Framing, limits)
	if err != nil {
		return nil, err
	}
	if int64(len(payload)) > limits.MaxPayloadBytes {
		return nil, &FrameError{Reason: "oversized_frame", Detail: fmt.Sprintf("payload %d bytes", len(payload))}
	}
	sum := sha256.Sum256(payload)
	return &Frame{
		Meta:          meta,
		Payload:       payload,
		PayloadBytes:  len(payload),
		PayloadSHA256: hex.EncodeToString(sum[:]),
		Framing:       binding.Framing,
		FrameBytes:    len(payload),
	}, nil
}

// ReadPayloadFrame reads one payload_frame according to the source binding
// framing. The meta header is not included in the returned bytes.
func ReadPayloadFrame(reader *bufio.Reader, framing routing.Framing, limits Limits) ([]byte, error) {
	limits = effectiveLimits(limits, nil)
	switch framing {
	case routing.FramingNewline:
		return readNewlineFrame(reader, limits)
	case routing.FramingLengthPrefixU32BE:
		return readLengthPrefixFrame(reader, limits)
	case routing.FramingDatagram:
		return nil, &FrameError{Reason: "framing_not_supported", Detail: "datagram framing is read per datagram by the listener; TODO(r3)"}
	default:
		return nil, &FrameError{Reason: "framing_not_allowed", Detail: string(framing)}
	}
}

func readNewlineFrame(reader *bufio.Reader, limits Limits) ([]byte, error) {
	maxAllowed := limits.MaxFrameBytes
	if limits.MaxPayloadBytes < maxAllowed {
		maxAllowed = limits.MaxPayloadBytes
	}
	var collected []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(collected)+len(chunk) > int(maxAllowed)+1 {
			// Never truncate or admit an oversized frame: drain to the next LF
			// so the stream can resynchronise at the next frame boundary.
			for {
				if idx := bytes.IndexByte(chunk, '\n'); idx >= 0 {
					return nil, &FrameError{Reason: "oversized_frame", Detail: "newline frame exceeds limits"}
				}
				if err == nil {
					chunk, err = reader.ReadSlice('\n')
				}
				if err != nil {
					if errors.Is(err, io.EOF) || errors.Is(err, bufio.ErrBufferFull) {
						if errors.Is(err, bufio.ErrBufferFull) {
							continue
						}
					}
					return nil, &FrameError{Reason: "oversized_frame", Detail: "oversized frame drained to EOF"}
				}
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			collected = append(collected, chunk...)
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(collected) == 0 && len(chunk) == 0 {
					return nil, io.EOF
				}
				return nil, &FrameError{Reason: "truncated_frame", Detail: "EOF before newline delimiter"}
			}
			return nil, err
		}
		// Found '\n' delimiter; it is not part of payload. CR is preserved.
		collected = append(collected, chunk[:len(chunk)-1]...)
		if int64(len(collected)) > limits.MaxPayloadBytes || int64(len(collected)) > limits.MaxFrameBytes {
			return nil, &FrameError{Reason: "oversized_frame", Detail: "newline frame exceeds limits"}
		}
		return collected, nil
	}
}

func readLengthPrefixFrame(reader *bufio.Reader, limits Limits) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, &FrameError{Reason: "truncated_frame", Detail: "short length prefix header"}
		}
		return nil, err
	}
	length := uint64(header[0])<<24 | uint64(header[1])<<16 | uint64(header[2])<<8 | uint64(header[3])
	if int64(length) > limits.MaxFrameBytes || int64(length) > limits.MaxPayloadBytes {
		return nil, &FrameError{Reason: "oversized_frame", Detail: fmt.Sprintf("length prefix N=%d", length)}
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(reader, payload); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, &FrameError{Reason: "truncated_frame", Detail: "short length-prefixed body"}
			}
			return nil, err
		}
	}
	return payload, nil
}
