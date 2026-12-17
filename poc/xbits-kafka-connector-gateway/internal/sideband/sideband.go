// Package sideband implements the r3 local capture request/attestation framing
// client and the 50ms (10-100ms configurable) transport-local pairing engine.
// Schemas follow r3 xbits.capture.request.v1 / xbits.capture.attest.v1.
// The recorder/capture-gateway is the server; the Kafka gateway is the client.
// Correlation/transport IDs are local only and never enter Kafka.
package sideband

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ingress"
)

const (
	RequestSchemaV1 = "xbits.capture.request.v1"
	AttestSchemaV1  = "xbits.capture.attest.v1"

	DefaultWindow = 50 * time.Millisecond
	MinWindow     = 10 * time.Millisecond
	MaxWindow     = 100 * time.Millisecond

	MaxHeaderBytes  = 1 << 20
	MaxPayloadBytes = 8388608
	MaxAttestBytes  = 1 << 20
)

var (
	ErrInvalidWindow     = errors.New("pairing window must be between 10ms and 100ms")
	ErrConnectionChanged = errors.New("sideband connection changed")
	identifierPattern    = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
	ifacePattern         = regexp.MustCompile(`^[A-Za-z0-9_.:@+-]+$`)
	uuidPattern          = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	reasonCodePattern    = regexp.MustCompile(`^R_[A-Z0-9_]+$`)
	utcTimestampPattern  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)
	outcomePattern       = regexp.MustCompile(`^CAPTURE_ATTEST_(?:ACCEPTED|DUPLICATE|ORPHAN|FORGED|REJECTED)$`)
)

// r3 reason registry snapshot (base + reason-codes-batch1-delta r3).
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

var r3RetiredReasons = map[string]struct{}{
	"R_HEADER_REDACTION_FAILED": {}, "R_FILE_CONTENT_DECISION_PENDING": {},
}

var r3CaptureFailedAllowed = map[string]struct{}{
	"R_CAPTURE_LOSS": {}, "R_OBJECT_BACKPRESSURE": {}, "R_OBJECT_UPLOAD_FAILED": {},
	"R_OBJECT_MISSING": {}, "R_OBJECT_TRUNCATED": {},
}

// CaptureRequest is the r3 xbits.capture.request.v1 schema.
type CaptureRequest struct {
	Schema                string  `json:"schema"`
	TransportConnectionID string  `json:"transport_connection_id"`
	CorrelationID         string  `json:"correlation_id"`
	ProbeID               string  `json:"probe_id"`
	Iface                 string  `json:"iface"`
	RecorderInstanceID    string  `json:"recorder_instance_id"`
	PcapState             string  `json:"pcap_state"`
	SuppressionID         *string `json:"suppression_id,omitempty"`
	ReasonCode            *string `json:"reason_code,omitempty"`
}

// CaptureAttest is the r3 xbits.capture.attest.v1 schema. Nullable fields are
// pointers and are always serialized (null when nil) to satisfy required fields.
type CaptureAttest struct {
	Schema                string  `json:"schema"`
	TransportConnectionID string  `json:"transport_connection_id"`
	CorrelationID         string  `json:"correlation_id"`
	Disposition           string  `json:"disposition"`
	OutcomeCode           string  `json:"outcome_code"`
	Accepted              bool    `json:"accepted"`
	PcapState             *string `json:"pcap_state"`
	SuppressionID         *string `json:"suppression_id"`
	ReasonCode            *string `json:"reason_code"`
	PairedAt              string  `json:"paired_at"`
	Detail                *string `json:"detail"`
	AuditReceipt          string  `json:"audit_receipt"`
}

func validIdentifier(value string) bool {
	return len(value) >= 1 && len(value) <= 128 && identifierPattern.MatchString(value)
}

func validatePcapStateValue(value string) bool {
	switch value {
	case "captured", "pcap_suppressed", "capture_failed", "pending":
		return true
	}
	return false
}

func validateReasonFormat(value string) bool {
	return len(value) <= 96 && reasonCodePattern.MatchString(value)
}

// ValidateRequest validates the r3 xbits.capture.request.v1 shape.
func ValidateRequest(req CaptureRequest) error {
	if req.Schema != RequestSchemaV1 {
		return errors.New("request schema must be xbits.capture.request.v1")
	}
	for name, value := range map[string]string{
		"transport_connection_id": req.TransportConnectionID,
		"correlation_id":          req.CorrelationID,
		"probe_id":                req.ProbeID,
		"recorder_instance_id":    req.RecorderInstanceID,
	} {
		if !validIdentifier(value) {
			return fmt.Errorf("request %s invalid identifier", name)
		}
	}
	if len(req.Iface) < 1 || len(req.Iface) > 64 || !ifacePattern.MatchString(req.Iface) {
		return errors.New("request iface invalid")
	}
	if !validatePcapStateValue(req.PcapState) {
		return fmt.Errorf("request pcap_state invalid: %q", req.PcapState)
	}
	switch req.PcapState {
	case "pcap_suppressed":
		if req.SuppressionID == nil || !uuidPattern.MatchString(*req.SuppressionID) {
			return errors.New("pcap_suppressed requires suppression_id UUID")
		}
		if req.ReasonCode == nil || !validateReasonFormat(*req.ReasonCode) {
			return errors.New("pcap_suppressed requires reason_code")
		}
		if _, retired := r3RetiredReasons[*req.ReasonCode]; retired {
			return errors.New("pcap_suppressed reason_code retired")
		}
		if _, active := r3ActiveReasons[*req.ReasonCode]; !active {
			return errors.New("pcap_suppressed reason_code unknown")
		}
	case "capture_failed":
		if req.SuppressionID != nil {
			return errors.New("capture_failed must not carry suppression_id")
		}
		if req.ReasonCode == nil || !validateReasonFormat(*req.ReasonCode) {
			return errors.New("capture_failed requires reason_code")
		}
		if _, ok := r3CaptureFailedAllowed[*req.ReasonCode]; !ok {
			return errors.New("capture_failed reason_code not allowed")
		}
		if _, active := r3ActiveReasons[*req.ReasonCode]; !active {
			return errors.New("capture_failed reason_code unknown")
		}
	case "captured", "pending":
		if req.SuppressionID != nil || req.ReasonCode != nil {
			return errors.New("captured/pending must not carry suppression_id or reason_code")
		}
	}
	return nil
}

// ValidateAttest validates the r3 xbits.capture.attest.v1 shape including all
// disposition/outcome/accepted/pcap_state consistency rules.
func ValidateAttest(att CaptureAttest) error {
	if att.Schema != AttestSchemaV1 {
		return errors.New("attest schema must be xbits.capture.attest.v1")
	}
	if !validIdentifier(att.TransportConnectionID) || !validIdentifier(att.CorrelationID) {
		return errors.New("attest transport/correlation identifier invalid")
	}
	if !outcomePattern.MatchString(att.OutcomeCode) {
		return errors.New("attest outcome_code invalid")
	}
	if !utcTimestampPattern.MatchString(att.PairedAt) {
		return errors.New("attest paired_at must be UTC timestamp")
	}
	if _, err := time.Parse(time.RFC3339Nano, att.PairedAt); err != nil {
		return fmt.Errorf("attest paired_at invalid: %v", err)
	}
	if len(att.AuditReceipt) < 1 || len(att.AuditReceipt) > 256 {
		return errors.New("attest audit_receipt must be 1..256 bytes")
	}
	if att.Detail != nil && len(*att.Detail) > 1024 {
		return errors.New("attest detail too long")
	}
	if att.PcapState != nil && !validatePcapStateValue(*att.PcapState) {
		return errors.New("attest pcap_state invalid")
	}
	if att.SuppressionID != nil && !uuidPattern.MatchString(*att.SuppressionID) {
		return errors.New("attest suppression_id invalid")
	}
	if att.ReasonCode != nil && !validateReasonFormat(*att.ReasonCode) {
		return errors.New("attest reason_code invalid")
	}
	switch att.Disposition {
	case "accepted":
		if !att.Accepted || att.OutcomeCode != "CAPTURE_ATTEST_ACCEPTED" {
			return errors.New("accepted attest requires accepted=true and CAPTURE_ATTEST_ACCEPTED")
		}
		if att.PcapState == nil {
			return errors.New("accepted attest requires non-null pcap_state")
		}
		switch *att.PcapState {
		case "pcap_suppressed":
			if att.SuppressionID == nil || att.ReasonCode == nil {
				return errors.New("accepted pcap_suppressed requires suppression_id and reason_code")
			}
			if _, retired := r3RetiredReasons[*att.ReasonCode]; retired {
				return errors.New("pcap_suppressed reason_code retired")
			}
			if _, active := r3ActiveReasons[*att.ReasonCode]; !active {
				return errors.New("pcap_suppressed reason_code unknown")
			}
		case "capture_failed":
			if att.SuppressionID != nil || att.ReasonCode == nil {
				return errors.New("accepted capture_failed requires reason_code and null suppression_id")
			}
			if _, ok := r3CaptureFailedAllowed[*att.ReasonCode]; !ok {
				return errors.New("capture_failed reason_code not allowed")
			}
			if _, active := r3ActiveReasons[*att.ReasonCode]; !active {
				return errors.New("capture_failed reason_code unknown")
			}
		case "captured", "pending":
			if att.SuppressionID != nil || att.ReasonCode != nil {
				return errors.New("accepted captured/pending requires null suppression_id and reason_code")
			}
		}
	case "duplicate":
		if att.Accepted || att.OutcomeCode != "CAPTURE_ATTEST_DUPLICATE" || att.PcapState != nil || att.SuppressionID != nil || att.ReasonCode != nil || att.Detail == nil || *att.Detail == "" {
			return errors.New("duplicate attest metadata/enums invalid")
		}
	case "orphan":
		if att.Accepted || att.OutcomeCode != "CAPTURE_ATTEST_ORPHAN" || att.PcapState != nil || att.SuppressionID != nil || att.ReasonCode != nil || att.Detail == nil || *att.Detail == "" {
			return errors.New("orphan attest metadata/enums invalid")
		}
	case "forged":
		if att.Accepted || att.OutcomeCode != "CAPTURE_ATTEST_FORGED" || att.PcapState != nil || att.SuppressionID != nil || att.ReasonCode != nil || att.Detail == nil || *att.Detail == "" {
			return errors.New("forged attest metadata/enums invalid")
		}
	case "rejected":
		if att.Accepted || att.OutcomeCode != "CAPTURE_ATTEST_REJECTED" || att.PcapState != nil || att.SuppressionID != nil || att.ReasonCode != nil || att.Detail == nil || *att.Detail == "" {
			return errors.New("rejected attest metadata/enums invalid")
		}
	default:
		return fmt.Errorf("invalid attest disposition %q", att.Disposition)
	}
	return nil
}

func parseStrictObject(data []byte, required []string, dst any) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, err
	}
	for _, field := range required {
		if _, ok := object[field]; !ok {
			return nil, fmt.Errorf("missing required field %s", field)
		}
	}
	decoder := json.NewDecoder(bytesReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return nil, err
	}
	return object, nil
}

func bytesReader(data []byte) io.Reader { return strings.NewReader(string(data)) }

// ParseRequest parses strict r3 request JSON (additionalProperties=false).
func ParseRequest(data []byte) (*CaptureRequest, error) {
	var req CaptureRequest
	required := []string{"schema", "transport_connection_id", "correlation_id", "probe_id", "iface", "recorder_instance_id", "pcap_state"}
	if _, err := parseStrictObject(data, required, &req); err != nil {
		return nil, err
	}
	if err := ValidateRequest(req); err != nil {
		return nil, err
	}
	return &req, nil
}

// ParseAttest parses strict r3 attest JSON (additionalProperties=false).
func ParseAttest(data []byte) (*CaptureAttest, error) {
	var att CaptureAttest
	required := []string{"schema", "transport_connection_id", "correlation_id", "disposition", "outcome_code", "accepted", "pcap_state", "suppression_id", "reason_code", "paired_at", "detail", "audit_receipt"}
	if _, err := parseStrictObject(data, required, &att); err != nil {
		return nil, err
	}
	if err := ValidateAttest(att); err != nil {
		return nil, err
	}
	return &att, nil
}

// EncodeRequest encodes u32be header_len | header JSON | u32be payload_len |
// raw payload bytes. The r3 request schema has no capture_ts/payload hash
// fields; payload bytes are exact and untouched.
func EncodeRequest(req CaptureRequest, payload []byte) ([]byte, error) {
	if err := ValidateRequest(req); err != nil {
		return nil, err
	}
	header, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if len(header) > MaxHeaderBytes || len(payload) > MaxPayloadBytes {
		return nil, errors.New("sideband request exceeds limits")
	}
	frame := make([]byte, 0, 4+len(header)+4+len(payload))
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(header)))
	frame = append(frame, length[:]...)
	frame = append(frame, header...)
	binary.BigEndian.PutUint32(length[:], uint32(len(payload)))
	frame = append(frame, length[:]...)
	frame = append(frame, payload...)
	return frame, nil
}

// DecodeRequest reads one sideband request frame and validates the r3 header.
func DecodeRequest(reader io.Reader) (*CaptureRequest, []byte, error) {
	var length [4]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, nil, err
	}
	headerLen := binary.BigEndian.Uint32(length[:])
	if headerLen == 0 || int(headerLen) > MaxHeaderBytes {
		return nil, nil, fmt.Errorf("sideband header_len %d out of range", headerLen)
	}
	headerBytes := make([]byte, headerLen)
	if _, err := io.ReadFull(reader, headerBytes); err != nil {
		return nil, nil, err
	}
	req, err := ParseRequest(headerBytes)
	if err != nil {
		return nil, nil, err
	}
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, nil, err
	}
	payloadLen := binary.BigEndian.Uint32(length[:])
	if int(payloadLen) > MaxPayloadBytes {
		return nil, nil, fmt.Errorf("sideband payload_len %d out of range", payloadLen)
	}
	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(reader, payload); err != nil {
			return nil, nil, err
		}
	}
	return req, payload, nil
}

// EncodeAttest encodes u32be attest_len | attest JSON.
func EncodeAttest(att CaptureAttest) ([]byte, error) {
	if err := ValidateAttest(att); err != nil {
		return nil, err
	}
	data, err := json.Marshal(att)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxAttestBytes {
		return nil, errors.New("attest frame exceeds limit")
	}
	frame := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(data)))
	copy(frame[4:], data)
	return frame, nil
}

// DecodeAttest reads one response frame: u32be attest_len | attest JSON.
func DecodeAttest(reader io.Reader) (*CaptureAttest, error) {
	var length [4]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, err
	}
	attestLen := binary.BigEndian.Uint32(length[:])
	if attestLen == 0 || int(attestLen) > MaxAttestBytes {
		return nil, fmt.Errorf("attest_len %d out of range", attestLen)
	}
	data := make([]byte, attestLen)
	if _, err := io.ReadFull(reader, data); err != nil {
		return nil, err
	}
	return ParseAttest(data)
}

// NewCorrelationID generates a transport-local UUIDv4 correlation id.
func NewCorrelationID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16]), nil
}

// Tuple is the alert directional five-tuple used for suppression matching.
type Tuple struct {
	SrcIP    string `json:"src_ip"`
	SrcPort  int    `json:"src_port"`
	DstIP    string `json:"dst_ip"`
	DstPort  int    `json:"dst_port"`
	Protocol string `json:"protocol"`
}

// AlertKey is the recorder-side alert identity for pcap_suppressed matching.
type AlertKey struct {
	SID   int   `json:"sid"`
	Rev   int   `json:"rev"`
	Tuple Tuple `json:"tuple"`
}

// ActiveSuppression mirrors r3 capture-attestation-scenarios active_suppressions.
type ActiveSuppression struct {
	SuppressionID string `json:"suppression_id"`
	ReasonCode    string `json:"reason_code"`
	Members       []struct {
		SID int `json:"sid"`
		Rev int `json:"rev"`
	} `json:"members"`
	Tuple Tuple `json:"tuple"`
}

// FrameState is the per admitted-frame pairing state.
type FrameState struct {
	TransportConnectionID string
	CorrelationID         string
	Admitted              bool
	Engine                string
	Stream                string
	AdmittedAtMS          int
	AlertKey              *AlertKey
	Status                string // pending|paired|timed_out|rejected|mismatched
	PcapState             *string
	SuppressionID         *string
	ReasonCode            *string
}

// AttestAudit is the structured audit emitted for every drop/counter.
type AttestAudit struct {
	Schema                string `json:"schema"`
	AuditID               string `json:"audit_id"`
	Counter               string `json:"counter"`
	OutcomeCode           string `json:"outcome_code"`
	TransportConnectionID string `json:"transport_connection_id"`
	CorrelationID         string `json:"correlation_id"`
	PeerUID               int    `json:"peer_uid"`
	Binding               string `json:"binding"`
	AtMS                  int    `json:"at_ms"`
	Detail                string `json:"detail"`
	AuditReceipt          string `json:"audit_receipt"`
}

// AttestStep is one sideband attest input (mirrors r3 scenario step).
type AttestStep struct {
	PeerUID int
	Binding string
	Attest  CaptureAttest
}

var counterOutcome = map[string]string{
	"accepted":             "CAPTURE_ATTEST_ACCEPTED",
	"duplicate":            "CAPTURE_ATTEST_DUPLICATE",
	"orphan":               "CAPTURE_ATTEST_ORPHAN",
	"forged":               "CAPTURE_ATTEST_FORGED",
	"wrong_connection":     "CAPTURE_ATTEST_WRONG_CONNECTION",
	"late":                 "CAPTURE_ATTEST_LATE",
	"timeout":              "CAPTURE_ATTEST_TIMEOUT",
	"rejected":             "CAPTURE_ATTEST_REJECTED",
	"unknown_rejected":     "CAPTURE_ATTEST_UNKNOWN_REJECTED",
	"suppression_mismatch": "CAPTURE_ATTEST_SUPPRESSION_MISMATCH",
}

// Engine simulates the r3 gateway-side capture attestation pairing engine:
// per admitted frame state, terminal/unpairable handling, out-of-order pairing
// and structured audit for every drop/counter.
type Engine struct {
	mu           sync.Mutex
	trustedUID   int
	bindings     map[string]struct{}
	windowMS     int
	suppressions []ActiveSuppression
	frames       map[string]*FrameState // key transport_connection_id+"\x00"+correlation_id
	counters     map[string]int
	auditOrder   []string
	audits       []AttestAudit
	caseID       string
}

// NewEngine creates an r3 pairing engine. windowMS==0 uses 50ms; must be 10..100.
func NewEngine(trustedUID int, bindings []string, windowMS int, suppressions []ActiveSuppression) (*Engine, error) {
	if windowMS == 0 {
		windowMS = int(DefaultWindow / time.Millisecond)
	}
	if windowMS < int(MinWindow/time.Millisecond) || windowMS > int(MaxWindow/time.Millisecond) {
		return nil, ErrInvalidWindow
	}
	engine := &Engine{
		trustedUID:   trustedUID,
		bindings:     make(map[string]struct{}),
		windowMS:     windowMS,
		suppressions: suppressions,
		frames:       make(map[string]*FrameState),
		counters:     make(map[string]int),
	}
	for _, binding := range bindings {
		engine.bindings[binding] = struct{}{}
	}
	return engine, nil
}

// SetCaseID seeds audit IDs/receipt determinism (test hook).
func (e *Engine) SetCaseID(id string) { e.caseID = id }

func frameKey(conn, corr string) string { return conn + "\x00" + corr }

// RegisterFrame registers an admitted (or rejected) suricata/alert frame.
func (e *Engine) RegisterFrame(conn, corr string, admitted bool, engineName, stream string, admittedAtMS int, alertKey *AlertKey) *FrameState {
	e.mu.Lock()
	defer e.mu.Unlock()
	status := "rejected"
	if admitted && engineName == "suricata" && stream == "alert" {
		status = "pending"
	}
	state := &FrameState{
		TransportConnectionID: conn, CorrelationID: corr, Admitted: admitted,
		Engine: engineName, Stream: stream, AdmittedAtMS: admittedAtMS,
		AlertKey: alertKey, Status: status,
	}
	e.frames[frameKey(conn, corr)] = state
	return state
}

func (e *Engine) record(counter, conn, corr string, peerUID int, binding string, atMS int, detail string) {
	e.counters[counter]++
	e.auditOrder = append(e.auditOrder, counter)
	index := len(e.audits) + 1
	auditID := fmt.Sprintf("attest-audit-%s-%03d", e.caseID, index)
	e.audits = append(e.audits, AttestAudit{
		Schema: "xbits.capture.attest.audit.v1", AuditID: auditID, Counter: counter,
		OutcomeCode: counterOutcome[counter], TransportConnectionID: conn,
		CorrelationID: corr, PeerUID: peerUID, Binding: binding, AtMS: atMS,
		Detail: detail, AuditReceipt: fmt.Sprintf("audit:capture:%s:%03d", e.caseID, index),
	})
}

// Advance moves the fake clock and times out pending frames whose
// (nowMS - admittedAtMS) > windowMS (r3 strict greater-than boundary).
func (e *Engine) Advance(nowMS int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, frame := range e.frames {
		if frame.Status == "pending" && nowMS-frame.AdmittedAtMS > e.windowMS {
			frame.Status = "timed_out"
			e.record("timeout", frame.TransportConnectionID, frame.CorrelationID, e.trustedUID, "", nowMS,
				"pairing window expired; alert forwarded without capture and evidence unresolved")
		}
	}
}

// Deliver processes one attestation step at fake clock nowMS.
func (e *Engine) Deliver(step AttestStep, nowMS int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	att := step.Attest
	conn := att.TransportConnectionID
	corr := att.CorrelationID
	if err := ValidateAttest(att); err != nil {
		// Invalid attestation frame cannot pair; mirror r3 forged/shape drop.
		e.record("forged", conn, corr, step.PeerUID, step.Binding, nowMS, "invalid attestation shape")
		return
	}
	if step.PeerUID != e.trustedUID {
		e.record("forged", conn, corr, step.PeerUID, step.Binding, nowMS, "peer UID or source binding not registered")
		return
	}
	if _, ok := e.bindings[step.Binding]; !ok {
		e.record("forged", conn, corr, step.PeerUID, step.Binding, nowMS, "peer UID or source binding not registered")
		return
	}
	key := frameKey(conn, corr)
	frame, ok := e.frames[key]
	if !ok {
		sameCorrOtherConn := false
		for _, candidate := range e.frames {
			if candidate.CorrelationID == corr && candidate.TransportConnectionID != conn {
				sameCorrOtherConn = true
				break
			}
		}
		if sameCorrOtherConn {
			e.record("wrong_connection", conn, corr, step.PeerUID, step.Binding, nowMS, "attestation arrived on a different transport connection")
		} else {
			e.record("orphan", conn, corr, step.PeerUID, step.Binding, nowMS, "no matching admitted frame for correlation")
		}
		return
	}
	switch frame.Status {
	case "paired":
		e.record("duplicate", conn, corr, step.PeerUID, step.Binding, nowMS, "frame already paired; dropping without overwrite")
		return
	case "timed_out":
		e.record("late", conn, corr, step.PeerUID, step.Binding, nowMS, "attestation arrived after timeout")
		return
	case "rejected", "mismatched":
		e.record("unknown_rejected", conn, corr, step.PeerUID, step.Binding, nowMS, fmt.Sprintf("frame status %s; terminal/unpairable frame dropped attestation", frame.Status))
		return
	}
	if nowMS-frame.AdmittedAtMS > e.windowMS {
		frame.Status = "timed_out"
		e.record("timeout", frame.TransportConnectionID, frame.CorrelationID, e.trustedUID, "", nowMS, "pairing window expired")
		e.record("late", conn, corr, step.PeerUID, step.Binding, nowMS, "attestation arrived after timeout")
		return
	}
	if !att.Accepted || att.Disposition != "accepted" {
		frame.Status = "rejected"
		e.record("rejected", conn, corr, step.PeerUID, step.Binding, nowMS, "attestation rejected; frame becomes terminal/unpairable")
		return
	}
	if att.PcapState != nil && *att.PcapState == "pcap_suppressed" {
		match := false
		if frame.AlertKey != nil && att.SuppressionID != nil && att.ReasonCode != nil {
			for _, suppression := range e.suppressions {
				if suppression.SuppressionID == *att.SuppressionID &&
					suppression.ReasonCode == *att.ReasonCode &&
					suppression.Tuple.SrcIP == frame.AlertKey.Tuple.SrcIP &&
					suppression.Tuple.SrcPort == frame.AlertKey.Tuple.SrcPort &&
					suppression.Tuple.DstIP == frame.AlertKey.Tuple.DstIP &&
					suppression.Tuple.DstPort == frame.AlertKey.Tuple.DstPort &&
					strings.EqualFold(suppression.Tuple.Protocol, frame.AlertKey.Tuple.Protocol) {
					for _, member := range suppression.Members {
						if member.SID == frame.AlertKey.SID && member.Rev == frame.AlertKey.Rev {
							match = true
							break
						}
					}
				}
			}
		} else {
			frame.Status = "mismatched"
			e.record("suppression_mismatch", conn, corr, step.PeerUID, step.Binding, nowMS, "alert identity unparseable for suppression match")
			return
		}
		if !match {
			frame.Status = "mismatched"
			e.record("suppression_mismatch", conn, corr, step.PeerUID, step.Binding, nowMS, "suppression id/tuple/reason mismatch")
			return
		}
		if _, retired := r3RetiredReasons[*att.ReasonCode]; retired {
			frame.Status = "rejected"
			e.record("rejected", conn, corr, step.PeerUID, step.Binding, nowMS, "reason code retired/unknown")
			return
		}
		if _, active := r3ActiveReasons[*att.ReasonCode]; !active {
			frame.Status = "rejected"
			e.record("rejected", conn, corr, step.PeerUID, step.Binding, nowMS, "reason code retired/unknown")
			return
		}
	}
	frame.Status = "paired"
	frame.PcapState = att.PcapState
	frame.SuppressionID = att.SuppressionID
	frame.ReasonCode = att.ReasonCode
	e.record("accepted", conn, corr, step.PeerUID, step.Binding, nowMS, "attestation paired")
}

// Snapshot returns non-zero counters, audit counter order, audits, and frame state.
func (e *Engine) Snapshot() (map[string]int, []string, []AttestAudit, map[string]FrameState) {
	e.mu.Lock()
	defer e.mu.Unlock()
	counters := make(map[string]int)
	for name, value := range e.counters {
		if value != 0 {
			counters[name] = value
		}
	}
	frames := make(map[string]FrameState)
	for _, frame := range e.frames {
		frames[frame.TransportConnectionID+"/"+frame.CorrelationID] = *frame
	}
	return counters, append([]string(nil), e.auditOrder...), append([]AttestAudit(nil), e.audits...), frames
}

// Client is the sideband client (gateway -> recorder server). A client owns one
// transport connection; transport_connection_id is unique per Dial and is
// local-only (never enters Kafka).
type Client struct {
	SocketPath string
	PeerUID    uint32
	Window     time.Duration

	mu              sync.Mutex
	writeMu         sync.Mutex
	readMu          sync.Mutex
	conn            net.Conn
	reader          *bufio.Reader
	connectionID    string
	verifiedPeerUID uint32
	verifiedPeerPID int32
	peerVerified    bool
}

// NewClient creates a sideband client with the expected recorder UID and
// pairing window.
func NewClient(socketPath string, peerUID uint32, window time.Duration) (*Client, error) {
	if socketPath == "" {
		return nil, errors.New("sideband socket path is required")
	}
	if window == 0 {
		window = DefaultWindow
	}
	if window < MinWindow || window > MaxWindow {
		return nil, ErrInvalidWindow
	}
	return &Client{SocketPath: socketPath, PeerUID: peerUID, Window: window}, nil
}

// Dial connects to the recorder sideband server and verifies exact SO_PEERCRED UID.
func (c *Client) Dial(ctx context.Context) error {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return err
	}
	credentials, err := ingress.GetPeerCredentials(conn)
	if err != nil {
		_ = conn.Close()
		return err
	}
	if credentials.UID != c.PeerUID {
		_ = conn.Close()
		return fmt.Errorf("sideband peer UID %d != expected %d", credentials.UID, c.PeerUID)
	}
	connectionID, err := NewCorrelationID()
	if err != nil {
		_ = conn.Close()
		return err
	}
	// Serialize connection replacement with SendRequest so a request can
	// never be written with a stale transport_connection_id.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	old := c.conn
	c.conn = conn
	c.reader = bufio.NewReader(conn)
	c.connectionID = "conn-" + connectionID
	c.verifiedPeerUID = credentials.UID
	c.verifiedPeerPID = credentials.PID
	c.peerVerified = true
	c.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// VerifiedPeerUID returns the SO_PEERCRED UID observed on the live sideband
// connection (never a config echo) and whether a verified connection exists.
func (c *Client) VerifiedPeerUID() (uint32, int32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil || !c.peerVerified {
		return 0, 0, false
	}
	return c.verifiedPeerUID, c.verifiedPeerPID, true
}

// ConnectionID returns the current transport connection identifier.
func (c *Client) ConnectionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connectionID
}

// Connected reports whether a connection has been dialed.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// SendRequest writes one r3 capture request frame with raw payload bytes.
func (c *Client) SendRequest(req CaptureRequest, payload []byte) error {
	frame, err := EncodeRequest(req, payload)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	conn := c.conn
	currentID := c.connectionID
	c.mu.Unlock()
	if conn == nil {
		return errors.New("sideband client is not connected")
	}
	if req.TransportConnectionID != currentID {
		return fmt.Errorf("%w: request=%q current=%q", ErrConnectionChanged, req.TransportConnectionID, currentID)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	for len(frame) > 0 {
		written, writeErr := conn.Write(frame)
		if writeErr != nil {
			return writeErr
		}
		frame = frame[written:]
	}
	return nil
}

// ReadAttest reads one r3 attestation frame from the persistent buffered
// stream reader (never recreating the reader between frames).
func (c *Client) ReadAttest() (*CaptureAttest, error) {
	c.mu.Lock()
	conn := c.conn
	reader := c.reader
	c.mu.Unlock()
	if conn == nil || reader == nil {
		return nil, errors.New("sideband client is not connected")
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return DecodeAttest(reader)
}

// Close closes the sideband connection.
func (c *Client) Close() error {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.reader = nil
	c.peerVerified = false
	c.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}
