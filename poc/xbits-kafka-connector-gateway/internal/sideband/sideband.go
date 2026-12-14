// Package sideband implements the draft local capture request/attest framing
// client and the 50ms (configurable 10-100ms) correlation-id pairing window.
// The recorder/capture-gateway is the server; xbits-kafka-connector-gateway is
// the client. correlation_id is transport-local and never enters Kafka.
package sideband

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ingress"
)

const (
	RequestSchemaV1 = "xbits.capture.request.v1"
	AttestSchemaV1  = "xbits.capture.attest.v1"

	// TODO(r3): window bounds/default and sideband frame limits are draft
	// placeholder thresholds (TBD r3); confirm against the frozen package.
	DefaultWindow = 50 * time.Millisecond
	MinWindow     = 10 * time.Millisecond
	MaxWindow     = 100 * time.Millisecond

	MaxHeaderBytes  = 1 << 20
	MaxPayloadBytes = 8388608
	MaxAttestBytes  = 1 << 20
)

var (
	ErrInvalidWindow    = errors.New("pairing window must be between 10ms and 100ms")
	ErrDuplicatePending = errors.New("correlation_id already registered")
)

var (
	uuidPattern           = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	reasonCodePattern     = regexp.MustCompile(`^R_[A-Z0-9_]+$`)
	canonicalUTCNSPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$`)
)

// Scope is the sideband request scope (always engine=suricata).
type Scope struct {
	ProbeID    string `json:"probe_id"`
	Iface      string `json:"iface"`
	Engine     string `json:"engine"`
	InstanceID string `json:"instance_id"`
}

// CaptureTSMeta records capture timestamp provenance in the request header.
type CaptureTSMeta struct {
	Origin          string `json:"origin"`
	Timezone        string `json:"timezone"`
	Precision       string `json:"precision"`
	SourcePrecision string `json:"source_precision"`
	Normalization   string `json:"normalization"`
}

// RequestHeader is the xbits.capture.request.v1 header JSON. The raw payload
// follows separately in the binary frame.
type RequestHeader struct {
	V               string         `json:"v,omitempty"`
	Schema          string         `json:"schema,omitempty"`
	CorrelationID   string         `json:"correlation_id"`
	Scope           Scope          `json:"scope"`
	PayloadEncoding string         `json:"payload_encoding"`
	PayloadBytes    int            `json:"payload_bytes"`
	PayloadSHA256   string         `json:"payload_sha256"`
	CaptureTS       string         `json:"capture_ts,omitempty"`
	TimestampSource string         `json:"timestamp_source,omitempty"`
	CaptureTSMeta   *CaptureTSMeta `json:"capture_ts_meta,omitempty"`
	EventTS         *string        `json:"event_ts,omitempty"`
	SourceSeq       uint64         `json:"source_seq,omitempty"`
}

func (h *RequestHeader) version() string {
	if h.V != "" {
		return h.V
	}
	return h.Schema
}

// Capture is the optional xbits.event.v1 capture block shape.
type Capture struct {
	PcapState     string `json:"pcap_state"`
	SuppressionID string `json:"suppression_id,omitempty"`
	ReasonCode    string `json:"reason_code,omitempty"`
}

// Attest is the xbits.capture.attest.v1 response JSON.
type Attest struct {
	V             string  `json:"v,omitempty"`
	Schema        string  `json:"schema,omitempty"`
	CorrelationID string  `json:"correlation_id"`
	Capture       Capture `json:"capture"`
}

func (a *Attest) version() string {
	if a.V != "" {
		return a.V
	}
	return a.Schema
}

// ValidateCapture enforces the shape rules for capture blocks:
// pcap_suppressed requires suppression_id+reason_code; capture_failed requires
// reason_code and forbids suppression_id; captured/pending forbid both.
func ValidateCapture(capture Capture) error {
	switch capture.PcapState {
	case "pcap_suppressed":
		if !uuidPattern.MatchString(capture.SuppressionID) {
			return errors.New("pcap_suppressed requires suppression_id UUID")
		}
		if !reasonCodePattern.MatchString(capture.ReasonCode) || len(capture.ReasonCode) > 96 {
			return errors.New("pcap_suppressed requires reason_code")
		}
	case "capture_failed":
		if capture.SuppressionID != "" {
			return errors.New("capture_failed must not carry suppression_id")
		}
		if !reasonCodePattern.MatchString(capture.ReasonCode) || len(capture.ReasonCode) > 96 {
			return errors.New("capture_failed requires reason_code")
		}
	case "captured", "pending":
		if capture.SuppressionID != "" || capture.ReasonCode != "" {
			return errors.New("captured/pending must not carry suppression_id or reason_code")
		}
	default:
		return fmt.Errorf("unknown pcap_state %q", capture.PcapState)
	}
	return nil
}

func validateRequestHeader(header RequestHeader, payload []byte) error {
	if header.version() != RequestSchemaV1 {
		return errors.New("request header v must be " + RequestSchemaV1)
	}
	if !uuidPattern.MatchString(header.CorrelationID) {
		return errors.New("correlation_id must be a UUID")
	}
	if header.Scope.Engine != "suricata" || header.Scope.ProbeID == "" || header.Scope.Iface == "" || header.Scope.InstanceID == "" {
		return errors.New("request scope invalid")
	}
	if header.PayloadEncoding != "json" {
		return errors.New("request payload_encoding must be json")
	}
	if header.PayloadBytes != len(payload) {
		return fmt.Errorf("request payload_bytes %d != payload len %d", header.PayloadBytes, len(payload))
	}
	sum := sha256.Sum256(payload)
	if header.PayloadSHA256 != "" && header.PayloadSHA256 != hex.EncodeToString(sum[:]) {
		return errors.New("request payload_sha256 mismatch")
	}
	if header.CaptureTS != "" && !canonicalUTCNSPattern.MatchString(header.CaptureTS) {
		return errors.New("request capture_ts must be canonical UTC ns")
	}
	if header.TimestampSource != "" {
		switch header.TimestampSource {
		case "SW", "HW", "fallback":
		default:
			return errors.New("request timestamp_source invalid")
		}
	}
	if header.EventTS != nil && !canonicalUTCNSPattern.MatchString(*header.EventTS) {
		return errors.New("request event_ts must be canonical UTC ns")
	}
	return nil
}

// EncodeRequest encodes u32be header_len | header JSON | u32be payload_len |
// raw payload bytes. Payload bytes are unchanged and payload_bytes/sha256 are
// computed over payload only.
func EncodeRequest(header RequestHeader, payload []byte) ([]byte, error) {
	if header.V == "" && header.Schema != "" {
		header.V = header.Schema
		header.Schema = ""
	}
	if header.V == "" {
		header.V = RequestSchemaV1
	}
	sum := sha256.Sum256(payload)
	computedSHA := hex.EncodeToString(sum[:])
	if header.PayloadBytes != 0 && header.PayloadBytes != len(payload) {
		return nil, fmt.Errorf("payload_bytes mismatch: header=%d payload=%d", header.PayloadBytes, len(payload))
	}
	if header.PayloadSHA256 != "" && header.PayloadSHA256 != computedSHA {
		return nil, errors.New("payload_sha256 mismatch")
	}
	header.PayloadBytes = len(payload)
	header.PayloadSHA256 = computedSHA
	if err := validateRequestHeader(header, payload); err != nil {
		return nil, err
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	if len(headerBytes) > MaxHeaderBytes || len(payload) > MaxPayloadBytes {
		return nil, errors.New("sideband request exceeds limits")
	}
	buffer := make([]byte, 0, 4+len(headerBytes)+4+len(payload))
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(headerBytes)))
	buffer = append(buffer, length[:]...)
	buffer = append(buffer, headerBytes...)
	binary.BigEndian.PutUint32(length[:], uint32(len(payload)))
	buffer = append(buffer, length[:]...)
	buffer = append(buffer, payload...)
	return buffer, nil
}

// DecodeRequest reads one sideband request frame and returns the header and
// exact raw payload bytes.
func DecodeRequest(reader io.Reader) (*RequestHeader, []byte, error) {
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
	var header RequestHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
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
	if err := validateRequestHeader(header, payload); err != nil {
		return nil, nil, err
	}
	return &header, payload, nil
}

// EncodeAttest encodes u32be attest_len | attest JSON.
func EncodeAttest(attest Attest) ([]byte, error) {
	if attest.V == "" && attest.Schema != "" {
		attest.V = attest.Schema
		attest.Schema = ""
	}
	if attest.V == "" {
		attest.V = AttestSchemaV1
	}
	if attest.version() != AttestSchemaV1 {
		return nil, errors.New("attest v must be " + AttestSchemaV1)
	}
	if !uuidPattern.MatchString(attest.CorrelationID) {
		return nil, errors.New("attest correlation_id must be a UUID")
	}
	if err := ValidateCapture(attest.Capture); err != nil {
		return nil, err
	}
	data, err := json.Marshal(attest)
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
func DecodeAttest(reader io.Reader) (*Attest, error) {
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
	var attest Attest
	if err := json.Unmarshal(data, &attest); err != nil {
		return nil, err
	}
	if attest.version() != AttestSchemaV1 {
		return nil, errors.New("attest v must be " + AttestSchemaV1)
	}
	if !uuidPattern.MatchString(attest.CorrelationID) {
		return nil, errors.New("attest correlation_id must be a UUID")
	}
	if err := ValidateCapture(attest.Capture); err != nil {
		return nil, err
	}
	return &attest, nil
}

// NewCorrelationID generates a transport-local UUIDv4 correlation id.
func NewCorrelationID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16]), nil
}

// DeliveryStatus is the matcher outcome for one attestation.
type DeliveryStatus string

const (
	DeliveryPaired DeliveryStatus = "paired"
	DeliveryOrphan DeliveryStatus = "orphan"
	DeliveryLate   DeliveryStatus = "late"
	DeliveryForged DeliveryStatus = "forged"
)

type pendingState int

const (
	pendingWaiting pendingState = iota
	pendingPaired
	pendingTimedOut
)

type pendingEntry struct {
	correlationID string
	created       time.Time
	deadline      time.Time
	state         pendingState
	result        chan Capture
}

// Pending is the handle for one admitted alert frame waiting for attestation.
type Pending struct {
	CorrelationID string
	Deadline      time.Time
	entry         *pendingEntry
}

// ResultChan yields the paired capture block once (buffered); it is never
// synthesized on timeout.
func (p *Pending) ResultChan() <-chan Capture {
	if p == nil || p.entry == nil {
		return nil
	}
	return p.entry.result
}

// Matcher pairs out-of-order attestations by correlation_id within the window
// and counts timeout/late/orphan/forged events.
type Matcher struct {
	mu      sync.Mutex
	window  time.Duration
	entries map[string]*pendingEntry

	TimeoutTotal int64
	LateTotal    int64
	OrphanTotal  int64
	ForgedTotal  int64
}

// NewMatcher creates a matcher. window==0 uses the 50ms default; otherwise it
// must be in [10ms, 100ms].
func NewMatcher(window time.Duration) (*Matcher, error) {
	if window == 0 {
		window = DefaultWindow
	}
	if window < MinWindow || window > MaxWindow {
		return nil, ErrInvalidWindow
	}
	return &Matcher{window: window, entries: make(map[string]*pendingEntry)}, nil
}

// Window returns the configured pairing window.
func (m *Matcher) Window() time.Duration { return m.window }

// Register starts pending attestation pairing for an admitted alert frame.
// Only admitted frames may register.
func (m *Matcher) Register(correlationID string, now time.Time) (*Pending, error) {
	if !uuidPattern.MatchString(correlationID) {
		return nil, errors.New("correlation_id must be a UUID")
	}
	if now.IsZero() {
		now = time.Now()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.entries[correlationID]; exists {
		return nil, ErrDuplicatePending
	}
	entry := &pendingEntry{
		correlationID: correlationID,
		created:       now,
		deadline:      now.Add(m.window),
		state:         pendingWaiting,
		result:        make(chan Capture, 1),
	}
	m.entries[correlationID] = entry
	return &Pending{CorrelationID: correlationID, Deadline: entry.deadline, entry: entry}, nil
}

// Sweep marks waiting entries past their deadline as timed out and increments
// capture_attest_timeout_total once per entry. Entries stay tracked so a later
// attest is classified as late rather than orphan.
func (m *Matcher) Sweep(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	timedOut := 0
	for _, entry := range m.entries {
		if entry.state == pendingWaiting && !now.Before(entry.deadline) {
			entry.state = pendingTimedOut
			m.TimeoutTotal++
			timedOut++
		}
	}
	return timedOut
}

// Deliver validates and pairs one attestation. Out-of-order responses are
// matched by correlation_id. Late, orphan and forged attestations are dropped
// (never paired, never synthesized as captured) and counted.
func (m *Matcher) Deliver(attest *Attest, now time.Time) DeliveryStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if attest == nil || attest.version() != AttestSchemaV1 || !uuidPattern.MatchString(attest.CorrelationID) {
		m.ForgedTotal++
		return DeliveryForged
	}
	if err := ValidateCapture(attest.Capture); err != nil {
		m.ForgedTotal++
		return DeliveryForged
	}
	if now.IsZero() {
		now = time.Now()
	}
	entry, ok := m.entries[attest.CorrelationID]
	if !ok {
		m.OrphanTotal++
		return DeliveryOrphan
	}
	switch entry.state {
	case pendingPaired:
		m.OrphanTotal++
		return DeliveryOrphan
	case pendingTimedOut:
		m.LateTotal++
		return DeliveryLate
	case pendingWaiting:
		if !now.Before(entry.deadline) {
			entry.state = pendingTimedOut
			m.TimeoutTotal++
			m.LateTotal++
			return DeliveryLate
		}
		entry.state = pendingPaired
		capture := attest.Capture
		entry.result <- capture
		close(entry.result)
		return DeliveryPaired
	default:
		m.OrphanTotal++
		return DeliveryOrphan
	}
}

// Client is the draft sideband client (gateway -> recorder server). Full
// out-of-order reader goroutine / reconnect handling is TODO(r3); this skeleton
// wires exact SO_PEERCRED UID check and request/attest framing.
type Client struct {
	SocketPath string
	PeerUID    uint32
	Matcher    *Matcher
	conn       net.Conn
}

// NewClient creates a sideband client with the configured socket, expected
// recorder UID and pairing window.
func NewClient(socketPath string, peerUID uint32, window time.Duration) (*Client, error) {
	if socketPath == "" {
		return nil, errors.New("sideband socket path is required")
	}
	matcher, err := NewMatcher(window)
	if err != nil {
		return nil, err
	}
	return &Client{SocketPath: socketPath, PeerUID: peerUID, Matcher: matcher}, nil
}

// Dial connects to the recorder sideband server and verifies exact SO_PEERCRED
// UID.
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
	c.conn = conn
	return nil
}

// SendRequest registers correlation_id, writes one request frame and returns
// the pending pairing handle. Callers must run ReadOneAttest (or a reader loop)
// to receive out-of-order attestations and call Matcher.Sweep on timeouts.
func (c *Client) SendRequest(header RequestHeader, payload []byte, now time.Time) (*Pending, error) {
	if c.conn == nil {
		return nil, errors.New("sideband client is not connected")
	}
	if header.CorrelationID == "" {
		id, err := NewCorrelationID()
		if err != nil {
			return nil, err
		}
		header.CorrelationID = id
	}
	if now.IsZero() {
		now = time.Now()
	}
	pending, err := c.Matcher.Register(header.CorrelationID, now)
	if err != nil {
		return nil, err
	}
	frame, err := EncodeRequest(header, payload)
	if err != nil {
		return nil, err
	}
	if _, err := c.conn.Write(frame); err != nil {
		return nil, err
	}
	return pending, nil
}

// ReadOneAttest reads one attest frame and delivers it to the matcher.
func (c *Client) ReadOneAttest(now time.Time) (DeliveryStatus, error) {
	if c.conn == nil {
		return "", errors.New("sideband client is not connected")
	}
	attest, err := DecodeAttest(c.conn)
	if err != nil {
		return DeliveryForged, err
	}
	return c.Matcher.Deliver(attest, now), nil
}

// Close closes the sideband connection.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}
