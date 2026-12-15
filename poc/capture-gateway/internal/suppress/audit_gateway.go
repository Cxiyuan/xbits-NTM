package suppress

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	suppressAuditSchema         = "xbits.suppress_audit.v1"
	suppressAuditAckSchema      = "xbits.suppress_audit_ack.v1"
	auditAckCapabilityField     = "xbits_suppress_audit_ack_capability"
	auditAckCapabilityV1        = "xbits.suppress_audit.ack.v1"
	maxSuppressAuditAckBytes    = 4096
	suppressAuditDefaultAckWait = 500 * time.Millisecond
)

var (
	// ErrAuditSinkClosed reports Publish after Close.
	ErrAuditSinkClosed = errors.New("suppress audit sink closed")
	// ErrAuditNotAcked reports a gateway reject/negative ACK (audit_acked=false).
	ErrAuditNotAcked = errors.New("suppress_audit not accepted: audit_acked=false")
)

type suppressAuditAck struct {
	Schema     string `json:"schema"`
	AuditAcked bool   `json:"audit_acked"`
	Accepted   bool   `json:"accepted"`
	Epoch      int64  `json:"epoch,omitempty"`
	Seq        int64  `json:"seq,omitempty"`
	Reason     string `json:"reason,omitempty"`
	At         string `json:"at"`
}

// GatewayAuditSink streams raw audit records to the local Kafka connector
// gateway using length_prefix_u32be framing over
// /run/xbits/sockets/recorder-<instance_id>-suppress_audit.sock.
//
// B5 closure: the sink announces the suppress_audit ACK capability on each new
// connection (old clients never send it; other gateway streams are unchanged),
// then counts an event as published only after the gateway ACK frame confirms
// it was accepted into the gateway checkpoint+control queue. The ACK does not
// claim Kafka final durable delivery; Kafka mirroring remains asynchronous.
type GatewayAuditSink struct {
	socketPath   string
	dialTimeout  time.Duration
	retryDelay   time.Duration
	writeTimeout time.Duration
	ackTimeout   time.Duration

	mu          sync.Mutex
	queue       [][]byte
	capacity    int
	published   uint64
	dropped     uint64
	sendFailed  uint64
	ackFailed   uint64
	ackTimeouts uint64
	rejected    uint64
	lastError   string
	closing     bool
	stopOnce    sync.Once
	stop        chan struct{}

	wake   chan struct{}
	conn   net.Conn
	connMu sync.Mutex
	wg     sync.WaitGroup
}

// NewGatewayAuditSink creates a non-blocking gateway-backed audit sink and
// starts its background reconnect/writer loop.
func NewGatewayAuditSink(socketPath string, capacity int) (*GatewayAuditSink, error) {
	if socketPath == "" {
		return nil, errors.New("gateway audit socket path is required")
	}
	if capacity < 1 {
		capacity = 1
	}
	sink := &GatewayAuditSink{
		socketPath:   socketPath,
		dialTimeout:  500 * time.Millisecond,
		retryDelay:   100 * time.Millisecond,
		writeTimeout: 500 * time.Millisecond,
		ackTimeout:   suppressAuditDefaultAckWait,
		capacity:     capacity,
		wake:         make(chan struct{}, 1),
		stop:         make(chan struct{}),
	}
	sink.wg.Add(1)
	go sink.run()
	return sink, nil
}

// validateAuditEvent enforces the unified §7 required-field table shared with
// the r3 S1 audit contract:
//
//	request_id, probe_id, iface, action, outcome, outcome_code, timestamp(UTC),
//	audit_receipt (or unavailable_reasons.audit_receipt = R_*), sid+rev OR
//	rule_group_id+rule_group_sha256, tuple, reason_code, ttl_s, key_id,
//	ruleset_sha256.
//
// A missing/empty/zero field is accepted only when unavailable_reasons[field]
// carries an active (non-retired) r3 registry R_* reason code. Unknown,
// retired or self-invented reason codes never satisfy the requirement.
func validateAuditEvent(event AuditEvent) error {
	if event.Schema != suppressAuditSchema {
		return fmt.Errorf("suppress_audit schema must be %s", suppressAuditSchema)
	}
	if event.AuditID == "" {
		return errors.New("suppress_audit audit_id is required")
	}
	if event.Event == "" {
		return errors.New("suppress_audit event is required")
	}
	var problems []string
	registry := DefaultReasonRegistry()
	for field, code := range event.UnavailableReasons {
		if field == "" {
			problems = append(problems, "unavailable_reasons has empty field name")
			continue
		}
		if registry.Check(code) != ReasonActive {
			problems = append(problems, fmt.Sprintf("unavailable_reasons[%s]=%q is not an active registry reason code", field, code))
		}
	}
	unavailable := func(field string) bool {
		code, ok := event.UnavailableReasons[field]
		if !ok || code == "" {
			return false
		}
		return registry.Check(code) == ReasonActive
	}
	requireString := func(field, value string) {
		if value == "" && !unavailable(field) {
			problems = append(problems, field+" is required or needs an active unavailable_reasons entry")
		}
	}
	requireString("request_id", event.RequestID)
	requireString("probe_id", event.ProbeID)
	requireString("iface", event.Iface)
	requireString("action", event.Action)
	requireString("outcome", event.Outcome)
	requireString("outcome_code", event.OutcomeCode)
	requireString("timestamp", event.Timestamp)
	requireString("audit_receipt", event.AuditReceipt)
	requireString("reason_code", event.ReasonCode)
	requireString("key_id", event.KeyID)
	requireString("ruleset_sha256", event.RulesetSHA256)
	if event.Timestamp != "" {
		parsed, err := time.Parse(time.RFC3339Nano, event.Timestamp)
		if err != nil {
			problems = append(problems, "timestamp must be RFC3339 UTC")
		} else if _, offset := parsed.Zone(); offset != 0 {
			problems = append(problems, "timestamp must be UTC (offset 0)")
		}
	}
	if event.TTLSeconds <= 0 && !unavailable("ttl_s") {
		problems = append(problems, "ttl_s must be positive or carry an active unavailable_reasons entry")
	}
	if event.Tuple == nil && !unavailable("tuple") {
		problems = append(problems, "tuple is required or needs an active unavailable_reasons entry")
	}
	hasRuleTuple := event.SID != 0 && !unavailable("sid") && !unavailable("rev")
	hasRuleGroup := event.RuleGroupID != "" && event.RuleGroupSHA256 != "" &&
		!unavailable("rule_group_id") && !unavailable("rule_group_sha256")
	if !hasRuleTuple && !hasRuleGroup {
		sidUnavailable := unavailable("sid") && unavailable("rev")
		groupUnavailable := unavailable("rule_group_id") && unavailable("rule_group_sha256")
		if !sidUnavailable && !groupUnavailable {
			problems = append(problems, "sid+rev or rule_group_id+rule_group_sha256 required (or explicit unavailable_reasons for a complete identity shape)")
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("suppress_audit %s violates §7 schema: %s", event.AuditID, strings.Join(problems, "; "))
	}
	return nil
}

// Publish validates required suppress_audit fields and enqueues the exact JSON
// bytes without blocking. A full queue drops the new event and counts it.
func (s *GatewayAuditSink) Publish(_ context.Context, event AuditEvent) error {
	if err := validateAuditEvent(event); err != nil {
		s.recordValidationDrop(err)
		return err
	}
	payload, err := json.Marshal(event)
	if err != nil {
		s.recordValidationDrop(err)
		return fmt.Errorf("encode suppress_audit: %w", err)
	}
	if len(payload) == 0 || len(payload) > 8388608 {
		err := fmt.Errorf("suppress_audit payload size %d out of range", len(payload))
		s.recordValidationDrop(err)
		return err
	}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return ErrAuditSinkClosed
	}
	if len(s.queue) >= s.capacity {
		s.dropped++
		s.lastError = ErrAuditQueueFull.Error()
		s.mu.Unlock()
		return ErrAuditQueueFull
	}
	s.queue = append(s.queue, payload)
	s.mu.Unlock()
	s.signal()
	return nil
}

// recordValidationDrop counts a validation/encoding rejection so invalid §7
// audit events are observable in dropped/rejected counters and never ACKed or
// counted as published.
func (s *GatewayAuditSink) recordValidationDrop(err error) {
	s.mu.Lock()
	s.dropped++
	s.rejected++
	if err != nil {
		s.lastError = err.Error()
	}
	s.mu.Unlock()
}

func (s *GatewayAuditSink) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Stats returns the bounded queue and delivery health snapshot.
func (s *GatewayAuditSink) Stats() AuditQueueStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return AuditQueueStats{
		Capacity:    s.capacity,
		Depth:       len(s.queue),
		Published:   s.published,
		Dropped:     s.dropped,
		SendFailed:  s.sendFailed,
		AckFailed:   s.ackFailed,
		AckTimeouts: s.ackTimeouts,
		Rejected:    s.rejected,
		LastError:   s.lastError,
	}
}

// Len returns the current queued event count.
func (s *GatewayAuditSink) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue)
}

// Close stops accepting new events, drains the queue for a bounded time and
// explicitly counts any remaining undelivered events as dropped (never
// silently discards).
func (s *GatewayAuditSink) Close() error {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	s.stopOnce.Do(func() { close(s.stop) })
	s.signal()
	s.wg.Wait()
	s.connMu.Lock()
	conn := s.conn
	s.conn = nil
	s.connMu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (s *GatewayAuditSink) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing
}

func (s *GatewayAuditSink) currentConn() net.Conn {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	return s.conn
}

func (s *GatewayAuditSink) setConn(conn net.Conn) {
	s.connMu.Lock()
	old := s.conn
	s.conn = conn
	s.connMu.Unlock()
	if old != nil && old != conn {
		_ = old.Close()
	}
}

func (s *GatewayAuditSink) dial() error {
	dialer := net.Dialer{Timeout: s.dialTimeout}
	conn, err := dialer.Dial("unix", s.socketPath)
	if err != nil {
		s.recordError(err)
		return err
	}
	s.setConn(conn)
	return nil
}

func (s *GatewayAuditSink) recordError(err error) {
	s.mu.Lock()
	if err != nil {
		s.lastError = err.Error()
	}
	s.mu.Unlock()
}

func (s *GatewayAuditSink) nextPayload() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return nil
	}
	return s.queue[0]
}

func (s *GatewayAuditSink) markPublished() {
	s.mu.Lock()
	if len(s.queue) > 0 {
		s.queue = s.queue[1:]
	}
	s.published++
	s.lastError = ""
	s.mu.Unlock()
}

func (s *GatewayAuditSink) markRejected(reason string) {
	s.mu.Lock()
	if len(s.queue) > 0 {
		s.queue = s.queue[1:]
	}
	s.rejected++
	s.dropped++
	if reason == "" {
		reason = ErrAuditNotAcked.Error()
	}
	s.lastError = reason
	s.mu.Unlock()
}

func (s *GatewayAuditSink) recordSendFailure(err error) {
	s.mu.Lock()
	s.sendFailed++
	if err != nil {
		s.lastError = err.Error()
	}
	s.mu.Unlock()
}

func (s *GatewayAuditSink) recordAckFailure(err error, timeout bool) {
	s.mu.Lock()
	s.ackFailed++
	if timeout {
		s.ackTimeouts++
	}
	if err != nil {
		s.lastError = err.Error()
	}
	s.mu.Unlock()
}

func (s *GatewayAuditSink) dropAllQueued(reason string) {
	s.mu.Lock()
	remaining := uint64(len(s.queue))
	s.queue = nil
	s.dropped += remaining
	s.lastError = reason
	s.mu.Unlock()
}

func writeLengthPrefixed(conn net.Conn, payload []byte) error {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	for len(frame) > 0 {
		written, err := conn.Write(frame)
		if err != nil {
			return err
		}
		frame = frame[written:]
	}
	return nil
}

func readLengthPrefixed(conn net.Conn, maxBytes int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > uint32(maxBytes) {
		return nil, fmt.Errorf("invalid gateway ack frame length %d", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func (s *GatewayAuditSink) writeWithDeadline(conn net.Conn, payload []byte) error {
	if s.writeTimeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	}
	if err := writeLengthPrefixed(conn, payload); err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	return nil
}

func (s *GatewayAuditSink) sendCapability(conn net.Conn) error {
	capability := []byte(`{"` + auditAckCapabilityField + `":"` + auditAckCapabilityV1 + `"}`)
	return s.writeWithDeadline(conn, capability)
}

// awaitAck reads and validates the gateway ACK frame. It returns (accepted,
// reason, error); timeout errors are identified with net.Error/Timeout.
func (s *GatewayAuditSink) awaitAck(conn net.Conn) (bool, string, error) {
	if s.ackTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(s.ackTimeout))
	}
	payload, err := readLengthPrefixed(conn, maxSuppressAuditAckBytes)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return false, "", err
	}
	var ack suppressAuditAck
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&ack); err != nil {
		return false, "", fmt.Errorf("decode suppress_audit ack: %w", err)
	}
	if ack.Schema != suppressAuditAckSchema {
		return false, "", fmt.Errorf("unexpected suppress_audit ack schema %q", ack.Schema)
	}
	if !ack.AuditAcked || !ack.Accepted {
		reason := ack.Reason
		if reason == "" {
			reason = ErrAuditNotAcked.Error()
		}
		return false, reason, nil
	}
	return true, ack.Reason, nil
}

// sendHead delivers the current queue head and waits for gateway ACK.
func (s *GatewayAuditSink) sendHead(sendCapability bool) error {
	conn := s.currentConn()
	if conn == nil {
		if err := s.dial(); err != nil {
			s.recordSendFailure(err)
			return err
		}
		conn = s.currentConn()
	}
	payload := s.nextPayload()
	if payload == nil {
		return nil
	}
	if sendCapability {
		if err := s.sendCapability(conn); err != nil {
			s.recordSendFailure(err)
			s.setConn(nil)
			return err
		}
	}
	if err := s.writeWithDeadline(conn, payload); err != nil {
		s.recordSendFailure(err)
		s.setConn(nil)
		return err
	}
	acked, reason, err := s.awaitAck(conn)
	if err != nil {
		timeout := false
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			timeout = true
		}
		s.recordAckFailure(err, timeout)
		s.setConn(nil)
		return err
	}
	if !acked {
		s.markRejected(reason)
		return nil
	}
	s.markPublished()
	return nil
}

func (s *GatewayAuditSink) run() {
	defer s.wg.Done()
	needCapability := true
	for {
		if s.isClosing() {
			if s.nextPayload() == nil {
				return
			}
			if err := s.sendHead(needCapability); err != nil {
				s.dropAllQueued("closed with undelivered suppress_audit events: " + err.Error())
				return
			}
			needCapability = false
			continue
		}
		if s.nextPayload() == nil {
			select {
			case <-s.stop:
				continue
			case <-s.wake:
				continue
			case <-time.After(s.retryDelay):
				continue
			}
		}
		if err := s.sendHead(needCapability); err != nil {
			if s.currentConn() == nil {
				needCapability = true
			}
			if !s.waitRetry() {
				continue
			}
			continue
		}
		needCapability = false
	}
}

func (s *GatewayAuditSink) waitRetry() bool {
	timer := time.NewTimer(s.retryDelay)
	defer timer.Stop()
	select {
	case <-s.stop:
		return false
	case <-timer.C:
		return true
	}
}

// compile-time assertion that GatewayAuditSink satisfies AuditSink.
var _ AuditSink = (*GatewayAuditSink)(nil)
