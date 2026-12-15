package suppress

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const suppressAuditSchema = "xbits.suppress_audit.v1"

// GatewayAuditSink streams raw audit records to the local Kafka connector
// gateway using length_prefix_u32be framing over
// /run/xbits/sockets/recorder-<instance_id>-suppress_audit.sock. Publish is
// non-blocking: a bounded in-memory queue tail-drops and counts when full or
// disconnected, and the writer reconnects in the background. Nothing is ever
// written to local disk.
type GatewayAuditSink struct {
	socketPath   string
	dialTimeout  time.Duration
	retryDelay   time.Duration
	writeTimeout time.Duration

	mu        sync.Mutex
	queue     [][]byte
	capacity  int
	published uint64
	dropped   uint64
	lastError string

	wake     chan struct{}
	stopOnce sync.Once
	stop     chan struct{}
	conn     net.Conn
	connMu   sync.Mutex
	wg       sync.WaitGroup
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
		capacity:     capacity,
		wake:         make(chan struct{}, 1),
		stop:         make(chan struct{}),
	}
	sink.wg.Add(1)
	go sink.run()
	return sink, nil
}

// Publish validates the suppress_audit schema envelope and enqueues the exact
// JSON bytes without blocking. A full queue drops the new event and counts it.
func (s *GatewayAuditSink) Publish(_ context.Context, event AuditEvent) error {
	if event.Schema != suppressAuditSchema {
		return fmt.Errorf("suppress_audit schema must be %s", suppressAuditSchema)
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode suppress_audit: %w", err)
	}
	if len(payload) == 0 || len(payload) > 8388608 {
		return fmt.Errorf("suppress_audit payload size %d out of range", len(payload))
	}
	s.mu.Lock()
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
		Capacity:  s.capacity,
		Depth:     len(s.queue),
		Published: s.published,
		Dropped:   s.dropped,
		LastError: s.lastError,
	}
}

// Len returns the current queued event count.
func (s *GatewayAuditSink) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue)
}

// Close stops the writer loop and closes any open gateway connection.
func (s *GatewayAuditSink) Close() error {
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

func (s *GatewayAuditSink) run() {
	defer s.wg.Done()
	for {
		select {
		case <-s.stop:
			return
		default:
		}
		if s.nextPayload() == nil {
			select {
			case <-s.stop:
				return
			case <-s.wake:
				continue
			case <-time.After(s.retryDelay):
				continue
			}
		}
		conn := s.currentConn()
		if conn == nil {
			if err := s.dial(); err != nil {
				// Disconnected: keep the bounded queue and retry without
				// blocking the control path.
				if !s.waitRetry() {
					return
				}
				continue
			}
			conn = s.currentConn()
		}
		payload := s.nextPayload()
		if payload == nil {
			continue
		}
		if err := s.writeWithDeadline(conn, payload); err != nil {
			s.recordError(err)
			s.setConn(nil)
			if !s.waitRetry() {
				return
			}
			continue
		}
		s.markPublished()
	}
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
