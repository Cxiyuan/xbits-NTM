package suppress

import (
	"context"
	"errors"
	"sync"
)

// ErrAuditQueueFull reports a dropped async audit uplink event because the
// bounded in-memory queue is full. The local append-only control audit receipt
// already exists; the Kafka uplink mirror records gaps separately (r3).
var ErrAuditQueueFull = errors.New("suppress audit queue full")

// AuditSink is the async suppress_audit uplink boundary. r3 routes these
// records via the Kafka connector gateway engine=recorder stream=suppress_audit
// to xbits.control; until that gateway path is merged here, implementations are
// in-memory only and never write local files. TODO(kafka-gateway): wire this
// interface to the gateway xbits.control producer when merged.
type AuditSink interface {
	Publish(ctx context.Context, event AuditEvent) error
}

// AuditQueueStats is a read-only audit uplink health snapshot.
type AuditQueueStats struct {
	Capacity  int    `json:"capacity"`
	Depth     int    `json:"depth"`
	Published uint64 `json:"published"`
	Dropped   uint64 `json:"dropped"`
	LastError string `json:"last_error,omitempty"`
}

// MemoryAuditQueue is a bounded, non-blocking in-memory audit sink used until
// the Kafka gateway control stream is available. It never spills to disk.
type MemoryAuditQueue struct {
	mu        sync.Mutex
	capacity  int
	items     []AuditEvent
	published uint64
	dropped   uint64
	lastError string
}

// NewMemoryAuditQueue creates a bounded audit queue (capacity must be >= 1).
func NewMemoryAuditQueue(capacity int) *MemoryAuditQueue {
	if capacity < 1 {
		capacity = 1
	}
	return &MemoryAuditQueue{capacity: capacity}
}

// Publish appends an audit event without blocking. On a full queue the event
// is dropped and counted so the gap is observable (never silently lost).
func (q *MemoryAuditQueue) Publish(_ context.Context, event AuditEvent) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) >= q.capacity {
		q.dropped++
		q.lastError = ErrAuditQueueFull.Error()
		return ErrAuditQueueFull
	}
	q.items = append(q.items, event)
	q.published++
	return nil
}

// Drain removes and returns all currently queued audit events (test/admin
// helper; production uplink would stream them to Kafka).
func (q *MemoryAuditQueue) Drain() []AuditEvent {
	q.mu.Lock()
	defer q.mu.Unlock()
	items := make([]AuditEvent, len(q.items))
	copy(items, q.items)
	q.items = nil
	return items
}

// Stats returns queue depth/capacity and drop counters.
func (q *MemoryAuditQueue) Stats() AuditQueueStats {
	q.mu.Lock()
	defer q.mu.Unlock()
	return AuditQueueStats{
		Capacity: q.capacity, Depth: len(q.items),
		Published: q.published, Dropped: q.dropped, LastError: q.lastError,
	}
}

// Len returns the current queued event count.
func (q *MemoryAuditQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}
