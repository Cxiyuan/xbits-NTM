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

// AuditEvent is the r3 §7 control-plane audit record shape. Production
// persists each record to the append-only local control-plane audit ledger and
// only applies a command after obtaining audit_receipt. This is a control-plane
// audit ledger (no payload bytes), not an engine data-plane log.
type AuditEvent struct {
	Schema         string   `json:"schema,omitempty"`
	AuditID        string   `json:"audit_id"`
	Action         string   `json:"action,omitempty"`
	Event          string   `json:"event"`
	Reason         string   `json:"reason,omitempty"`
	FailureClass   string   `json:"failure_class,omitempty"`
	RequestID      string   `json:"request_id,omitempty"`
	SuppressionID  string   `json:"suppression_id,omitempty"`
	SuppressionIDs []string `json:"suppression_ids,omitempty"`
	Epoch          int64    `json:"epoch,omitempty"`
	Seq            int64    `json:"seq,omitempty"`
	Outcome        string   `json:"outcome,omitempty"`
	OutcomeCode    string   `json:"outcome_code,omitempty"`
	AuditReceipt   string   `json:"audit_receipt,omitempty"`
	At             string   `json:"at,omitempty"`
	Timestamp      string   `json:"timestamp,omitempty"`

	// r3 §7 required audit fields (always serialized so absence is impossible).
	ProbeID               string `json:"probe_id"`
	Iface                 string `json:"iface"`
	SID                   uint32 `json:"sid"`
	Rev                   uint32 `json:"rev"`
	RuleGroupID           string `json:"rule_group_id"`
	RuleGroupSHA256       string `json:"rule_group_sha256"`
	Tuple                 *Tuple `json:"tuple"`
	ReasonCode            string `json:"reason_code"`
	AnalysisConclusionRef string `json:"analysis_conclusion_ref"`
	TTLSeconds            int    `json:"ttl_s"`
	KeyID                 string `json:"key_id"`
	RulesetSHA256         string `json:"ruleset_sha256"`

	// Emergency capture-all override and high-risk TTL audit fields.
	OverrideReason   string `json:"override_reason"`
	OverrideInterval string `json:"override_interval"`
	HighRiskTTL      bool   `json:"high_risk_ttl,omitempty"`

	// Unified §7 schema: fields that are genuinely not applicable to an event
	// (for example rule identity on a fail-open or override event) must carry
	// an explicit R_* availability reason instead of silently being empty.
	UnavailableReasons map[string]string `json:"unavailable_reasons,omitempty"`
}

// AuditSink is the asynchronous suppress_audit mirror boundary (r3 §7.2).
// It runs only after the synchronous local control-plane audit ledger
// (AuditLedger / FileAuditLedger) has written+fsynced and returned a receipt.
// GatewayAuditSink streams raw records to the Kafka connector gateway with
// length_prefix_u32be framing; MemoryAuditQueue is a test double only.
type AuditSink interface {
	Publish(ctx context.Context, event AuditEvent) error
}

// AuditQueueStats is a read-only audit uplink health snapshot.
type AuditQueueStats struct {
	Capacity    int    `json:"capacity"`
	Depth       int    `json:"depth"`
	Published   uint64 `json:"published"`
	Dropped     uint64 `json:"dropped"`
	SendFailed  uint64 `json:"send_failed,omitempty"`
	AckFailed   uint64 `json:"ack_failed,omitempty"`
	AckTimeouts uint64 `json:"ack_timeouts,omitempty"`
	Rejected    uint64 `json:"rejected,omitempty"`
	LastError   string `json:"last_error,omitempty"`
}

// MemoryAuditQueue is a bounded, non-blocking in-memory test double only. It
// must never be wired as the production durability boundary; production uses
// FileAuditLedger synchronously in the Table.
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
