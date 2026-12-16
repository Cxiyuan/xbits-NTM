// Package queue implements the draft bounded in-memory per-engine queues and
// control lane. It never writes to disk and never blocks engine capture: on
// pressure it evicts an oldest strictly-lower-priority item or rejects/drops
// the incoming frame, counting every drop by engine/stream/priority/reason.
package queue

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

// Lane names: suricata, zeek, ndpi and the reserved control lane.
const (
	LaneSuricata = "suricata"
	LaneZeek     = "zeek"
	LaneNDPI     = "ndpi"
	LaneControl  = "control"
)

// ErrAuditNotAccepted is returned when the control lane cannot accept a
// suppress_audit record: the gateway must report audit_acked=false and bias
// toward keeping capture rather than silently discarding audit.
var ErrAuditNotAccepted = errors.New("suppress_audit not accepted: audit_acked=false")

var errIncomingDropped = errors.New("incoming frame dropped on full queue")

// Limits bounds a queue by bytes and items. Both must be positive.
type Limits struct {
	MaxBytes int64 `json:"max_bytes"`
	MaxItems int64 `json:"max_items"`
}

// DefaultLimits returns the PM R-03 candidate defaults (to be frozen in the
// r3 release-inventory).
func DefaultLimits() map[string]Limits {
	return map[string]Limits{
		LaneSuricata: {MaxBytes: 16777216, MaxItems: 8192},
		LaneZeek:     {MaxBytes: 16777216, MaxItems: 8192},
		LaneNDPI:     {MaxBytes: 4194304, MaxItems: 2048},
		LaneControl:  {MaxBytes: 2097152, MaxItems: 1024},
	}
}

// Item is one admitted frame waiting in the in-memory queue. Seq was already
// allocated at admission; dropping an item never reuses its seq.
type Item struct {
	Engine     string
	InstanceID string
	Stream     string
	Priority   routing.Priority
	Epoch      int64
	Seq        int64
	Topic      string
	Key        []byte
	Payload    []byte
}

// DropKey classifies dropped_total{engine,stream,priority,reason}.
type DropKey struct {
	Engine   string
	Stream   string
	Priority routing.Priority
	Reason   string
}

type laneQueue struct {
	limits       Limits
	items        []*Item
	currentBytes int64
	dropped      map[DropKey]int64
	droppedTotal int64
	evictions    int64
}

func priorityRank(priority routing.Priority) (int, error) {
	switch priority {
	case routing.PriorityHigh:
		return 3, nil
	case routing.PriorityNormal:
		return 2, nil
	case routing.PriorityLow:
		return 1, nil
	default:
		return 0, fmt.Errorf("unknown priority %q", priority)
	}
}

// Manager owns the per-engine data queues and the independent control lane.
type Manager struct {
	mu                 sync.Mutex
	lanes              map[string]*laneQueue
	auditRejectedTotal int64
}

// NewManager creates queues with defaults overridden by supplied limits.
// Zero/negative limits are rejected.
func NewManager(overrides map[string]Limits) (*Manager, error) {
	limits := DefaultLimits()
	for lane, override := range overrides {
		if override.MaxBytes <= 0 || override.MaxItems <= 0 {
			return nil, fmt.Errorf("queue %s limits must be positive: %+v", lane, override)
		}
		if _, known := limits[lane]; !known {
			return nil, fmt.Errorf("unknown queue lane %q", lane)
		}
		limits[lane] = override
	}
	lanes := make(map[string]*laneQueue, len(limits))
	for name, limit := range limits {
		lanes[name] = &laneQueue{limits: limit, dropped: make(map[DropKey]int64)}
	}
	return &Manager{lanes: lanes}, nil
}

// Enqueue attempts to admit item into lane. On full queues, an incoming
// strictly-higher-priority item may evict the oldest strictly-lower-priority
// item; otherwise the incoming item is rejected and counted. A rejected
// suppress_audit returns ErrAuditNotAccepted.
func (m *Manager) Enqueue(lane string, item Item) (bool, error) {
	if _, err := priorityRank(item.Priority); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	queue, ok := m.lanes[lane]
	if !ok {
		return false, fmt.Errorf("unknown queue lane %q", lane)
	}
	if err := m.enqueueLocked(lane, queue, item); err != nil {
		if errors.Is(err, errIncomingDropped) {
			return false, nil
		}
		if errors.Is(err, ErrAuditNotAccepted) {
			m.auditRejectedTotal++
		}
		return false, err
	}
	return true, nil
}

func (m *Manager) enqueueLocked(lane string, queue *laneQueue, item Item) error {
	size := int64(len(item.Payload))
	if size > queue.limits.MaxBytes || queue.limits.MaxItems < 1 {
		return m.rejectIncomingLocked(lane, queue, item, "queue_full")
	}
	if queue.currentBytes+size <= queue.limits.MaxBytes && int64(len(queue.items))+1 <= queue.limits.MaxItems {
		queue.items = append(queue.items, &item)
		queue.currentBytes += size
		return nil
	}

	incomingRank, _ := priorityRank(item.Priority)
	for {
		index := oldestLowerPriorityIndex(queue.items, incomingRank)
		if index < 0 {
			break
		}
		evicted := queue.items[index]
		queue.items = append(queue.items[:index], queue.items[index+1:]...)
		queue.currentBytes -= int64(len(evicted.Payload))
		queue.evictions++
		queue.recordDrop(evicted, "queue_full")
		if queue.currentBytes+size <= queue.limits.MaxBytes && int64(len(queue.items))+1 <= queue.limits.MaxItems {
			queue.items = append(queue.items, &item)
			queue.currentBytes += size
			return nil
		}
	}
	return m.rejectIncomingLocked(lane, queue, item, "queue_full")
}

func (m *Manager) rejectIncomingLocked(lane string, queue *laneQueue, item Item, reason string) error {
	if lane == LaneControl && item.Stream == "suppress_audit" {
		// Never silently drop suppression audit: count the drop first so
		// dropped_total and dropped_by_reason reconcile with audit_acked=false.
		queue.recordDrop(&item, reason)
		return ErrAuditNotAccepted
	}
	queue.recordDrop(&item, reason)
	return errIncomingDropped
}

func (q *laneQueue) recordDrop(item *Item, reason string) {
	key := DropKey{Engine: item.Engine, Stream: item.Stream, Priority: item.Priority, Reason: reason}
	q.dropped[key]++
	q.droppedTotal++
}

func oldestLowerPriorityIndex(items []*Item, incomingRank int) int {
	bestIndex := -1
	bestRank := incomingRank
	for index, item := range items {
		rank, _ := priorityRank(item.Priority)
		if rank < bestRank {
			bestRank = rank
			bestIndex = index
			if rank == 1 {
				// Low is the lowest band; the first (oldest) one is enough.
				return index
			}
		}
	}
	return bestIndex
}

// Remove rolls back a just-enqueued item by exact visual identity (engine,
// stream, epoch, seq, payload). It is used when a durable audit ledger append
// fails after the in-memory marker was queued, preventing a stale accepted
// marker from being processed while the frame was reported accepted=false.
func (m *Manager) Remove(lane string, item Item) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	queue, ok := m.lanes[lane]
	if !ok {
		return false
	}
	for index, candidate := range queue.items {
		if candidate.Engine == item.Engine && candidate.Stream == item.Stream &&
			candidate.InstanceID == item.InstanceID && candidate.Epoch == item.Epoch &&
			candidate.Seq == item.Seq && bytes.Equal(candidate.Payload, item.Payload) {
			queue.items = append(queue.items[:index], queue.items[index+1:]...)
			queue.currentBytes -= int64(len(candidate.Payload))
			return true
		}
	}
	return false
}

// Dequeue returns the highest-priority oldest item (FIFO within priority).
func (m *Manager) Dequeue(lane string) (*Item, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	queue, ok := m.lanes[lane]
	if !ok || len(queue.items) == 0 {
		return nil, false
	}
	bestIndex := 0
	bestRank, _ := priorityRank(queue.items[0].Priority)
	for index, item := range queue.items {
		rank, _ := priorityRank(item.Priority)
		if rank > bestRank {
			bestRank = rank
			bestIndex = index
		}
	}
	item := queue.items[bestIndex]
	queue.items = append(queue.items[:bestIndex], queue.items[bestIndex+1:]...)
	queue.currentBytes -= int64(len(item.Payload))
	return item, true
}

// LaneSnapshot reports queue gauges and drop counters for one lane.
type LaneSnapshot struct {
	Depth        int
	Bytes        int64
	DroppedTotal int64
	Evictions    int64
	Dropped      map[DropKey]int64
	Limits       Limits
}

// RecordDrop counts an admitted item dropped outside the queue (for example a
// bounded Kafka delivery failure). Seq stays consumed and is never reused.
func (m *Manager) RecordDrop(lane string, item Item, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	queue, ok := m.lanes[lane]
	if !ok {
		return
	}
	queue.recordDrop(&item, reason)
}

// Snapshot returns gauges/counters for one lane.
func (m *Manager) Snapshot(lane string) (LaneSnapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	queue, ok := m.lanes[lane]
	if !ok {
		return LaneSnapshot{}, false
	}
	dropped := make(map[DropKey]int64, len(queue.dropped))
	for key, value := range queue.dropped {
		dropped[key] = value
	}
	return LaneSnapshot{
		Depth:        len(queue.items),
		Bytes:        queue.currentBytes,
		DroppedTotal: queue.droppedTotal,
		Evictions:    queue.evictions,
		Dropped:      dropped,
		Limits:       queue.limits,
	}, true
}

// DroppedTotal returns dropped_total across all lanes.
func (m *Manager) DroppedTotal() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var total int64
	for _, queue := range m.lanes {
		total += queue.droppedTotal
	}
	return total
}

// AuditRejectedTotal returns how many suppress_audit records could not be
// accepted (caller must have reported audit_acked=false).
func (m *Manager) AuditRejectedTotal() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.auditRejectedTotal
}

// LaneForBinding returns the draft queue lane for an engine/stream route.
func LaneForBinding(engine, stream string) string {
	switch engine {
	case "suricata":
		return LaneSuricata
	case "zeek":
		return LaneZeek
	case "ndpi":
		return LaneNDPI
	case "recorder", "gateway":
		return LaneControl
	default:
		return ""
	}
}
