// Package metrics models counter observations with explicit unknown values.
// The zero value is unknown, never a fabricated zero.
package metrics

import (
	"encoding/json"
	"sync"
	"time"
)

type Counter struct {
	known bool
	value uint64
}

func Known(value uint64) Counter { return Counter{known: true, value: value} }

func Unknown() Counter { return Counter{} }

func (c Counter) IsKnown() bool { return c.known }

func (c Counter) Value() uint64 { return c.value }

func (c Counter) MarshalJSON() ([]byte, error) {
	if !c.known {
		return []byte("null"), nil
	}
	return json.Marshal(c.value)
}

func (c *Counter) Add(delta uint64) {
	if !c.known {
		c.known = true
	}
	c.value += delta
}

type Capture struct {
	RunMarker          string                 `json:"run_marker"`
	OfferedSource      string                 `json:"offered_source"`
	CounterEpoch       uint64                 `json:"counter_epoch"`
	WindowStartedAt    time.Time              `json:"window_started_at"`
	SourceTotalFrames  *uint64                `json:"source_total_frames"`
	NSent              Counter                `json:"n_sent"`
	NReceived          Counter                `json:"n_received"`
	NIngested          Counter                `json:"n_ingested"`
	NWritten           Counter                `json:"n_written"`
	RingDrops          Counter                `json:"ring_drops"`
	FeedQueueDrops     Counter                `json:"feed_queue_drops"`
	FilteredOut        Counter                `json:"filtered_out"`
	FilteredSkip       Counter                `json:"expected_advanced_by_filter"`
	MissingFrames      Counter                `json:"missing_frames"`
	RecorderDrops      Counter                `json:"recorder_drops"`
	MissingSeq         Counter                `json:"missing_seq"`
	DupSeq             Counter                `json:"dup_seq"`
	TruncatedBySnaplen Counter                `json:"truncated_by_snaplen"`
	MalformedDecode    Counter                `json:"malformed_decode"`
	TruncatedFrames    Counter                `json:"truncated_frames"`
	Malformed          Counter                `json:"malformed_packets"`
	Reconciliation     *CaptureReconciliation `json:"reconciliation"`
}

type CaptureReconciliation struct {
	State        string `json:"state"`
	Unexplained  *int64 `json:"unexplained"`
	RunState     string `json:"run_state"`
	CounterReset bool   `json:"counter_reset"`
}

type FeedReconciliation struct {
	State             string           `json:"state"`
	Unexplained       *int64           `json:"unexplained"`
	CounterReset      bool             `json:"counter_reset"`
	SentSampledAt     *time.Time       `json:"sent_sampled_at"`
	IngestedSampledAt *time.Time       `json:"ingested_sampled_at"`
	SampleIntervalMS  *uint64          `json:"sample_interval_ms"`
	TickSendRateFPS   *float64         `json:"tick_send_rate_fps"`
	Interface         string           `json:"interface,omitempty"`
	FilterHash        string           `json:"filter_hash,omitempty"`
	Direction         string           `json:"direction,omitempty"`
	WindowStart       *time.Time       `json:"window_start,omitempty"`
	WindowEnd         *time.Time       `json:"window_end,omitempty"`
	SamplingInterval  *uint64          `json:"sampling_interval,omitempty"`
	ScopeError        string           `json:"scope_error,omitempty"`
	Scope             *ScopeComparison `json:"scope,omitempty"`
}

type ScopeView struct {
	Interface        string     `json:"interface"`
	FilterHash       string     `json:"filter_hash"`
	Direction        string     `json:"direction"`
	WindowStart      *time.Time `json:"window_start"`
	WindowEnd        *time.Time `json:"window_end"`
	SamplingInterval *uint64    `json:"sampling_interval"`
}

type ScopeComparison struct {
	Source          ScopeView `json:"source"`
	Gateway         ScopeView `json:"gateway"`
	Diverged        bool      `json:"diverged"`
	DifferingFields []string  `json:"differing_fields"`
}

type Snapshot struct {
	SchemaVersion         int              `json:"schema_version"`
	GeneratedAt           string           `json:"generated_at"`
	HostMonotonicNS       int64            `json:"host_monotonic_ns"`
	SnapshotSeq           uint64           `json:"snapshot_seq"`
	SampleKind            string           `json:"sample_kind"`
	Capture               Capture          `json:"capture"`
	ComponentDrops        ComponentDrops   `json:"component_drops"`
	RuleRevision          *int64           `json:"rule_revision"`
	ConfigRevision        int64            `json:"config_revision"`
	DesiredConfigRevision int64            `json:"desired_config_revision"`
	AppliedConfigRevision int64            `json:"applied_config_revision"`
	CaptureContinuity     string           `json:"capture_continuity"`
	Resources             []ResourceSample `json:"resources"`
	Clock                 ClockStatus      `json:"clock"`
}

type ResourceSample struct {
	Kind      string     `json:"kind"`
	Component string     `json:"component"`
	Current   *float64   `json:"current"`
	Limit     *float64   `json:"limit"`
	Ratio     *float64   `json:"ratio"`
	State     string     `json:"state"`
	SampledAt *time.Time `json:"sampled_at"`
	Source    string     `json:"source"`
}

type ClockStatus struct {
	State      string     `json:"state"`
	SourceType *string    `json:"source_type"`
	Stratum    *int       `json:"stratum"`
	OffsetMS   *float64   `json:"offset_ms"`
	MaxErrorMS *float64   `json:"max_error_ms"`
	LastSyncAt *time.Time `json:"last_sync_at"`
	SampledAt  time.Time  `json:"sampled_at"`
}

type ComponentDrops struct {
	Ring     Counter `json:"ring"`
	Feed     Counter `json:"feed"`
	Recorder Counter `json:"recorder"`
	Filter   Counter `json:"filter"`
}

// Store is a small snapshot store for the P0 skeleton. Capture counters are
// updated by the runtime; feed-local drop counters live on each feed.
type Store struct {
	mu      sync.Mutex
	capture Capture
}

func (s *Store) IncSent(delta uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capture.NSent.Add(delta)
}

func (s *Store) IncReceived(delta uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capture.NReceived.Add(delta)
}

func (s *Store) IncIngested(delta uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capture.NIngested.Add(delta)
}

func (s *Store) IncFeedDrop(delta uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capture.FeedQueueDrops.Add(delta)
}

func (s *Store) MarkWrittenUnknown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capture.NWritten = Unknown()
}

func (s *Store) Capture() Capture {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.capture
}

func (s *Store) SetCapture(capture Capture) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capture = capture
}

func (s *Store) Update(update func(*Capture)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	update(&s.capture)
}
