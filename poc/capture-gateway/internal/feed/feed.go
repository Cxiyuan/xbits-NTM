// Package feed implements per-consumer bounded delivery. A feed never blocks
// the capture path: a full queue is counted and the frame is dropped for that
// consumer only.
package feed

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrQueueFull = errors.New("feed queue is full")
	ErrClosed    = errors.New("feed is not accepting frames")
)

type State string

const (
	StateConfigured State = "CONFIGURED"
	StateStarting   State = "STARTING"
	StateReady      State = "READY"
	StateDegraded   State = "DEGRADED"
	StateFailed     State = "FAILED"
	StateStopped    State = "STOPPED"
)

type Frame struct {
	Data      []byte
	Timestamp time.Time
	Sequence  uint64
	Source    string
}

type Snapshot struct {
	FeedID           string     `json:"feed_id"`
	State            State      `json:"state"`
	QueueDepth       int        `json:"queue_depth"`
	QueueCapacity    int        `json:"queue_capacity"`
	Drops            uint64     `json:"drops"`
	NReceived        uint64     `json:"n_received"`
	NIngested        uint64     `json:"n_ingested"`
	RingDrops        uint64     `json:"ring_drops"`
	CounterResets    uint64     `json:"counter_resets"`
	Epoch            uint64     `json:"epoch"`
	LastPacketAt     *time.Time `json:"last_packet_at"`
	LastReceivedAt   *time.Time `json:"last_received_at"`
	LastIngestedAt   *time.Time `json:"last_ingested_at"`
	RestartCount     uint64     `json:"restart_count"`
	GapCount         uint64     `json:"gap_count"`
	MissingSeq       uint64     `json:"missing_seq"`
	DupSeq           uint64     `json:"dup_seq"`
	FilteredSkip     uint64     `json:"expected_advanced_by_filter"`
	MatchedDelivered uint64     `json:"delivered_by_filter"`
	MissingFrames    uint64     `json:"missing_frames"`
	LastError        string     `json:"last_error,omitempty"`
}

type Feed struct {
	id       string
	capacity int
	queue    chan Frame

	mu               sync.RWMutex
	state            State
	drops            uint64
	lastPacketAt     time.Time
	lastPacketOK     bool
	lastReceivedAt   time.Time
	lastReceivedOK   bool
	lastIngestedAt   time.Time
	lastIngestedOK   bool
	restartCount     uint64
	gapCount         uint64
	missingSeq       uint64
	dupSeq           uint64
	filteredSkip     uint64
	matchedDelivered uint64
	expected         uint64
	haveExpected     bool
	nReceived        uint64
	nIngested        uint64
	ringDrops        uint64
	counterResets    uint64
	epoch            uint64
	lastError        string
}

func New(id string, capacity int) (*Feed, error) {
	if id == "" {
		return nil, errors.New("feed id is required")
	}
	if capacity < 1 {
		return nil, errors.New("feed queue capacity must be >= 1")
	}
	return &Feed{
		id:       id,
		capacity: capacity,
		queue:    make(chan Frame, capacity),
		state:    StateConfigured,
		epoch:    1,
	}, nil
}

func (f *Feed) ID() string { return f.id }

func (f *Feed) Start() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch f.state {
	case StateConfigured, StateStopped, StateFailed:
		f.state = StateStarting
		return nil
	default:
		return fmt.Errorf("cannot start feed %s from state %s", f.id, f.state)
	}
}

func (f *Feed) Ready() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state != StateStarting && f.state != StateDegraded {
		return fmt.Errorf("cannot mark feed %s ready from state %s", f.id, f.state)
	}
	f.state = StateReady
	return nil
}

func (f *Feed) Degrade(reason error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state == StateFailed || f.state == StateStopped {
		return
	}
	f.state = StateDegraded
	if reason != nil {
		f.lastError = reason.Error()
	}
}

func (f *Feed) Fail(reason error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state == StateStopped {
		return
	}
	f.state = StateFailed
	if reason != nil {
		f.lastError = reason.Error()
	}
}

func (f *Feed) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = StateStopped
}

// Offer copies delivery ownership into the bounded queue without waiting. The
// caller may reuse Frame.Data only after Offer returns.
func (f *Feed) Offer(frame Frame) error {
	f.mu.RLock()
	state := f.state
	f.mu.RUnlock()
	if state == StateFailed || state == StateStopped || state == StateConfigured {
		return ErrClosed
	}
	select {
	case f.queue <- frame:
		f.mu.Lock()
		f.lastPacketAt = frame.Timestamp.UTC()
		f.lastPacketOK = true
		f.mu.Unlock()
		return nil
	default:
		f.mu.Lock()
		f.drops++
		f.mu.Unlock()
		return ErrQueueFull
	}
}

func (f *Feed) Next(ctx context.Context) (Frame, error) {
	select {
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	case frame := <-f.queue:
		return frame, nil
	}
}

func (f *Feed) RecordRestart() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restartCount++
	f.epoch++
	f.nReceived = 0
	f.nIngested = 0
	f.lastReceivedOK = false
	f.lastIngestedOK = false
	f.ringDrops = 0
	f.drops = 0
}

func (f *Feed) RecordCounterReset() {
	f.mu.Lock()
	f.counterResets++
	f.mu.Unlock()
}

func (f *Feed) RecordReceived() {
	f.mu.Lock()
	f.nReceived++
	f.lastReceivedAt = time.Now().UTC()
	f.lastReceivedOK = true
	f.mu.Unlock()
}

func (f *Feed) RecordIngested() {
	f.mu.Lock()
	f.nIngested++
	f.lastIngestedAt = time.Now().UTC()
	f.lastIngestedOK = true
	f.mu.Unlock()
}

func (f *Feed) RecordRingDrops(delta uint64) {
	if delta == 0 {
		return
	}
	f.mu.Lock()
	f.ringDrops += delta
	f.mu.Unlock()
}

// NoteDelivered advances the sequence continuity on a frame that reached this
// feed. A jump larger than one means frames vanished without being delivered OR
// filtered, which is a real gap.
func (f *Feed) NoteDelivered(sequence uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.haveExpected {
		switch {
		case sequence > f.expected:
			f.missingSeq += sequence - f.expected
			f.gapCount++
		case sequence < f.expected:
			f.dupSeq++
		}
	}
	f.expected = sequence + 1
	f.haveExpected = true
}

// NoteFiltered advances the expectation past a frame the data-plane filter
// dropped. Only frames that arrive exactly where the feed expects them advance
// silently; anything else is a real gap and stays counted.
func (f *Feed) NoteFiltered(sequence uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.haveExpected {
		f.expected = sequence + 1
		f.haveExpected = true
		f.filteredSkip++
		return
	}
	if sequence == f.expected {
		f.expected++
		f.filteredSkip++
		return
	}
	if sequence > f.expected {
		f.missingSeq += sequence - f.expected
		f.gapCount++
	}
	f.expected = sequence + 1
	f.filteredSkip++
}

// NoteDropped records a frame the feed queue refused. It is deliberately NOT a
// sequence hole: missing_seq only reports gaps between delivered frames, while the
// loss itself is counted by the drop counters and summed by MissingFrames. The
// expectation still advances past the frame so a later delivery is not double
// counted (exactly one of delivered / filtered / dropped owns each sequence).
func (f *Feed) NoteDropped(sequence uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expected = sequence + 1
	f.haveExpected = true
}

// MissingFrames is the derived "frames that never reached the consumer" count:
// sequence holes plus the frames the feed queue and the kernel ring dropped.
func (f *Feed) MissingFrames() uint64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.missingSeq + f.drops + f.ringDrops
}

// NoteMatchedDelivery counts a delivered frame that satisfied an active
// data-plane filter, so the injected corpus reconciles exactly without relying
// on environment traffic.
func (f *Feed) NoteMatchedDelivery() {
	f.mu.Lock()
	f.matchedDelivered++
	f.mu.Unlock()
}

func (f *Feed) RecordGap() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gapCount++
}

func (f *Feed) Snapshot() Snapshot {
	f.mu.RLock()
	defer f.mu.RUnlock()
	snapshot := Snapshot{
		FeedID:        f.id,
		State:         f.state,
		QueueDepth:    len(f.queue),
		QueueCapacity: f.capacity,
		Drops:         f.drops,
		NReceived:     f.nReceived,
		NIngested:     f.nIngested,
		RingDrops:     f.ringDrops,
		CounterResets: f.counterResets,
		Epoch:         f.epoch,
		RestartCount:  f.restartCount,
		GapCount:      f.gapCount,
		LastError:     f.lastError,
	}
	if f.lastPacketOK {
		last := f.lastPacketAt
		snapshot.LastPacketAt = &last
	}
	if f.lastReceivedOK {
		last := f.lastReceivedAt
		snapshot.LastReceivedAt = &last
	}
	if f.lastIngestedOK {
		last := f.lastIngestedAt
		snapshot.LastIngestedAt = &last
	}
	snapshot.MissingSeq = f.missingSeq
	snapshot.DupSeq = f.dupSeq
	snapshot.FilteredSkip = f.filteredSkip
	snapshot.MatchedDelivered = f.matchedDelivered
	snapshot.MissingFrames = f.missingSeq + f.drops + f.ringDrops
	return snapshot
}
