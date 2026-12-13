// Package recording defines the temporary recording contract and finalize
// state machine. PCAPNG writing is intentionally a P1 implementation.
package recording

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	MaxDurationSeconds     uint64 = 600
	MaxRecordingBytes      uint64 = 2 << 30
	MaxConcurrentRecordings        = 2

	ModeTriggered  = "triggered"
	ModeContinuous = "continuous"
)

var (
	ErrContinuousNotSupported = errors.New("continuous recording is not supported")
	ErrConcurrencyLimit       = errors.New("recording concurrency limit reached")
)

type State string

const (
	StateRequested  State = "REQUESTED"
	StateArming     State = "ARMING"
	StateActive     State = "ACTIVE"
	StateFinalizing State = "FINALIZING"
	StateCompleted  State = "COMPLETED"
	StateFailed     State = "FAILED"
	StateExpired    State = "EXPIRED"
	StateCancelled  State = "CANCELLED"
)

type Limits struct {
	Mode            string    `json:"mode"`
	Trigger         string    `json:"trigger"`
	DurationSeconds *uint64 `json:"duration_seconds,omitempty"`
	EndsAt          *time.Time `json:"ends_at,omitempty"`
	MaxBytes        *uint64 `json:"max_bytes,omitempty"`
	MaxPackets      *uint64 `json:"max_packets,omitempty"`
	Snaplen         *uint32 `json:"snaplen,omitempty"`
	TTLSeconds      uint64  `json:"ttl_seconds"`
}

func (limits Limits) Validate() error {
	var problems []error
	if limits.Mode == ModeContinuous {
		return ErrContinuousNotSupported
	}
	if limits.Mode != ModeTriggered {
		problems = append(problems, errors.New("mode must be triggered; continuous recording requires a separately approved mode/duty-cycle/capacity contract"))
	}
	if limits.Trigger == "" {
		problems = append(problems, errors.New("trigger is required"))
	}
	if (limits.DurationSeconds == nil) == (limits.EndsAt == nil) {
		problems = append(problems, errors.New("exactly one of duration_seconds or ends_at is required"))
	}
	if limits.DurationSeconds != nil && *limits.DurationSeconds == 0 {
		problems = append(problems, errors.New("duration_seconds must be > 0"))
	}
	if limits.DurationSeconds != nil && *limits.DurationSeconds > MaxDurationSeconds {
		problems = append(problems, fmt.Errorf("duration_seconds must be <= %d", MaxDurationSeconds))
	}
	if limits.EndsAt != nil && limits.EndsAt.IsZero() {
		problems = append(problems, errors.New("ends_at is required when duration_seconds is omitted"))
	}
	if limits.MaxBytes != nil && *limits.MaxBytes == 0 {
		problems = append(problems, errors.New("max_bytes must be > 0"))
	}
	if limits.MaxPackets != nil && *limits.MaxPackets == 0 {
		problems = append(problems, errors.New("max_packets must be > 0"))
	}
	if limits.Snaplen != nil && (*limits.Snaplen < 64 || *limits.Snaplen > 262144) {
		problems = append(problems, errors.New("snaplen must be between 64 and 262144"))
	}
	if limits.TTLSeconds == 0 {
		problems = append(problems, errors.New("ttl_seconds must be > 0"))
	}
	return errors.Join(problems...)
}

// EffectiveMaxBytes applies the temporary-recording hard cap without mutating
// the requested value.
func (limits Limits) EffectiveMaxBytes() uint64 {
	if limits.MaxBytes == nil || *limits.MaxBytes > MaxRecordingBytes {
		return MaxRecordingBytes
	}
	return *limits.MaxBytes
}

type Checksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

type Manifest struct {
	RecordingID string    `json:"recording_id"`
	Artifact    string    `json:"artifact"`
	Format      string    `json:"format"`
	Bytes       uint64    `json:"bytes"`
	Packets     uint64    `json:"packets"`
	FirstPacket time.Time `json:"first_packet"`
	LastPacket  time.Time `json:"last_packet"`
	Checksum    Checksum  `json:"checksum"`
	Complete    bool      `json:"complete"`
}

type Machine struct {
	mu          sync.RWMutex
	id          string
	state       State
	revision    int64
	createdAt   time.Time
	updatedAt   time.Time
	deadline    time.Time
	lastError   string
	manifest    *Manifest
	endAt       time.Time
	maxBytes    uint64
}

func New(id string, limits Limits, now time.Time) (*Machine, error) {
	if id == "" {
		return nil, errors.New("recording id is required")
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	endAt := now.UTC()
	if limits.DurationSeconds != nil {
		endAt = endAt.Add(time.Duration(*limits.DurationSeconds) * time.Second)
	} else {
		endAt = limits.EndsAt.UTC()
		if !endAt.After(now.UTC()) || endAt.Sub(now.UTC()) > time.Duration(MaxDurationSeconds)*time.Second {
			return nil, fmt.Errorf("ends_at must be after now and within %d seconds", MaxDurationSeconds)
		}
	}
	machine := &Machine{
		id:        id,
		state:     StateRequested,
		revision:  1,
		createdAt: now.UTC(),
		updatedAt: now.UTC(),
		endAt:     endAt,
		maxBytes:  limits.EffectiveMaxBytes(),
	}
	machine.deadline = now.UTC().Add(time.Duration(limits.TTLSeconds) * time.Second)
	return machine, nil
}

func (m *Machine) EndsAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.endAt
}

func (m *Machine) EffectiveMaxBytes() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.maxBytes
}

func (m *Machine) ReachedEnd(now time.Time) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.endAt.IsZero() && !now.UTC().Before(m.endAt)
}

func (m *Machine) State() State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state
}

func (m *Machine) CreatedAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.createdAt
}

func (m *Machine) UpdatedAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.updatedAt
}

func (m *Machine) Snapshot() (State, int64, *Manifest, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var manifest *Manifest
	if m.manifest != nil {
		copied := *m.manifest
		manifest = &copied
	}
	return m.state, m.revision, manifest, m.lastError
}

func (m *Machine) Arm(now time.Time) error { return m.transition(StateArming, now) }

func (m *Machine) Activate(now time.Time) error { return m.transition(StateActive, now) }

func (m *Machine) BeginFinalize(now time.Time) error { return m.transition(StateFinalizing, now) }

func (m *Machine) Complete(now time.Time, manifest Manifest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != StateFinalizing {
		return transitionError(m.id, m.state, StateCompleted)
	}
	if err := validateManifest(m.id, manifest); err != nil {
		return err
	}
	m.state = StateCompleted
	m.updatedAt = now.UTC()
	m.revision++
	m.manifest = &manifest
	return nil
}

func validateManifest(recordingID string, manifest Manifest) error {
	var problems []error
	if !manifest.Complete {
		problems = append(problems, errors.New("completed manifest must be marked complete"))
	}
	if manifest.RecordingID == "" || manifest.RecordingID != recordingID {
		problems = append(problems, errors.New("manifest recording_id must match the recording"))
	}
	if manifest.Artifact == "" {
		problems = append(problems, errors.New("manifest artifact is required"))
	}
	if manifest.Format != "pcapng" {
		problems = append(problems, errors.New("manifest format must be pcapng"))
	}
	if manifest.FirstPacket.IsZero() || manifest.LastPacket.IsZero() {
		problems = append(problems, errors.New("manifest first_packet and last_packet are required"))
	} else if manifest.LastPacket.Before(manifest.FirstPacket) {
		problems = append(problems, errors.New("manifest last_packet must not precede first_packet"))
	}
	if manifest.Checksum.Algorithm != "sha256" {
		problems = append(problems, errors.New("manifest checksum algorithm must be sha256"))
	}
	if len(manifest.Checksum.Value) != 64 {
		problems = append(problems, errors.New("manifest sha256 value must be 64 lowercase hex characters"))
	} else {
		for _, character := range manifest.Checksum.Value {
			if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
				problems = append(problems, errors.New("manifest sha256 value must be 64 lowercase hex characters"))
				break
			}
		}
	}
	return errors.Join(problems...)
}

func (m *Machine) Fail(now time.Time, reason error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if isTerminal(m.state) {
		return transitionError(m.id, m.state, StateFailed)
	}
	m.state = StateFailed
	m.updatedAt = now.UTC()
	m.revision++
	if reason != nil {
		m.lastError = reason.Error()
	}
	return nil
}

func (m *Machine) Cancel(now time.Time) error { return m.transition(StateCancelled, now) }

// Expire applies the recording TTL. TTL expiry is terminal and never leaves a
// partial artifact looking complete.
func (m *Machine) Expire(now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.deadline.IsZero() || now.UTC().Before(m.deadline) {
		return false, nil
	}
	if isTerminal(m.state) {
		return false, transitionError(m.id, m.state, StateExpired)
	}
	m.state = StateExpired
	m.updatedAt = now.UTC()
	m.revision++
	return true, nil
}

func (m *Machine) transition(target State, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !allowed(m.state, target) {
		return transitionError(m.id, m.state, target)
	}
	m.state = target
	m.updatedAt = now.UTC()
	m.revision++
	return nil
}

func transitionError(id string, from, to State) error {
	return fmt.Errorf("recording %s cannot transition from %s to %s", id, from, to)
}

func allowed(from, to State) bool {
	switch from {
	case StateRequested:
		return to == StateArming || to == StateCancelled
	case StateArming:
		return to == StateActive || to == StateCancelled
	case StateActive:
		return to == StateFinalizing || to == StateCancelled || to == StateFailed
	case StateFinalizing:
		return to == StateCompleted || to == StateFailed
	default:
		return false
	}
}

func isTerminal(state State) bool {
	switch state {
	case StateCompleted, StateFailed, StateExpired, StateCancelled:
		return true
	default:
		return false
	}
}

type Manager struct {
	mu     sync.Mutex
	max    int
	active map[string]struct{}
}

func NewManager(max int) (*Manager, error) {
	if max < 1 || max > MaxConcurrentRecordings {
		return nil, fmt.Errorf("recording concurrency must be between 1 and %d", MaxConcurrentRecordings)
	}
	return &Manager{max: max, active: make(map[string]struct{})}, nil
}

func (m *Manager) Acquire(id string) error {
	if id == "" {
		return errors.New("recording id is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.active[id]; exists {
		return nil
	}
	if len(m.active) >= m.max {
		return ErrConcurrencyLimit
	}
	m.active[id] = struct{}{}
	return nil
}

func (m *Manager) Release(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.active, id)
}

func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.active)
}

// ID returns the recording identifier this machine was created with.
func (m *Machine) ID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.id
}
