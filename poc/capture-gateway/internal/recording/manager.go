package recording

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
)

// ErrRecordingNotFound is returned when a recording ID is unknown.
var ErrRecordingNotFound = errors.New("recording not found")

// Snapshot is the read-only view handed to the API layer.
type Snapshot struct {
	ID        string
	State     State
	Revision  int64
	CreatedAt time.Time
	UpdatedAt time.Time
	EndsAt    time.Time
	Packets   uint64
	Bytes     uint64
	Path      string
	Manifest  *Manifest
	Error     string
}

type task struct {
	machine *Machine
	writer  *Writer
	filter  *filter.Compiled
	path    string
	limits  Limits
}

// Recorder owns the active recordings, their files, and their manifests.
type Recorder struct {
	dir             string
	maxConcurrent   int
	maxTasks        int
	defaultSnaplen  uint32
	defaultMaxBytes uint64
	defaultTTL      uint64
	maxTTL          uint64

	mu    sync.Mutex
	tasks map[string]*task
	order []string
	now   func() time.Time
}

func NewRecorder(dir string, maxConcurrent, maxTasks int, defaultSnaplen uint32, defaultMaxBytes uint64) (*Recorder, error) {
	if dir == "" {
		return nil, errors.New("recording directory is required")
	}
	if defaultSnaplen < 64 || defaultSnaplen > 262144 {
		defaultSnaplen = 262144
	}
	if maxConcurrent < 1 || maxConcurrent > MaxConcurrentRecordings {
		maxConcurrent = MaxConcurrentRecordings
	}
	if maxTasks < 1 {
		maxTasks = 8
	}
	if defaultMaxBytes == 0 || defaultMaxBytes > MaxRecordingBytes {
		defaultMaxBytes = MaxRecordingBytes
	}
	return &Recorder{
		dir:             dir,
		maxConcurrent:   maxConcurrent,
		maxTasks:        maxTasks,
		defaultSnaplen:  defaultSnaplen,
		defaultMaxBytes: defaultMaxBytes,
		defaultTTL:      DefaultRecordingTTLSeconds,
		maxTTL:          DefaultMaxRecordingTTLSeconds,
		tasks:           make(map[string]*task),
		now:             func() time.Time { return time.Now().UTC() },
	}, nil
}

// Start opens a new triggered recording. The caller owns the ID allocation.
func (m *Recorder) Start(id string, limits Limits, compiled *filter.Compiled) (Snapshot, error) {
	if id == "" {
		return Snapshot{}, errors.New("recording id is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if limits.TTLSeconds == 0 {
		limits.TTLSeconds = m.defaultTTL
	}
	if limits.TTLSeconds > m.maxTTL {
		limits.TTLSeconds = m.maxTTL
	}
	if err := limits.Validate(); err != nil {
		return Snapshot{}, err
	}
	if _, exists := m.tasks[id]; exists {
		return Snapshot{}, fmt.Errorf("recording %q already exists", id)
	}
	if len(m.tasks) >= m.maxTasks {
		return Snapshot{}, fmt.Errorf("recording task limit %d reached", m.maxTasks)
	}
	active := 0
	for _, item := range m.tasks {
		if !isTerminal(item.machine.State()) {
			active++
		}
	}
	if active >= m.maxConcurrent {
		return Snapshot{}, ErrConcurrencyLimit
	}

	// The directory is created on first use so a read-only or not-yet-provisioned
	// path fails at trigger time with a clear error instead of blocking startup.
	if err := os.MkdirAll(m.dir, 0o750); err != nil {
		return Snapshot{}, fmt.Errorf("create recording directory: %w", err)
	}
	now := m.now()
	machine, err := New(id, limits, now)
	if err != nil {
		return Snapshot{}, err
	}
	if err := machine.Arm(now); err != nil {
		return Snapshot{}, err
	}
	if err := machine.Activate(now); err != nil {
		return Snapshot{}, err
	}
	snaplen := m.defaultSnaplen
	if limits.Snaplen != nil {
		snaplen = *limits.Snaplen
	}
	maxBytes := m.defaultMaxBytes
	if limits.MaxBytes != nil && *limits.MaxBytes < maxBytes {
		maxBytes = *limits.MaxBytes
	}
	maxPackets := uint64(0)
	if limits.MaxPackets != nil {
		maxPackets = *limits.MaxPackets
	}
	path := filepath.Join(m.dir, id+".pcapng")
	writer, err := NewWriter(path, snaplen, maxBytes, maxPackets)
	if err != nil {
		_ = machine.Fail(now, err)
		return Snapshot{}, err
	}
	m.tasks[id] = &task{machine: machine, writer: writer, filter: compiled, path: path, limits: limits}
	m.order = append(m.order, id)
	return m.snapshotLocked(m.tasks[id]), nil
}

// Stop finalizes one recording and writes its manifest next to the artifact.
func (m *Recorder) Stop(id string) (Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, exists := m.tasks[id]
	if !exists {
		return Snapshot{}, ErrRecordingNotFound
	}
	if err := m.finalizeLocked(item, "stopped"); err != nil {
		return m.snapshotLocked(item), err
	}
	return m.snapshotLocked(item), nil
}

// Expire finalizes recordings whose deadline or TTL passed.
func (m *Recorder) Expire() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, item := range m.tasks {
		state := item.machine.State()
		if isTerminal(state) {
			continue
		}
		if item.machine.ReachedEnd(now) {
			_ = m.finalizeLocked(item, "duration")
			continue
		}
		if expired, err := item.machine.Expire(now); err == nil && expired {
			_, _ = item.writer.Close()
		}
	}
}

// WriteFrame taps one captured frame into every active recording whose filter
// matches. A recording that reaches its cap is finalized immediately.
func (m *Recorder) WriteFrame(iface string, timestamp time.Time, data []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, item := range m.tasks {
		if item.machine.State() != StateActive {
			continue
		}
		if item.filter != nil {
			tuple := filter.Decode(data)
			tuple.Interface = iface
			if !item.filter.Match(tuple) {
				continue
			}
		}
		if err := item.writer.WriteFrame(timestamp, data); err != nil {
			if errors.Is(err, ErrLimitReached) {
				_ = m.finalizeLocked(item, "limit")
				continue
			}
			_ = item.machine.Fail(m.now(), err)
		}
	}
}

func (m *Recorder) List() []Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	items := make([]Snapshot, 0, len(m.order))
	for _, id := range m.order {
		items = append(items, m.snapshotLocked(m.tasks[id]))
	}
	return items
}

func (m *Recorder) Get(id string) (Snapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, exists := m.tasks[id]
	if !exists {
		return Snapshot{}, false
	}
	return m.snapshotLocked(item), true
}

func (m *Recorder) finalizeLocked(item *task, reason string) error {
	now := m.now()
	switch item.machine.State() {
	case StateActive, StateArming, StateRequested:
		if err := item.machine.BeginFinalize(now); err != nil {
			return err
		}
	case StateFinalizing:
	default:
		return nil
	}
	summary, closeErr := item.writer.Close()
	if closeErr != nil && !errors.Is(closeErr, errWriterClosed) {
		return item.machine.Fail(now, closeErr)
	}
	if summary.Packets == 0 {
		// A zero-packet recording cannot produce a valid manifest; report it as
		// failed instead of fabricating first/last packet timestamps.
		failure := fmt.Errorf("recording %s produced no packets (%s)", item.machine.ID(), reason)
		_ = item.machine.Fail(now, failure)
		return failure
	}
	manifest := Manifest{
		RecordingID: item.machine.ID(),
		Artifact:    filepath.Base(summary.Path),
		Format:      "pcapng",
		Bytes:       summary.Bytes,
		Packets:     summary.Packets,
		FirstPacket: summary.FirstPacket,
		LastPacket:  summary.LastPacket,
		Checksum:    Checksum{Algorithm: "sha256", Value: summary.SHA256},
		Complete:    true,
	}
	if err := item.machine.Complete(now, manifest); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	manifestPath := filepath.Join(filepath.Dir(summary.Path), item.machine.ID()+".manifest.json")
	if err := os.WriteFile(manifestPath, append(payload, '\n'), 0o600); err != nil {
		return err
	}
	return nil
}

func (m *Recorder) snapshotLocked(item *task) Snapshot {
	state, revision, manifest, lastError := item.machine.Snapshot()
	var packets, bytes uint64
	if manifest != nil {
		packets = manifest.Packets
		bytes = manifest.Bytes
	}
	return Snapshot{
		ID:        item.machine.ID(),
		State:     state,
		Revision:  revision,
		CreatedAt: item.machine.CreatedAt(),
		UpdatedAt: item.machine.UpdatedAt(),
		EndsAt:    item.machine.EndsAt(),
		Packets:   packets,
		Bytes:     bytes,
		Path:      item.path,
		Manifest:  manifest,
		Error:     lastError,
	}
}
