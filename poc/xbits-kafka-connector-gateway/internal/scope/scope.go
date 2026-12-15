// Package scope owns the draft single-active-connection / single serialization
// point, strict seq=last_seq+1 allocation and payload-free tmpfs checkpoints
// for xbits-kafka-connector-gateway.
package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const CheckpointSchemaV1 = "xbits.seq-checkpoint.v1"

var (
	ErrScopeNotFound       = errors.New("scope not registered")
	ErrBusy                = errors.New("scope already has an active source connection")
	ErrNotActive           = errors.New("scope has no matching active source connection")
	ErrFailClosed          = errors.New("scope is fail-closed after checkpoint write failure")
	ErrCheckpointWriteFail = errors.New("checkpoint_write_failed")
	ErrInvalidCheckpoint   = errors.New("invalid checkpoint")
)

var componentPattern = regexp.MustCompile(`^[A-Za-z0-9._:@+-]+$`)

// ScopeKey is the seq/checkpoint scope:
// (probe_id, iface, engine, instance_id, stream).
type ScopeKey struct {
	ProbeID    string
	Iface      string
	Engine     string
	InstanceID string
	Stream     string
}

func (k ScopeKey) validate() error {
	for name, value := range map[string]string{
		"probe_id": k.ProbeID, "iface": k.Iface, "engine": k.Engine,
		"instance_id": k.InstanceID, "stream": k.Stream,
	} {
		if value == "" || value == "." || value == ".." || strings.Contains(value, "/") || !componentPattern.MatchString(value) {
			return fmt.Errorf("invalid scope %s %q", name, value)
		}
	}
	return nil
}

// Checkpoint is the payload-free tmpfs sequence checkpoint with exactly the
// seven contract fields: schema, engine, instance_id, stream, epoch,
// last_seq, updated_at. It carries no payload or log lines.
type Checkpoint struct {
	Schema     string `json:"schema"`
	Engine     string `json:"engine"`
	InstanceID string `json:"instance_id"`
	Stream     string `json:"stream"`
	Epoch      int64  `json:"epoch"`
	LastSeq    int64  `json:"last_seq"`
	UpdatedAt  string `json:"updated_at"`
}

// CheckpointPath returns /run/xbits/<engine>/<instance_id>/<stream>.json for
// the configured root and validates path components.
func CheckpointPath(root, engine, instanceID, stream string) (string, error) {
	if root == "" {
		return "", errors.New("checkpoint root is required")
	}
	key := ScopeKey{ProbeID: "p", Iface: "i", Engine: engine, InstanceID: instanceID, Stream: stream}
	if err := key.validate(); err != nil {
		return "", err
	}
	return filepath.Join(root, engine, instanceID, stream+".json"), nil
}

// ValidateCheckpoint checks the seven fields and basic invariants.
func ValidateCheckpoint(cp Checkpoint) error {
	if cp.Schema != CheckpointSchemaV1 {
		return fmt.Errorf("%w: schema %q", ErrInvalidCheckpoint, cp.Schema)
	}
	if cp.Engine == "" || cp.InstanceID == "" || cp.Stream == "" {
		return fmt.Errorf("%w: missing engine/instance_id/stream", ErrInvalidCheckpoint)
	}
	if cp.Epoch < 1 || cp.LastSeq < 0 {
		return fmt.Errorf("%w: epoch/last_seq out of range", ErrInvalidCheckpoint)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000000Z", cp.UpdatedAt); err != nil {
		return fmt.Errorf("%w: updated_at %q", ErrInvalidCheckpoint, cp.UpdatedAt)
	}
	return nil
}

// LoadCheckpoint reads and validates a payload-free checkpoint file.
func LoadCheckpoint(path string) (*Checkpoint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cp Checkpoint
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cp); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCheckpoint, err)
	}
	if err := ValidateCheckpoint(cp); err != nil {
		return nil, err
	}
	return &cp, nil
}

// SaveCheckpoint atomically writes the checkpoint in the same directory
// (temp file + fsync + rename) and cleans temp files on failure.
func SaveCheckpoint(path string, cp Checkpoint) error {
	if err := ValidateCheckpoint(cp); err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tempFile, err := os.CreateTemp(directory, ".seq-checkpoint-*.tmp")
	if err != nil {
		return err
	}
	tempName := tempFile.Name()
	cleanup := func() {
		_ = tempFile.Close()
		_ = os.Remove(tempName)
	}
	if _, err := tempFile.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tempFile.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tempFile.Close(); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Chmod(tempName, 0o644); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	return nil
}

type scopeState struct {
	key            ScopeKey
	checkpointPath string
	epoch          int64
	lastSeq        int64
	active         bool
	connectionID   string
	failClosed     bool
}

// Manager owns all scopes, their active connections and checkpoint state.
type Manager struct {
	mu     sync.Mutex
	root   string
	scopes map[ScopeKey]*scopeState

	busyRejectTotal       int64
	checkpointFailTotal   int64
	checkpointLossTotal   int64
	checkpointOpenedTotal int64
}

// NewManager creates a scope/checkpoint manager. When requireTmpfs is true the
// root must be on tmpfs.
func NewManager(root string, requireTmpfs bool) (*Manager, error) {
	if root == "" {
		return nil, errors.New("checkpoint root is required")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	if requireTmpfs {
		if err := CheckTmpfs(root); err != nil {
			return nil, err
		}
	}
	return &Manager{root: root, scopes: make(map[ScopeKey]*scopeState)}, nil
}

// ScopeOpenResult reports whether a valid checkpoint was resumed or a new
// epoch was opened because the checkpoint was missing/corrupt.
type ScopeOpenResult struct {
	Epoch          int64
	LastSeq        int64
	Resumed        bool
	OpenedNewEpoch bool
	CheckpointLoss bool
}

// OpenScope registers a scope. If a valid tmpfs checkpoint exists it resumes
// the same epoch at last_seq+1; if missing/corrupt it opens newEpoch at seq 1
// and records checkpoint loss.
func (m *Manager) OpenScope(key ScopeKey, newEpoch int64, now time.Time) (ScopeOpenResult, error) {
	if err := key.validate(); err != nil {
		return ScopeOpenResult{}, err
	}
	if newEpoch < 1 {
		return ScopeOpenResult{}, errors.New("new epoch must be >= 1")
	}
	path, err := CheckpointPath(m.root, key.Engine, key.InstanceID, key.Stream)
	if err != nil {
		return ScopeOpenResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.scopes[key]; exists {
		state := m.scopes[key]
		return ScopeOpenResult{Epoch: state.epoch, LastSeq: state.lastSeq, Resumed: true}, nil
	}
	state := &scopeState{key: key, checkpointPath: path}
	m.scopes[key] = state

	if cp, err := LoadCheckpoint(path); err == nil {
		if cp.Engine != key.Engine || cp.InstanceID != key.InstanceID || cp.Stream != key.Stream {
			// A mismatched checkpoint is corrupt for this scope; never reuse
			// its epoch.
			m.checkpointLossTotal++
			replacementEpoch := nextEpochAfter(newEpoch, cp.Epoch)
			if err := m.openNewEpochLocked(state, replacementEpoch, now); err != nil {
				return ScopeOpenResult{}, err
			}
			return ScopeOpenResult{Epoch: state.epoch, LastSeq: state.lastSeq, OpenedNewEpoch: true, CheckpointLoss: true}, nil
		}
		state.epoch = cp.Epoch
		state.lastSeq = cp.LastSeq
		return ScopeOpenResult{Epoch: state.epoch, LastSeq: state.lastSeq, Resumed: true}, nil
	} else {
		// Corrupt/unreadable checkpoint: if it still exposes an epoch, advance
		// past it so the replacement epoch is never reused.
		observedEpoch := observedCorruptEpoch(path)
		newEpoch = nextEpochAfter(newEpoch, observedEpoch)
	}
	m.checkpointLossTotal++
	if err := m.openNewEpochLocked(state, newEpoch, now); err != nil {
		return ScopeOpenResult{}, err
	}
	return ScopeOpenResult{Epoch: state.epoch, LastSeq: state.lastSeq, OpenedNewEpoch: true, CheckpointLoss: true}, nil
}

func nextEpochAfter(configured, observed int64) int64 {
	if observed >= configured {
		return observed + 1
	}
	return configured
}

func observedCorruptEpoch(path string) int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var raw struct {
		Epoch int64 `json:"epoch"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return 0
	}
	if raw.Epoch < 1 {
		return 0
	}
	return raw.Epoch
}

// openNewEpochLocked must be called with m.mu held, but SaveCheckpoint does
// filesystem I/O; it is intentionally small and serialized under the lock.
func (m *Manager) openNewEpochLocked(state *scopeState, epoch int64, now time.Time) error {
	state.epoch = epoch
	state.lastSeq = 0
	state.failClosed = false
	m.checkpointOpenedTotal++
	cp := Checkpoint{
		Schema:     CheckpointSchemaV1,
		Engine:     state.key.Engine,
		InstanceID: state.key.InstanceID,
		Stream:     state.key.Stream,
		Epoch:      epoch,
		LastSeq:    0,
		UpdatedAt:  formatUpdatedAt(now),
	}
	if err := SaveCheckpoint(state.checkpointPath, cp); err != nil {
		state.failClosed = true
		m.checkpointFailTotal++
		return fmt.Errorf("%w: %v", ErrCheckpointWriteFail, err)
	}
	return nil
}

// OpenNewEpoch explicitly opens a new epoch and resets seq to 1 on next
// allocation. It never reuses old seq values.
func (m *Manager) OpenNewEpoch(key ScopeKey, epoch int64, now time.Time) error {
	if err := key.validate(); err != nil {
		return err
	}
	if epoch < 1 {
		return errors.New("epoch must be >= 1")
	}
	path, err := CheckpointPath(m.root, key.Engine, key.InstanceID, key.Stream)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.scopes[key]
	if !ok {
		state = &scopeState{key: key, checkpointPath: path}
		m.scopes[key] = state
	}
	if state.active {
		return ErrBusy
	}
	if state.epoch >= epoch {
		return fmt.Errorf("new epoch %d must be greater than current epoch %d", epoch, state.epoch)
	}
	return m.openNewEpochLocked(state, epoch, now)
}

// Acquire marks the scope's single active source connection. A second
// concurrent connection is rejected with ErrBusy and consumes no seq.
func (m *Manager) Acquire(key ScopeKey, connectionID string) error {
	if connectionID == "" {
		return errors.New("connection id is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.scopes[key]
	if !ok {
		return ErrScopeNotFound
	}
	if state.active {
		m.busyRejectTotal++
		return ErrBusy
	}
	state.active = true
	state.connectionID = connectionID
	return nil
}

// Release releases the active source connection (reconnect closes the old
// connection first). It does not reset epoch/seq/fail-closed state.
func (m *Manager) Release(key ScopeKey, connectionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.scopes[key]
	if !ok {
		return ErrScopeNotFound
	}
	if !state.active || state.connectionID != connectionID {
		return ErrNotActive
	}
	state.active = false
	state.connectionID = ""
	return nil
}

// NextSeq is the single serialization point: it allocates seq=last_seq+1 and
// atomically persists the tmpfs checkpoint before returning (caller enqueues
// only after success). Checkpoint write failure rejects the frame, marks the
// scope fail-closed and never reuses the allocated seq.
func (m *Manager) NextSeq(key ScopeKey, connectionID string, now time.Time) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.scopes[key]
	if !ok {
		return 0, 0, ErrScopeNotFound
	}
	if !state.active || state.connectionID != connectionID {
		return 0, 0, ErrNotActive
	}
	if state.failClosed {
		return 0, 0, ErrFailClosed
	}
	next := state.lastSeq + 1
	state.lastSeq = next // allocated seq is never reused, even on write failure
	cp := Checkpoint{
		Schema:     CheckpointSchemaV1,
		Engine:     state.key.Engine,
		InstanceID: state.key.InstanceID,
		Stream:     state.key.Stream,
		Epoch:      state.epoch,
		LastSeq:    next,
		UpdatedAt:  formatUpdatedAt(now),
	}
	if err := SaveCheckpoint(state.checkpointPath, cp); err != nil {
		state.failClosed = true
		m.checkpointFailTotal++
		return 0, 0, fmt.Errorf("%w: %v", ErrCheckpointWriteFail, err)
	}
	return state.epoch, next, nil
}

// Status is a snapshot of one scope for status/metrics reporting.
type Status struct {
	Epoch            int64
	LastSeq          int64
	Active           bool
	FailClosed       bool
	CheckpointPath   string
	BusyRejectTotal  int64
	CheckpointFailed int64
	CheckpointLoss   int64
	CheckpointOpened int64
}

// Status returns a snapshot for key.
func (m *Manager) Status(key ScopeKey) (Status, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.scopes[key]
	if !ok {
		return Status{}, false
	}
	return Status{
		Epoch:            state.epoch,
		LastSeq:          state.lastSeq,
		Active:           state.active,
		FailClosed:       state.failClosed,
		CheckpointPath:   state.checkpointPath,
		BusyRejectTotal:  m.busyRejectTotal,
		CheckpointFailed: m.checkpointFailTotal,
		CheckpointLoss:   m.checkpointLossTotal,
		CheckpointOpened: m.checkpointOpenedTotal,
	}, true
}

func formatUpdatedAt(value time.Time) string {
	if value.IsZero() {
		value = time.Now().UTC()
	}
	return value.UTC().Format("2006-01-02T15:04:05.000000Z")
}
