// Package scope owns the draft single-active-connection / single serialization
// point, strict seq=last_seq+1 allocation and payload-free tmpfs checkpoints
// for xbits-kafka-connector-gateway.
package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, fmt.Errorf("%w: trailing data after checkpoint object", ErrInvalidCheckpoint)
		}
		return nil, fmt.Errorf("%w: trailing data: %v", ErrInvalidCheckpoint, err)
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
	if dirFile, err := os.Open(directory); err == nil {
		syncErr := dirFile.Sync()
		_ = dirFile.Close()
		if syncErr != nil && !errors.Is(syncErr, os.ErrInvalid) {
			return fmt.Errorf("sync checkpoint directory: %w", syncErr)
		}
	}
	return nil
}

const (
	failClosedMarkerSuffix = ".failclosed"
	scopeMarkerSuffix      = ".scope"
)

type scopeMarker struct {
	Schema  string `json:"schema"`
	Epoch   int64  `json:"epoch"`
	LastSeq int64  `json:"last_seq"`
}

type failClosedMarker struct {
	Schema string `json:"schema"`
	Epoch  int64  `json:"epoch"`
	Seq    int64  `json:"seq"`
	Reason string `json:"reason"`
	At     string `json:"at"`
}

func (m *Manager) stateMarkerPath(key ScopeKey, suffix string) string {
	return filepath.Join(m.root, ".scope-state", key.Engine, key.InstanceID, key.Stream+suffix)
}

func writeJSONAtomic(path string, tempPattern string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	tempFile, err := os.CreateTemp(directory, tempPattern)
	if err != nil {
		return err
	}
	tempName := tempFile.Name()
	if _, err := tempFile.Write(data); err != nil {
		_ = tempFile.Close()
		_ = os.Remove(tempName)
		return err
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		_ = os.Remove(tempName)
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
	if dirFile, err := os.Open(directory); err == nil {
		syncErr := dirFile.Sync()
		_ = dirFile.Close()
		if syncErr != nil && !errors.Is(syncErr, os.ErrInvalid) {
			return syncErr
		}
	}
	return nil
}

func (m *Manager) writeScopeMarkerLocked(key ScopeKey, epoch, lastSeq int64) {
	data, err := json.Marshal(scopeMarker{Schema: "xbits.seq-scope.marker.v1", Epoch: epoch, LastSeq: lastSeq})
	if err != nil {
		return
	}
	data = append(data, '\n')
	_ = writeJSONAtomic(m.stateMarkerPath(key, scopeMarkerSuffix), ".scope-marker-*.tmp", data)
}

func (m *Manager) readScopeMarkerLocked(key ScopeKey) (scopeMarker, bool) {
	data, err := os.ReadFile(m.stateMarkerPath(key, scopeMarkerSuffix))
	if err != nil {
		return scopeMarker{}, false
	}
	var marker scopeMarker
	if err := json.Unmarshal(data, &marker); err != nil || marker.Epoch < 1 {
		return scopeMarker{}, true
	}
	return marker, true
}

func (m *Manager) writeFailClosedMarkerLocked(key ScopeKey, epoch, seq int64, reason string, now time.Time) error {
	data, err := json.Marshal(failClosedMarker{Schema: "xbits.seq-checkpoint.failclosed.v1", Epoch: epoch, Seq: seq, Reason: reason, At: formatUpdatedAt(now)})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeJSONAtomic(m.stateMarkerPath(key, failClosedMarkerSuffix), ".seq-failclosed-*.tmp", data)
}

func (m *Manager) failClosedMarkerPresentLocked(key ScopeKey) bool {
	_, err := os.Stat(m.stateMarkerPath(key, failClosedMarkerSuffix))
	return err == nil
}

func (m *Manager) removeFailClosedMarkerLocked(key ScopeKey) {
	// A leftover marker (remove failure) safely keeps the scope fail-closed.
	_ = os.Remove(m.stateMarkerPath(key, failClosedMarkerSuffix))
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
	events                []CheckpointEvent
}

// CheckpointEvent is a structured control/audit event exported by scope for
// checkpoint loss, prior-tail-unknown marking, epoch opening and write
// failures. Events are bounded and drained by the gateway into control_metric
// and structured audit records.
type CheckpointEvent struct {
	Event      string `json:"event"`
	Engine     string `json:"engine"`
	InstanceID string `json:"instance_id"`
	Stream     string `json:"stream"`
	Epoch      int64  `json:"epoch"`
	LastSeq    int64  `json:"last_seq"`
	PriorEpoch int64  `json:"prior_epoch,omitempty"`
	PriorSeq   int64  `json:"prior_seq,omitempty"`
	Detail     string `json:"detail,omitempty"`
	At         string `json:"at"`
}

const maxCheckpointEvents = 256

func (m *Manager) recordEventLocked(event CheckpointEvent) {
	if len(m.events) >= maxCheckpointEvents {
		copy(m.events, m.events[1:])
		m.events = m.events[:len(m.events)-1]
	}
	m.events = append(m.events, event)
}

// Counters is a global checkpoint/scope counter snapshot for control_metric.
type Counters struct {
	BusyRejectTotal       int64 `json:"busy_reject_total"`
	CheckpointFailedTotal int64 `json:"checkpoint_write_failed_total"`
	CheckpointLossTotal   int64 `json:"checkpoint_loss_total"`
	CheckpointOpenedTotal int64 `json:"epoch_opened_total"`
}

// Counters returns global scope counters.
func (m *Manager) Counters() Counters {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Counters{
		BusyRejectTotal:       m.busyRejectTotal,
		CheckpointFailedTotal: m.checkpointFailTotal,
		CheckpointLossTotal:   m.checkpointLossTotal,
		CheckpointOpenedTotal: m.checkpointOpenedTotal,
	}
}

// Events returns a copy of bounded structured checkpoint events.
func (m *Manager) Events() []CheckpointEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]CheckpointEvent(nil), m.events...)
}

// DrainEvents returns and clears buffered structured checkpoint events.
func (m *Manager) DrainEvents() []CheckpointEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	events := append([]CheckpointEvent(nil), m.events...)
	m.events = nil
	return events
}

// NewManager creates a scope/checkpoint manager. When requireTmpfs is true the
// root must be on tmpfs.
func NewManager(root string, requireTmpfs bool) (*Manager, error) {
	if root == "" {
		return nil, errors.New("checkpoint root is required")
	}
	if requireTmpfs {
		// Probe the nearest existing ancestor before creating root so a
		// non-tmpfs checkpoint root fails without leaving directories on disk.
		probe := root
		for {
			if _, err := os.Stat(probe); err == nil {
				break
			}
			parent := filepath.Dir(probe)
			if parent == probe {
				break
			}
			probe = parent
		}
		if err := CheckTmpfs(probe); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	return &Manager{root: root, scopes: make(map[ScopeKey]*scopeState)}, nil
}

// ScopeOpenResult reports whether a valid checkpoint was resumed or a new
// epoch was opened because the checkpoint was missing/corrupt.
type ScopeOpenResult struct {
	Epoch            int64
	LastSeq          int64
	Resumed          bool
	OpenedNewEpoch   bool
	CheckpointLoss   bool
	FailClosed       bool
	PriorTailUnknown bool
}

// OpenScope registers a scope. If a valid tmpfs checkpoint exists it resumes
// the same epoch at last_seq+1; if missing/corrupt it opens a new epoch that
// never reuses an observed or configured-and-consumed epoch, persists it and
// records checkpoint_loss/prior_tail_unknown/epoch_opened structured events.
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
	if existing, exists := m.scopes[key]; exists {
		return ScopeOpenResult{
			Epoch: existing.epoch, LastSeq: existing.lastSeq, Resumed: true,
			FailClosed: existing.failClosed,
		}, nil
	}
	state := &scopeState{key: key, checkpointPath: path}
	markerPresent := m.failClosedMarkerPresentLocked(key)
	priorMarker, markerFound := m.readScopeMarkerLocked(key)
	cp, loadErr := LoadCheckpoint(path)
	if loadErr == nil && cp.Engine == key.Engine && cp.InstanceID == key.InstanceID && cp.Stream == key.Stream {
		state.epoch = cp.Epoch
		state.lastSeq = cp.LastSeq
		state.failClosed = markerPresent
		if !markerFound {
			m.writeScopeMarkerLocked(key, cp.Epoch, cp.LastSeq)
		} else if priorMarker.Epoch != cp.Epoch {
			m.writeScopeMarkerLocked(key, cp.Epoch, cp.LastSeq)
		}
		m.scopes[key] = state
		if markerPresent {
			m.recordEventLocked(CheckpointEvent{
				Event: "checkpoint_failclosed_resumed", Engine: key.Engine, InstanceID: key.InstanceID,
				Stream: key.Stream, Epoch: cp.Epoch, LastSeq: cp.LastSeq,
				Detail: "persisted checkpoint write failure marker keeps scope fail-closed until new epoch",
				At:     formatUpdatedAt(now),
			})
		}
		return ScopeOpenResult{
			Epoch: state.epoch, LastSeq: state.lastSeq, Resumed: true,
			FailClosed: markerPresent,
		}, nil
	}

	// Determine whether prior checkpoint state existed. A missing file under an
	// existing checkpoint directory, or a corrupt/truncated/mismatched file,
	// proves this epoch may have been consumed and must never be reused.
	priorExisted := markerPresent || markerFound || (loadErr != nil && !errors.Is(loadErr, os.ErrNotExist))
	checkpointLoss := priorExisted
	observedEpoch := int64(0)
	priorSeq := int64(0)
	priorState := "missing"
	if markerFound {
		observedEpoch = priorMarker.Epoch
		priorSeq = priorMarker.LastSeq
	}
	if loadErr == nil {
		if cp.Epoch > observedEpoch {
			observedEpoch = cp.Epoch
		}
		priorSeq = cp.LastSeq
		priorState = "scope_mismatch"
		checkpointLoss = true
	} else if !errors.Is(loadErr, os.ErrNotExist) {
		if corruptEpoch := observedCorruptEpoch(path); corruptEpoch > observedEpoch {
			observedEpoch = corruptEpoch
		}
		priorState = "corrupt_or_truncated"
	}
	replacementEpoch := nextOpenEpoch(newEpoch, observedEpoch, checkpointLoss)
	if checkpointLoss {
		m.checkpointLossTotal++
		m.recordEventLocked(CheckpointEvent{
			Event: "checkpoint_loss", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
			Epoch: replacementEpoch, PriorEpoch: observedEpoch, PriorSeq: priorSeq,
			Detail: priorState, At: formatUpdatedAt(now),
		})
		m.recordEventLocked(CheckpointEvent{
			Event: "prior_tail_unknown", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
			Epoch: replacementEpoch, PriorEpoch: observedEpoch, PriorSeq: priorSeq,
			Detail: "prior epoch tail is unknown; never backfill zeros", At: formatUpdatedAt(now),
		})
	}
	if err := m.openNewEpochLocked(state, replacementEpoch, now); err != nil {
		delete(m.scopes, key)
		return ScopeOpenResult{}, err
	}
	m.scopes[key] = state
	return ScopeOpenResult{
		Epoch: state.epoch, LastSeq: state.lastSeq,
		OpenedNewEpoch: true, CheckpointLoss: checkpointLoss, PriorTailUnknown: checkpointLoss,
	}, nil
}

func nextOpenEpoch(configured, observed int64, priorExisted bool) int64 {
	if observed >= configured {
		return observed + 1
	}
	if observed > 0 {
		return configured
	}
	if priorExisted {
		return configured + 1
	}
	return configured
}

var epochFieldPattern = regexp.MustCompile(`"epoch"\s*:\s*([0-9]+)`)

func observedCorruptEpoch(path string) int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var raw struct {
		Epoch int64 `json:"epoch"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	if err := decoder.Decode(&raw); err == nil && raw.Epoch >= 1 {
		return raw.Epoch
	}
	if match := epochFieldPattern.FindSubmatch(data); len(match) == 2 {
		if value, parseErr := strconv.ParseInt(string(match[1]), 10, 64); parseErr == nil && value >= 1 {
			return value
		}
	}
	return 0
}

// openNewEpochLocked must be called with m.mu held, but SaveCheckpoint does
// filesystem I/O; it is intentionally small and serialized under the lock.
func (m *Manager) openNewEpochLocked(state *scopeState, epoch int64, now time.Time) error {
	state.epoch = epoch
	state.lastSeq = 0
	state.failClosed = false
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
		if markerErr := m.writeFailClosedMarkerLocked(state.key, state.epoch, state.lastSeq, "new_epoch_checkpoint_write_failed", now); markerErr != nil {
			err = fmt.Errorf("%w (marker: %v)", err, markerErr)
		}
		m.recordEventLocked(CheckpointEvent{
			Event: "checkpoint_write_failed", Engine: state.key.Engine, InstanceID: state.key.InstanceID,
			Stream: state.key.Stream, Epoch: state.epoch, LastSeq: state.lastSeq,
			Detail: err.Error(), At: formatUpdatedAt(now),
		})
		return fmt.Errorf("%w: %v", ErrCheckpointWriteFail, err)
	}
	m.removeFailClosedMarkerLocked(state.key)
	m.writeScopeMarkerLocked(state.key, state.epoch, 0)
	m.checkpointOpenedTotal++
	m.recordEventLocked(CheckpointEvent{
		Event: "epoch_opened", Engine: state.key.Engine, InstanceID: state.key.InstanceID,
		Stream: state.key.Stream, Epoch: state.epoch, LastSeq: 0,
		At: formatUpdatedAt(now),
	})
	return nil
}

// OpenNewEpoch explicitly opens a new epoch and resets seq to 1 on next
// allocation. It never reuses old seq values and is the only recovery from a
// persistent fail-closed marker.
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
	if err := m.openNewEpochLocked(state, epoch, now); err != nil {
		if !ok {
			delete(m.scopes, key)
		}
		return err
	}
	return nil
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
		if markerErr := m.writeFailClosedMarkerLocked(state.key, state.epoch, state.lastSeq, "nextseq_checkpoint_write_failed", now); markerErr != nil {
			err = fmt.Errorf("%w (marker: %v)", err, markerErr)
		}
		m.recordEventLocked(CheckpointEvent{
			Event: "checkpoint_write_failed", Engine: state.key.Engine, InstanceID: state.key.InstanceID,
			Stream: state.key.Stream, Epoch: state.epoch, LastSeq: state.lastSeq,
			Detail: err.Error(), At: formatUpdatedAt(now),
		})
		return 0, 0, fmt.Errorf("%w: %v", ErrCheckpointWriteFail, err)
	}
	m.writeScopeMarkerLocked(state.key, state.epoch, next)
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
