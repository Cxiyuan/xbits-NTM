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

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/state"
)

const CheckpointSchemaV1 = "xbits.seq-checkpoint.v1"

var (
	ErrScopeNotFound               = errors.New("scope not registered")
	ErrBusy                        = errors.New("scope already has an active source connection")
	ErrNotActive                   = errors.New("scope has no matching active source connection")
	ErrFailClosed                  = errors.New("scope is fail-closed after checkpoint write failure")
	ErrCheckpointWriteFail         = errors.New("checkpoint_write_failed")
	ErrInvalidCheckpoint           = errors.New("invalid checkpoint")
	ErrNotInitialized              = errors.New("persistent local state not initialized; manual initialization/platform registration required")
	ErrStateLoss                   = errors.New("persistent local state loss/corruption; fail-closed until manual reset")
	ErrResetRequiresConfirmedEpoch = errors.New("local history lost: manual reset requires an operator/platform confirmed epoch strictly greater than prior/configured epoch")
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

const maxCheckpointBytes = 64 * 1024

func checkpointIdentityPath(path string) string {
	instanceDir := filepath.Dir(path)
	engineDir := filepath.Dir(instanceDir)
	root := filepath.Dir(engineDir)
	stream := strings.TrimSuffix(filepath.Base(path), ".json")
	if stream == "" || stream == "." || stream == ".." {
		stream = "checkpoint"
	}
	return filepath.Join(root, ".checkpoint-identity", filepath.Base(engineDir), filepath.Base(instanceDir), stream+".identity")
}

// checkRegularFile rejects symlinks and non-regular files so a checkpoint or
// its identity link can never be redirected outside the scope directory.
func checkRegularFile(path string, missingOK bool) (os.FileInfo, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if missingOK {
			return nil, false, nil
		}
		return nil, false, err
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, true, fmt.Errorf("%w: %s must not be a symlink", ErrInvalidCheckpoint, path)
	}
	if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("%w: %s is not a regular file", ErrInvalidCheckpoint, path)
	}
	return info, true, nil
}

// adoptCheckpointIdentity completes the identity pair for a legacy checkpoint
// or for a crash where rename and identity publication raced. A different
// existing inode is the PM-approved safe completed state: replace the stale
// link with the current checkpoint inode and report adopted=true for the audit.
// Missing checkpoints, symlinks and non-regular files still fail closed.
func adoptCheckpointIdentity(path string) (bool, error) {
	pathInfo, found, err := checkRegularFile(path, false)
	if err != nil {
		return false, err
	}
	if !found {
		return false, os.ErrNotExist
	}
	identityInfo, identityFound, err := checkRegularFile(checkpointIdentityPath(path), true)
	if err != nil {
		return false, err
	}
	if identityFound && os.SameFile(pathInfo, identityInfo) {
		return false, nil
	}
	if err := writeCheckpointIdentity(path); err != nil {
		return false, err
	}
	return true, nil
}

// RecoverCheckpointIdentity is the offline recovery verb for the identity pair.
// It adopts a legacy/missing identity or replaces a stale different-inode link
// with the current checkpoint inode. It never deletes the checkpoint, marker,
// high-water or state files; loss/corruption still requires ResetScope.
func RecoverCheckpointIdentity(root string, key ScopeKey) (bool, error) {
	if err := key.validate(); err != nil {
		return false, err
	}
	path, err := CheckpointPath(root, key.Engine, key.InstanceID, key.Stream)
	if err != nil {
		return false, err
	}
	return adoptCheckpointIdentity(path)
}

func ensureCheckpointDirectory(directory string) error {
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: checkpoint directory %s must not be a symlink", ErrInvalidCheckpoint, directory)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: checkpoint directory %s is not a directory", ErrInvalidCheckpoint, directory)
	}
	return nil
}

var checkpointDirSync = syncHighWaterDir
var checkpointIdentityPublish = writeCheckpointIdentity

func removeCheckpointIdentity(path string) error {
	identityPath := checkpointIdentityPath(path)
	if err := os.Remove(identityPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncHighWaterDir(filepath.Dir(identityPath))
}

func writeCheckpointIdentity(path string) error {
	directory := filepath.Dir(checkpointIdentityPath(path))
	if err := ensureCheckpointDirectory(directory); err != nil {
		return err
	}
	tempIdentity := filepath.Join(directory, fmt.Sprintf(".seq-checkpoint-identity-%d-%d.tmp", os.Getpid(), time.Now().UnixNano()))
	_ = os.Remove(tempIdentity)
	if err := os.Link(path, tempIdentity); err != nil {
		return fmt.Errorf("create checkpoint identity link: %w", err)
	}
	if err := os.Rename(tempIdentity, checkpointIdentityPath(path)); err != nil {
		_ = os.Remove(tempIdentity)
		return fmt.Errorf("replace checkpoint identity link: %w", err)
	}
	if err := syncHighWaterDir(directory); err != nil {
		return fmt.Errorf("sync checkpoint identity directory: %w", err)
	}
	return nil
}

// LoadCheckpoint reads and validates a payload-free checkpoint file. The
// checkpoint must be a regular file (never a symlink) and, when the inode
// identity link exists, must be the exact same inode. A deleted checkpoint with
// a surviving identity link is loss, never a fresh file.
func LoadCheckpoint(path string) (*Checkpoint, error) {
	pathInfo, found, err := checkRegularFile(path, true)
	if err != nil {
		return nil, err
	}
	if !found {
		if _, identityFound, identityErr := checkRegularFile(checkpointIdentityPath(path), true); identityErr != nil {
			return nil, identityErr
		} else if identityFound {
			return nil, fmt.Errorf("%w: checkpoint %s is missing while its inode identity link exists", ErrInvalidCheckpoint, path)
		}
		return nil, os.ErrNotExist
	}
	file, err := os.OpenFile(path, os.O_RDONLY|noFollowFlag, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCheckpoint, err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxCheckpointBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %v", ErrInvalidCheckpoint, err)
	}
	if len(data) > maxCheckpointBytes {
		return nil, fmt.Errorf("%w: file too large", ErrInvalidCheckpoint)
	}
	afterInfo, statErr := file.Stat()
	if statErr != nil || !os.SameFile(pathInfo, afterInfo) {
		return nil, fmt.Errorf("%w: checkpoint changed while being read", ErrInvalidCheckpoint)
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
// (unique O_CREAT|O_EXCL temp file + fsync + rename) and keeps a hardlink
// identity to the current inode. The identity link pins the old inode across
// deletion so a rebuilt checkpoint gets a new inode instead of silently
// reusing the removed one.
func SaveCheckpoint(path string, cp Checkpoint) error {
	if err := ValidateCheckpoint(cp); err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := ensureCheckpointDirectory(directory); err != nil {
		return err
	}
	if _, _, err := checkRegularFile(path, true); err != nil {
		return err
	}
	if _, _, identityErr := checkRegularFile(checkpointIdentityPath(path), true); identityErr != nil {
		return identityErr
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	var tempFile *os.File
	var tempName string
	for attempt := 0; attempt < 100; attempt++ {
		tempName = filepath.Join(directory, fmt.Sprintf(".seq-checkpoint-%d-%d-%d.tmp", os.Getpid(), time.Now().UnixNano(), attempt))
		tempFile, err = os.OpenFile(tempName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag, 0o600)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	if tempFile == nil {
		return errors.New("could not allocate a unique checkpoint temp file")
	}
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
	if err := os.Chmod(tempName, 0o600); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := checkpointDirSync(directory); err != nil {
		_ = removeCheckpointIdentity(path)
		return fmt.Errorf("sync checkpoint directory after rename: %w", err)
	}
	if err := checkpointIdentityPublish(path); err != nil {
		if removeErr := removeCheckpointIdentity(path); removeErr != nil {
			return fmt.Errorf("publish checkpoint identity: %v (also failed to remove stale identity: %w)", err, removeErr)
		}
		return fmt.Errorf("publish checkpoint identity: %w", err)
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

func (m *Manager) writeScopeMarkerLocked(key ScopeKey, epoch, lastSeq int64) error {
	data, err := json.Marshal(scopeMarker{Schema: "xbits.seq-scope.marker.v1", Epoch: epoch, LastSeq: lastSeq})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeJSONAtomic(m.stateMarkerPath(key, scopeMarkerSuffix), ".scope-marker-*.tmp", data)
}

func (m *Manager) readScopeMarkerLocked(key ScopeKey) (scopeMarker, bool, bool) {
	data, err := os.ReadFile(m.stateMarkerPath(key, scopeMarkerSuffix))
	if err != nil {
		return scopeMarker{}, false, false
	}
	var marker scopeMarker
	if err := json.Unmarshal(data, &marker); err != nil || marker.Schema != "xbits.seq-scope.marker.v1" || marker.Epoch < 1 || marker.LastSeq < 0 {
		return scopeMarker{}, true, true
	}
	return marker, true, false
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
	mu              sync.Mutex
	root            string
	highWaterRoot   string
	anchorRoot      string
	initializedHint bool
	priorEpochFloor int64
	resetFloors     map[ScopeKey]int64
	scopes          map[ScopeKey]*scopeState
	createdDirs     map[string]bool

	busyRejectTotal       int64
	checkpointFailTotal   int64
	checkpointLossTotal   int64
	checkpointOpenedTotal int64
	markerFailTotal       int64
	highWaterFailTotal    int64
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
	MarkerFailedTotal     int64 `json:"marker_write_failed_total"`
	HighWaterFailedTotal  int64 `json:"high_water_failed_total"`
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
		MarkerFailedTotal:     m.markerFailTotal,
		HighWaterFailedTotal:  m.highWaterFailTotal,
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

// NewManager creates a scope/checkpoint manager without a persistent
// high-water store (used by unit tests and callers that do not configure a
// non-tmpfs root). Production wiring uses NewManagerWithHighWater.
func NewManager(root string, requireTmpfs bool) (*Manager, error) {
	return newManager(root, requireTmpfs, "")
}

// NewManagerWithHighWater creates a scope/checkpoint manager with a protected
// persistent high-water/epoch store outside tmpfs so host reboot or full tmpfs
// loss cannot reset the observed epoch/seq. When requireTmpfs is true the
// checkpoint root must be on tmpfs.
func NewManagerWithHighWater(root string, requireTmpfs bool, highWaterRoot string) (*Manager, error) {
	if highWaterRoot == "" {
		return nil, errors.New("high-water root is required")
	}
	return newManagerWithRoots(root, requireTmpfs, highWaterRoot, highWaterRoot)
}

// NewManagerWithState creates a scope manager whose persistent high-water,
// initialization anchor and local state root are explicit. stateRoot defaults
// to highWaterRoot when empty.
func NewManagerWithState(root string, requireTmpfs bool, highWaterRoot, stateRoot string) (*Manager, error) {
	if highWaterRoot == "" {
		return nil, errors.New("high-water root is required")
	}
	if stateRoot == "" {
		stateRoot = highWaterRoot
	}
	return newManagerWithRoots(root, requireTmpfs, highWaterRoot, stateRoot)
}

func newManager(root string, requireTmpfs bool, highWaterRoot string) (*Manager, error) {
	anchorRoot := filepath.Join(root, ".scope-anchor")
	return newManagerWithRoots(root, requireTmpfs, highWaterRoot, anchorRoot)
}

func newManagerWithRoots(root string, requireTmpfs bool, highWaterRoot, stateRoot string) (*Manager, error) {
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
	return &Manager{root: root, highWaterRoot: highWaterRoot, anchorRoot: stateRoot, scopes: make(map[ScopeKey]*scopeState), createdDirs: make(map[string]bool), resetFloors: make(map[ScopeKey]int64)}, nil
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
func pairGreater(epochA, seqA, epochB, seqB int64) bool {
	if epochA != epochB {
		return epochA > epochB
	}
	return seqA > seqB
}

func (m *Manager) readHighWaterLocked(key ScopeKey) (HighWater, bool, error) {
	if m.highWaterRoot == "" {
		return HighWater{}, false, nil
	}
	return LoadHighWater(m.highWaterRoot, key)
}

func (m *Manager) writeHighWaterLocked(key ScopeKey, epoch, lastSeq int64, now time.Time) error {
	if m.highWaterRoot == "" {
		return nil
	}
	return SaveHighWater(m.highWaterRoot, key, HighWater{
		SchemaVersion: HighWaterSchemaVersion,
		ProbeID:       key.ProbeID, Iface: key.Iface, Engine: key.Engine,
		InstanceID: key.InstanceID, Stream: key.Stream,
		Epoch: epoch, LastSeq: lastSeq, UpdatedAt: formatUpdatedAt(now),
	})
}

// Initialize performs the explicit fresh-install manual initialization /
// platform registration step. Without it OpenScope returns ErrNotInitialized.
func (m *Manager) Initialize(now time.Time) error {
	if m.anchorRoot == "" {
		return errors.New("persistent state anchor root is required")
	}
	anchor := state.InitAnchor{
		Schema:        state.InitAnchorSchema,
		InitializedAt: formatUpdatedAt(now),
	}
	return state.InitializeLocalState(m.anchorRoot, anchor, now)
}

// SetInitializedHint records that the installation was already registered by
// the platform (external proof). A missing local anchor after registration is
// then treated as local state loss fail-closed instead of a fresh install.
func (m *Manager) SetInitializedHint(initialized bool) {
	m.mu.Lock()
	m.initializedHint = initialized
	m.mu.Unlock()
}

// SetPriorEpochFloor records an external prior/actual epoch floor (for
// example the registration sidecar's last confirmed epoch across a full local
// state/high-water loss). Confirmed reset must be strictly greater than this
// floor and than any locally observed epoch.
func (m *Manager) SetPriorEpochFloor(floor int64) {
	m.mu.Lock()
	if floor > m.priorEpochFloor {
		m.priorEpochFloor = floor
	}
	m.mu.Unlock()
}

func (m *Manager) IsInitialized() bool {
	if m.anchorRoot == "" {
		return false
	}
	_, found, err := state.ReadInitAnchor(m.anchorRoot)
	return err == nil && found
}

func (m *Manager) AnchorRoot() string { return m.anchorRoot }

func (m *Manager) lossLocked(state *scopeState, key ScopeKey, configured, observed, priorSeq int64, detail string, now time.Time) (ScopeOpenResult, error) {
	candidate := nextOpenEpoch(configured, observed, true)
	m.checkpointLossTotal++
	m.recordEventLocked(CheckpointEvent{
		Event: "checkpoint_loss", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
		Epoch: candidate, PriorEpoch: observed, PriorSeq: priorSeq,
		Detail: detail, At: formatUpdatedAt(now),
	})
	m.recordEventLocked(CheckpointEvent{
		Event: "prior_tail_unknown", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
		Epoch: candidate, PriorEpoch: observed, PriorSeq: priorSeq,
		Detail: "prior epoch tail is unknown; never backfill zeros", At: formatUpdatedAt(now),
	})
	m.recordEventLocked(CheckpointEvent{
		Event: "local_state_loss_alarm", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
		Epoch: candidate, PriorEpoch: observed, PriorSeq: priorSeq,
		Detail: "fail-closed: refuse sending until manual reset (" + detail + ")", At: formatUpdatedAt(now),
	})
	state.epoch = candidate
	state.lastSeq = priorSeq
	state.failClosed = true
	m.scopes[key] = state
	return ScopeOpenResult{
		Epoch: candidate, LastSeq: priorSeq, Resumed: false,
		OpenedNewEpoch: false, CheckpointLoss: true, FailClosed: true, PriorTailUnknown: true,
	}, nil
}

func derefCheckpoint(cp *Checkpoint) Checkpoint {
	if cp == nil {
		return Checkpoint{}
	}
	return *cp
}

func observedFromState(cpValid bool, cp Checkpoint, marker scopeMarker, markerFound bool, hw HighWater, hwFound bool, anchorFound bool, anchor state.ScopeAnchor, corruptEpoch int64) (int64, int64) {
	observedEpoch := int64(0)
	priorSeq := int64(0)
	update := func(epoch, lastSeq int64) {
		if epoch < 1 {
			return
		}
		if observedEpoch == 0 || pairGreater(epoch, lastSeq, observedEpoch, priorSeq) {
			observedEpoch = epoch
			priorSeq = lastSeq
		}
	}
	if markerFound {
		update(marker.Epoch, marker.LastSeq)
	}
	if hwFound {
		update(hw.Epoch, hw.LastSeq)
	}
	if cpValid {
		update(cp.Epoch, cp.LastSeq)
	}
	if anchorFound {
		update(anchor.LastEpoch, 0)
	}
	if corruptEpoch > 0 {
		update(corruptEpoch, 0)
	}
	return observedEpoch, priorSeq
}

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
			Epoch: existing.epoch, LastSeq: existing.lastSeq, Resumed: !existing.failClosed,
			FailClosed: existing.failClosed, CheckpointLoss: existing.failClosed,
		}, nil
	}
	scopeSt := &scopeState{key: key, checkpointPath: path}

	// Initialization anchor: fresh install must be explicitly initialized or
	// platform-registered. After initialization a missing/corrupt anchor is
	// local state loss and fails closed. A missing anchor with leftover local
	// state (checkpoint/marker/high-water) is also loss, never a fresh install.
	initMissing := false
	initDetail := ""
	if _, initFound, initErr := state.ReadInitAnchor(m.anchorRoot); initErr != nil {
		initMissing = true
		initDetail = "init_anchor_corrupt: " + initErr.Error()
	} else if !initFound {
		initMissing = true
		if m.initializedHint {
			initDetail = "init_anchor_missing_after_platform_registration"
		} else {
			initDetail = "init_anchor_missing"
		}
	}

	markerPresent := m.failClosedMarkerPresentLocked(key)
	priorMarker, markerFound, markerCorrupt := m.readScopeMarkerLocked(key)
	cp, loadErr := LoadCheckpoint(path)
	cpValid := loadErr == nil && cp.Engine == key.Engine && cp.InstanceID == key.InstanceID && cp.Stream == key.Stream
	if cpValid {
		adopted, identityErr := adoptCheckpointIdentity(path)
		if identityErr != nil {
			cpValid = false
			loadErr = identityErr
		} else if adopted {
			m.recordEventLocked(CheckpointEvent{
				Event: "checkpoint_identity_adopted", Engine: key.Engine, InstanceID: key.InstanceID,
				Stream: key.Stream, Epoch: cp.Epoch, LastSeq: cp.LastSeq,
				Detail: "checkpoint and identity pair completed; stale/missing identity replaced",
				At:     formatUpdatedAt(now),
			})
		}
	}
	hw, hwFound, hwErr := m.readHighWaterLocked(key)
	if hwErr != nil {
		m.highWaterFailTotal++
		m.recordEventLocked(CheckpointEvent{
			Event: "high_water_unavailable", Engine: key.Engine, InstanceID: key.InstanceID,
			Stream: key.Stream, Detail: hwErr.Error(), At: formatUpdatedAt(now),
		})
		observed, priorSeq := observedFromState(cpValid, derefCheckpoint(cp), priorMarker, markerFound && !markerCorrupt, HighWater{}, false, false, state.ScopeAnchor{}, observedCorruptEpoch(path))
		return m.lossLocked(scopeSt, key, newEpoch, observed, priorSeq, "high_water_unavailable: "+hwErr.Error(), now)
	}
	instanceDirExists := false
	if info, statErr := os.Stat(filepath.Dir(path)); statErr == nil && info.IsDir() {
		instanceDirExists = true
	}
	priorDirExisted := instanceDirExists && !m.createdDirs[filepath.Dir(path)]
	priorExisted := markerPresent || markerFound || markerCorrupt || hwFound || priorDirExisted ||
		(loadErr != nil && !errors.Is(loadErr, os.ErrNotExist)) || cpValid
	if initMissing {
		observed, priorSeq := observedFromState(cpValid, derefCheckpoint(cp), priorMarker, markerFound && !markerCorrupt, hw, hwFound, false, state.ScopeAnchor{}, observedCorruptEpoch(path))
		if priorExisted || m.initializedHint {
			return m.lossLocked(scopeSt, key, newEpoch, observed, priorSeq, initDetail+"_with_local_state_evidence", now)
		}
		m.recordEventLocked(CheckpointEvent{
			Event: "state_not_initialized", Engine: key.Engine, InstanceID: key.InstanceID,
			Stream: key.Stream, Detail: "manual initialization/platform registration required before first start",
			At: formatUpdatedAt(now),
		})
		return ScopeOpenResult{}, ErrNotInitialized
	}
	scopeAnchor, scopeAnchorFound, scopeAnchorErr := state.ReadScopeAnchor(m.anchorRoot, key.Engine, key.InstanceID, key.Stream)
	if scopeAnchorErr != nil {
		observed, priorSeq := observedFromState(cpValid, derefCheckpoint(cp), priorMarker, markerFound && !markerCorrupt, hw, hwFound, false, state.ScopeAnchor{}, observedCorruptEpoch(path))
		return m.lossLocked(scopeSt, key, newEpoch, observed, priorSeq, "scope_anchor_corrupt: "+scopeAnchorErr.Error(), now)
	}

	if !scopeAnchorFound {
		if priorExisted {
			observed, priorSeq := observedFromState(cpValid, derefCheckpoint(cp), priorMarker, markerFound && !markerCorrupt, hw, hwFound, false, state.ScopeAnchor{}, observedCorruptEpoch(path))
			return m.lossLocked(scopeSt, key, newEpoch, observed, priorSeq, "scope_anchor_missing_with_local_state", now)
		}
		// Fresh scope registered after manual initialization.
		anchor := state.ScopeAnchor{
			Schema: state.ScopeAnchorSchema, ProbeID: key.ProbeID, Iface: key.Iface,
			Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
			InitialEpoch: newEpoch, LastEpoch: newEpoch,
			RegisteredAt: formatUpdatedAt(now), UpdatedAt: formatUpdatedAt(now),
		}
		if err := state.WriteScopeAnchor(m.anchorRoot, anchor); err != nil {
			return ScopeOpenResult{}, fmt.Errorf("write scope anchor: %w", err)
		}
		dirExistedBefore := filepathExistsDir(filepath.Dir(path))
		if err := m.openNewEpochLocked(scopeSt, newEpoch, now); err != nil {
			delete(m.scopes, key)
			return ScopeOpenResult{}, err
		}
		if !dirExistedBefore {
			m.createdDirs[filepath.Dir(path)] = true
		}
		m.scopes[key] = scopeSt
		return ScopeOpenResult{Epoch: scopeSt.epoch, LastSeq: scopeSt.lastSeq, OpenedNewEpoch: true}, nil
	}

	// Registered scope: every piece of local state must be present and
	// consistent. Corruption/missing/rollback is loss -> fail-closed.
	if markerCorrupt {
		observed, priorSeq := observedFromState(cpValid, derefCheckpoint(cp), priorMarker, false, hw, hwFound, true, scopeAnchor, observedCorruptEpoch(path))
		return m.lossLocked(scopeSt, key, newEpoch, observed, priorSeq, "marker_corrupt", now)
	}
	markerAhead := cpValid && markerFound && pairGreater(priorMarker.Epoch, priorMarker.LastSeq, cp.Epoch, cp.LastSeq)
	hwAhead := cpValid && hwFound && pairGreater(hw.Epoch, hw.LastSeq, cp.Epoch, cp.LastSeq)
	anchorAhead := cpValid && scopeAnchorFound && scopeAnchor.LastEpoch > cp.Epoch
	if cpValid && !markerAhead && !hwAhead && !anchorAhead {
		if !markerFound {
			observed, priorSeq := observedFromState(cpValid, derefCheckpoint(cp), priorMarker, false, hw, hwFound, true, scopeAnchor, 0)
			return m.lossLocked(scopeSt, key, newEpoch, observed, priorSeq, "scope_marker_missing", now)
		}
		if m.highWaterRoot != "" && !hwFound {
			observed, priorSeq := observedFromState(cpValid, derefCheckpoint(cp), priorMarker, true, hw, false, true, scopeAnchor, 0)
			return m.lossLocked(scopeSt, key, newEpoch, observed, priorSeq, "high_water_missing", now)
		}
		scopeSt.epoch = cp.Epoch
		scopeSt.lastSeq = cp.LastSeq
		scopeSt.failClosed = markerPresent
		if pairGreater(cp.Epoch, cp.LastSeq, priorMarker.Epoch, priorMarker.LastSeq) {
			if err := m.writeScopeMarkerLocked(key, cp.Epoch, cp.LastSeq); err != nil {
				scopeSt.failClosed = true
				m.markerFailTotal++
				m.recordEventLocked(CheckpointEvent{Event: "marker_write_failed", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream, Epoch: cp.Epoch, LastSeq: cp.LastSeq, Detail: err.Error(), At: formatUpdatedAt(now)})
				return ScopeOpenResult{}, fmt.Errorf("%w: %v", ErrMarkerWriteFail, err)
			}
		}
		if m.highWaterRoot != "" && hwFound && pairGreater(cp.Epoch, cp.LastSeq, hw.Epoch, hw.LastSeq) {
			if err := m.writeHighWaterLocked(key, cp.Epoch, cp.LastSeq, now); err != nil {
				scopeSt.failClosed = true
				m.highWaterFailTotal++
				m.recordEventLocked(CheckpointEvent{Event: "high_water_write_failed", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream, Epoch: cp.Epoch, LastSeq: cp.LastSeq, Detail: err.Error(), At: formatUpdatedAt(now)})
				return ScopeOpenResult{}, fmt.Errorf("%w: %v", ErrHighWaterWriteFail, err)
			}
		}
		m.scopes[key] = scopeSt
		if markerPresent {
			m.recordEventLocked(CheckpointEvent{Event: "checkpoint_failclosed_resumed", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream, Epoch: cp.Epoch, LastSeq: cp.LastSeq, Detail: "persisted checkpoint write failure marker keeps scope fail-closed until manual new epoch", At: formatUpdatedAt(now)})
			m.recordEventLocked(CheckpointEvent{Event: "local_state_loss_alarm", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream, Epoch: cp.Epoch, LastSeq: cp.LastSeq, Detail: "scope fail-closed until manual reset", At: formatUpdatedAt(now)})
		}
		if scopeAnchor.LostHighWater {
			m.recordEventLocked(CheckpointEvent{Event: "lost_high_water_history", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream, Epoch: cp.Epoch, LastSeq: cp.LastSeq, Detail: "previous confirmed manual reset recorded lost high-water history", At: formatUpdatedAt(now)})
		}
		return ScopeOpenResult{Epoch: scopeSt.epoch, LastSeq: scopeSt.lastSeq, Resumed: true, FailClosed: markerPresent, CheckpointLoss: markerPresent || scopeAnchor.LostHighWater, PriorTailUnknown: markerPresent || scopeAnchor.LostHighWater}, nil
	}

	observed, priorSeq := observedFromState(cpValid, derefCheckpoint(cp), priorMarker, markerFound, hw, hwFound, true, scopeAnchor, observedCorruptEpoch(path))
	detail := "local_state_missing_or_corrupt"
	switch {
	case markerAhead:
		detail = "checkpoint_rollback_marker_ahead"
	case hwAhead:
		detail = "checkpoint_rollback_high_water_ahead"
	case anchorAhead:
		detail = "scope_anchor_ahead_of_checkpoint"
	case loadErr == nil && !cpValid:
		detail = "scope_mismatch"
	case loadErr != nil && !errors.Is(loadErr, os.ErrNotExist):
		detail = "corrupt_or_truncated_checkpoint"
	case !markerFound && !hwFound && !markerPresent:
		detail = "checkpoint_marker_and_high_water_missing"
	case !markerFound:
		detail = "scope_marker_missing"
	case m.highWaterRoot != "" && !hwFound:
		detail = "high_water_missing"
	}
	return m.lossLocked(scopeSt, key, newEpoch, observed, priorSeq, detail, now)
}

// ResetScope is the explicit manual confirmed reset after local state loss.
// When persistent history is available it never reuses an observed epoch:
// the next epoch is max(observed)+1 (configured epoch is only used for a true
// fresh scope). When all local history/high-water was lost (observed==0), it
// refuses reset unless the operator/platform supplies a confirmed epoch
// strictly greater than the prior configured epoch via ResetScopeConfirmed.
func (m *Manager) ResetScope(key ScopeKey, configuredEpoch int64, now time.Time) (ScopeOpenResult, error) {
	return m.resetScope(key, configuredEpoch, 0, false, now)
}

// ResetScopeConfirmed performs the explicit manual/platform-confirmed reset
// with a new epoch chosen by the operator/platform. After a full local-state
// loss it must be strictly greater than the prior/configured epoch; the lost
// high-water fact is recorded in events and persisted in the scope anchor.
func (m *Manager) ResetScopeConfirmed(key ScopeKey, configuredEpoch, confirmedEpoch int64, now time.Time) (ScopeOpenResult, error) {
	return m.resetScope(key, configuredEpoch, confirmedEpoch, true, now)
}

func (m *Manager) resetScope(key ScopeKey, configuredEpoch, confirmedEpoch int64, confirmed bool, now time.Time) (ScopeOpenResult, error) {
	if err := key.validate(); err != nil {
		return ScopeOpenResult{}, err
	}
	if configuredEpoch < 1 {
		return ScopeOpenResult{}, errors.New("configured epoch must be >= 1")
	}
	path, err := CheckpointPath(m.root, key.Engine, key.InstanceID, key.Stream)
	if err != nil {
		return ScopeOpenResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.scopes[key]; ok && existing.active {
		return ScopeOpenResult{}, ErrBusy
	}
	observed, priorSeq := int64(0), int64(0)
	update := func(epoch, lastSeq int64) {
		if epoch < 1 {
			return
		}
		if observed == 0 || pairGreater(epoch, lastSeq, observed, priorSeq) {
			observed, priorSeq = epoch, lastSeq
		}
	}
	if cp, loadErr := LoadCheckpoint(path); loadErr == nil {
		update(cp.Epoch, cp.LastSeq)
	} else if corrupt := observedCorruptEpoch(path); corrupt > 0 {
		update(corrupt, 0)
	}
	if marker, found, corrupt := m.readScopeMarkerLocked(key); found && !corrupt {
		update(marker.Epoch, marker.LastSeq)
	}
	if hw, found, hwErr := m.readHighWaterLocked(key); hwErr == nil && found {
		update(hw.Epoch, hw.LastSeq)
	} else if m.highWaterRoot != "" {
		if hwPath, pathErr := HighWaterPath(m.highWaterRoot, key); pathErr == nil {
			if corrupt := observedCorruptEpoch(hwPath); corrupt > 0 {
				update(corrupt, 0)
			}
		}
	}
	anchor, anchorFound, anchorErr := state.ReadScopeAnchor(m.anchorRoot, key.Engine, key.InstanceID, key.Stream)
	if anchorErr == nil && anchorFound {
		update(anchor.LastEpoch, 0)
	}
	historyLost := observed == 0
	floor := configuredEpoch
	if m.priorEpochFloor > floor {
		floor = m.priorEpochFloor
	}
	if priorReset := m.resetFloors[key]; priorReset > floor {
		floor = priorReset
	}
	if !confirmed && historyLost {
		m.recordEventLocked(CheckpointEvent{
			Event: "lost_high_water", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
			Epoch: 0, Detail: "reset rejected: all local history/high-water lost; operator/platform confirmed epoch required", At: formatUpdatedAt(now),
		})
		m.recordEventLocked(CheckpointEvent{
			Event: "manual_reset_rejected", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
			Epoch: 0, Detail: fmt.Sprintf("prior floor %d cannot be reused after full local state loss", floor), At: formatUpdatedAt(now),
		})
		return ScopeOpenResult{}, fmt.Errorf("%w: configured=%d observed=0 prior_floor=%d; provide --reset-epoch > %d", ErrResetRequiresConfirmedEpoch, configuredEpoch, floor, floor)
	}
	candidate := int64(0)
	lossFact := historyLost
	if confirmed {
		if confirmedEpoch < 1 {
			return ScopeOpenResult{}, errors.New("confirmed reset epoch must be >= 1")
		}
		if confirmedEpoch <= floor || (observed > 0 && confirmedEpoch <= observed) {
			return ScopeOpenResult{}, fmt.Errorf("%w: confirmed epoch %d must be > prior floor %d and observed epoch %d after local state loss/rollback", ErrResetRequiresConfirmedEpoch, confirmedEpoch, floor, observed)
		}
		candidate = confirmedEpoch
		lossFact = true
	} else {
		candidate = nextOpenEpoch(configuredEpoch, observed, true)
		externalFloor := m.priorEpochFloor
		if priorReset := m.resetFloors[key]; priorReset > externalFloor {
			externalFloor = priorReset
		}
		if externalFloor > 0 && candidate <= externalFloor {
			candidate = externalFloor + 1
		}
	}
	// Ensure manual reset has a valid installation anchor (full state-root loss
	// or operator-confirmed recovery), and never removes the lost-high-water fact.
	if _, found, readErr := state.ReadInitAnchor(m.anchorRoot); readErr != nil || !found {
		if err := state.WriteInitAnchor(m.anchorRoot, state.InitAnchor{
			Schema: state.InitAnchorSchema, ProbeID: key.ProbeID, Iface: key.Iface,
			InitialEpoch: configuredEpoch, InitializedAt: formatUpdatedAt(now),
		}); err != nil {
			return ScopeOpenResult{}, fmt.Errorf("write reset init anchor: %w", err)
		}
	}
	// Remove a corrupt high-water file only on explicit manual reset so the
	// replacement epoch can be persisted monotonically; a valid higher
	// high-water is never overwritten by a lower epoch.
	if m.highWaterRoot != "" {
		if hwPath, pathErr := HighWaterPath(m.highWaterRoot, key); pathErr == nil {
			if _, _, hwErr := LoadHighWater(m.highWaterRoot, key); hwErr != nil {
				_ = os.Remove(hwPath)
			}
		}
	}
	m.removeFailClosedMarkerLocked(key)
	reason := fmt.Sprintf("manual_reset configured=%d observed=%d next_epoch=%d lost_high_water=%t confirmed=%t", configuredEpoch, observed, candidate, lossFact, confirmed)
	if confirmed && historyLost {
		reason = fmt.Sprintf("lost_high_water confirmed reset configured=%d confirmed_epoch=%d", configuredEpoch, candidate)
	}
	newAnchor := state.ScopeAnchor{
		Schema: state.ScopeAnchorSchema, ProbeID: key.ProbeID, Iface: key.Iface,
		Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
		InitialEpoch: configuredEpoch, LastEpoch: candidate,
		RegisteredAt: formatUpdatedAt(now), UpdatedAt: formatUpdatedAt(now),
		LostHighWater: lossFact || (anchorErr == nil && anchorFound && anchor.LostHighWater),
		LastResetAt:   formatUpdatedAt(now), ResetReason: reason,
	}
	if anchorErr == nil && anchorFound {
		newAnchor.InitialEpoch = anchor.InitialEpoch
		newAnchor.RegisteredAt = anchor.RegisteredAt
	}
	if err := state.WriteScopeAnchor(m.anchorRoot, newAnchor); err != nil {
		return ScopeOpenResult{}, fmt.Errorf("write reset scope anchor: %w", err)
	}
	stateObj, ok := m.scopes[key]
	if !ok {
		stateObj = &scopeState{key: key, checkpointPath: path}
	}
	stateObj.active = false
	stateObj.connectionID = ""
	if lossFact {
		m.recordEventLocked(CheckpointEvent{
			Event: "lost_high_water", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
			Epoch: candidate, PriorEpoch: observed, PriorSeq: priorSeq, Detail: reason, At: formatUpdatedAt(now),
		})
		m.recordEventLocked(CheckpointEvent{
			Event: "checkpoint_loss", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
			Epoch: candidate, PriorEpoch: observed, PriorSeq: priorSeq, Detail: reason, At: formatUpdatedAt(now),
		})
		m.recordEventLocked(CheckpointEvent{
			Event: "prior_tail_unknown", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
			Epoch: candidate, PriorEpoch: observed, PriorSeq: priorSeq, Detail: "prior epoch tail is unknown; never backfill zeros", At: formatUpdatedAt(now),
		})
	}
	if err := m.openNewEpochLocked(stateObj, candidate, now); err != nil {
		return ScopeOpenResult{}, err
	}
	m.scopes[key] = stateObj
	if candidate > m.resetFloors[key] {
		m.resetFloors[key] = candidate
	}
	m.recordEventLocked(CheckpointEvent{
		Event: "manual_reset", Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
		Epoch: candidate, PriorEpoch: observed, PriorSeq: priorSeq,
		Detail: reason, At: formatUpdatedAt(now),
	})
	return ScopeOpenResult{
		Epoch: candidate, OpenedNewEpoch: true, CheckpointLoss: lossFact,
		PriorTailUnknown: lossFact, FailClosed: false,
	}, nil
}

// PeekObservedEpoch returns the maximum observed epoch/last_seq for key from
// local checkpoint/marker/high-water/scope-anchor without mutating any state.
// It is used by CLI pre-validation before a manual reset touches disk.
func PeekObservedEpoch(checkpointRoot, highWaterRoot, anchorRoot string, key ScopeKey) (int64, int64) {
	observed, priorSeq := int64(0), int64(0)
	if err := key.validate(); err != nil {
		return 0, 0
	}
	update := func(epoch, lastSeq int64) {
		if epoch < 1 {
			return
		}
		if observed == 0 || pairGreater(epoch, lastSeq, observed, priorSeq) {
			observed, priorSeq = epoch, lastSeq
		}
	}
	if path, err := CheckpointPath(checkpointRoot, key.Engine, key.InstanceID, key.Stream); err == nil {
		if cp, loadErr := LoadCheckpoint(path); loadErr == nil {
			update(cp.Epoch, cp.LastSeq)
		} else if corrupt := observedCorruptEpoch(path); corrupt > 0 {
			update(corrupt, 0)
		}
	}
	markerPath := filepath.Join(checkpointRoot, ".scope-state", key.Engine, key.InstanceID, key.Stream+".scope")
	if data, err := os.ReadFile(markerPath); err == nil {
		var marker scopeMarker
		if json.Unmarshal(data, &marker) == nil && marker.Schema == "xbits.seq-scope.marker.v1" && marker.Epoch >= 1 && marker.LastSeq >= 0 {
			update(marker.Epoch, marker.LastSeq)
		}
	}
	if highWaterRoot != "" {
		if hw, found, hwErr := LoadHighWater(highWaterRoot, key); hwErr == nil && found {
			update(hw.Epoch, hw.LastSeq)
		} else if hwPath, err := HighWaterPath(highWaterRoot, key); err == nil {
			if corrupt := observedCorruptEpoch(hwPath); corrupt > 0 {
				update(corrupt, 0)
			}
		}
	}
	if anchor, found, err := state.ReadScopeAnchor(anchorRoot, key.Engine, key.InstanceID, key.Stream); err == nil && found {
		update(anchor.LastEpoch, 0)
	}
	return observed, priorSeq
}

func filepathExistsDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// nextOpenEpoch computes a new epoch from observed history. The configured
// epoch is only a fresh-install/constraint value and never overrides an
// observed epoch: configured=9/observed=7 must produce max(observed)+1=8.
func nextOpenEpoch(configured, observed int64, priorExisted bool) int64 {
	_ = priorExisted
	if observed > 0 {
		return observed + 1
	}
	if configured > 0 {
		return configured
	}
	return 1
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
	if err := m.writeScopeMarkerLocked(state.key, state.epoch, 0); err != nil {
		state.failClosed = true
		m.markerFailTotal++
		if markerErr := m.writeFailClosedMarkerLocked(state.key, state.epoch, state.lastSeq, "new_epoch_marker_write_failed", now); markerErr != nil {
			err = fmt.Errorf("%w (marker: %v)", err, markerErr)
		}
		m.recordEventLocked(CheckpointEvent{
			Event: "marker_write_failed", Engine: state.key.Engine, InstanceID: state.key.InstanceID,
			Stream: state.key.Stream, Epoch: state.epoch, LastSeq: state.lastSeq,
			Detail: err.Error(), At: formatUpdatedAt(now),
		})
		return fmt.Errorf("%w: %v", ErrMarkerWriteFail, err)
	}
	if err := m.writeHighWaterLocked(state.key, state.epoch, 0, now); err != nil {
		state.failClosed = true
		m.highWaterFailTotal++
		if markerErr := m.writeFailClosedMarkerLocked(state.key, state.epoch, state.lastSeq, "new_epoch_high_water_write_failed", now); markerErr != nil {
			err = fmt.Errorf("%w (marker: %v)", err, markerErr)
		}
		m.recordEventLocked(CheckpointEvent{
			Event: "high_water_write_failed", Engine: state.key.Engine, InstanceID: state.key.InstanceID,
			Stream: state.key.Stream, Epoch: state.epoch, LastSeq: state.lastSeq,
			Detail: err.Error(), At: formatUpdatedAt(now),
		})
		return fmt.Errorf("%w: %v", ErrHighWaterWriteFail, err)
	}
	m.removeFailClosedMarkerLocked(state.key)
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
	// The marker is the monotonic tmpfs high-water companion. A marker write
	// failure is observable, rejects this frame and puts the scope fail-closed
	// so no further seq can be allocated until a new epoch.
	if err := m.writeScopeMarkerLocked(state.key, state.epoch, next); err != nil {
		state.failClosed = true
		m.markerFailTotal++
		if markerErr := m.writeFailClosedMarkerLocked(state.key, state.epoch, state.lastSeq, "nextseq_marker_write_failed", now); markerErr != nil {
			err = fmt.Errorf("%w (marker: %v)", err, markerErr)
		}
		m.recordEventLocked(CheckpointEvent{
			Event: "marker_write_failed", Engine: state.key.Engine, InstanceID: state.key.InstanceID,
			Stream: state.key.Stream, Epoch: state.epoch, LastSeq: state.lastSeq,
			Detail: err.Error(), At: formatUpdatedAt(now),
		})
		return 0, 0, fmt.Errorf("%w: %v", ErrMarkerWriteFail, err)
	}
	// Persist the non-tmpfs high-water after the tmpfs checkpoint+marker. If
	// this fails the allocated seq is consumed and the scope fail-closes.
	if err := m.writeHighWaterLocked(state.key, state.epoch, next, now); err != nil {
		state.failClosed = true
		m.highWaterFailTotal++
		if markerErr := m.writeFailClosedMarkerLocked(state.key, state.epoch, state.lastSeq, "nextseq_high_water_write_failed", now); markerErr != nil {
			err = fmt.Errorf("%w (marker: %v)", err, markerErr)
		}
		m.recordEventLocked(CheckpointEvent{
			Event: "high_water_write_failed", Engine: state.key.Engine, InstanceID: state.key.InstanceID,
			Stream: state.key.Stream, Epoch: state.epoch, LastSeq: state.lastSeq,
			Detail: err.Error(), At: formatUpdatedAt(now),
		})
		return 0, 0, fmt.Errorf("%w: %v", ErrHighWaterWriteFail, err)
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
