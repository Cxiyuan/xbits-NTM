package state

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	InitAnchorSchema    = "xbits.local-state.init-anchor.v1"
	ScopeAnchorSchema   = "xbits.local-state.scope-anchor.v1"
	ProgressSchema      = "xbits.connector-gateway.progress.v1"
	AuditProgressSchema = "xbits.connector-gateway.audit-progress.v1"
	AuditLedgerSchema   = "xbits.gateway.audit-ledger-entry.v1"
	AuditOutboxSchema   = "xbits.connector-gateway.audit-outbox-entry.v1"
	initAnchorFile      = "init.anchor"
	progressFile        = "progress.json"
	auditProgressFile   = "audit-progress.json"
	auditOutboxFile     = "audit-outbox.jsonl"
	gatewayAuditFile    = "gateway-audit.jsonl"
	scopeAnchorDir      = "scope-anchors"
)

// InitAnchor is the manual initialization/platform registration marker. Its
// presence proves this installation was initialized; missing/corrupt state
// afterwards is treated as loss and fails closed until a manual reset.
type InitAnchor struct {
	Schema            string `json:"schema"`
	ProbeID           string `json:"probe_id"`
	Iface             string `json:"iface"`
	GatewayInstanceID string `json:"gateway_instance_id"`
	InitialEpoch      int64  `json:"initial_epoch"`
	InitializedAt     string `json:"initialized_at"`
}

// ScopeAnchor records explicit registration of one scope so a missing
// checkpoint/high-water/marker for a registered scope is never mistaken for a
// fresh install.
type ScopeAnchor struct {
	Schema        string `json:"schema"`
	ProbeID       string `json:"probe_id"`
	Iface         string `json:"iface"`
	Engine        string `json:"engine"`
	InstanceID    string `json:"instance_id"`
	Stream        string `json:"stream"`
	InitialEpoch  int64  `json:"initial_epoch"`
	LastEpoch     int64  `json:"last_epoch"`
	RegisteredAt  string `json:"registered_at"`
	UpdatedAt     string `json:"updated_at"`
	LostHighWater bool   `json:"lost_high_water,omitempty"`
	LastResetAt   string `json:"last_reset_at,omitempty"`
	ResetReason   string `json:"reset_reason,omitempty"`
}

func cleanPart(value string) bool {
	return value != "" && value != "." && value != ".." && !strings.ContainsAny(value, "/\\")
}

func InitAnchorPath(root string) string { return filepath.Join(root, initAnchorFile) }

func ScopeAnchorPath(root, engine, instance, stream string) (string, error) {
	if !cleanPart(engine) || !cleanPart(instance) || !cleanPart(stream) {
		return "", errors.New("invalid scope anchor path component")
	}
	return filepath.Join(root, scopeAnchorDir, engine, instance, stream+".anchor"), nil
}

func WriteInitAnchor(root string, anchor InitAnchor) error {
	if anchor.Schema == "" {
		anchor.Schema = InitAnchorSchema
	}
	if anchor.Schema != InitAnchorSchema {
		return fmt.Errorf("%w: init anchor schema %q", ErrUnsupported, anchor.Schema)
	}
	return WriteEnvelope(root, InitAnchorPath(root), InitAnchorSchema, anchor)
}

func ReadInitAnchor(root string) (InitAnchor, bool, error) {
	var anchor InitAnchor
	found, err := ReadEnvelope(root, InitAnchorPath(root), InitAnchorSchema, &anchor)
	if err != nil || !found {
		return anchor, found, err
	}
	if anchor.Schema != InitAnchorSchema {
		return anchor, true, fmt.Errorf("%w: init anchor schema", ErrCorrupt)
	}
	return anchor, true, nil
}

func WriteScopeAnchor(root string, anchor ScopeAnchor) error {
	path, err := ScopeAnchorPath(root, anchor.Engine, anchor.InstanceID, anchor.Stream)
	if err != nil {
		return err
	}
	if anchor.Schema == "" {
		anchor.Schema = ScopeAnchorSchema
	}
	if anchor.Schema != ScopeAnchorSchema {
		return fmt.Errorf("%w: scope anchor schema", ErrUnsupported)
	}
	return WriteEnvelope(root, path, ScopeAnchorSchema, anchor)
}

func ReadScopeAnchor(root string, engine, instance, stream string) (ScopeAnchor, bool, error) {
	path, err := ScopeAnchorPath(root, engine, instance, stream)
	if err != nil {
		return ScopeAnchor{}, false, err
	}
	var anchor ScopeAnchor
	found, err := ReadEnvelope(root, path, ScopeAnchorSchema, &anchor)
	if err != nil || !found {
		return anchor, found, err
	}
	if anchor.Engine != engine || anchor.InstanceID != instance || anchor.Stream != stream {
		return anchor, true, fmt.Errorf("%w: scope anchor key mismatch", ErrCorrupt)
	}
	return anchor, true, nil
}

// ProgressEntry records the last positively acknowledged outbound delivery
// per source scope. It contains only control-plane position metadata.
type ProgressEntry struct {
	Engine         string `json:"engine"`
	InstanceID     string `json:"instance_id"`
	Stream         string `json:"stream"`
	Epoch          int64  `json:"epoch"`
	LastSeq        int64  `json:"last_seq"`
	Topic          string `json:"topic"`
	DeliveredTotal uint64 `json:"delivered_total"`
	UpdatedAt      string `json:"updated_at"`
}

type ProgressFile struct {
	Schema    string          `json:"schema"`
	ProbeID   string          `json:"probe_id"`
	Iface     string          `json:"iface"`
	Entries   []ProgressEntry `json:"entries"`
	UpdatedAt string          `json:"updated_at"`
}

func ProgressPath(root string) string { return filepath.Join(root, progressFile) }

func LoadProgress(root string) (ProgressFile, bool, error) {
	var progress ProgressFile
	found, err := ReadEnvelope(root, ProgressPath(root), ProgressSchema, &progress)
	if err != nil || !found {
		return progress, found, err
	}
	if progress.Schema != ProgressSchema {
		return progress, true, fmt.Errorf("%w: progress schema", ErrCorrupt)
	}
	return progress, true, nil
}

func SaveProgress(root string, progress ProgressFile) error {
	if progress.Schema == "" {
		progress.Schema = ProgressSchema
	}
	if progress.Schema != ProgressSchema {
		return fmt.Errorf("%w: progress schema", ErrUnsupported)
	}
	return WriteEnvelope(root, ProgressPath(root), ProgressSchema, progress)
}

// AuditProgress is the durable cursor/published/failed state for the
// suppress_audit outbox. Cursor and Published advance only after the platform
// (Kafka producer) positively acknowledges a record.
type AuditProgress struct {
	Schema    string `json:"schema"`
	Cursor    uint64 `json:"cursor"`
	Published uint64 `json:"published"`
	Failed    uint64 `json:"failed"`
	UpdatedAt string `json:"updated_at"`
}

func AuditProgressPath(root string) string { return filepath.Join(root, auditProgressFile) }

func LoadAuditProgress(root string) (AuditProgress, bool, error) {
	var progress AuditProgress
	found, err := ReadEnvelope(root, AuditProgressPath(root), AuditProgressSchema, &progress)
	if err != nil || !found {
		return progress, found, err
	}
	if progress.Schema != AuditProgressSchema {
		return progress, true, fmt.Errorf("%w: audit progress schema", ErrCorrupt)
	}
	return progress, true, nil
}

func SaveAuditProgress(root string, progress AuditProgress) error {
	if progress.Schema == "" {
		progress.Schema = AuditProgressSchema
	}
	if progress.Schema != AuditProgressSchema {
		return fmt.Errorf("%w: audit progress schema", ErrUnsupported)
	}
	return WriteEnvelope(root, AuditProgressPath(root), AuditProgressSchema, progress)
}

type ledgerLine struct {
	Index      int64  `json:"index"`
	Kind       string `json:"kind"`
	At         string `json:"at"`
	AuditID    string `json:"audit_id,omitempty"`
	Topic      string `json:"topic,omitempty"`
	KeyB64     string `json:"key_b64,omitempty"`
	PayloadB64 string `json:"payload_b64"`
	PrevSHA256 string `json:"prev_sha256"`
	SHA256     string `json:"sha256"`
}

func lineDigest(line ledgerLine) string {
	line.SHA256 = ""
	raw, _ := json.Marshal(line)
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum[:])
}

// AuditLedger is an append-only hash-chained fsynced local ledger.
type AuditLedger struct {
	mu      sync.Mutex
	root    string
	path    string
	kind    string
	entries []ledgerLine
	prev    string
}

// OpenAuditLedger loads and verifies an append-only ledger. Missing file is
// returned as os.ErrNotExist so callers can distinguish loss after init.
func OpenAuditLedger(root, filename, kind string) (*AuditLedger, error) {
	path := filepath.Join(root, filename)
	lines, err := ReadLedgerFile(root, path)
	if err != nil {
		return nil, err
	}
	ledger := &AuditLedger{root: root, path: path, kind: kind}
	for index, raw := range lines {
		var line ledgerLine
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&line); err != nil {
			return nil, fmt.Errorf("%w: ledger line %d: %v", ErrCorrupt, index+1, err)
		}
		if line.Index != int64(index+1) || line.Kind != kind {
			return nil, fmt.Errorf("%w: ledger line %d index/kind mismatch", ErrCorrupt, index+1)
		}
		if line.PrevSHA256 != ledger.prev {
			return nil, fmt.Errorf("%w: ledger line %d prev hash mismatch", ErrCorrupt, index+1)
		}
		if line.SHA256 != lineDigest(line) {
			return nil, fmt.Errorf("%w: ledger line %d hash mismatch", ErrCorrupt, index+1)
		}
		if _, err := base64.StdEncoding.DecodeString(line.PayloadB64); err != nil {
			return nil, fmt.Errorf("%w: ledger line %d payload base64", ErrCorrupt, index+1)
		}
		ledger.entries = append(ledger.entries, line)
		ledger.prev = line.SHA256
	}
	return ledger, nil
}

// NewLedgerEmptyFile ensures the ledger exists (used by manual init/reset).
func EnsureLedgerFiles(root string, now time.Time) error {
	if err := EnsureEmptyLedgerFile(root, filepath.Join(root, auditOutboxFile)); err != nil {
		return err
	}
	return EnsureEmptyLedgerFile(root, filepath.Join(root, gatewayAuditFile))
}

// Append adds one fsynced hash-chained entry and returns its 1-based index.
func (l *AuditLedger) Append(kind, at, auditID, topic string, key, payload []byte) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if kind != l.kind {
		return 0, errors.New("ledger entry kind mismatch")
	}
	if len(payload) == 0 {
		return 0, errors.New("ledger payload is required")
	}
	line := ledgerLine{
		Index: int64(len(l.entries) + 1), Kind: kind, At: at, AuditID: auditID,
		Topic: topic, KeyB64: base64.StdEncoding.EncodeToString(key),
		PayloadB64: base64.StdEncoding.EncodeToString(payload),
		PrevSHA256: l.prev,
	}
	line.SHA256 = lineDigest(line)
	encoded, err := json.Marshal(line)
	if err != nil {
		return 0, err
	}
	encoded = append(encoded, '\n')
	if err := AppendLedgerLine(l.root, l.path, encoded); err != nil {
		return 0, err
	}
	l.entries = append(l.entries, line)
	l.prev = line.SHA256
	return line.Index, nil
}

// Entry is the decoded view of one ledger record.
type Entry struct {
	Index   int64
	At      string
	AuditID string
	Topic   string
	Key     []byte
	Payload []byte
}

func (e Entry) IdempotencyKey() string {
	return fmt.Sprintf("audit-outbox:%d:%s", e.Index, e.AuditID)
}

func (l *AuditLedger) Entries() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, 0, len(l.entries))
	for _, line := range l.entries {
		key, _ := base64.StdEncoding.DecodeString(line.KeyB64)
		payload, _ := base64.StdEncoding.DecodeString(line.PayloadB64)
		out = append(out, Entry{Index: line.Index, At: line.At, AuditID: line.AuditID, Topic: line.Topic, Key: key, Payload: payload})
	}
	return out
}

func (l *AuditLedger) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func (l *AuditLedger) Pending(cursor uint64) []Entry {
	entries := l.Entries()
	if cursor >= uint64(len(entries)) {
		return nil
	}
	return entries[cursor:]
}

func (l *AuditLedger) Kind() string { return l.kind }

// Store owns all persistent state files for the gateway.
type Store struct {
	mu       sync.Mutex
	root     string
	progress ProgressFile
	loaded   bool
}

func NewStore(root string) *Store { return &Store{root: root} }

func (s *Store) Root() string {
	if s == nil {
		return ""
	}
	return s.root
}

func (s *Store) Initialized() bool {
	if s == nil || s.root == "" {
		return false
	}
	_, found, err := ReadInitAnchor(s.root)
	return err == nil && found
}

// ExistingInitializationTraces lists any persistent state artifacts that show
// this installation was already initialized even when init.anchor is missing.
func ExistingInitializationTraces(root string) ([]string, error) {
	if root == "" {
		return nil, errors.New("persistent state root is required")
	}
	candidates := []string{
		InitAnchorPath(root), ProgressPath(root), AuditProgressPath(root),
		filepath.Join(root, auditOutboxFile), filepath.Join(root, gatewayAuditFile),
		filepath.Join(root, scopeAnchorDir),
	}
	var traces []string
	for _, path := range candidates {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return traces, err
		}
		if path == filepath.Join(root, scopeAnchorDir) && info.IsDir() {
			entries, readErr := os.ReadDir(path)
			if readErr != nil {
				return traces, readErr
			}
			if len(entries) == 0 {
				continue
			}
		}
		traces = append(traces, filepath.Base(path))
	}
	return traces, nil
}

// Initialize writes the manual fresh-install anchor and empty durable state
// files. If an anchor already exists it is a no-op (never silently recreates
// missing files after initialization). Any other existing trace is refused so
// --init-local-state can never reset progress/cursor/outbox after a loss.
func InitializeLocalState(root string, anchor InitAnchor, now time.Time) error {
	if root == "" {
		return errors.New("persistent state root is required")
	}
	if _, found, err := ReadInitAnchor(root); err != nil {
		return err
	} else if found {
		return nil
	}
	traces, err := ExistingInitializationTraces(root)
	if err != nil {
		return err
	}
	if len(traces) > 0 {
		return fmt.Errorf("%w: existing traces %v", ErrAlreadyInitialized, traces)
	}
	if err := EnsureProtectedDir(root); err != nil {
		return err
	}
	if anchor.Schema == "" {
		anchor.Schema = InitAnchorSchema
	}
	if anchor.InitializedAt == "" {
		anchor.InitializedAt = now.UTC().Format("2006-01-02T15:04:05.000000Z")
	}
	if err := WriteInitAnchor(root, anchor); err != nil {
		return err
	}
	progress := ProgressFile{Schema: ProgressSchema, ProbeID: anchor.ProbeID, Iface: anchor.Iface, Entries: []ProgressEntry{}, UpdatedAt: now.UTC().Format("2006-01-02T15:04:05.000000Z")}
	if err := SaveProgress(root, progress); err != nil {
		return err
	}
	if err := EnsureLedgerFiles(root, now); err != nil {
		return err
	}
	auditProgress := AuditProgress{Schema: AuditProgressSchema, UpdatedAt: now.UTC().Format("2006-01-02T15:04:05.000000Z")}
	return SaveAuditProgress(root, auditProgress)
}

// ResetLocalState is the explicit manual reset procedure. It keeps a backup of
// any corrupt state file instead of silently overwriting it, re-creates the
// anchor/empty ledgers/progress, and returns the backed-up file names.
func ResetLocalState(root string, anchor InitAnchor, now time.Time) ([]string, error) {
	if root == "" {
		return nil, errors.New("persistent state root is required")
	}
	if err := EnsureProtectedDir(root); err != nil {
		return nil, err
	}
	backups := []string{}
	files := []string{
		InitAnchorPath(root), ProgressPath(root), AuditProgressPath(root),
		filepath.Join(root, auditOutboxFile), filepath.Join(root, gatewayAuditFile),
	}
	for _, path := range files {
		if _, err := os.Lstat(path); err == nil {
			// For progress/outbox/progress files check whether they are valid;
			// keep valid audit ledgers (never silently drop already accepted audit).
			keep := false
			switch path {
			case filepath.Join(root, auditOutboxFile), filepath.Join(root, gatewayAuditFile):
				kind := AuditLedgerSchema
				if filepath.Base(path) == auditOutboxFile {
					kind = AuditOutboxSchema
				}
				if ledger, openErr := OpenAuditLedger(root, filepath.Base(path), kind); openErr == nil && ledger != nil {
					keep = true
				}
			case ProgressPath(root):
				if _, found, loadErr := LoadProgress(root); loadErr == nil && found {
					keep = true
				}
			case AuditProgressPath(root):
				if ap, found, loadErr := LoadAuditProgress(root); loadErr == nil && found {
					if outbox, openErr := OpenAuditLedger(root, auditOutboxFile, AuditOutboxSchema); openErr == nil {
						if ap.Cursor <= uint64(outbox.Len()) && ap.Published <= ap.Cursor {
							keep = true
						}
					}
				}
			}
			if !keep {
				if err := BackupCorrupt(root, path, now); err != nil {
					return backups, err
				}
				backups = append(backups, path)
			} else if path == InitAnchorPath(root) {
				// Anchor is rewritten below if needed.
				if err := BackupCorrupt(root, path, now); err != nil {
					return backups, err
				}
				backups = append(backups, path)
			}
		}
	}
	if anchor.Schema == "" {
		anchor.Schema = InitAnchorSchema
	}
	nowStamp := now.UTC().Format("2006-01-02T15:04:05.000000Z")
	if anchor.InitializedAt == "" {
		anchor.InitializedAt = nowStamp
	}
	if err := WriteInitAnchor(root, anchor); err != nil {
		return backups, err
	}
	if _, found, err := LoadProgress(root); err != nil || !found {
		if err := SaveProgress(root, ProgressFile{Schema: ProgressSchema, ProbeID: anchor.ProbeID, Iface: anchor.Iface, Entries: []ProgressEntry{}, UpdatedAt: nowStamp}); err != nil {
			return backups, err
		}
	}
	if err := EnsureLedgerFiles(root, now); err != nil {
		return backups, err
	}
	if _, found, err := LoadAuditProgress(root); err != nil || !found {
		if err := SaveAuditProgress(root, AuditProgress{Schema: AuditProgressSchema, UpdatedAt: nowStamp}); err != nil {
			return backups, err
		}
	}
	return backups, nil
}

// VerifyStateFiles verifies all persistent state files exist and are valid
// when the init anchor exists. Any missing/corrupt file is fail-closed.
func VerifyStateFiles(root string) error {
	anchor, found, err := ReadInitAnchor(root)
	if err != nil {
		return err
	}
	if !found {
		return ErrStateLoss
	}
	_ = anchor
	if _, found, err := LoadProgress(root); err != nil {
		return err
	} else if !found {
		return fmt.Errorf("%w: progress.json", ErrStateLoss)
	}
	if _, err := OpenAuditLedger(root, auditOutboxFile, AuditOutboxSchema); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrStateLoss, auditOutboxFile)
		}
		return err
	}
	if _, err := OpenAuditLedger(root, gatewayAuditFile, AuditLedgerSchema); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrStateLoss, gatewayAuditFile)
		}
		return err
	}
	progress, found, err := LoadAuditProgress(root)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%w: %s", ErrStateLoss, auditProgressFile)
	}
	outbox, err := OpenAuditLedger(root, auditOutboxFile, AuditOutboxSchema)
	if err != nil {
		return err
	}
	if progress.Cursor > uint64(outbox.Len()) || progress.Published > progress.Cursor {
		return fmt.Errorf("%w: audit cursor/published out of range (cursor=%d published=%d entries=%d)",
			ErrCorrupt, progress.Cursor, progress.Published, outbox.Len())
	}
	return nil
}

// Open validates and loads all persistent state for gateway runtime use.
func (s *Store) Open() (ProgressFile, *AuditLedger, *AuditLedger, AuditProgress, error) {
	if s == nil || s.root == "" {
		return ProgressFile{}, nil, nil, AuditProgress{}, errors.New("persistent state root is required")
	}
	if err := VerifyStateFiles(s.root); err != nil {
		return ProgressFile{}, nil, nil, AuditProgress{}, err
	}
	progress, _, err := LoadProgress(s.root)
	if err != nil {
		return ProgressFile{}, nil, nil, AuditProgress{}, err
	}
	outbox, err := OpenAuditLedger(s.root, auditOutboxFile, AuditOutboxSchema)
	if err != nil {
		return ProgressFile{}, nil, nil, AuditProgress{}, err
	}
	gatewayLedger, err := OpenAuditLedger(s.root, gatewayAuditFile, AuditLedgerSchema)
	if err != nil {
		return ProgressFile{}, nil, nil, AuditProgress{}, err
	}
	auditProgress, found, err := LoadAuditProgress(s.root)
	if err != nil || !found {
		if err == nil {
			err = ErrStateLoss
		}
		return ProgressFile{}, nil, nil, AuditProgress{}, err
	}
	s.mu.Lock()
	s.progress = progress
	s.loaded = true
	s.mu.Unlock()
	return progress, outbox, gatewayLedger, auditProgress, nil
}

// RecordProgress persists one positively acknowledged delivery position using
// atomic write+fsync+checksum before the in-memory cache is updated.
func (s *Store) RecordProgress(probeID, iface, engine, instanceID, stream, topic string, epoch, seq int64, now time.Time) error {
	if s == nil || s.root == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.loaded {
		progress, found, err := LoadProgress(s.root)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: progress.json", ErrStateLoss)
		}
		s.progress = progress
		s.loaded = true
	}
	stamp := now.UTC().Format("2006-01-02T15:04:05.000000Z")
	entries := append([]ProgressEntry(nil), s.progress.Entries...)
	found := false
	for index := range entries {
		entry := &entries[index]
		if entry.Engine == engine && entry.InstanceID == instanceID && entry.Stream == stream {
			if epoch < entry.Epoch || (epoch == entry.Epoch && seq <= entry.LastSeq) {
				return nil
			}
			entry.Epoch = epoch
			entry.LastSeq = seq
			entry.Topic = topic
			entry.DeliveredTotal++
			entry.UpdatedAt = stamp
			found = true
			break
		}
	}
	if !found {
		entries = append(entries, ProgressEntry{Engine: engine, InstanceID: instanceID, Stream: stream, Topic: topic, Epoch: epoch, LastSeq: seq, DeliveredTotal: 1, UpdatedAt: stamp})
	}
	next := ProgressFile{Schema: ProgressSchema, ProbeID: probeID, Iface: iface, Entries: entries, UpdatedAt: stamp}
	if err := SaveProgress(s.root, next); err != nil {
		return err
	}
	s.progress = next
	return nil
}

// SnapshotProgress returns the cached progress entries.
func (s *Store) SnapshotProgress() []ProgressEntry {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ProgressEntry(nil), s.progress.Entries...)
}

// SaveAuditProgressAtomic persists audit cursor/published/failed before cache.
func SaveAuditProgressAtomic(root string, progress AuditProgress, now time.Time) error {
	progress.Schema = AuditProgressSchema
	progress.UpdatedAt = now.UTC().Format("2006-01-02T15:04:05.000000Z")
	return SaveAuditProgress(root, progress)
}

// Outbox is the durable suppress_audit uplink ledger + cursor state. A record
// is appendable only after strict validation (callers use audit.Validate); its
// cursor/published advance only after the platform/producer positively ACKs it.
type Outbox struct {
	mu       sync.Mutex
	root     string
	ledger   *AuditLedger
	progress AuditProgress
}

func OpenOutbox(root string) (*Outbox, error) {
	ledger, err := OpenAuditLedger(root, auditOutboxFile, AuditOutboxSchema)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrStateLoss, auditOutboxFile)
		}
		return nil, err
	}
	progress, found, err := LoadAuditProgress(root)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%w: %s", ErrStateLoss, auditProgressFile)
	}
	if progress.Cursor > uint64(ledger.Len()) || progress.Published > progress.Cursor {
		return nil, fmt.Errorf("%w: audit cursor out of range", ErrCorrupt)
	}
	return &Outbox{root: root, ledger: ledger, progress: progress}, nil
}

func (o *Outbox) Append(auditID, topic string, key, payload []byte, now time.Time) error {
	if len(payload) == 0 {
		return errors.New("audit outbox payload is required")
	}
	_, err := o.ledger.Append(AuditOutboxSchema, now.UTC().Format("2006-01-02T15:04:05.000000Z"), auditID, topic, key, payload)
	return err
}

// Flush publishes pending entries in-order to the platform boundary. Only a
// positive ACK advances cursor/published; a negative ACK increments failed,
// keeps the entry pending for retry and never drops audit. A positive ACK is
// followed by a durable progress write; if that write fails the in-memory
// cursor still advances so the same process cannot republish it, and every
// record carries a deterministic idempotency key for restart/dedup at the
// platform boundary.
func (o *Outbox) Flush(ctx context.Context, produce func(Entry) error, now time.Time) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	entries := o.ledger.Entries()
	flushed := 0
	for o.progress.Cursor < uint64(len(entries)) {
		if ctx != nil && ctx.Err() != nil {
			return flushed, ctx.Err()
		}
		entry := entries[o.progress.Cursor]
		if err := produce(entry); err != nil {
			o.progress.Failed++
			if saveErr := SaveAuditProgressAtomic(o.root, o.progress, now); saveErr != nil {
				return flushed, fmt.Errorf("%v (also failed to persist failure counter: %w)", err, saveErr)
			}
			return flushed, err
		}
		next := AuditProgress{
			Schema: AuditProgressSchema, Cursor: o.progress.Cursor + 1,
			Published: o.progress.Published + 1, Failed: o.progress.Failed,
		}
		saveErr := SaveAuditProgressAtomic(o.root, next, now)
		// Positive ACK: advance in-memory cursor even if durable progress write
		// failed, preventing same-process duplicate publish; idempotency key
		// protects restart/dedup.
		o.progress = next
		flushed++
		if saveErr != nil {
			return flushed, fmt.Errorf("audit progress persist failed after positive ACK for %s: %w", entry.IdempotencyKey(), saveErr)
		}
	}
	return flushed, nil
}

func (o *Outbox) Stats() AuditProgress {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.progress
}

func (o *Outbox) Pending() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	pending := o.ledger.Len() - int(o.progress.Cursor)
	if pending < 0 {
		pending = 0
	}
	return pending
}

func (o *Outbox) Entries() []Entry {
	return o.ledger.Entries()
}

// GatewayAuditLedger opens the persistent gateway operation audit ledger.
func GatewayAuditLedger(root string) (*AuditLedger, error) {
	ledger, err := OpenAuditLedger(root, gatewayAuditFile, AuditLedgerSchema)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrStateLoss, gatewayAuditFile)
		}
		return nil, err
	}
	return ledger, nil
}
