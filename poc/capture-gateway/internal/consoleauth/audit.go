package consoleauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// AuditSchema is the independent console audit schema. It is deliberately not
// the suppress engine-security ledger and never carries data-plane payloads.
const AuditSchema = "xbits.console_audit.v1"

// Forbidden audit keys: a console audit record must never contain credentials or
// session material.
var forbiddenAuditKeys = map[string]struct{}{
	"password":          {},
	"current_password":  {},
	"new_password":      {},
	"password_hash":     {},
	"password_hash_b64": {},
	"salt":              {},
	"salt_b64":          {},
	"hash_b64":          {},
	"csrf_token":        {},
	"session_token":     {},
	"cookie":            {},
	"authorization":     {},
	"body":              {},
	"request_body":      {},
}

// AuditActor identifies who performed the action. SessionFingerprint is a short
// hash so records can be correlated without exposing the session token.
type AuditActor struct {
	Principal          string `json:"principal"`
	Role               string `json:"role"`
	SessionFingerprint string `json:"session_fingerprint,omitempty"`
	SourceIP           string `json:"source_ip,omitempty"`
	PeerUID            *int   `json:"peer_uid,omitempty"`
}

// AuditEvent is one console control-plane record.
type AuditEvent struct {
	Schema        string         `json:"schema"`
	EventID       string         `json:"event_id"`
	At            time.Time      `json:"at"`
	Actor         AuditActor     `json:"actor"`
	Action        string         `json:"action"`
	Target        string         `json:"target,omitempty"`
	Outcome       string         `json:"outcome"`
	ReasonCode    string         `json:"reason_code,omitempty"`
	RequestID     string         `json:"request_id,omitempty"`
	HelperReceipt string         `json:"helper_receipt,omitempty"`
	Details       map[string]any `json:"details,omitempty"`
}

type auditRecord struct {
	AuditEvent
	LedgerSeq   int64  `json:"ledger_seq"`
	PrevSHA256  string `json:"prev_sha256"`
	EntrySHA256 string `json:"entry_sha256"`
}

// ErrAuditUnavailable means the console audit ledger cannot accept a record.
// Every caller treats it as fatal: a privileged action without an fsynced
// root-owned record must never be reported as successful.
var ErrAuditUnavailable = errors.New("console audit ledger is unavailable")

// Ledger is an append-only hash-chained JSONL console audit ledger. It is a new
// independent implementation (not the suppress engine ledger).
//
// The helper runs as a systemd Accept=yes oneshot, i.e. one process per
// connection, so a process-local mutex is not enough: every append takes an
// exclusive flock on the ledger file, re-reads and re-verifies the whole chain
// inside the lock and only then writes its record. It is therefore impossible
// for two processes to write the same ledger_seq or to fork the chain.
type Ledger struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	seq      int64
	lastHash string
	now      func() time.Time
	nop      bool
}

// NewLedger opens (creating if needed) the console audit ledger at path and
// verifies the existing chain before the first append.
func NewLedger(path string) (*Ledger, error) {
	if path == "" {
		return nil, errors.New("console audit path is empty")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("console audit ledger must be a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("console audit ledger must be 0600")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	ledger := &Ledger{path: path, file: file, now: time.Now}
	if err := ledger.withLock(func() error {
		seq, lastHash, err := scanLedger(path)
		if err != nil {
			return err
		}
		ledger.seq = seq
		ledger.lastHash = lastHash
		return nil
	}); err != nil {
		_ = file.Close()
		return nil, err
	}
	return ledger, nil
}

// NewNopLedger returns a ledger that refuses every record. It exists so a
// misconfigured process fails closed instead of silently dropping audit
// records: production wiring must always open the real ledger.
func NewNopLedger() *Ledger { return &Ledger{nop: true} }

// Ready reports whether the ledger can durably accept a record.
func (l *Ledger) Ready() bool { return l != nil && !l.nop && l.file != nil }

// withLock runs fn under the exclusive cross-process ledger flock.
func (l *Ledger) withLock(fn func() error) error {
	if l == nil || l.file == nil {
		return ErrAuditUnavailable
	}
	if err := syscall.Flock(int(l.file.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock console audit ledger: %w", err)
	}
	defer func() { _ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN) }()
	return fn()
}

// Close releases the ledger file.
func (l *Ledger) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	return l.file.Close()
}

// Append writes and fsyncs one record, returning its receipt. A failure means
// the privileged action must not be reported as successful.
func (l *Ledger) Append(event AuditEvent) (string, error) {
	if !l.Ready() {
		return "", ErrAuditUnavailable
	}
	if event.Schema == "" {
		event.Schema = AuditSchema
	}
	if err := validateAuditEvent(event); err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var receipt string
	err := l.withLock(func() error {
		// Re-read the tail inside the lock: another helper process may have
		// appended since this process started (Accept=yes runs one process per
		// connection) or since the previous call.
		seq, lastHash, err := scanLedger(l.path)
		if err != nil {
			return err
		}
		seq++
		now := time.Now
		if l.now != nil {
			now = l.now
		}
		if event.At.IsZero() {
			event.At = now().UTC()
		}
		event.EventID = fmt.Sprintf("console-%06d", seq)
		entryHash, err := auditEntryHash(seq, lastHash, event)
		if err != nil {
			return err
		}
		record := auditRecord{AuditEvent: event, LedgerSeq: seq, PrevSHA256: lastHash, EntrySHA256: entryHash}
		payload, err := json.Marshal(record)
		if err != nil {
			return err
		}
		payload = append(payload, '\n')
		if _, err := l.file.Write(payload); err != nil {
			return err
		}
		if err := l.file.Sync(); err != nil {
			return err
		}
		l.seq = seq
		l.lastHash = entryHash
		receipt = fmt.Sprintf("console-audit:%06d:%s", seq, entryHash)
		return nil
	})
	if err != nil {
		return "", err
	}
	return receipt, nil
}

// auditEntryHash recomputes the chained entry hash for one record.
func auditEntryHash(seq int64, prev string, event AuditEvent) (string, error) {
	hashPayload, err := json.Marshal(struct {
		Seq   int64      `json:"ledger_seq"`
		Prev  string     `json:"prev_sha256"`
		Event AuditEvent `json:"event"`
	}{Seq: seq, Prev: prev, Event: event})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(hashPayload)
	return hex.EncodeToString(sum[:]), nil
}

func validateAuditEvent(event AuditEvent) error {
	if event.Action == "" || event.Outcome == "" {
		return errors.New("console audit event requires action and outcome")
	}
	for key := range event.Details {
		if _, forbidden := forbiddenAuditKeys[key]; forbidden {
			return fmt.Errorf("console audit detail %q is forbidden", key)
		}
	}
	return nil
}

// scanLedger re-reads the ledger and verifies the whole chain: dense
// ledger_seq starting at 1, prev_sha256 equal to the previous entry_sha256 and
// every entry_sha256 recomputed from its own content. A corrupt or tampered
// ledger is a hard error so the caller fails closed.
func scanLedger(path string) (int64, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", nil
		}
		return 0, "", err
	}
	var seq int64
	var last string
	for _, line := range splitLines(raw) {
		if len(line) == 0 {
			continue
		}
		var record auditRecord
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&record); err != nil {
			return 0, "", fmt.Errorf("console audit ledger is corrupt: %w", err)
		}
		if err := ensureNoTrailing(decoder); err != nil {
			return 0, "", fmt.Errorf("console audit ledger is corrupt: %w", err)
		}
		wantSeq := seq + 1
		if record.LedgerSeq != wantSeq {
			return 0, "", fmt.Errorf("console audit ledger sequence break: record %d where %d was required", record.LedgerSeq, wantSeq)
		}
		if record.PrevSHA256 != last {
			return 0, "", fmt.Errorf("console audit ledger chain break at %d: prev_sha256 does not match the previous entry", record.LedgerSeq)
		}
		recomputed, err := auditEntryHash(record.LedgerSeq, record.PrevSHA256, record.AuditEvent)
		if err != nil {
			return 0, "", err
		}
		if recomputed != record.EntrySHA256 {
			return 0, "", fmt.Errorf("console audit ledger chain break at %d: entry_sha256 does not match the record", record.LedgerSeq)
		}
		seq = record.LedgerSeq
		last = record.EntrySHA256
	}
	return seq, last, nil
}

func splitLines(raw []byte) [][]byte {
	var lines [][]byte
	start := 0
	for index, b := range raw {
		if b == '\n' {
			lines = append(lines, raw[start:index])
			start = index + 1
		}
	}
	if start < len(raw) {
		lines = append(lines, raw[start:])
	}
	return lines
}

// ContainsPlatformTrustSucceeded reports whether a successful platform trust
// save event with this seq is already present. Used to make result-audit
// retries idempotent; it reads the verified chain under the ledger lock.
func (l *Ledger) ContainsPlatformTrustSucceeded(seq string) (bool, error) {
	if l == nil || !l.Ready() {
		return false, ErrAuditUnavailable
	}
	found := false
	err := l.withLock(func() error {
		raw, err := os.ReadFile(l.path)
		if err != nil {
			return err
		}
		for _, line := range splitLines(raw) {
			if len(line) == 0 {
				continue
			}
			var record auditRecord
			if err := json.Unmarshal(line, &record); err != nil {
				return err
			}
			if record.Action != "platform_trust_ip_saved" || record.Outcome != "succeeded" {
				continue
			}
			if value, ok := record.Details["seq"]; ok && fmt.Sprint(value) == seq {
				found = true
				return nil
			}
		}
		return nil
	})
	return found, err
}
