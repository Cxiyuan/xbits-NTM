package consoleauth

import (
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

// Ledger is an append-only hash-chained JSONL console audit ledger. It is a new
// independent implementation (not the suppress engine ledger).
type Ledger struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	seq      int64
	lastHash string
	now      func() time.Time
}

// NewLedger opens (creating if needed) the console audit ledger at path.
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
	seq, lastHash, err := scanLedger(path)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	return &Ledger{path: path, file: file, seq: seq, lastHash: lastHash, now: time.Now}, nil
}

// NewNopLedger returns a ledger that discards records (tests only).
func NewNopLedger() *Ledger { return &Ledger{} }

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
	if l == nil || l.file == nil {
		return "", nil
	}
	if event.Schema == "" {
		event.Schema = AuditSchema
	}
	if err := validateAuditEvent(event); err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now
	if l.now != nil {
		now = l.now
	}
	if event.At.IsZero() {
		event.At = now().UTC()
	}
	l.seq++
	event.EventID = fmt.Sprintf("console-%06d", l.seq)
	hashPayload, err := json.Marshal(struct {
		Seq   int64      `json:"ledger_seq"`
		Prev  string     `json:"prev_sha256"`
		Event AuditEvent `json:"event"`
	}{Seq: l.seq, Prev: l.lastHash, Event: event})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(hashPayload)
	entryHash := hex.EncodeToString(sum[:])
	record := auditRecord{AuditEvent: event, LedgerSeq: l.seq, PrevSHA256: l.lastHash, EntrySHA256: entryHash}
	payload, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	payload = append(payload, '\n')
	if _, err := l.file.Write(payload); err != nil {
		return "", err
	}
	if err := l.file.Sync(); err != nil {
		return "", err
	}
	l.lastHash = entryHash
	return fmt.Sprintf("console-audit:%06d:%s", l.seq, entryHash), nil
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
		if err := json.Unmarshal(line, &record); err != nil {
			return 0, "", fmt.Errorf("console audit ledger is corrupt: %w", err)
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
