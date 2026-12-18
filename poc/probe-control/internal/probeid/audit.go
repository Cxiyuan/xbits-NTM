package probeid

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	MaxAuditBytes = 4 * 1024 * 1024

	SchemaIdentityAudit = "xbits.probe-control.probe-identity-audit.v1"
	auditDomain         = SchemaIdentityAudit + "\n"
	zeroAuditHash       = "0000000000000000000000000000000000000000000000000000000000000000"
)

// Audit event names. They are deliberately non-secret and stable so operators
// can query the local ledger without exposing tokens, private keys or
// signatures.
const (
	AuditTokenIssued         = "enrollment.token_issued"
	AuditTokenConsumed       = "enrollment.token_consumed"
	AuditEnrolled            = "probe.enrolled"
	AuditAuthOK              = "probe.auth_ok"
	AuditAuthFailed          = "probe.auth_failed"
	AuditReplay              = "probe.replay"
	AuditRejected            = "probe.rejected"
	AuditKeyRotated          = "probe.key_rotated"
	AuditKeyRevoked          = "probe.key_revoked"
	AuditRotationExpired     = "probe.rotation_expired"
	AuditRotationRejected    = "probe.rotation_rejected"
	AuditEnrollCleanupFailed = "probe.enroll_cleanup_failed"
	AuditRequestIntent       = "probe.request_intent"
	AuditRequestOutcome      = "probe.request_outcome"
)

var auditEventTypes = map[string]struct{}{
	AuditTokenIssued: {}, AuditTokenConsumed: {}, AuditEnrolled: {},
	AuditAuthOK: {}, AuditAuthFailed: {}, AuditReplay: {}, AuditRejected: {},
	AuditKeyRotated: {}, AuditKeyRevoked: {}, AuditRotationExpired: {}, AuditRotationRejected: {}, AuditEnrollCleanupFailed: {}, AuditRequestIntent: {}, AuditRequestOutcome: {},
}

// AuditEvent is one local identity audit record. It contains no token,
// private-key or signature bytes by construction.
type AuditEvent struct {
	Schema     string `json:"schema"`
	Seq        int64  `json:"seq"`
	EventID    string `json:"event_id"`
	OccurredAt string `json:"occurred_at"`
	Type       string `json:"type"`
	ProbeID    string `json:"probe_id,omitempty"`
	KeyID      string `json:"key_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	PrevHash   string `json:"prev_hash"`
	EntryHash  string `json:"entry_hash"`
}

// AuditLog is an append-only, fsynced, hash-chained JSONL ledger at a
// root-only path. It is independent of the frozen control audit batch so the
// identity PR does not change frozen contract bytes.
type AuditLog struct {
	path string
	lock string
}

// OpenAuditLog validates or creates the local audit ledger.
func OpenAuditLog(path string) (*AuditLog, error) {
	if path == "" {
		return nil, fail(CodeConfig, "audit.path")
	}
	if err := ensureProtectedDir(dirOf(path)); err != nil {
		return nil, err
	}
	l := &AuditLog{path: path, lock: path + ".lock"}
	if _, _, err := l.ReadAll(); err != nil {
		return nil, err
	}
	return l, nil
}

func auditHash(e AuditEvent) string {
	base := e
	base.EntryHash = ""
	raw, _ := marshalCanonical(base)
	sum := sha256.Sum256(append([]byte(auditDomain), raw...))
	return hex.EncodeToString(sum[:])
}

// Append validates and durably appends one event. Any failure is returned and
// the caller must treat the action as not durably audited.
func (l *AuditLog) Append(event AuditEvent) error {
	if _, ok := auditEventTypes[event.Type]; !ok {
		return fail(CodeAuditFailed, "audit.type")
	}
	lock, err := acquireLock(l.lock)
	if err != nil {
		return err
	}
	defer lock.release()
	if info, statErr := os.Stat(l.path); statErr == nil && info.Size() > MaxAuditBytes {
		if err := l.rotateLocked(); err != nil {
			return err
		}
	}
	events, lastHash, err := l.readAllLocked()
	if err != nil {
		return err
	}
	if event.OccurredAt == "" {
		event.OccurredAt = formatTimestamp(time.Now())
	} else if _, err := parseTimestamp(event.OccurredAt); err != nil {
		return fail(CodeAuditFailed, "audit.occurred_at")
	}
	if event.EventID == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return failWrap(CodeAuditFailed, "audit.event_id", err)
		}
		event.EventID = hex.EncodeToString(b[:])
	}
	if strings.ContainsAny(event.EventID+event.ProbeID+event.KeyID+event.Reason+event.RemoteIP, "\r\n") {
		return fail(CodeAuditFailed, "audit.text")
	}
	event.Schema = SchemaIdentityAudit
	event.Seq = int64(len(events)) + 1
	event.PrevHash = lastHash
	event.EntryHash = auditHash(event)
	raw, err := marshalCanonical(event)
	if err != nil {
		return failWrap(CodeAuditFailed, "audit.marshal", err)
	}
	if len(raw) > 16*1024 {
		return fail(CodeAuditFailed, "audit.size")
	}
	fd, err := syscall.Open(l.path, syscall.O_WRONLY|syscall.O_APPEND|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(protectedFileMode))
	if err != nil {
		return failWrap(CodeAuditFailed, "audit.open", err)
	}
	f := os.NewFile(uintptr(fd), l.path)
	line := append(raw, '\n')
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return failWrap(CodeAuditFailed, "audit.write", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return failWrap(CodeAuditFailed, "audit.fsync", err)
	}
	if err := f.Close(); err != nil {
		return failWrap(CodeAuditFailed, "audit.close", err)
	}
	if err := syncDirPath(dirOf(l.path)); err != nil {
		return failWrap(CodeAuditFailed, "audit.dir.fsync", err)
	}
	return nil
}

// AppendOnce is idempotent by EventID. It is used for pending rotation events
// so a ledger recovery cannot duplicate the alert.
func (l *AuditLog) AppendOnce(event AuditEvent) error {
	if event.EventID == "" {
		return l.Append(event)
	}
	events, _, err := l.ReadAll()
	if err != nil {
		return err
	}
	for _, existing := range events {
		if existing.EventID == event.EventID {
			return nil
		}
	}
	return l.Append(event)
}

// ReadAll validates the entire chain and returns all events.
func (l *AuditLog) ReadAll() ([]AuditEvent, string, error) {
	lock, err := acquireLock(l.lock)
	if err != nil {
		return nil, "", err
	}
	defer lock.release()
	return l.readAllLocked()
}

func (l *AuditLog) rotateLocked() error {
	rotated := l.path + ".1"
	_ = os.Remove(rotated)
	if err := os.Rename(l.path, rotated); err != nil {
		return failWrap(CodeAuditFailed, "audit.rotate", err)
	}
	if err := syncDirPath(dirOf(l.path)); err != nil {
		return failWrap(CodeAuditFailed, "audit.rotate.fsync", err)
	}
	return nil
}

func (l *AuditLog) readAllLocked() ([]AuditEvent, string, error) {
	raw, err := readFileNoFollow(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, zeroAuditHash, nil
	}
	if err != nil {
		return nil, "", failWrap(CodeAuditFailed, "audit.read", err)
	}
	if len(raw) > MaxAuditBytes {
		return nil, "", failDetail(CodeAuditFailed, "audit", "ledger_too_large")
	}
	if len(raw) == 0 {
		return nil, zeroAuditHash, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, "", failDetail(CodeAuditFailed, "audit", "truncated")
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	events := make([]AuditEvent, 0, len(lines))
	prev := zeroAuditHash
	for i, line := range lines {
		var e AuditEvent
		if err := decodeStrictJSON([]byte(line), 16*1024, &e); err != nil {
			return nil, "", failWrap(CodeAuditFailed, "audit.parse", err)
		}
		if e.Schema != SchemaIdentityAudit || e.Seq != int64(i+1) || e.PrevHash != prev {
			return nil, "", failDetail(CodeAuditFailed, "audit.chain", "sequence_or_prev_hash")
		}
		if _, ok := auditEventTypes[e.Type]; !ok {
			return nil, "", failDetail(CodeAuditFailed, "audit.type", "unknown")
		}
		if auditHash(e) != e.EntryHash {
			return nil, "", failDetail(CodeAuditFailed, "audit.chain", "entry_hash")
		}
		prev = e.EntryHash
		events = append(events, e)
	}
	return events, prev, nil
}

// Record is the convenience path used by the client/verifier. It returns the
// append error so callers fail closed: a required security event is never
// silently dropped when the ledger is full or its chain is broken.
func (l *AuditLog) Record(eventType, probeID, keyID, reason, remoteIP string, now time.Time) error {
	if l == nil {
		return fail(CodeAuditFailed, "audit.nil")
	}
	return l.Append(AuditEvent{
		OccurredAt: formatTimestamp(now),
		Type:       eventType,
		ProbeID:    probeID,
		KeyID:      keyID,
		Reason:     reason,
		RemoteIP:   remoteIP,
	})
}
