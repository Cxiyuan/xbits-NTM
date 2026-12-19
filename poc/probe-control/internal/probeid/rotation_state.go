package probeid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"
)

const (
	SchemaRotationRecord = "xbits.probe-control.rotation-state.v1"
	SchemaRotationAck    = "xbits.probe-control.rotation-ack.v1"

	RotationAckInstalled       = "installed"
	RotationAckApproved        = "approved"
	RotationClockSkewTolerance = 300 * time.Second
)

type RotationPhase string

const (
	RotationStable        RotationPhase = "stable"
	RotationRotating      RotationPhase = "rotating"
	RotationCommitted     RotationPhase = "committed"
	RotationNeedsReEnroll RotationPhase = "needs_reenroll"
)

// RotationRecord is the durable rotation state. rotation_started_at and
// overlap_ends_at are absolute on-disk anchors; in-process elapsed time uses
// the monotonic clock.
type RotationRecord struct {
	Schema            string        `json:"schema"`
	ProbeID           string        `json:"probe_id"`
	RotationID        string        `json:"rotation_id"`
	Phase             RotationPhase `json:"phase"`
	PreviousKeyID     string        `json:"previous_key_id"`
	NextKeyID         string        `json:"next_key_id,omitempty"`
	RotationStartedAt string        `json:"rotation_started_at"`
	OverlapEndsAt     string        `json:"overlap_ends_at"`
	CommittedAt       string        `json:"committed_at,omitempty"`
	PreviousStopAt    string        `json:"previous_stop_at,omitempty"`
	PendingAudit      []string      `json:"pending_audit,omitempty"`
}

func newRotationID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func NewRotationRecord(probeID, previousKeyID, nextKeyID string, startedAt time.Time) (RotationRecord, error) {
	if probeID == "" || previousKeyID == "" || nextKeyID == "" || previousKeyID == nextKeyID {
		return RotationRecord{}, fail(CodeRotationInvalid, "rotation.identity")
	}
	id, err := newRotationID()
	if err != nil {
		return RotationRecord{}, failWrap(CodeRotationInvalid, "rotation.id", err)
	}
	rec := RotationRecord{
		Schema: SchemaRotationRecord, ProbeID: probeID, RotationID: id,
		Phase: RotationRotating, PreviousKeyID: previousKeyID, NextKeyID: nextKeyID,
		RotationStartedAt: formatTimestamp(startedAt),
		OverlapEndsAt:     formatTimestamp(startedAt.Add(MinRotationOverlap)),
	}
	if err := rec.Validate(); err != nil {
		return RotationRecord{}, err
	}
	return rec, nil
}

func validRotationID(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (r RotationRecord) Validate() error {
	if r.Schema != SchemaRotationRecord || r.ProbeID == "" || r.PreviousKeyID == "" || !validRotationID(r.RotationID) {
		return fail(CodeRotationInvalid, "rotation")
	}
	started, err := parseTimestamp(r.RotationStartedAt)
	if err != nil {
		return fail(CodeRotationInvalid, "rotation.rotation_started_at")
	}
	overlap, err := parseTimestamp(r.OverlapEndsAt)
	if err != nil || !overlap.Equal(started.Add(MinRotationOverlap)) {
		return fail(CodeRotationInvalid, "rotation.overlap_ends_at")
	}
	switch r.Phase {
	case RotationStable:
		if r.NextKeyID != "" || r.CommittedAt != "" || r.PreviousStopAt != "" {
			return fail(CodeRotationInvalid, "rotation.stable")
		}
	case RotationRotating:
		if r.NextKeyID == "" || r.NextKeyID == r.PreviousKeyID || r.CommittedAt != "" || r.PreviousStopAt != "" {
			return fail(CodeRotationInvalid, "rotation.rotating")
		}
	case RotationCommitted:
		if r.NextKeyID == "" || r.NextKeyID == r.PreviousKeyID || r.CommittedAt == "" || r.PreviousStopAt == "" {
			return fail(CodeRotationInvalid, "rotation.committed")
		}
		committed, err := parseTimestamp(r.CommittedAt)
		if err != nil {
			return fail(CodeRotationInvalid, "rotation.committed_at")
		}
		stop, err := parseTimestamp(r.PreviousStopAt)
		if err != nil || stop.Before(started) || stop.After(overlap) {
			return fail(CodeRotationInvalid, "rotation.previous_stop_at")
		}
		if !stop.Equal(committed) && !stop.Equal(overlap) {
			return fail(CodeRotationInvalid, "rotation.previous_stop_at")
		}
	case RotationNeedsReEnroll:
		if r.NextKeyID != "" || r.CommittedAt != "" || r.PreviousStopAt != "" {
			return fail(CodeRotationInvalid, "rotation.needs_reenroll")
		}
	default:
		return fail(CodeRotationInvalid, "rotation.phase")
	}
	return nil
}

func SaveRotationRecord(path string, rec RotationRecord) error {
	if err := rec.Validate(); err != nil {
		return err
	}
	raw, err := marshalCanonical(rec)
	if err != nil {
		return failWrap(CodeRotationInvalid, "rotation.marshal", err)
	}
	if err := atomicWriteProtected(path, raw); err != nil {
		return failWrap(CodeRotationInvalid, "rotation.write", err)
	}
	return nil
}

func LoadRotationRecord(path string) (RotationRecord, error) {
	raw, err := readProtectedFile(path)
	if err != nil {
		return RotationRecord{}, err
	}
	var rec RotationRecord
	if err := decodeStrictJSON(raw, 64*1024, &rec); err != nil {
		return RotationRecord{}, err
	}
	if err := rec.Validate(); err != nil {
		return RotationRecord{}, err
	}
	return rec, nil
}

type RotationClock struct {
	Now  func() time.Time
	Mono func() time.Time
}

func (c RotationClock) now() time.Time {
	if c.Now == nil {
		return time.Now().UTC()
	}
	return c.Now().UTC()
}

func (c RotationClock) mono() time.Time {
	if c.Mono == nil {
		return time.Now()
	}
	return c.Mono()
}

type RotationWindow struct {
	record      RotationRecord
	startedAt   time.Time
	overlapEnds time.Time
	baseline    time.Duration
	processMono time.Time
	clock       RotationClock
}

func NewRotationWindow(rec RotationRecord, clock RotationClock) (RotationWindow, error) {
	if err := rec.Validate(); err != nil {
		return RotationWindow{}, err
	}
	started, _ := parseTimestamp(rec.RotationStartedAt)
	overlap, _ := parseTimestamp(rec.OverlapEndsAt)
	now := clock.now()
	baseline := now.Sub(started)
	if baseline < 0 {
		baseline = 0
	}
	return RotationWindow{record: rec, startedAt: started, overlapEnds: overlap, baseline: baseline, processMono: clock.mono(), clock: clock}, nil
}

func (w RotationWindow) Elapsed() time.Duration {
	elapsed := w.baseline + w.clock.mono().Sub(w.processMono)
	if elapsed < 0 {
		return -1
	}
	return elapsed
}

func (w RotationWindow) Expired() bool {
	now := w.clock.now()
	delta := now.Sub(w.startedAt)
	if delta < -RotationClockSkewTolerance {
		return true
	}
	elapsed := w.Elapsed()
	return elapsed < 0 || elapsed >= MinRotationOverlap
}

type RotationAck struct {
	Schema         string `json:"schema"`
	ProbeID        string `json:"probe_id"`
	PreviousKeyID  string `json:"previous_key_id"`
	NewKeyID       string `json:"new_key_id"`
	IssuedAt       string `json:"issued_at"`
	ExpiresAt      string `json:"expires_at"`
	Nonce          string `json:"nonce"`
	Status         string `json:"status"`
	NewKeyAccepted bool   `json:"new_key_accepted"`
}

type SignedRotationAck struct {
	Payload   RotationAck `json:"payload"`
	KeyID     string      `json:"key_id"`
	Signature string      `json:"signature"`
}

func rotationAckCanonical(p RotationAck) string {
	return strings.Join([]string{
		"v1", "rotation-ack", p.ProbeID, p.PreviousKeyID, p.NewKeyID,
		p.IssuedAt, p.ExpiresAt, p.Nonce, p.Status,
		formatBool(p.NewKeyAccepted),
	}, "\n")
}

func SignRotationAck(privateKey ed25519.PrivateKey, payload RotationAck, now time.Time) (SignedRotationAck, error) {
	if payload.Schema != SchemaRotationAck || payload.NewKeyID == "" || payload.NewKeyID == payload.PreviousKeyID {
		return SignedRotationAck{}, fail(CodeRotationInvalid, "ack")
	}
	if payload.Status != RotationAckInstalled && payload.Status != RotationAckApproved {
		return SignedRotationAck{}, fail(CodeRotationInvalid, "ack.status")
	}
	if payload.IssuedAt == "" {
		payload.IssuedAt = formatTimestamp(now)
	}
	if payload.ExpiresAt == "" {
		payload.ExpiresAt = formatTimestamp(now.Add(300 * time.Second))
	}
	return SignedRotationAck{
		Payload: payload, KeyID: KeyIDForPublicKey(privateKey.Public().(ed25519.PublicKey)),
		Signature: SignCanonical(privateKey, rotationAckCanonical(payload)),
	}, nil
}

func VerifySignedRotationAck(signed SignedRotationAck, platformKey ed25519.PublicKey, now time.Time, skew time.Duration) (RotationAck, error) {
	p := signed.Payload
	if p.Schema != SchemaRotationAck || p.ProbeID == "" || p.PreviousKeyID == "" || p.NewKeyID == "" || p.NewKeyID == p.PreviousKeyID || (p.Status != RotationAckInstalled && p.Status != RotationAckApproved) {
		return RotationAck{}, fail(CodeRotationInvalid, "ack")
	}
	if signed.KeyID != KeyIDForPublicKey(platformKey) {
		return RotationAck{}, fail(CodeKeyIDMismatch, "ack.key_id")
	}
	if !VerifyCanonicalSignature(platformKey, rotationAckCanonical(p), signed.Signature) {
		return RotationAck{}, fail(CodeSignatureInvalid, "ack.signature")
	}
	issued, err := parseTimestamp(p.IssuedAt)
	if err != nil {
		return RotationAck{}, fail(CodeRotationInvalid, "ack.issued_at")
	}
	expires, err := parseTimestamp(p.ExpiresAt)
	if err != nil || !expires.After(issued) || expires.Sub(issued) > 300*time.Second {
		return RotationAck{}, fail(CodeRotationInvalid, "ack.expires_at")
	}
	if skew <= 0 {
		skew = 300 * time.Second
	}
	if issued.After(now.Add(skew)) || expires.Before(now.Add(-skew)) {
		return RotationAck{}, fail(CodeClockSkew, "ack")
	}
	return p, nil
}

func rotationMatches(current, expected RotationRecord) bool {
	return rotationAnchorMatches(current, expected) &&
		current.Phase == expected.Phase &&
		current.NextKeyID == expected.NextKeyID
}

func rotationAnchorMatches(current, expected RotationRecord) bool {
	return current.RotationID == expected.RotationID &&
		current.ProbeID == expected.ProbeID &&
		current.PreviousKeyID == expected.PreviousKeyID &&
		current.RotationStartedAt == expected.RotationStartedAt
}

func validatePendingKey(path, keyID string) error {
	if path == "" {
		return fail(CodeRotationInvalid, "rotation.pending_key")
	}
	kp, err := LoadPrivateKey(path)
	if err != nil {
		return failWrap(CodeRotationInvalid, "rotation.pending_key", err)
	}
	if kp.KeyID() != keyID {
		return failDetail(CodeRotationInvalid, "rotation.pending_key", "key_id_mismatch")
	}
	return nil
}

// CommitRotation requires the on-disk record to be the same rotation and
// phase==rotating. The whole tuple is compared inside the lock, so a stale
// caller cannot rewrite a settled stable record back to committed.
func CommitRotation(path string, expected RotationRecord, signed SignedRotationAck, platformKey ed25519.PublicKey, pendingKeyPath string, now time.Time, skew time.Duration, audit *AuditLog) (RotationRecord, error) {
	lock, err := acquireLock(path + ".lock")
	if err != nil {
		return RotationRecord{}, err
	}
	defer lock.release()
	current, err := LoadRotationRecord(path)
	if err != nil {
		return RotationRecord{}, err
	}
	if !rotationMatches(current, expected) || current.Phase != RotationRotating {
		return RotationRecord{}, rejectRotationCommit(audit, current, "stale_rotation_record")
	}
	ack, err := VerifySignedRotationAck(signed, platformKey, now, skew)
	if err != nil {
		_ = rejectRotationCommit(audit, current, "ack_invalid")
		return RotationRecord{}, err
	}
	if ack.ProbeID != current.ProbeID || ack.PreviousKeyID != current.PreviousKeyID || ack.NewKeyID != current.NextKeyID {
		return RotationRecord{}, rejectRotationCommit(audit, current, "ack_echo")
	}
	if ack.Status == RotationAckApproved && !ack.NewKeyAccepted {
		return RotationRecord{}, rejectRotationCommit(audit, current, "switch_evidence_required")
	}
	if err := validatePendingKey(pendingKeyPath, current.NextKeyID); err != nil {
		return RotationRecord{}, rejectRotationCommit(audit, current, "pending_key_unavailable")
	}
	started, _ := parseTimestamp(current.RotationStartedAt)
	overlap, _ := parseTimestamp(current.OverlapEndsAt)
	if now.Before(started) {
		if started.Sub(now) <= RotationClockSkewTolerance {
			now = started
		} else {
			return RotationRecord{}, rejectRotationCommit(audit, current, "clock_rollback")
		}
	}
	if !now.Before(overlap) {
		return RotationRecord{}, rejectRotationCommit(audit, current, "rotation_expired")
	}
	current.Phase = RotationCommitted
	current.CommittedAt = formatTimestamp(now)
	current.PreviousStopAt = formatTimestamp(now)
	if err := current.Validate(); err != nil {
		return RotationRecord{}, err
	}
	if err := SaveRotationRecord(path, current); err != nil {
		var dirErr *DirSyncError
		if errors.As(err, &dirErr) {
			// Irreversible transition: confirm the renamed bytes before claiming
			// committed and stopping old-key signing.
			want, _ := marshalCanonical(current)
			got, readErr := readProtectedFile(path)
			if readErr != nil || !bytes.Equal(got, want) {
				return RotationRecord{}, err
			}
			return current, &RotationCommittedWarning{Err: err}
		}
		return RotationRecord{}, err
	}
	return current, nil
}

type RotationCommittedWarning struct{ Err error }

func (e *RotationCommittedWarning) Error() string {
	return "rotation committed with warning: " + e.Err.Error()
}
func (e *RotationCommittedWarning) Unwrap() error { return e.Err }

func rejectRotationCommit(audit *AuditLog, rec RotationRecord, reason string) error {
	if audit != nil {
		_ = audit.Record(AuditRotationRejected, rec.ProbeID, rec.PreviousKeyID, reason, "", time.Now())
	}
	return failDetail(CodeRotationInvalid, "rotation.commit", reason)
}

// RotationAbandoner is the explicit platform-side cancel/abandon point for a
// pending upload. This repository does not ship a platform client.
type RotationAbandoner interface {
	Abandon(rec RotationRecord) error
}

var ErrRotationPlatformUnwired = errors.New("rotation platform abandon is not wired")

type UnwiredRotationPlatform struct{}

func (UnwiredRotationPlatform) Abandon(RotationRecord) error { return ErrRotationPlatformUnwired }

type RotationSettlement struct {
	Record               RotationRecord
	PendingKeyDestroyed  bool
	PlatformAbandonState string
	PlatformAbandonError error
	Warning              error
}

func rotationEventID(rotationID string) string {
	sum := sha256.Sum256([]byte(rotationID + ":rotation_expired"))
	return hex.EncodeToString(sum[:16])
}

// SettleRotation atomically settles expiry under the rotation lock. The stable
// record and its pending audit event are written first; a failed audit append
// leaves a durable pending event that the next Settle call flushes exactly once.
func SettleRotation(path string, expected RotationRecord, window RotationWindow, pendingKeyPath string, abandoner RotationAbandoner, audit *AuditLog) (RotationSettlement, error) {
	lock, err := acquireLock(path + ".lock")
	if err != nil {
		return RotationSettlement{}, err
	}
	defer lock.release()
	current, err := LoadRotationRecord(path)
	if err != nil {
		return RotationSettlement{}, err
	}
	if !rotationAnchorMatches(current, expected) {
		return RotationSettlement{}, failDetail(CodeRotationInvalid, "rotation.settle", "stale_record")
	}
	report := RotationSettlement{Record: current, PlatformAbandonState: "not_required"}
	if current.Phase == RotationCommitted {
		return report, nil
	}
	if current.Phase == RotationStable {
		if err := flushRotationAudit(path, &current, audit); err != nil {
			report.Record = current
			return report, err
		}
		report.Record = current
		return report, nil
	}
	if current.Phase == RotationRotating && window.Expired() {
		destroyed, destroyErr := DestroyPendingKey(pendingKeyPath)
		if destroyErr != nil {
			return report, destroyErr
		}
		report.PendingKeyDestroyed = destroyed
		eventID := rotationEventID(current.RotationID)
		current.Phase = RotationStable
		current.NextKeyID = ""
		current.CommittedAt = ""
		current.PreviousStopAt = ""
		current.PendingAudit = append(current.PendingAudit, eventID)
		if err := current.Validate(); err != nil {
			return report, err
		}
		if err := SaveRotationRecord(path, current); err != nil {
			var dirErr *DirSyncError
			if errors.As(err, &dirErr) {
				report.Warning = &RotationCommittedWarning{Err: err}
			} else {
				return report, err
			}
		}
		report.Record = current
		if abandoner == nil {
			report.PlatformAbandonState = "unwired"
			report.PlatformAbandonError = ErrRotationPlatformUnwired
		} else if err := abandoner.Abandon(current); err != nil {
			if errors.Is(err, ErrRotationPlatformUnwired) {
				report.PlatformAbandonState = "unwired"
			} else {
				report.PlatformAbandonState = "failed"
			}
			report.PlatformAbandonError = err
		} else {
			report.PlatformAbandonState = "done"
		}
		if err := flushRotationAudit(path, &current, audit); err != nil {
			report.Record = current
			return report, err
		}
		report.Record = current
	}
	return report, nil
}

func flushRotationAudit(path string, rec *RotationRecord, audit *AuditLog) error {
	if len(rec.PendingAudit) == 0 {
		return nil
	}
	if audit == nil {
		return fail(CodeAuditFailed, "audit.nil")
	}
	remaining := rec.PendingAudit[:0]
	for _, eventID := range rec.PendingAudit {
		err := audit.AppendOnce(AuditEvent{
			EventID: eventID, OccurredAt: formatTimestamp(time.Now()), Type: AuditRotationExpired,
			ProbeID: rec.ProbeID, KeyID: rec.PreviousKeyID, Reason: "rotation_expired",
		})
		if err != nil {
			remaining = append(remaining, eventID)
		}
	}
	if len(remaining) == 0 {
		rec.PendingAudit = nil
		return SaveRotationRecord(path, *rec)
	}
	rec.PendingAudit = remaining
	_ = SaveRotationRecord(path, *rec)
	return fail(CodeAuditFailed, "rotation.audit")
}

// DestroyPendingKey overwrites the pending private key, fsyncs, removes it and
// fsyncs the directory. A missing file is already destroyed.
func DestroyPendingKey(path string) (bool, error) {
	if path == "" {
		return false, fail(CodeRotationInvalid, "rotation.pending_key")
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := readProtectedFileBytesAndWipe(path); err != nil {
		return false, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, failWrap(CodeRotationInvalid, "rotation.pending_key.remove", err)
	}
	if err := syncDirPath(dirOf(path)); err != nil {
		return false, failWrap(CodeRotationInvalid, "rotation.pending_key.dir", err)
	}
	return true, nil
}

func readProtectedFileBytesAndWipe(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if err := protectedMetadata(path, info); err != nil {
		return failWrap(CodeRotationInvalid, "rotation.pending_key", err)
	}
	fd, err := openProtectedWritable(path)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	size := int(info.Size())
	zeros := make([]byte, size)
	if _, err := f.WriteAt(zeros, 0); err != nil {
		_ = f.Close()
		return failWrap(CodeRotationInvalid, "rotation.pending_key.wipe", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return failWrap(CodeRotationInvalid, "rotation.pending_key.fsync", err)
	}
	return f.Close()
}

func (r RotationRecord) CanSign(keyID string, now time.Time) bool {
	switch r.Phase {
	case RotationStable, RotationRotating, RotationNeedsReEnroll:
		return keyID == r.PreviousKeyID
	case RotationCommitted:
		return keyID == r.NextKeyID
	default:
		return false
	}
}

func (r RotationRecord) CanVerify(keyID string, now time.Time) bool {
	switch r.Phase {
	case RotationStable, RotationNeedsReEnroll:
		return keyID == r.PreviousKeyID
	case RotationRotating:
		overlap, err := parseTimestamp(r.OverlapEndsAt)
		return err == nil && keyID == r.PreviousKeyID && now.Before(overlap)
	case RotationCommitted:
		if keyID == r.NextKeyID {
			return true
		}
		if keyID != r.PreviousKeyID {
			return false
		}
		stop, err := parseTimestamp(r.PreviousStopAt)
		return err == nil && now.Before(stop)
	default:
		return false
	}
}
