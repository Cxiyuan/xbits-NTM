package probeid

import (
	"crypto/ed25519"
	"strings"
	"time"
)

const (
	SchemaRotationRecord = "xbits.probe-control.rotation-state.v1"
	SchemaRotationAck    = "xbits.probe-control.rotation-ack.v1"

	// RotationAckInstalled means the platform confirms the new key is
	// installed and usable for verification; RotationAckApproved only means
	// approval, so a platform-accepted new-key request is still required.
	RotationAckInstalled       = "installed"
	RotationAckApproved        = "approved"
	RotationClockSkewTolerance = 300 * time.Second
)

// RotationPhase is the one-way rotation state machine:
//
//	stable(old signs) -> rotating(new uploaded, old still signs) ->
//	committed(new signs, old verifies until its stop time) ->
//	needs_reenroll (new discarded, old signs again)
type RotationPhase string

const (
	RotationStable        RotationPhase = "stable"
	RotationRotating      RotationPhase = "rotating"
	RotationCommitted     RotationPhase = "committed"
	RotationNeedsReEnroll RotationPhase = "needs_reenroll"
)

// RotationRecord is the durable rotation state. rotation_started_at and
// overlap_ends_at are absolute times on disk; a clock rollback or a restart
// cannot extend the window.
type RotationRecord struct {
	Schema            string        `json:"schema"`
	ProbeID           string        `json:"probe_id"`
	Phase             RotationPhase `json:"phase"`
	PreviousKeyID     string        `json:"previous_key_id"`
	NextKeyID         string        `json:"next_key_id,omitempty"`
	RotationStartedAt string        `json:"rotation_started_at"`
	OverlapEndsAt     string        `json:"overlap_ends_at"`
	CommittedAt       string        `json:"committed_at,omitempty"`
	PreviousStopAt    string        `json:"previous_stop_at,omitempty"`
}

// NewRotationRecord starts a rotating window at rotation_started_at.
func NewRotationRecord(probeID, previousKeyID, nextKeyID string, startedAt time.Time) (RotationRecord, error) {
	if probeID == "" || previousKeyID == "" || nextKeyID == "" || previousKeyID == nextKeyID {
		return RotationRecord{}, fail(CodeRotationInvalid, "rotation.identity")
	}
	rec := RotationRecord{
		Schema:            SchemaRotationRecord,
		ProbeID:           probeID,
		Phase:             RotationRotating,
		PreviousKeyID:     previousKeyID,
		NextKeyID:         nextKeyID,
		RotationStartedAt: formatTimestamp(startedAt),
		OverlapEndsAt:     formatTimestamp(startedAt.Add(MinRotationOverlap)),
	}
	if err := rec.Validate(); err != nil {
		return RotationRecord{}, err
	}
	return rec, nil
}

// Validate enforces the one-way state and the no-dangling-next-key rule.
func (r RotationRecord) Validate() error {
	if r.Schema != SchemaRotationRecord || r.ProbeID == "" || r.PreviousKeyID == "" {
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

// SaveRotationRecord persists the state atomically (temp->fsync->rename->dir
// fsync). A failure leaves the previous record intact and is fail-closed.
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

// LoadRotationRecord reads the durable rotation state.
func LoadRotationRecord(path string) (RotationRecord, error) {
	raw, err := readProtectedFile(path)
	if err != nil {
		return RotationRecord{}, err
	}
	var rec RotationRecord
	if err := decodeStrictJSON(raw, 16*1024, &rec); err != nil {
		return RotationRecord{}, err
	}
	if err := rec.Validate(); err != nil {
		return RotationRecord{}, err
	}
	return rec, nil
}

// RotationClock supplies wall and monotonic time. Mono should be time.Now in
// production (its monotonic component is used for in-process elapsed time);
// tests inject both.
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

// RotationWindow computes elapsed time from the persisted absolute start plus
// the in-process monotonic clock. A wall clock before rotation_started_at is
// treated as expired, never as extra time.
type RotationWindow struct {
	record      RotationRecord
	startedAt   time.Time
	overlapEnds time.Time
	baseline    time.Duration
	processMono time.Time
	clock       RotationClock
}

// NewRotationWindow validates the record and captures the current monotonic
// origin. On restart baseline is derived from the persisted rotation_started_at.
func NewRotationWindow(rec RotationRecord, clock RotationClock) (RotationWindow, error) {
	if err := rec.Validate(); err != nil {
		return RotationWindow{}, err
	}
	started, _ := parseTimestamp(rec.RotationStartedAt)
	overlap, _ := parseTimestamp(rec.OverlapEndsAt)
	now := clock.now()
	mono := clock.mono()
	baseline := now.Sub(started)
	if baseline < 0 {
		baseline = 0
	}
	return RotationWindow{record: rec, startedAt: started, overlapEnds: overlap, baseline: baseline, processMono: mono, clock: clock}, nil
}

// Elapsed uses the in-process monotonic clock plus the persisted baseline.
func (w RotationWindow) Elapsed() time.Duration {
	elapsed := w.baseline + w.clock.mono().Sub(w.processMono)
	if elapsed < 0 {
		return -1
	}
	return elapsed
}

// Expired is fail-closed on rollback and on the 30-day hard cap.
func (w RotationWindow) Expired() bool {
	now := w.clock.now()
	delta := now.Sub(w.startedAt)
	if delta < -RotationClockSkewTolerance {
		return true
	}
	elapsed := w.Elapsed()
	return elapsed < 0 || elapsed >= MinRotationOverlap
}

// RotationAck is the platform-signed confirmation. The new_key_id echo is
// mandatory: an unconfirmed 200 or a local send is never enough to commit.
type RotationAck struct {
	Schema        string `json:"schema"`
	ProbeID       string `json:"probe_id"`
	PreviousKeyID string `json:"previous_key_id"`
	NewKeyID      string `json:"new_key_id"`
	IssuedAt      string `json:"issued_at"`
	ExpiresAt     string `json:"expires_at"`
	Nonce         string `json:"nonce"`
	Status        string `json:"status"`
}

// SignedRotationAck is the strict wire object.
type SignedRotationAck struct {
	Payload   RotationAck `json:"payload"`
	KeyID     string      `json:"key_id"`
	Signature string      `json:"signature"`
}

func rotationAckCanonical(p RotationAck) string {
	return strings.Join([]string{
		"v1", "rotation-ack", p.ProbeID, p.PreviousKeyID, p.NewKeyID,
		p.IssuedAt, p.ExpiresAt, p.Nonce, p.Status,
	}, "\n")
}

// SignRotationAck builds a platform-signed ACK.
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
		Payload:   payload,
		KeyID:     KeyIDForPublicKey(privateKey.Public().(ed25519.PublicKey)),
		Signature: SignCanonical(privateKey, rotationAckCanonical(payload)),
	}, nil
}

// VerifySignedRotationAck verifies the platform Ed25519 signature, the time
// window and the new-key echo. It returns the payload only after all checks.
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

// CommitRotation verifies the signed ACK echo and only then atomically persists
// committed. Persistence happens before the caller stops old-key signing. The
// commit is a one-way door: the only return path is re-enroll, never un-commit.
func CommitRotation(path string, rec RotationRecord, signed SignedRotationAck, platformKey ed25519.PublicKey, now time.Time, skew time.Duration, newKeyAccepted bool) (RotationRecord, error) {
	if rec.Phase != RotationRotating {
		return RotationRecord{}, fail(CodeRotationInvalid, "rotation.phase")
	}
	ack, err := VerifySignedRotationAck(signed, platformKey, now, skew)
	if err != nil {
		return RotationRecord{}, err
	}
	if ack.ProbeID != rec.ProbeID || ack.PreviousKeyID != rec.PreviousKeyID || ack.NewKeyID != rec.NextKeyID {
		return RotationRecord{}, fail(CodeRotationInvalid, "ack.echo")
	}
	if ack.Status == RotationAckApproved && !newKeyAccepted {
		return RotationRecord{}, failDetail(CodeRotationInvalid, "ack.switch_evidence", "platform_accepted_new_key_required")
	}
	started, _ := parseTimestamp(rec.RotationStartedAt)
	overlap, _ := parseTimestamp(rec.OverlapEndsAt)
	if now.Before(started) {
		if started.Sub(now) <= RotationClockSkewTolerance {
			now = started
		} else {
			return RotationRecord{}, fail(CodeRotationInvalid, "rotation.expired")
		}
	}
	if !now.Before(overlap) {
		return RotationRecord{}, fail(CodeRotationInvalid, "rotation.expired")
	}
	rec.Phase = RotationCommitted
	rec.CommittedAt = formatTimestamp(now)
	rec.PreviousStopAt = formatTimestamp(now)
	if err := rec.Validate(); err != nil {
		return RotationRecord{}, err
	}
	if err := SaveRotationRecord(path, rec); err != nil {
		return RotationRecord{}, err
	}
	return rec, nil
}

// SettleRotation atomically applies the cap. Before commit, expiry discards the
// new key and moves to needs_reenroll while the old key remains the signer.
// A save failure returns an error and leaves the prior record intact.
func SettleRotation(path string, rec RotationRecord, window RotationWindow, audit *AuditLog) (RotationRecord, error) {
	if rec.Phase == RotationStable || rec.Phase == RotationCommitted {
		return rec, nil
	}
	if rec.Phase == RotationRotating && window.Expired() {
		// D-a: expiry keeps the old key signing and returns to stable. Re-enroll
		// is only required when the old key itself is unusable.
		rec.Phase = RotationStable
		rec.NextKeyID = ""
		rec.CommittedAt = ""
		rec.PreviousStopAt = ""
		if err := rec.Validate(); err != nil {
			return RotationRecord{}, err
		}
		if err := SaveRotationRecord(path, rec); err != nil {
			return RotationRecord{}, err
		}
		if audit != nil {
			if auditErr := audit.Record(AuditRotationExpired, rec.ProbeID, rec.PreviousKeyID, "rotation_expired", "", window.clock.now()); auditErr != nil {
				return RotationRecord{}, auditErr
			}
		}
	}
	return rec, nil
}

// CanSign reports which key may sign in the current phase. The new key signs
// only after committed; the old key signs in stable/rotating/needs_reenroll.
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

// CanVerify reports whether a key may still verify platform-signed objects.
// The old key is accepted until commit or the 30-day cap, whichever comes
// first. The new key is accepted only after commit.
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
