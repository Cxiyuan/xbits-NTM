package probeid

import (
	"path/filepath"
	"testing"
	"time"
)

func testRotationRecord(t *testing.T, start time.Time) (RotationRecord, KeyPair) {
	t.Helper()
	platform, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := NewRotationRecord("probe-1", "old-key", "new-key", start)
	if err != nil {
		t.Fatal(err)
	}
	return rec, platform
}

func signedAckFor(t *testing.T, platform KeyPair, rec RotationRecord, status string, now time.Time) SignedRotationAck {
	t.Helper()
	ack, err := SignRotationAck(platform.PrivateKey(), RotationAck{
		Schema: SchemaRotationAck, ProbeID: rec.ProbeID,
		PreviousKeyID: rec.PreviousKeyID, NewKeyID: rec.NextKeyID,
		Status: status, Nonce: "rotation-nonce-0123456789",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return ack
}

func TestRotationStateCommitRequiresSignedAckEcho(t *testing.T) {
	rec, platform := testRotationRecord(t, testNow)
	path := filepath.Join(t.TempDir(), "rotation.json")
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	// An approval-only ACK needs a platform-accepted new-key request.
	approved := signedAckFor(t, platform, rec, RotationAckApproved, testNow)
	if _, err := CommitRotation(path, rec, approved, platform.PublicKey(), testNow, 300*time.Second, false); CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("approved without switch evidence code = %q", CodeOf(err))
	}
	committed, err := CommitRotation(path, rec, approved, platform.PublicKey(), testNow, 300*time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	if committed.Phase != RotationCommitted || committed.NextKeyID != rec.NextKeyID {
		t.Fatalf("committed = %+v", committed)
	}
	// Installed ACK is sufficient by itself.
	rec2, _ := testRotationRecord(t, testNow)
	installed := signedAckFor(t, platform, rec2, RotationAckInstalled, testNow)
	if _, err := CommitRotation(path, rec2, installed, platform.PublicKey(), testNow, 300*time.Second, false); err != nil {
		t.Fatalf("installed ACK rejected: %v", err)
	}
	// Wrong platform signature and wrong key echo are rejected.
	other, _ := GenerateKeyPair()
	if _, err := CommitRotation(path, rec, installed, other.PublicKey(), testNow, 300*time.Second, false); CodeOf(err) != CodeSignatureInvalid && CodeOf(err) != CodeKeyIDMismatch {
		t.Fatalf("wrong platform key code = %q", CodeOf(err))
	}
	wrongEcho := installed
	wrongEcho.Payload.NewKeyID = "different"
	if _, err := CommitRotation(path, rec, wrongEcho, platform.PublicKey(), testNow, 300*time.Second, false); CodeOf(err) != CodeSignatureInvalid && CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("wrong echo code = %q", CodeOf(err))
	}
}

func TestRotationStateTimepoints(t *testing.T) {
	start := testNow
	rec, platform := testRotationRecord(t, start)
	path := filepath.Join(t.TempDir(), "rotation.json")
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	// Rotation start: old signs, new cannot sign; old verifies, new cannot.
	if !rec.CanSign(rec.PreviousKeyID, start) || rec.CanSign(rec.NextKeyID, start) {
		t.Fatal("rotation start signing roles are wrong")
	}
	if !rec.CanVerify(rec.PreviousKeyID, start) || rec.CanVerify(rec.NextKeyID, start) {
		t.Fatal("rotation start verification roles are wrong")
	}
	// Commit: new signs, old no longer signs; old verifies until its stop.
	ack := signedAckFor(t, platform, rec, RotationAckInstalled, start.Add(time.Hour))
	committed, err := CommitRotation(path, rec, ack, platform.PublicKey(), start.Add(time.Hour), 300*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	commitAt := start.Add(time.Hour)
	if committed.CanSign(committed.PreviousKeyID, commitAt) || !committed.CanSign(committed.NextKeyID, commitAt) {
		t.Fatal("commit signing roles are wrong")
	}
	if committed.CanVerify(committed.PreviousKeyID, commitAt.Add(time.Second)) || !committed.CanVerify(committed.NextKeyID, commitAt) {
		t.Fatal("commit verification roles are wrong")
	}
	if committed.PreviousKeyID == "" {
		t.Fatal("old key material was discarded at commit")
	}
}

func TestRotationStateExpiryReturnsToStableAndLateAckIgnored(t *testing.T) {
	start := testNow
	rec, platform := testRotationRecord(t, start)
	path := filepath.Join(t.TempDir(), "rotation.json")
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	mono := time.Duration(0)
	clock := RotationClock{Now: func() time.Time { return start }, Mono: func() time.Time { return time.Unix(0, 0).Add(mono) }}
	window, err := NewRotationWindow(rec, clock)
	if err != nil {
		t.Fatal(err)
	}
	mono = MinRotationOverlap
	audit := testAuditLog(t)
	settled, err := SettleRotation(path, rec, window, audit)
	if err != nil {
		t.Fatal(err)
	}
	if settled.Phase != RotationStable || settled.NextKeyID != "" {
		t.Fatalf("expiry did not discard the pending key: %+v", settled)
	}
	if !settled.CanSign(settled.PreviousKeyID, start) || settled.CanSign("new-key", start) {
		t.Fatal("expiry must keep only the old key signing")
	}
	if !settled.CanVerify(settled.PreviousKeyID, start) || settled.CanVerify("new-key", start) {
		t.Fatal("expiry verification roles are wrong")
	}
	events, _, err := audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.Type == AuditRotationExpired {
			found = true
		}
	}
	if !found {
		t.Fatal("rotation_expired event missing")
	}
	// A late platform approval must not move stable back to committed.
	ack := signedAckFor(t, platform, rec, RotationAckInstalled, start)
	if _, err := CommitRotation(path, settled, ack, platform.PublicKey(), start, 300*time.Second, false); CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("late ACK code = %q", CodeOf(err))
	}
	if loaded, err := LoadRotationRecord(path); err != nil || loaded.Phase != RotationStable || loaded.NextKeyID != "" {
		t.Fatalf("late ACK changed persisted state: %+v %v", loaded, err)
	}
}

func TestRotationStateClockRollbackTolerance(t *testing.T) {
	start := testNow
	rec, _ := testRotationRecord(t, start)
	mono := time.Duration(0)
	clock := RotationClock{
		Now:  func() time.Time { return start.Add(-100 * time.Second) },
		Mono: func() time.Time { return time.Unix(0, 0).Add(mono) },
	}
	window, err := NewRotationWindow(rec, clock)
	if err != nil {
		t.Fatal(err)
	}
	if window.Expired() {
		t.Fatal("<=300s rollback should be clamped, not expired")
	}
	overlap, _ := parseTimestamp(rec.OverlapEndsAt)
	if overlap.Sub(start) != MinRotationOverlap {
		t.Fatal("rollback changed the persisted window end")
	}
	// More than 300s rollback is fail-closed.
	clock.Now = func() time.Time { return start.Add(-301 * time.Second) }
	window, _ = NewRotationWindow(rec, clock)
	if !window.Expired() {
		t.Fatal(">300s rollback was not fail-closed")
	}
	// In-process forward wall jump does not shorten the monotonic window.
	mono = 0
	clock.Now = func() time.Time { return start }
	window, _ = NewRotationWindow(rec, clock)
	clock.Now = func() time.Time { return start.Add(31 * 24 * time.Hour) }
	mono = time.Second
	if window.Expired() {
		t.Fatal("forward wall jump shortened the monotonic window")
	}
	mono = 0
	clock.Now = func() time.Time { return start }
	window, _ = NewRotationWindow(rec, clock)
	mono = MinRotationOverlap
	if !window.Expired() {
		t.Fatal("monotonic 30-day cap was not enforced")
	}
	// A commit observed within the <=300s rollback tolerance is clamped to the
	// persisted start rather than rejected or extending the window.
	rec2, platform := testRotationRecord(t, start)
	path := filepath.Join(t.TempDir(), "rotation-rollback.json")
	if err := SaveRotationRecord(path, rec2); err != nil {
		t.Fatal(err)
	}
	ack := signedAckFor(t, platform, rec2, RotationAckInstalled, start)
	if _, err := CommitRotation(path, rec2, ack, platform.PublicKey(), start.Add(-100*time.Second), 300*time.Second, false); err != nil {
		t.Fatalf("clamped rollback commit: %v", err)
	}
}
