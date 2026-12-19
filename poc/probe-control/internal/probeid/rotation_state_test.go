package probeid

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testRotationRecord(t *testing.T, start time.Time) (RotationRecord, KeyPair, KeyPair) {
	t.Helper()
	platform, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	next, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := NewRotationRecord("probe-1", "old-key", next.KeyID(), start)
	if err != nil {
		t.Fatal(err)
	}
	return rec, platform, next
}

func savePending(t *testing.T, dir string, key KeyPair) string {
	t.Helper()
	path := DefaultPaths(dir).PendingKey
	if err := SavePrivateKey(path, key); err != nil {
		t.Fatal(err)
	}
	return path
}

type recordingAbandoner struct {
	calls int
	rec   RotationRecord
	err   error
}

func (r *recordingAbandoner) Abandon(rec RotationRecord) error {
	r.calls++
	r.rec = rec
	return r.err
}

func TestRotationPendingKeyPathIsFrozen(t *testing.T) {
	paths := DefaultPaths(DefaultControlDir)
	want := filepath.Join(DefaultControlDir, RotationPendingKeyFileName)
	if paths.PendingKey != want {
		t.Fatalf("pending key path = %q, want %q", paths.PendingKey, want)
	}
	if !strings.HasSuffix(paths.PendingKey, "probe-rotation-pending.key") {
		t.Fatalf("pending key file name = %q", paths.PendingKey)
	}
}

func signedAckFor(t *testing.T, platform KeyPair, rec RotationRecord, status string, accepted bool, now time.Time) SignedRotationAck {
	t.Helper()
	ack, err := SignRotationAck(platform.PrivateKey(), RotationAck{
		Schema: SchemaRotationAck, ProbeID: rec.ProbeID,
		PreviousKeyID: rec.PreviousKeyID, NewKeyID: rec.NextKeyID,
		Status: status, NewKeyAccepted: accepted, Nonce: "rotation-nonce-0123456789",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return ack
}

func TestRotationStateCommitRequiresSignedAckEcho(t *testing.T) {
	dir := t.TempDir()
	rec, platform, next := testRotationRecord(t, testNow)
	path := filepath.Join(dir, "rotation.json")
	pending := savePending(t, dir, next)
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	audit := testAuditLog(t)
	approved := signedAckFor(t, platform, rec, RotationAckApproved, false, testNow)
	if _, err := CommitRotation(path, rec, approved, platform.PublicKey(), pending, testNow, 300*time.Second, audit); CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("approval without switch evidence code = %q", CodeOf(err))
	}
	committed, err := CommitRotation(path, rec, approved, platform.PublicKey(), pending, testNow, 300*time.Second, audit)
	if err == nil || !errors.As(err, new(*RotationCommittedWarning)) {
		// The ACK is approval-only and must have NewKeyAccepted=true.
		if _, ackErr := VerifySignedRotationAck(approved, platform.PublicKey(), testNow, 300*time.Second); ackErr != nil {
			t.Fatal(ackErr)
		}
	}
	_ = committed
	// Rebuild the approval ACK with the signed accepted flag.
	approved = signedAckFor(t, platform, rec, RotationAckApproved, true, testNow)
	committed, err = CommitRotation(path, rec, approved, platform.PublicKey(), pending, testNow, 300*time.Second, audit)
	if err != nil {
		t.Fatal(err)
	}
	if committed.Phase != RotationCommitted || committed.NextKeyID != rec.NextKeyID {
		t.Fatalf("committed = %+v", committed)
	}
	// Installed ACK commits without the extra switch evidence.
	dir2 := t.TempDir()
	rec2, _, next2 := testRotationRecord(t, testNow)
	path2 := filepath.Join(dir2, "rotation.json")
	pending2 := savePending(t, dir2, next2)
	if err := SaveRotationRecord(path2, rec2); err != nil {
		t.Fatal(err)
	}
	installed := signedAckFor(t, platform, rec2, RotationAckInstalled, false, testNow)
	if _, err := CommitRotation(path2, rec2, installed, platform.PublicKey(), pending2, testNow, 300*time.Second, audit); err != nil {
		t.Fatalf("installed ACK rejected: %v", err)
	}
	// Wrong platform key is rejected.
	other, _ := GenerateKeyPair()
	if _, err := CommitRotation(path2, rec2, installed, other.PublicKey(), pending2, testNow, 300*time.Second, audit); CodeOf(err) != CodeSignatureInvalid && CodeOf(err) != CodeKeyIDMismatch && CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("wrong platform key code = %q", CodeOf(err))
	}
}

func TestRotationStateStaleCommitAfterSettleRejected(t *testing.T) {
	dir := t.TempDir()
	rec, platform, next := testRotationRecord(t, testNow)
	path := filepath.Join(dir, "rotation.json")
	pending := savePending(t, dir, next)
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	clock := RotationClock{Now: func() time.Time { return testNow }, Mono: func() time.Time { return time.Unix(0, 0) }}
	window, _ := NewRotationWindow(rec, clock)
	window.processMono = window.processMono.Add(-MinRotationOverlap) // force expiry
	audit := testAuditLog(t)
	if _, err := SettleRotation(path, rec, window, pending, UnwiredRotationPlatform{}, audit); err != nil {
		t.Fatal(err)
	}
	ack := signedAckFor(t, platform, rec, RotationAckInstalled, false, testNow)
	if _, err := CommitRotation(path, rec, ack, platform.PublicKey(), pending, testNow, 300*time.Second, audit); CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("delayed commit code = %q", CodeOf(err))
	}
	loaded, err := LoadRotationRecord(path)
	if err != nil || loaded.Phase != RotationStable {
		t.Fatalf("stale commit rewrote disk: %+v %v", loaded, err)
	}
	events, _, _ := audit.ReadAll()
	found := false
	for _, e := range events {
		if e.Type == AuditRotationRejected {
			found = true
		}
	}
	if !found {
		t.Fatal("stale commit did not record rotation_rejected")
	}
}

func TestRotationStateRotationIDMismatchRejected(t *testing.T) {
	dir := t.TempDir()
	rec, platform, next := testRotationRecord(t, testNow)
	path := filepath.Join(dir, "rotation.json")
	pending := savePending(t, dir, next)
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	stale := rec
	stale.RotationID, _ = newRotationID()
	ack := signedAckFor(t, platform, stale, RotationAckInstalled, false, testNow)
	_, err := CommitRotation(path, stale, ack, platform.PublicKey(), pending, testNow, 300*time.Second, testAuditLog(t))
	if CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("rotation id mismatch code = %q", CodeOf(err))
	}
	loaded, err := LoadRotationRecord(path)
	if err != nil || loaded.RotationID != rec.RotationID || loaded.Phase != RotationRotating {
		t.Fatalf("rotation id mismatch changed disk: %+v %v", loaded, err)
	}
}

func TestRotationStateTimepoints(t *testing.T) {
	start := testNow
	dir := t.TempDir()
	rec, platform, next := testRotationRecord(t, start)
	path := filepath.Join(dir, "rotation.json")
	pending := savePending(t, dir, next)
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	if !rec.CanSign(rec.PreviousKeyID, start) || rec.CanSign(rec.NextKeyID, start) {
		t.Fatal("rotation start signing roles are wrong")
	}
	if !rec.CanVerify(rec.PreviousKeyID, start) || rec.CanVerify(rec.NextKeyID, start) {
		t.Fatal("rotation start verification roles are wrong")
	}
	ack := signedAckFor(t, platform, rec, RotationAckInstalled, false, start.Add(time.Hour))
	committed, err := CommitRotation(path, rec, ack, platform.PublicKey(), pending, start.Add(time.Hour), 300*time.Second, testAuditLog(t))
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

func TestDestroyPendingKeyOverwritesBeforeUnlink(t *testing.T) {
	dir := t.TempDir()
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	path := DefaultPaths(dir).PendingKey
	if err := SavePrivateKey(path, kp); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	destroyed, err := DestroyPendingKey(path)
	if err != nil || !destroyed {
		t.Fatalf("DestroyPendingKey = %t, %v", destroyed, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("pending key path still exists after destroy")
	}
	// The held descriptor proves the inode bytes were zeroed before unlink,
	// not merely removed from the directory.
	got := make([]byte, 64)
	if _, err := f.ReadAt(got, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, make([]byte, len(got))) {
		t.Fatalf("pending key bytes survive destroy: %x", got)
	}
}

func TestRotationStateExpiryDestroysPendingAndLateAckIgnored(t *testing.T) {
	start := testNow
	dir := t.TempDir()
	rec, platform, next := testRotationRecord(t, start)
	path := filepath.Join(dir, "rotation.json")
	pending := savePending(t, dir, next)
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	// A real pending key file exists before expiry.
	if _, err := os.Stat(pending); err != nil {
		t.Fatal(err)
	}
	mono := time.Duration(0)
	clock := RotationClock{Now: func() time.Time { return start }, Mono: func() time.Time { return time.Unix(0, 0).Add(mono) }}
	window, _ := NewRotationWindow(rec, clock)
	mono = MinRotationOverlap
	audit := testAuditLog(t)
	report, err := SettleRotation(path, rec, window, pending, UnwiredRotationPlatform{}, audit)
	if err != nil {
		t.Fatal(err)
	}
	if report.Record.Phase != RotationStable || report.Record.NextKeyID != "" {
		t.Fatalf("expiry did not discard the pending key: %+v", report.Record)
	}
	if !report.PendingKeyDestroyed || report.PlatformAbandonState != "unwired" {
		t.Fatalf("expiry report = %+v", report)
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatal("pending private key file still exists after expiry")
	}
	if !report.Record.CanSign(report.Record.PreviousKeyID, start) || report.Record.CanSign("new-key", start) {
		t.Fatal("expiry must keep only the old key signing")
	}
	events, _, _ := audit.ReadAll()
	found := false
	for _, e := range events {
		if e.Type == AuditRotationExpired {
			found = true
		}
	}
	if !found {
		t.Fatal("rotation_expired event missing")
	}
	ack := signedAckFor(t, platform, rec, RotationAckInstalled, false, start)
	if _, err := CommitRotation(path, rec, ack, platform.PublicKey(), pending, start, 300*time.Second, audit); CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("late ACK code = %q", CodeOf(err))
	}
	if loaded, err := LoadRotationRecord(path); err != nil || loaded.Phase != RotationStable || loaded.NextKeyID != "" {
		t.Fatalf("late ACK changed persisted state: %+v %v", loaded, err)
	}
}

func TestRotationExpiryCallsPlatformAbandon(t *testing.T) {
	start := testNow
	dir := t.TempDir()
	rec, _, next := testRotationRecord(t, start)
	path := filepath.Join(dir, "rotation.json")
	pending := savePending(t, dir, next)
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	mono := time.Duration(0)
	clock := RotationClock{Now: func() time.Time { return start }, Mono: func() time.Time { return time.Unix(0, 0).Add(mono) }}
	window, _ := NewRotationWindow(rec, clock)
	mono = MinRotationOverlap
	abandoner := &recordingAbandoner{}
	report, err := SettleRotation(path, rec, window, pending, abandoner, testAuditLog(t))
	if err != nil {
		t.Fatal(err)
	}
	if abandoner.calls != 1 || abandoner.rec.Phase != RotationStable {
		t.Fatalf("abandon calls=%d rec=%+v", abandoner.calls, abandoner.rec)
	}
	if report.PlatformAbandonState != "done" || report.PlatformAbandonError != nil {
		t.Fatalf("abandon report = %+v", report)
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatal("pending key still on disk after an abandoned expiry")
	}

	dir2 := t.TempDir()
	rec2, _, next2 := testRotationRecord(t, start)
	path2 := filepath.Join(dir2, "rotation.json")
	pending2 := savePending(t, dir2, next2)
	if err := SaveRotationRecord(path2, rec2); err != nil {
		t.Fatal(err)
	}
	mono = 0
	window2, _ := NewRotationWindow(rec2, clock)
	mono = MinRotationOverlap
	cancelErr := errors.New("platform cancel rejected")
	report, err = SettleRotation(path2, rec2, window2, pending2, &recordingAbandoner{err: cancelErr}, testAuditLog(t))
	if err != nil {
		t.Fatal(err)
	}
	if report.PlatformAbandonState != "failed" || !errors.Is(report.PlatformAbandonError, cancelErr) {
		t.Fatalf("failed abandon report = %+v", report)
	}
}

func TestRotationStateAuditPendingFlushExactlyOnce(t *testing.T) {
	start := testNow
	dir := t.TempDir()
	rec, _, next := testRotationRecord(t, start)
	path := filepath.Join(dir, "rotation.json")
	pending := savePending(t, dir, next)
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	mono := time.Duration(0)
	clock := RotationClock{Now: func() time.Time { return start }, Mono: func() time.Time { return time.Unix(0, 0).Add(mono) }}
	window, _ := NewRotationWindow(rec, clock)
	mono = MinRotationOverlap
	audit := testAuditLog(t)
	if err := os.WriteFile(audit.path, []byte("broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SettleRotation(path, rec, window, pending, UnwiredRotationPlatform{}, audit); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("broken ledger settle code = %q", CodeOf(err))
	}
	// Fixing the ledger lets the next Settle flush the durable pending event.
	if err := os.Remove(audit.path); err != nil {
		t.Fatal(err)
	}
	if _, err := SettleRotation(path, rec, window, pending, UnwiredRotationPlatform{}, audit); err != nil {
		t.Fatal(err)
	}
	if _, err := SettleRotation(path, rec, window, pending, UnwiredRotationPlatform{}, audit); err != nil {
		t.Fatal(err)
	}
	events, _, err := audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range events {
		if e.Type == AuditRotationExpired {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("rotation_expired count = %d, want 1", count)
	}
}

func TestRotationStateClockRollbackTolerance(t *testing.T) {
	start := testNow
	dir := t.TempDir()
	rec, platform, next := testRotationRecord(t, start)
	pending := savePending(t, dir, next)
	mono := time.Duration(0)
	clock := RotationClock{Now: func() time.Time { return start.Add(-100 * time.Second) }, Mono: func() time.Time { return time.Unix(0, 0).Add(mono) }}
	window, _ := NewRotationWindow(rec, clock)
	if window.Expired() {
		t.Fatal("<=300s rollback should be clamped, not expired")
	}
	overlap, _ := parseTimestamp(rec.OverlapEndsAt)
	if overlap.Sub(start) != MinRotationOverlap {
		t.Fatal("rollback changed the persisted window end")
	}
	clock.Now = func() time.Time { return start.Add(-301 * time.Second) }
	window, _ = NewRotationWindow(rec, clock)
	if !window.Expired() {
		t.Fatal(">300s rollback was not fail-closed")
	}
	// A commit within the rollback tolerance is clamped to the start.
	path := filepath.Join(dir, "rotation.json")
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	ack := signedAckFor(t, platform, rec, RotationAckInstalled, false, start)
	if _, err := CommitRotation(path, rec, ack, platform.PublicKey(), pending, start.Add(-100*time.Second), 300*time.Second, testAuditLog(t)); err != nil {
		t.Fatalf("clamped rollback commit: %v", err)
	}
	// In-process forward wall jump does not shorthen the monotonic window.
	mono = 0
	clock.Now = func() time.Time { return start }
	window, _ = NewRotationWindow(rec, clock)
	clock.Now = func() time.Time { return start.Add(31 * 24 * time.Hour) }
	mono = time.Second
	if window.Expired() {
		t.Fatal("forward wall jump shortened the monotonic window")
	}
}

func TestRotationCommitDirSyncWarningIsCommitted(t *testing.T) {
	dir := t.TempDir()
	rec, platform, next := testRotationRecord(t, testNow)
	path := filepath.Join(dir, "rotation.json")
	pending := savePending(t, dir, next)
	if err := SaveRotationRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	ack := signedAckFor(t, platform, rec, RotationAckInstalled, false, testNow)
	old := fsyncDirFile
	fsyncDirFile = func(f *os.File) error { return errors.New("injected dir fsync EIO") }
	defer func() { fsyncDirFile = old }()
	committed, err := CommitRotation(path, rec, ack, platform.PublicKey(), pending, testNow, 300*time.Second, testAuditLog(t))
	var warning *RotationCommittedWarning
	if !errors.As(err, &warning) {
		t.Fatalf("err = %v, want RotationCommittedWarning", err)
	}
	if committed.Phase != RotationCommitted {
		t.Fatalf("warning record = %+v", committed)
	}
	fsyncDirFile = old
	if disk, err := LoadRotationRecord(path); err != nil || disk.Phase != RotationCommitted {
		t.Fatalf("disk state = %+v %v", disk, err)
	}
}
