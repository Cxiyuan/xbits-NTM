package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testNow() time.Time { return time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC) }

func initTestState(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "state")
	anchor := InitAnchor{Schema: InitAnchorSchema, ProbeID: "probe-review-01", Iface: "eth0", GatewayInstanceID: "gateway-01", InitialEpoch: 7}
	if err := InitializeLocalState(root, anchor, testNow()); err != nil {
		t.Fatalf("init local state: %v", err)
	}
	return root
}

func TestV10LocalStatePersistenceChecksumsAndModes(t *testing.T) {
	root := initTestState(t)
	info, err := os.Stat(filepath.Join(root, "init.anchor"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("anchor stat=%v err=%v mode want 0600", info, err)
	}
	dirInfo, err := os.Stat(root)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("state root mode=%v err=%v want 0700", dirInfo, err)
	}
	// Tampering with checksummed progress/audit-progress/anchor is detected.
	for _, name := range []string{
		"init.anchor",
		"progress.json",
		"audit-progress.json",
	} {
		tamperRoot := initTestState(t)
		path := filepath.Join(tamperRoot, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.Replace(string(data), `"sha256":"`, `"sha256":"0`, 1)
		if tampered == string(data) {
			tampered = string(data) + "x"
		}
		if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := VerifyStateFiles(tamperRoot); err == nil {
			t.Fatalf("tampered %s was not detected", name)
		}
	}

	root = initTestState(t)
	// Missing any state file after initialization is fail-closed loss.
	if err := os.Remove(filepath.Join(root, "progress.json")); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStateFiles(root); !errors.Is(err, ErrStateLoss) {
		t.Fatalf("missing progress.json err=%v want ErrStateLoss", err)
	}
	root = initTestState(t)
	if err := os.Remove(filepath.Join(root, "audit-outbox.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStateFiles(root); !errors.Is(err, ErrStateLoss) {
		t.Fatalf("missing audit-outbox err=%v want ErrStateLoss", err)
	}
}

func TestV10AuditOutboxOnlyPositiveAckAdvancesAndSurvivesRestart(t *testing.T) {
	root := initTestState(t)
	outbox, err := OpenOutbox(root)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"audit-1", "audit-2", "audit-3"} {
		if err := outbox.Append(id, "xbits.control", []byte("key"), []byte("payload-"+string(rune('a'+i))), testNow()); err != nil {
			t.Fatalf("append %s: %v", id, err)
		}
	}
	if outbox.Pending() != 3 || outbox.Stats().Cursor != 0 || outbox.Stats().Published != 0 {
		t.Fatalf("append should not publish: stats=%+v pending=%d", outbox.Stats(), outbox.Pending())
	}

	var delivered []string
	failSecond := true
	attempts := 0
	produce := func(entry Entry) error {
		attempts++
		if failSecond && attempts == 2 {
			return errors.New("injected negative ACK")
		}
		delivered = append(delivered, string(entry.Payload[strings.LastIndex(string(entry.Payload), "-")+1:]))
		return nil
	}
	flushed, err := outbox.Flush(context.Background(), produce, testNow())
	if err == nil || flushed != 1 {
		t.Fatalf("negative ACK flush=%d err=%v want flushed=1 err", flushed, err)
	}
	stats := outbox.Stats()
	if stats.Cursor != 1 || stats.Published != 1 || stats.Failed != 1 || outbox.Pending() != 2 {
		t.Fatalf("negative ACK advanced cursor/published or dropped audit: stats=%+v pending=%d", stats, outbox.Pending())
	}
	if len(delivered) != 1 || delivered[0] != "a" {
		t.Fatalf("delivered before negative ACK=%v", delivered)
	}

	// Restart recovery from local persistent disk: pending retries keep
	// cursor/published/failed at the last durable values.
	restarted, err := OpenOutbox(root)
	if err != nil {
		t.Fatalf("reopen outbox: %v", err)
	}
	rs := restarted.Stats()
	if rs.Cursor != 1 || rs.Published != 1 || rs.Failed != 1 || restarted.Pending() != 2 {
		t.Fatalf("restart stats=%+v pending=%d", rs, restarted.Pending())
	}
	failSecond = false
	flushed, err = restarted.Flush(context.Background(), produce, testNow())
	if err != nil || flushed != 2 {
		t.Fatalf("retry flush=%d err=%v", flushed, err)
	}
	final := restarted.Stats()
	if final.Cursor != 3 || final.Published != 3 || final.Failed != 1 || restarted.Pending() != 0 {
		t.Fatalf("final stats=%+v pending=%d", final, restarted.Pending())
	}
	if len(delivered) != 3 || delivered[0] != "a" || delivered[1] != "b" || delivered[2] != "c" {
		t.Fatalf("delivery order/evidence lost: %v", delivered)
	}
	// Empty flush never republishes.
	attempts = 0
	if flushed, err := restarted.Flush(context.Background(), produce, testNow()); err != nil || flushed != 0 || attempts != 0 {
		t.Fatalf("empty flush flushed=%d attempts=%d err=%v", flushed, attempts, err)
	}
}

func TestV10AuditLedgerTamperAndRestartRecovery(t *testing.T) {
	root := initTestState(t)
	ledger, err := GatewayAuditLedger(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Append(AuditLedgerSchema, testNow().Format(time.RFC3339), "", "", nil, []byte(`{"event":"first"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Append(AuditLedgerSchema, testNow().Format(time.RFC3339), "", "", nil, []byte(`{"event":"second"}`)); err != nil {
		t.Fatal(err)
	}
	reopened, err := GatewayAuditLedger(root)
	if err != nil || reopened.Len() != 2 {
		t.Fatalf("ledger restart recovery len=%d err=%v", reopened.Len(), err)
	}
	path := filepath.Join(root, "gateway-audit.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"index":1`, `"index":9`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := GatewayAuditLedger(root); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("tampered audit ledger err=%v want ErrCorrupt", err)
	}
	// Explicit manual reset backs up corrupt ledger instead of silently losing it.
	backups, err := ResetLocalState(root, InitAnchor{Schema: InitAnchorSchema, ProbeID: "probe-review-01", Iface: "eth0"}, testNow())
	if err != nil {
		t.Fatalf("manual reset: %v", err)
	}
	if len(backups) == 0 {
		t.Fatal("manual reset must back up corrupt state")
	}
	if err := VerifyStateFiles(root); err != nil {
		t.Fatalf("verify after manual reset: %v", err)
	}
}

func TestV10ProgressPersistsAndRecovers(t *testing.T) {
	root := initTestState(t)
	store := NewStore(root)
	if _, _, _, _, err := store.Open(); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordProgress("probe-review-01", "eth0", "zeek", "zeek-01", "meta", "xbits.zeek.meta", 7, 1, testNow()); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordProgress("probe-review-01", "eth0", "zeek", "zeek-01", "meta", "xbits.zeek.meta", 7, 2, testNow()); err != nil {
		t.Fatal(err)
	}
	restarted := NewStore(root)
	progress, _, _, _, err := restarted.Open()
	if err != nil {
		t.Fatalf("restart open: %v", err)
	}
	if len(progress.Entries) != 1 || progress.Entries[0].Epoch != 7 || progress.Entries[0].LastSeq != 2 || progress.Entries[0].DeliveredTotal != 2 {
		t.Fatalf("progress restart recovery=%+v", progress.Entries)
	}
}

func TestV10InitRejectsExistingTracesWithoutAnchor(t *testing.T) {
	root := initTestState(t)
	if err := os.Remove(filepath.Join(root, "init.anchor")); err != nil {
		t.Fatal(err)
	}
	anchor := InitAnchor{Schema: InitAnchorSchema, ProbeID: "probe-review-01", Iface: "eth0"}
	if err := InitializeLocalState(root, anchor, testNow()); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("init with existing progress/outbox traces err=%v want ErrAlreadyInitialized", err)
	}
	if _, found, err := LoadAuditProgress(root); err != nil || !found {
		t.Fatalf("accounts must not be overwritten by rejected init: found=%v err=%v", found, err)
	}
}

func TestV10OutboxPositiveAckProgressPersistFailureNoSameProcessDuplicateAndIdempotencyKey(t *testing.T) {
	root := initTestState(t)
	outbox, err := OpenOutbox(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := outbox.Append("audit-idem-1", "xbits.control", []byte("key"), []byte("payload-1"), testNow()); err != nil {
		t.Fatal(err)
	}
	progressPath := AuditProgressPath(root)
	originalProgress, err := os.ReadFile(progressPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	var firstKey string
	produce := func(entry Entry) error {
		calls++
		if entry.IdempotencyKey() == "" {
			t.Fatal("outbox entry idempotency key empty")
		}
		firstKey = entry.IdempotencyKey()
		// Make the post-ACK progress persist fail while the producer ack
		// succeeded, and ensure same-process retry does not republish.
		if err := os.Remove(progressPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(progressPath, 0o700); err != nil {
			t.Fatal(err)
		}
		return nil
	}
	flushed, err := outbox.Flush(context.Background(), produce, testNow())
	if err == nil || flushed != 1 {
		t.Fatalf("positive ACK + progress persist failure flushed=%d err=%v", flushed, err)
	}
	if calls != 1 {
		t.Fatalf("producer calls=%d want 1", calls)
	}
	stats := outbox.Stats()
	if stats.Cursor != 1 || stats.Published != 1 || outbox.Pending() != 0 {
		t.Fatalf("positive ACK should advance in-memory progress even on persist error: %+v pending=%d", stats, outbox.Pending())
	}
	if flushed, err := outbox.Flush(context.Background(), produce, testNow()); err != nil || flushed != 0 || calls != 1 {
		t.Fatalf("second flush republished after progress persist failure: flushed=%d calls=%d err=%v", flushed, calls, err)
	}
	// Restart with durable progress still at cursor=0 retries the entry, but
	// with the same deterministic idempotency key so the platform can dedup.
	if err := os.Remove(progressPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(progressPath, originalProgress, 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenOutbox(root)
	if err != nil {
		t.Fatal(err)
	}
	var retriedKeys []string
	flushed, err = restarted.Flush(context.Background(), func(entry Entry) error {
		retriedKeys = append(retriedKeys, entry.IdempotencyKey())
		return nil
	}, testNow())
	if err != nil || flushed != 1 {
		t.Fatalf("restart retry flushed=%d err=%v", flushed, err)
	}
	if len(retriedKeys) != 1 || retriedKeys[0] != firstKey {
		t.Fatalf("restart retry idempotency key=%v want %q", retriedKeys, firstKey)
	}
}
