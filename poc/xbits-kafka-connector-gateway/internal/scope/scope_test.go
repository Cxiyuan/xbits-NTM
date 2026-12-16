package scope

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKey() ScopeKey {
	return ScopeKey{
		ProbeID:    "probe-review-01",
		Iface:      "eth0",
		Engine:     "suricata",
		InstanceID: "suri-01",
		Stream:     "alert",
	}
}

func testTime() time.Time {
	return time.Date(2026, 12, 14, 10, 0, 1, 0, time.UTC)
}

func TestSingleActiveConnectionBusyAndStrictSeqCheckpoint(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := testKey()
	result, err := manager.OpenScope(key, 7, testTime())
	if err != nil {
		t.Fatalf("open scope: %v", err)
	}
	if !result.OpenedNewEpoch || result.Epoch != 7 || result.LastSeq != 0 {
		t.Fatalf("unexpected open result: %+v", result)
	}
	path, err := CheckpointPath(root, "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(root, "suricata", "suri-01", "alert.json") {
		t.Fatalf("checkpoint path=%s", path)
	}
	info, err := LoadCheckpoint(path)
	if err != nil || info.Epoch != 7 || info.LastSeq != 0 {
		t.Fatalf("initial checkpoint: %+v err=%v", info, err)
	}

	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if err := manager.Acquire(key, "conn-2"); !errors.Is(err, ErrBusy) {
		t.Fatalf("second connection must be busy, got %v", err)
	}
	if status, _ := manager.Status(key); status.BusyRejectTotal != 1 || status.LastSeq != 0 {
		t.Fatalf("busy must not allocate seq: %+v", status)
	}

	epoch, seq, err := manager.NextSeq(key, "conn-1", testTime())
	if err != nil || epoch != 7 || seq != 1 {
		t.Fatalf("first seq: epoch=%d seq=%d err=%v", epoch, seq, err)
	}
	_, seq, err = manager.NextSeq(key, "conn-1", testTime())
	if err != nil || seq != 2 {
		t.Fatalf("second seq: seq=%d err=%v", seq, err)
	}
	checkpoint, err := LoadCheckpoint(path)
	if err != nil || checkpoint.LastSeq != 2 || checkpoint.Epoch != 7 {
		t.Fatalf("checkpoint after seq2: %+v err=%v", checkpoint, err)
	}
	// Checkpoint has exactly the seven contract fields and no payload/log text.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("checkpoint json: %v", err)
	}
	expectedFields := []string{"schema", "engine", "instance_id", "stream", "epoch", "last_seq", "updated_at"}
	if len(fields) != len(expectedFields) {
		t.Fatalf("checkpoint fields=%v", fields)
	}
	for _, field := range expectedFields {
		if _, ok := fields[field]; !ok {
			t.Fatalf("checkpoint missing field %s: %v", field, fields)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") {
			t.Fatalf("temp checkpoint leftover: %s", entry.Name())
		}
	}

	// Wrong connection cannot allocate seq; release old connection then reconnect.
	if _, _, err := manager.NextSeq(key, "conn-2", testTime()); !errors.Is(err, ErrNotActive) {
		t.Fatalf("wrong connection must not allocate seq: %v", err)
	}
	if err := manager.Release(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-3"); err != nil {
		t.Fatal(err)
	}
	_, seq, err = manager.NextSeq(key, "conn-3", testTime())
	if err != nil || seq != 3 {
		t.Fatalf("seq after reconnect: seq=%d err=%v", seq, err)
	}

	// Restart with valid tmpfs checkpoint resumes same epoch at last_seq+1.
	restarted, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, restarted)
	reopened, err := restarted.OpenScope(key, 8, testTime())
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Resumed || reopened.OpenedNewEpoch || reopened.Epoch != 7 || reopened.LastSeq != 3 {
		t.Fatalf("restart resume result: %+v", reopened)
	}
	if err := restarted.Acquire(key, "conn-4"); err != nil {
		t.Fatal(err)
	}
	_, seq, err = restarted.NextSeq(key, "conn-4", testTime())
	if err != nil || seq != 4 {
		t.Fatalf("restart seq: seq=%d err=%v", seq, err)
	}
}

func TestCheckpointLossOpensNewEpochAndNeverReusesSeq(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := testKey()
	if _, err := manager.OpenScope(key, 7, testTime()); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.NextSeq(key, "conn-1", testTime()); err != nil {
		t.Fatal(err)
	}
	path, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
	if err := os.WriteFile(path, []byte("not valid json"), 0o644); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, reopened)
	result, err := reopened.OpenScope(key, 8, testTime())
	if err != nil {
		t.Fatal(err)
	}
	if result.OpenedNewEpoch || !result.FailClosed || !result.CheckpointLoss || !result.PriorTailUnknown || result.Epoch != 8 {
		t.Fatalf("corrupt checkpoint must fail closed with loss events: %+v", result)
	}
	if err := reopened.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reopened.NextSeq(key, "conn-1", testTime()); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("loss must refuse sending until manual reset, got %v", err)
	}
	if err := reopened.Release(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.ResetScope(key, 8, testTime()); err != nil {
		t.Fatalf("manual reset: %v", err)
	}
	if err := reopened.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	epoch, seq, err := reopened.NextSeq(key, "conn-1", testTime())
	if err != nil || epoch != 8 || seq != 1 {
		t.Fatalf("new epoch first seq: epoch=%d seq=%d err=%v", epoch, seq, err)
	}
}

func TestCheckpointWriteFailureFailClosesScope(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := testKey()
	if _, err := manager.OpenScope(key, 7, testTime()); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	// Make the checkpoint parent directory unusable by replacing it with a file.
	instanceDir := filepath.Join(root, "suricata", "suri-01")
	if err := os.RemoveAll(instanceDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(instanceDir, []byte("blocker"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.NextSeq(key, "conn-1", testTime()); !errors.Is(err, ErrCheckpointWriteFail) {
		t.Fatalf("expected checkpoint_write_failed, got %v", err)
	}
	status, _ := manager.Status(key)
	if !status.FailClosed || status.CheckpointFailed != 1 || status.LastSeq != 1 {
		t.Fatalf("scope should fail closed with seq consumed: %+v", status)
	}
	if _, _, err := manager.NextSeq(key, "conn-1", testTime()); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("fail-closed scope must reject until new epoch, got %v", err)
	}
}

func TestCheckpointPathRejectsTraversal(t *testing.T) {
	if _, err := CheckpointPath("/run/xbits", "suricata", "../escape", "alert"); err == nil {
		t.Fatal("traversal instance_id must be rejected")
	}
	if _, err := CheckpointPath("/run/xbits", "suricata", "suri-01", "a/b"); err == nil {
		t.Fatal("slash stream must be rejected")
	}
}

func initializeTestManager(t *testing.T, manager *Manager) {
	t.Helper()
	if manager == nil {
		return
	}
	if err := manager.Initialize(testTime()); err != nil {
		t.Fatalf("initialize test manager: %v", err)
	}
}
