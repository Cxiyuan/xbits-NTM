package scope

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestB1LostTruncatedEmptyAndCorruptCheckpointSameInitialEpochOpensNewEpoch(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, path string)
	}{
		{"lost", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
		{"empty", func(t *testing.T, path string) {
			if err := os.WriteFile(path, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"truncated", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(`{"schema":"xbits.seq-checkpoint.v1","engine":"suricata"`), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"corrupt", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("not valid json"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"trailing_garbage", func(t *testing.T, path string) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(data, []byte("GARBAGE")...), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			manager, err := NewManager(root, false)
			if err != nil {
				t.Fatal(err)
			}
			initializeTestManager(t, manager)
			key := testKey()
			// Consume epoch 7 seq 1 under the production configured InitialEpoch=7.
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
			tc.mutate(t, path)

			reopened, err := NewManager(root, false)
			if err != nil {
				t.Fatal(err)
			}

			initializeTestManager(t, reopened)
			result, err := reopened.OpenScope(key, 7, testTime())
			if err != nil {
				t.Fatalf("open after %s: %v", tc.name, err)
			}
			if result.Epoch < 8 || result.OpenedNewEpoch || !result.CheckpointLoss || !result.PriorTailUnknown || !result.FailClosed {
				t.Fatalf("%s: expected fail-closed loss with epoch >=8, got %+v", tc.name, result)
			}
			if err := reopened.Acquire(key, "conn-2"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := reopened.NextSeq(key, "conn-2", testTime()); !errors.Is(err, ErrFailClosed) {
				t.Fatalf("%s: loss must refuse send before manual reset, got %v", tc.name, err)
			}
			mustEventsContain(t, reopened.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
			if err := reopened.Release(key, "conn-2"); err != nil {
				t.Fatal(err)
			}
			resetResult, err := reopened.ResetScope(key, 7, testTime())
			if err != nil {
				t.Fatalf("%s: reset: %v", tc.name, err)
			}
			cp, err := LoadCheckpoint(path)
			if err != nil || cp.Epoch != resetResult.Epoch || cp.LastSeq != 0 || resetResult.Epoch != 8 {
				t.Fatalf("%s: new epoch was not persisted after reset: result=%+v cp=%+v err=%v", tc.name, resetResult, cp, err)
			}
			if err := reopened.Acquire(key, "conn-3"); err != nil {
				t.Fatal(err)
			}
			epoch, seq, err := reopened.NextSeq(key, "conn-3", testTime())
			if err != nil || epoch != 8 || seq != 1 {
				t.Fatalf("%s: next seq reused or wrong: epoch=%d seq=%d err=%v", tc.name, epoch, seq, err)
			}
			mustEventsContain(t, reopened.Events(), "epoch_opened", "manual_reset")
		})
	}
}

func TestB1LoadCheckpointRejectsTrailingData(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "alert.json")
	cp := Checkpoint{
		Schema: CheckpointSchemaV1, Engine: "suricata", InstanceID: "suri-01", Stream: "alert",
		Epoch: 7, LastSeq: 3, UpdatedAt: formatUpdatedAt(testTime()),
	}
	if err := SaveCheckpoint(path, cp); err != nil {
		t.Fatal(err)
	}
	if loaded, err := LoadCheckpoint(path); err != nil || loaded.LastSeq != 3 {
		t.Fatalf("valid checkpoint rejected: %+v err=%v", loaded, err)
	}
	data, _ := os.ReadFile(path)
	for _, trailing := range [][]byte{[]byte("{}"), []byte("GARBAGE"), []byte("\n{")} {
		if err := os.WriteFile(path, append(append([]byte(nil), data...), trailing...), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCheckpoint(path); !errors.Is(err, ErrInvalidCheckpoint) {
			t.Fatalf("trailing %q accepted: err=%v", trailing, err)
		}
	}
	// Trailing whitespace/newline is not data and remains accepted.
	if err := os.WriteFile(path, append(append([]byte(nil), data...), []byte("\n\t ")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(path); err != nil {
		t.Fatalf("trailing whitespace rejected: %v", err)
	}
}

func TestB1OpenScopeFailureCleansScopesMap(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := testKey()
	instanceDir := filepath.Join(root, "suricata", "suri-01")
	if err := os.MkdirAll(instanceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Replace the instance directory with a file: local state is corrupt and
	// must fail closed instead of being silently treated as a fresh scope.
	if err := os.RemoveAll(instanceDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(instanceDir, []byte("blocker"), 0o644); err != nil {
		t.Fatal(err)
	}
	result, err := manager.OpenScope(key, 7, testTime())
	if err != nil {
		t.Fatalf("open corrupt state: %v", err)
	}
	if !result.FailClosed || !result.CheckpointLoss {
		t.Fatalf("corrupt local state must fail closed, got %+v", result)
	}
	if err := manager.Acquire(key, "c"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.NextSeq(key, "c", testTime()); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("fail-closed scope must reject sends, got %v", err)
	}
	if err := manager.Release(key, "c"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(instanceDir); err != nil {
		t.Fatal(err)
	}
	resetResult, err := manager.ResetScopeConfirmed(key, 7, 8, testTime())
	if err != nil {
		t.Fatalf("manual reset after cleanup: %v", err)
	}
	if !resetResult.OpenedNewEpoch || resetResult.Epoch < 7 {
		t.Fatalf("reset must open a clean new epoch, got %+v", resetResult)
	}
}

func TestB2CheckpointWriteFailurePersistsFailClosedAcrossRestartAndNewEpochRecovers(t *testing.T) {
	if _, err := exec.LookPath("chattr"); err != nil {
		t.Skip("chattr not available for immutable checkpoint fault injection")
	}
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
	if out, err := exec.Command("chattr", "+i", path).CombinedOutput(); err != nil {
		t.Skipf("chattr +i unavailable on this filesystem: %v %s", err, out)
	}
	cleanupImmutable := func() { _ = exec.Command("chattr", "-i", path).Run() }
	t.Cleanup(cleanupImmutable)

	if _, _, err := manager.NextSeq(key, "conn-1", testTime()); !errors.Is(err, ErrCheckpointWriteFail) {
		t.Fatalf("expected checkpoint_write_failed, got %v", err)
	}
	status, _ := manager.Status(key)
	if !status.FailClosed || status.LastSeq != 2 || status.CheckpointFailed != 1 {
		t.Fatalf("same-process fail-closed status=%+v", status)
	}
	if _, _, err := manager.NextSeq(key, "conn-1", testTime()); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("expected ErrFailClosed, got %v", err)
	}

	// Old checkpoint file is intact (last_seq=1) but the persisted fail-closed
	// marker must keep a restarted Manager from resuming epoch 7 seq 2.
	restarted, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, restarted)
	result, err := restarted.OpenScope(key, 7, testTime())
	if err != nil {
		t.Fatal(err)
	}
	if result.Epoch != 7 || !result.FailClosed || !result.CheckpointLoss {
		t.Fatalf("restart must surface persisted fail-closed state: %+v", result)
	}
	if err := restarted.Acquire(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := restarted.NextSeq(key, "conn-2", testTime()); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("restarted fail-closed scope must reject new seq until new epoch, got %v", err)
	}
	// Opening a new epoch requires removing the old immutable checkpoint so the
	// replacement checkpoint can be persisted; then seq restarts at 1.
	if err := restarted.Release(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	cleanupImmutable()
	if _, err := restarted.ResetScope(key, 7, testTime()); err != nil {
		t.Fatalf("ResetScope: %v", err)
	}
	if err := restarted.Acquire(key, "conn-3"); err != nil {
		t.Fatal(err)
	}
	epoch, seq, err := restarted.NextSeq(key, "conn-3", testTime())
	if err != nil || epoch != 8 || seq != 1 {
		t.Fatalf("new epoch after fail-closed: epoch=%d seq=%d err=%v", epoch, seq, err)
	}
	cp, err := LoadCheckpoint(path)
	if err != nil || cp.Epoch != 8 || cp.LastSeq != 1 {
		t.Fatalf("new epoch checkpoint=%+v err=%v", cp, err)
	}
	// A third Manager must now resume epoch 8 normally.
	third, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, third)
	resumed, err := third.OpenScope(key, 7, testTime())
	if err != nil || resumed.Epoch != 8 || resumed.LastSeq != 1 || resumed.FailClosed || resumed.OpenedNewEpoch {
		t.Fatalf("resume after new epoch: %+v err=%v", resumed, err)
	}
}

func TestB2FailClosedEventsExposeWriteFailureAndEpochOpened(t *testing.T) {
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
	blocker := filepath.Join(root, "suricata", "suri-01")
	if err := os.RemoveAll(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blocker, []byte("blocker"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.NextSeq(key, "conn-1", testTime()); !errors.Is(err, ErrCheckpointWriteFail) {
		t.Fatalf("expected checkpoint failure, got %v", err)
	}
	events := manager.DrainEvents()
	foundFailure := false
	for _, event := range events {
		if event.Event == "checkpoint_write_failed" && event.Epoch == 7 && event.LastSeq == 1 {
			foundFailure = true
		}
	}
	if !foundFailure {
		raw, _ := json.Marshal(events)
		t.Fatalf("missing checkpoint_write_failed structured event: %s", raw)
	}
	if len(manager.DrainEvents()) != 0 {
		t.Fatal("DrainEvents must clear buffered events")
	}
}

func TestNonBlockingTmpfsCheckRunsBeforeMkdir(t *testing.T) {
	parent := t.TempDir()
	if CheckTmpfs(parent) == nil {
		t.Skip("test temp dir is tmpfs; cannot test non-tmpfs rejection side effects")
	}
	root := filepath.Join(parent, "new-checkpoint-root")
	if _, err := NewManager(root, true); err == nil {
		t.Fatal("non-tmpfs checkpoint root must be rejected")
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("NewManager created checkpoint root before tmpfs check: err=%v", err)
	}
}

func TestCheckpointFilesystemProbesActualMount(t *testing.T) {
	root := t.TempDir()
	got := CheckpointFilesystem(root)
	if CheckTmpfs(root) == nil {
		if got != "tmpfs" {
			t.Fatalf("tmpfs path reported %q", got)
		}
	} else if got != "non-tmpfs" {
		t.Fatalf("non-tmpfs path reported %q", got)
	}
	if got := CheckpointFilesystem(filepath.Join(root, "not-yet-created")); got == "tmpfs" && CheckTmpfs(root) != nil {
		t.Fatalf("non-existent path under non-tmpfs claimed tmpfs")
	}
}

var _ = time.Now
