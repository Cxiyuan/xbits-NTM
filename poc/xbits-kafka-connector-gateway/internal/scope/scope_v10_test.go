package scope

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestV10FreshInstallRequiresManualInitialization(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	key := testKey()
	if _, err := manager.OpenScope(key, 7, testTime()); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("uninitialized fresh install must be rejected, got %v", err)
	}
	mustEventsContain(t, manager.Events(), "state_not_initialized")
	if err := manager.Initialize(testTime()); err != nil {
		t.Fatalf("manual init: %v", err)
	}
	result, err := manager.OpenScope(key, 7, testTime())
	if err != nil {
		t.Fatal(err)
	}
	if !result.OpenedNewEpoch || result.CheckpointLoss || result.PriorTailUnknown || result.Epoch != 7 {
		t.Fatalf("clean fresh init result=%+v", result)
	}
	mustEventsContain(t, manager.Events(), "epoch_opened")
	anchorRoot := manager.AnchorRoot()
	if _, err := os.Stat(filepath.Join(anchorRoot, "init.anchor")); err != nil {
		t.Fatalf("manual init anchor missing: %v", err)
	}
}

func TestV10CorruptScopeMarkerWithValidCheckpointFailsClosed(t *testing.T) {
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
	cpPath, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
	if cp, err := LoadCheckpoint(cpPath); err != nil || cp.Epoch != 7 || cp.LastSeq != 1 {
		t.Fatalf("valid checkpoint precondition broken: %+v err=%v", cp, err)
	}
	markerPath := filepath.Join(root, ".scope-state", "suricata", "suri-01", "alert.scope")
	if err := os.WriteFile(markerPath, []byte("{corrupt-marker"), 0o644); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	result, err := restarted.OpenScope(key, 7, testTime())
	if err != nil {
		t.Fatal(err)
	}
	if !result.FailClosed || !result.CheckpointLoss || !result.PriorTailUnknown || result.Resumed || result.OpenedNewEpoch {
		t.Fatalf("corrupt marker + valid checkpoint must fail closed as loss, got %+v", result)
	}
	mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
	if err := restarted.Acquire(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := restarted.NextSeq(key, "conn-2", testTime()); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("corrupt marker must refuse send, got %v", err)
	}
	if err := restarted.Release(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	resetResult, err := restarted.ResetScope(key, 7, testTime())
	if err != nil {
		t.Fatal(err)
	}
	if resetResult.Epoch != 8 {
		t.Fatalf("reset after corrupt marker epoch=%d want 8", resetResult.Epoch)
	}
}

func TestV10ConfiguredEpochGreaterThanObservedUsesObservedPlusOne(t *testing.T) {
	if got := nextOpenEpoch(9, 7, true); got != 8 {
		t.Fatalf("nextOpenEpoch(configured=9, observed=7)=%d want max(observed)+1=8", got)
	}
	root := t.TempDir()
	hwRoot := newHighWaterRoot(t)
	manager, err := NewManagerWithHighWater(root, false, hwRoot)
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
	if _, _, err := manager.NextSeq(key, "conn-1", testTime()); err != nil {
		t.Fatal(err)
	}
	// Loss via missing per-scope high-water file; configured=9 must not become
	// the new epoch (must be observed 7 + 1 = 8).
	hwPath, _ := HighWaterPath(hwRoot, key)
	if err := os.Remove(hwPath); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewManagerWithHighWater(root, false, hwRoot)
	if err != nil {
		t.Fatal(err)
	}
	result, err := restarted.OpenScope(key, 9, testTime())
	if err != nil {
		t.Fatal(err)
	}
	if !result.FailClosed || !result.CheckpointLoss || result.Epoch != 8 {
		t.Fatalf("configured=9/observed=7 loss result=%+v want fail-closed epoch 8", result)
	}
	mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
	resetResult, err := restarted.ResetScope(key, 9, testTime())
	if err != nil {
		t.Fatalf("manual reset: %v", err)
	}
	if resetResult.Epoch != 8 {
		t.Fatalf("manual reset configured=9/observed=7 epoch=%d want 8", resetResult.Epoch)
	}
	events, _ := json.Marshal(restarted.Events())
	if len(events) == 0 {
		t.Fatal("missing reset events")
	}
}

func TestV10HighWaterMissingAndDiskSwapFailClosedUntilManualReset(t *testing.T) {
	now := testTime()
	root := filepath.Join(t.TempDir(), "run-xbits")
	hwRoot := newHighWaterRoot(t)
	stateRoot := filepath.Join(t.TempDir(), "state")
	manager, err := NewManagerWithState(root, false, hwRoot, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := testKey()
	if _, err := manager.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil {
		t.Fatal(err)
	}

	t.Run("high_water_missing", func(t *testing.T) {
		hwPath, _ := HighWaterPath(hwRoot, key)
		data, err := os.ReadFile(hwPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(hwPath); err != nil {
			t.Fatal(err)
		}
		restarted, err := NewManagerWithState(root, false, hwRoot, stateRoot)
		if err != nil {
			t.Fatal(err)
		}
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if !result.FailClosed || !result.CheckpointLoss || result.Epoch != 8 {
			t.Fatalf("high-water missing result=%+v want fail-closed epoch 8", result)
		}
		mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := restarted.NextSeq(key, "conn-2", now); !errors.Is(err, ErrFailClosed) {
			t.Fatalf("high-water missing must refuse sends, got %v", err)
		}
		if err := restarted.Release(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		if _, err := restarted.ResetScope(key, 7, now); err != nil {
			t.Fatalf("manual reset: %v", err)
		}
		if err := restarted.Acquire(key, "conn-3"); err != nil {
			t.Fatal(err)
		}
		if epoch, seq, err := restarted.NextSeq(key, "conn-3", now); err != nil || epoch != 8 || seq != 1 {
			t.Fatalf("after reset next seq epoch=%d seq=%d err=%v", epoch, seq, err)
		}
		_ = os.WriteFile(hwPath, data, 0o600)
	})

	t.Run("state_root_swapped_empty", func(t *testing.T) {
		// Replace the persistent state root (anchor/progress/audit) with a
		// fresh empty directory while high-water/checkpoint remain on disk.
		swapped := stateRoot + "-replacement"
		if err := os.MkdirAll(swapped, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(stateRoot); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(swapped, stateRoot); err != nil {
			t.Fatal(err)
		}
		restarted, err := NewManagerWithState(root, false, hwRoot, stateRoot)
		if err != nil {
			t.Fatal(err)
		}
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if !result.FailClosed || !result.CheckpointLoss || !result.PriorTailUnknown {
			t.Fatalf("state disk swap must fail closed as loss, got %+v", result)
		}
		mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := restarted.NextSeq(key, "conn-2", now); !errors.Is(err, ErrFailClosed) {
			t.Fatalf("swapped disk must refuse sends until manual reset, got %v", err)
		}
		if err := restarted.Release(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		if err := restarted.Initialize(now); err != nil {
			t.Fatalf("manual re-init after swap: %v", err)
		}
		if _, err := restarted.ResetScope(key, 7, now); err != nil {
			t.Fatalf("manual reset after swap: %v", err)
		}
		if err := restarted.Acquire(key, "conn-3"); err != nil {
			t.Fatal(err)
		}
		if epoch, seq, err := restarted.NextSeq(key, "conn-3", now); err != nil || epoch != 9 || seq != 1 {
			t.Fatalf("after swap reset next seq epoch=%d seq=%d err=%v", epoch, seq, err)
		}
	})
}
