package scope

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func readMarkerFile(t *testing.T, root string) (scopeMarker, bool) {
	t.Helper()
	path := filepath.Join(root, ".scope-state", "suricata", "suri-01", "alert.scope")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return scopeMarker{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var marker scopeMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		t.Fatalf("decode marker %s: %v", data, err)
	}
	return marker, true
}

func mustEventsContain(t *testing.T, events []CheckpointEvent, required ...string) {
	t.Helper()
	seen := map[string]int{}
	for _, event := range events {
		seen[event.Event]++
	}
	for _, name := range required {
		if seen[name] == 0 {
			t.Fatalf("missing structured scope event %s; events=%+v", name, events)
		}
	}
}

func newHighWaterRoot(t *testing.T) string {
	t.Helper()
	// t.TempDir() is 0755 under the default umask; the high-water root itself
	// must be created as 0700 by the manager and enforced fail-closed.
	return filepath.Join(t.TempDir(), "connector-gateway-epoch")
}

func TestB1RollbackSameEpochAndOldEpochDetectedByMarker(t *testing.T) {
	now := testTime()
	t.Run("same_epoch_checkpoint_rollback", func(t *testing.T) {
		root := t.TempDir()
		manager, err := NewManager(root, false)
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
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // epoch 7 seq 1
			t.Fatal(err)
		}
		cpPath, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
		snapshot, err := os.ReadFile(cpPath) // epoch 7 last_seq 1
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // epoch 7 seq 2
			t.Fatal(err)
		}
		markerBefore, ok := readMarkerFile(t, root)
		if !ok || markerBefore.Epoch != 7 || markerBefore.LastSeq != 2 {
			t.Fatalf("marker before rollback=%+v found=%v", markerBefore, ok)
		}
		// Roll back checkpoint to an earlier valid same-epoch snapshot.
		if err := os.WriteFile(cpPath, snapshot, 0o644); err != nil {
			t.Fatal(err)
		}
		restarted, err := NewManager(root, false)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, restarted)
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if result.Resumed || result.OpenedNewEpoch || !result.CheckpointLoss || !result.PriorTailUnknown || !result.FailClosed {
			t.Fatalf("same-epoch rollback must fail closed as loss, got %+v", result)
		}
		if result.Epoch != 8 {
			t.Fatalf("same-epoch rollback epoch=%d want 8", result.Epoch)
		}
		mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
		markerAfter, ok := readMarkerFile(t, root)
		if !ok || markerAfter.Epoch != 7 || markerAfter.LastSeq != 2 {
			t.Fatalf("rollback loss must not overwrite marker downward/upward before reset: %+v found=%v", markerAfter, ok)
		}
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := restarted.NextSeq(key, "conn-2", now); !errors.Is(err, ErrFailClosed) {
			t.Fatalf("must refuse send until reset, got %v", err)
		}
		if err := restarted.Release(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		if _, err := restarted.ResetScope(key, 7, now); err != nil {
			t.Fatalf("manual reset: %v", err)
		}
		markerAfter, ok = readMarkerFile(t, root)
		if !ok || markerAfter.Epoch != 8 || markerAfter.LastSeq != 0 {
			t.Fatalf("marker after reset=%+v found=%v want 8/0", markerAfter, ok)
		}
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		epoch, seq, err := restarted.NextSeq(key, "conn-2", now)
		if err != nil || epoch != 8 || seq != 1 {
			t.Fatalf("next seq after same-epoch rollback epoch=%d seq=%d err=%v (reused 7/2?)", epoch, seq, err)
		}
	})

	t.Run("old_epoch_checkpoint_rollback", func(t *testing.T) {
		root := t.TempDir()
		manager, err := NewManager(root, false)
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
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // epoch 7 seq 1
			t.Fatal(err)
		}
		cpPath, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
		oldSnapshot, err := os.ReadFile(cpPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // epoch 7 seq 2
			t.Fatal(err)
		}
		if err := manager.Release(key, "conn-1"); err != nil {
			t.Fatal(err)
		}
		if err := manager.OpenNewEpoch(key, 8, now); err != nil { // marker/cp epoch 8
			t.Fatal(err)
		}
		// Roll back checkpoint to a valid old epoch 7 snapshot while marker is 8.
		if err := os.WriteFile(cpPath, oldSnapshot, 0o644); err != nil {
			t.Fatal(err)
		}
		restarted, err := NewManager(root, false)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, restarted)
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if result.Resumed || result.OpenedNewEpoch || !result.CheckpointLoss || !result.PriorTailUnknown || !result.FailClosed {
			t.Fatalf("old-epoch rollback must fail closed as loss, got %+v", result)
		}
		if result.Epoch != 9 {
			t.Fatalf("old-epoch rollback epoch=%d want observed marker 8 + 1 = 9", result.Epoch)
		}
		mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
		if _, err := restarted.ResetScope(key, 7, now); err != nil {
			t.Fatalf("manual reset: %v", err)
		}
		markerAfter, _ := readMarkerFile(t, root)
		if markerAfter.Epoch != 9 || markerAfter.LastSeq != 0 {
			t.Fatalf("marker after old-epoch rollback reset=%+v want epoch 9", markerAfter)
		}
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		epoch, seq, err := restarted.NextSeq(key, "conn-2", now)
		if err != nil || epoch != 9 || seq != 1 {
			t.Fatalf("next seq after old-epoch rollback epoch=%d seq=%d err=%v", epoch, seq, err)
		}
	})

	t.Run("positive_consistent_resume", func(t *testing.T) {
		root := t.TempDir()
		manager, err := NewManager(root, false)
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
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil {
			t.Fatal(err)
		}
		restarted, err := NewManager(root, false)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, restarted)
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if !result.Resumed || result.OpenedNewEpoch || result.CheckpointLoss || result.PriorTailUnknown || result.Epoch != 7 || result.LastSeq != 2 {
			t.Fatalf("consistent checkpoint must resume, got %+v", result)
		}
		for _, event := range restarted.Events() {
			if event.Event == "checkpoint_loss" || event.Event == "prior_tail_unknown" {
				t.Fatalf("consistent resume emitted loss event: %+v", event)
			}
		}
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		epoch, seq, err := restarted.NextSeq(key, "conn-2", now)
		if err != nil || epoch != 7 || seq != 3 {
			t.Fatalf("resume next seq epoch=%d seq=%d err=%v", epoch, seq, err)
		}
	})

	t.Run("positive_stale_lower_marker_raised_to_checkpoint", func(t *testing.T) {
		root := t.TempDir()
		manager, err := NewManager(root, false)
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
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // 7/1
			t.Fatal(err)
		}
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // 7/2
			t.Fatal(err)
		}
		// A lagging marker must not force a loss; checkpoint (7/2) is higher.
		if err := manager.writeScopeMarkerLocked(key, 7, 1); err != nil {
			t.Fatal(err)
		}
		restarted, err := NewManager(root, false)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, restarted)
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if !result.Resumed || result.CheckpointLoss || result.Epoch != 7 || result.LastSeq != 2 {
			t.Fatalf("lagging marker must resume cp and raise marker, got %+v", result)
		}
		marker, _ := readMarkerFile(t, root)
		if marker.Epoch != 7 || marker.LastSeq != 2 {
			t.Fatalf("marker not raised upward to cp: %+v", marker)
		}
	})
}

func TestB1DoubleLossDirectoryExistsDetectedAndFreshStartPositive(t *testing.T) {
	now := testTime()
	t.Run("fresh_start_negative", func(t *testing.T) {
		root := t.TempDir()
		manager, err := NewManager(root, false)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, manager)
		key := testKey()
		result, err := manager.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if !result.OpenedNewEpoch || result.Resumed || result.CheckpointLoss || result.PriorTailUnknown || result.Epoch != 7 || result.LastSeq != 0 {
			t.Fatalf("fresh first start must open configured epoch 7 cleanly, got %+v", result)
		}
		for _, event := range manager.Events() {
			if event.Event == "checkpoint_loss" || event.Event == "prior_tail_unknown" {
				t.Fatalf("fresh start emitted loss event: %+v", event)
			}
		}
		mustEventsContain(t, manager.Events(), "epoch_opened")
	})

	t.Run("directory_exists_both_files_deleted", func(t *testing.T) {
		root := t.TempDir()
		manager, err := NewManager(root, false)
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
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // 7/1
			t.Fatal(err)
		}
		cpPath, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
		if err := os.Remove(cpPath); err != nil {
			t.Fatal(err)
		}
		markerPath := filepath.Join(root, ".scope-state", "suricata", "suri-01", "alert.scope")
		if err := os.Remove(markerPath); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(filepath.Dir(cpPath)); err != nil || !info.IsDir() {
			t.Fatalf("checkpoint directory must still exist: %v", err)
		}
		restarted, err := NewManager(root, false)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, restarted)
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if result.Resumed || result.OpenedNewEpoch || !result.CheckpointLoss || !result.PriorTailUnknown || !result.FailClosed {
			t.Fatalf("existing directory with both files missing must fail closed as loss, got %+v", result)
		}
		if result.Epoch != 8 {
			t.Fatalf("double loss candidate epoch=%d want 8", result.Epoch)
		}
		mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
		if _, err := restarted.ResetScope(key, 7, now); err != nil {
			t.Fatalf("manual reset: %v", err)
		}
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		epoch, seq, err := restarted.NextSeq(key, "conn-2", now)
		if err != nil || epoch != 8 || seq != 1 {
			t.Fatalf("double loss next seq epoch=%d seq=%d err=%v (reused 7/1?)", epoch, seq, err)
		}
	})
}

func TestB1HostRebootFullRootLossPersistentHighWaterPreventsReuse(t *testing.T) {
	now := testTime()
	t.Run("full_tmpfs_root_loss_after_consumed_seq", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "run-xbits")
		hwRoot := newHighWaterRoot(t)
		manager, err := NewManagerWithHighWater(root, false, hwRoot)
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
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // 7/1
			t.Fatal(err)
		}
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // 7/2
			t.Fatal(err)
		}
		hwPath, err := HighWaterPath(hwRoot, key)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(hwPath)
		if err != nil {
			t.Fatalf("high-water file missing: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("high-water file mode=%o want 0600", info.Mode().Perm())
		}
		dirInfo, err := os.Stat(filepath.Dir(hwPath))
		if err != nil || dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("high-water dir mode=%v err=%v want 0700", dirInfo, err)
		}
		var raw map[string]any
		data, err := os.ReadFile(hwPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		expectedFields := []string{"schema_version", "probe_id", "iface", "engine", "instance_id", "stream", "epoch", "last_seq", "updated_at"}
		if len(raw) != len(expectedFields) {
			t.Fatalf("high-water metadata must contain only contract fields: %v", raw)
		}
		for _, field := range expectedFields {
			if _, ok := raw[field]; !ok {
				t.Fatalf("high-water missing field %s: %v", field, raw)
			}
		}
		if raw["epoch"].(float64) != 7 || raw["last_seq"].(float64) != 2 {
			t.Fatalf("high-water value=%v want epoch 7 last_seq 2", raw)
		}

		// Simulate host reboot / complete tmpfs root loss: remove the entire
		// /run/xbits checkpoint root, keep the persistent high-water store.
		if err := os.RemoveAll(root); err != nil {
			t.Fatal(err)
		}
		restarted, err := NewManagerWithHighWater(root, false, hwRoot)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, restarted)
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if result.Resumed || result.OpenedNewEpoch || !result.CheckpointLoss || !result.PriorTailUnknown || !result.FailClosed {
			t.Fatalf("full root loss must fail closed as loss via high-water, got %+v", result)
		}
		if result.Epoch != 8 {
			t.Fatalf("full root loss candidate epoch=%d want 8 (never reuse 7/2)", result.Epoch)
		}
		mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := restarted.NextSeq(key, "conn-2", now); !errors.Is(err, ErrFailClosed) {
			t.Fatalf("full root loss must refuse sends until reset, got %v", err)
		}
		if err := restarted.Release(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		if _, err := restarted.ResetScope(key, 7, now); err != nil {
			t.Fatalf("manual reset: %v", err)
		}
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		epoch, seq, err := restarted.NextSeq(key, "conn-2", now)
		if err != nil || epoch != 8 || seq != 1 {
			t.Fatalf("after full root loss next seq epoch=%d seq=%d err=%v", epoch, seq, err)
		}
		hw, found, err := LoadHighWater(hwRoot, key)
		if err != nil || !found || hw.Epoch != 8 || hw.LastSeq != 1 {
			t.Fatalf("high-water after recovery=%+v found=%v err=%v", hw, found, err)
		}
	})

	t.Run("fresh_start_creates_high_water_positive", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "run-xbits")
		hwRoot := newHighWaterRoot(t)
		manager, err := NewManagerWithHighWater(root, false, hwRoot)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, manager)
		key := testKey()
		result, err := manager.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if !result.OpenedNewEpoch || result.CheckpointLoss || result.Epoch != 7 {
			t.Fatalf("fresh start with high-water must be clean epoch 7, got %+v", result)
		}
		hw, found, err := LoadHighWater(hwRoot, key)
		if err != nil || !found || hw.Epoch != 7 || hw.LastSeq != 0 {
			t.Fatalf("fresh high-water=%+v found=%v err=%v", hw, found, err)
		}
		if err := manager.Acquire(key, "conn-1"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil {
			t.Fatal(err)
		}
		hw, _, _ = LoadHighWater(hwRoot, key)
		if hw.Epoch != 7 || hw.LastSeq != 1 {
			t.Fatalf("high-water after seq1=%+v", hw)
		}
	})

	t.Run("both_tmpfs_files_rolled_back_below_high_water", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "run-xbits")
		hwRoot := newHighWaterRoot(t)
		manager, err := NewManagerWithHighWater(root, false, hwRoot)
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
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // 7/1
			t.Fatal(err)
		}
		cpPath, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
		cpSnapshot, _ := os.ReadFile(cpPath)
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // 7/2
			t.Fatal(err)
		}
		// Roll back BOTH tmpfs checkpoint and .scope marker to 7/1; the
		// persistent high-water 7/2 must still catch the rollback.
		if err := os.WriteFile(cpPath, cpSnapshot, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := manager.writeScopeMarkerLocked(key, 7, 1); err != nil {
			t.Fatal(err)
		}
		restarted, err := NewManagerWithHighWater(root, false, hwRoot)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, restarted)
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatal(err)
		}
		if result.Resumed || result.OpenedNewEpoch || !result.CheckpointLoss || !result.FailClosed || result.Epoch != 8 {
			t.Fatalf("rollback below high-water must fail closed with candidate epoch 8, got %+v", result)
		}
		mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
		if _, err := restarted.ResetScope(key, 7, now); err != nil {
			t.Fatalf("manual reset: %v", err)
		}
		if err := restarted.Acquire(key, "conn-2"); err != nil {
			t.Fatal(err)
		}
		if epoch, seq, err := restarted.NextSeq(key, "conn-2", now); err != nil || epoch != 8 || seq != 1 {
			t.Fatalf("after rollback reset next seq epoch=%d seq=%d err=%v", epoch, seq, err)
		}
	})
}

func TestB1HighWaterCorruptPermissionsSymlinkAndRollbackFailClosed(t *testing.T) {
	now := testTime()
	setup := func(t *testing.T) (root, hwRoot string, key ScopeKey) {
		t.Helper()
		root = filepath.Join(t.TempDir(), "run-xbits")
		hwRoot = newHighWaterRoot(t)
		manager, err := NewManagerWithHighWater(root, false, hwRoot)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, manager)
		key = testKey()
		if _, err := manager.OpenScope(key, 7, now); err != nil {
			t.Fatal(err)
		}
		if err := manager.Acquire(key, "conn-1"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil {
			t.Fatal(err)
		}
		return root, hwRoot, key
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T, hwPath string)
	}{
		{"corrupt_json", func(t *testing.T, hwPath string) {
			if err := os.WriteFile(hwPath, []byte("not valid json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"too_wide_file_mode_0644", func(t *testing.T, hwPath string) {
			if err := os.Chmod(hwPath, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"too_wide_dir_mode_0755", func(t *testing.T, hwPath string) {
			if err := os.Chmod(filepath.Dir(hwPath), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink_file", func(t *testing.T, hwPath string) {
			data, err := os.ReadFile(hwPath)
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(filepath.Dir(hwPath), "target.json")
			if err := os.WriteFile(target, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(hwPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, hwPath); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, hwRoot, key := setup(t)
			hwPath, err := HighWaterPath(hwRoot, key)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, hwPath)
			restarted, err := NewManagerWithHighWater(root, false, hwRoot)
			if err != nil {
				t.Fatal(err)
			}
			initializeTestManager(t, restarted)
			result, err := restarted.OpenScope(key, 7, now)
			if err != nil {
				t.Fatalf("corrupt high-water must fail closed without panicking, got err=%v", err)
			}
			if !result.FailClosed || !result.CheckpointLoss || !result.PriorTailUnknown {
				t.Fatalf("corrupt high-water must fail closed with loss events, got %+v", result)
			}
			counters := restarted.Counters()
			if counters.HighWaterFailedTotal == 0 {
				t.Fatalf("high-water failure not counted: %+v", counters)
			}
			if status, ok := restarted.Status(key); !ok || !status.FailClosed {
				t.Fatalf("fail-closed high-water scope must be registered fail-closed: ok=%v status=%+v", ok, status)
			}
			mustEventsContain(t, restarted.Events(), "high_water_unavailable", "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
			if err := restarted.Acquire(key, "conn-2"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := restarted.NextSeq(key, "conn-2", now); !errors.Is(err, ErrFailClosed) {
				t.Fatalf("corrupt high-water must refuse sends until reset, got %v", err)
			}
			if err := restarted.Release(key, "conn-2"); err != nil {
				t.Fatal(err)
			}
		})
	}

	t.Run("monotonic_write_rejects_rollback", func(t *testing.T) {
		_, hwRoot, key := setup(t)
		err := SaveHighWater(hwRoot, key, HighWater{
			SchemaVersion: HighWaterSchemaVersion, ProbeID: key.ProbeID, Iface: key.Iface,
			Engine: key.Engine, InstanceID: key.InstanceID, Stream: key.Stream,
			Epoch: 7, LastSeq: 0, UpdatedAt: formatUpdatedAt(now),
		})
		if !errors.Is(err, ErrHighWaterRollback) {
			t.Fatalf("regressing high-water write err=%v want ErrHighWaterRollback", err)
		}
		hw, found, loadErr := LoadHighWater(hwRoot, key)
		if loadErr != nil || !found || hw.Epoch != 7 || hw.LastSeq != 1 {
			t.Fatalf("high-water changed after rejected rollback: %+v found=%v err=%v", hw, found, loadErr)
		}
	})
}

func TestB1NextSeqMarkerAndHighWaterWriteFailureFailClosedObservable(t *testing.T) {
	now := testTime()
	t.Run("marker_write_failure", func(t *testing.T) {
		root := t.TempDir()
		manager, err := NewManager(root, false)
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
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // 7/1
			t.Fatal(err)
		}
		// Block .scope-state with a regular file so marker + failclosed marker
		// writes fail after the checkpoint write succeeds.
		stateDir := filepath.Join(root, ".scope-state")
		if err := os.RemoveAll(stateDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stateDir, []byte("blocker"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := manager.NextSeq(key, "conn-1", now); !errors.Is(err, ErrMarkerWriteFail) {
			t.Fatalf("marker write failure err=%v want ErrMarkerWriteFail", err)
		}
		status, _ := manager.Status(key)
		if !status.FailClosed || status.LastSeq != 2 || status.CheckpointFailed != 0 {
			t.Fatalf("marker failure status=%+v", status)
		}
		if counters := manager.Counters(); counters.MarkerFailedTotal != 1 || counters.CheckpointFailedTotal != 0 {
			t.Fatalf("marker failure counters=%+v", counters)
		}
		mustEventsContain(t, manager.Events(), "marker_write_failed")
		if _, _, err := manager.NextSeq(key, "conn-1", now); !errors.Is(err, ErrFailClosed) {
			t.Fatalf("scope must reject new seq after marker failure, got %v", err)
		}
		// Restart with the checkpoint (7/2) intact but marker unreadable must
		// fail closed on marker write rather than silently resume.
		restarted, err := NewManager(root, false)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, restarted)
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatalf("restart with missing/corrupt marker: %v", err)
		}
		if !result.FailClosed || !result.CheckpointLoss || !result.PriorTailUnknown {
			t.Fatalf("restart with missing/corrupt marker must fail closed as loss, got %+v", result)
		}
		mustEventsContain(t, restarted.Events(), "checkpoint_loss", "prior_tail_unknown", "local_state_loss_alarm")
	})

	t.Run("high_water_write_failure", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "run-xbits")
		hwRoot := newHighWaterRoot(t)
		manager, err := NewManagerWithHighWater(root, false, hwRoot)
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
		if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil { // 7/1
			t.Fatal(err)
		}
		// Replace the high-water scope directory with a regular file so the
		// next persistent high-water write fails after checkpoint+marker save.
		leafDir := filepath.Join(hwRoot, key.Engine, key.InstanceID)
		if err := os.RemoveAll(leafDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(leafDir, []byte("blocker"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := manager.NextSeq(key, "conn-1", now); !errors.Is(err, ErrHighWaterWriteFail) {
			t.Fatalf("high-water write failure err=%v want ErrHighWaterWriteFail", err)
		}
		status, _ := manager.Status(key)
		if !status.FailClosed || status.LastSeq != 2 {
			t.Fatalf("high-water failure status=%+v", status)
		}
		if counters := manager.Counters(); counters.HighWaterFailedTotal != 1 {
			t.Fatalf("high-water failure counters=%+v", counters)
		}
		mustEventsContain(t, manager.Events(), "high_water_write_failed")
		if _, _, err := manager.NextSeq(key, "conn-1", now); !errors.Is(err, ErrFailClosed) {
			t.Fatalf("scope must reject new seq after high-water failure, got %v", err)
		}
		restarted, err := NewManagerWithHighWater(root, false, hwRoot)
		if err != nil {
			t.Fatal(err)
		}
		initializeTestManager(t, restarted)
		result, err := restarted.OpenScope(key, 7, now)
		if err != nil {
			t.Fatalf("restart with corrupt high-water path: %v", err)
		}
		if !result.FailClosed || !result.CheckpointLoss || !result.PriorTailUnknown {
			t.Fatalf("restart with corrupt high-water path must fail closed, got %+v", result)
		}
		mustEventsContain(t, restarted.Events(), "high_water_unavailable", "checkpoint_loss", "local_state_loss_alarm")
	})
}
