package scope

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCheckpointPathShapeMatchesContractPattern(t *testing.T) {
	path, err := CheckpointPath("/run/xbits", "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatalf("path: %v", err)
	}
	const want = "/run/xbits/suricata/suri-01/alert.json"
	if path != want {
		t.Fatalf("checkpoint path=%q want %q", path, want)
	}
}

func TestScopeSerialAndIndependentStreams(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	alert := ScopeKey{ProbeID: "probe-review-01", Iface: "eth0", Engine: "suricata", InstanceID: "suri-01", Stream: "alert"}
	eve := ScopeKey{ProbeID: "probe-review-01", Iface: "eth0", Engine: "suricata", InstanceID: "suri-01", Stream: "eve"}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if _, err := manager.OpenScope(alert, 7, now); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.OpenScope(eve, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(alert, "alert-conn"); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(eve, "eve-conn"); err != nil {
		t.Fatal(err)
	}

	// Same scope second connection -> busy, no seq allocation, old conn works.
	if err := manager.Acquire(alert, "second-conn"); !errors.Is(err, ErrBusy) {
		t.Fatalf("second alert connection must be busy, got %v", err)
	}
	status, _ := manager.Status(alert)
	if status.BusyRejectTotal != 1 || status.LastSeq != 0 {
		t.Fatalf("busy rejection status=%+v", status)
	}
	epochA, seqA, err := manager.NextSeq(alert, "alert-conn", now)
	if err != nil || epochA != 7 || seqA != 1 {
		t.Fatalf("alert seq1 epoch=%d seq=%d err=%v", epochA, seqA, err)
	}
	_, seqA, err = manager.NextSeq(alert, "alert-conn", now)
	if err != nil || seqA != 2 {
		t.Fatalf("alert seq2=%d err=%v", seqA, err)
	}
	// eve stream has its own independent seq scope starting at 1.
	epochE, seqE, err := manager.NextSeq(eve, "eve-conn", now)
	if err != nil || epochE != 7 || seqE != 1 {
		t.Fatalf("eve seq1 epoch=%d seq=%d err=%v", epochE, seqE, err)
	}

	alertPath, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
	evePath, _ := CheckpointPath(root, "suricata", "suri-01", "eve")
	alertCP, err := LoadCheckpoint(alertPath)
	if err != nil || alertCP.LastSeq != 2 || alertCP.Stream != "alert" {
		t.Fatalf("alert checkpoint=%+v err=%v", alertCP, err)
	}
	eveCP, err := LoadCheckpoint(evePath)
	if err != nil || eveCP.LastSeq != 1 || eveCP.Stream != "eve" {
		t.Fatalf("eve checkpoint=%+v err=%v", eveCP, err)
	}
	if alertPath == evePath {
		t.Fatal("alert/eve must not share a checkpoint path")
	}

	// Atomic write leaves no temp files and always leaves a parseable checkpoint.
	for i := 0; i < 5; i++ {
		if _, _, err := manager.NextSeq(alert, "alert-conn", now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
		if cp, err := LoadCheckpoint(alertPath); err != nil || cp.LastSeq != int64(3+i) {
			t.Fatalf("checkpoint after atomic write %d: %+v err=%v", i, cp, err)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(alertPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "alert.json" && entry.Name() != "eve.json" {
			t.Fatalf("unexpected file left in checkpoint directory: %s", entry.Name())
		}
	}

	// Release then reconnect continues strict seq+1 on same epoch.
	if err := manager.Release(alert, "alert-conn"); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(alert, "alert-conn-2"); err != nil {
		t.Fatal(err)
	}
	_, seqA, err = manager.NextSeq(alert, "alert-conn-2", now)
	if err != nil || seqA != 8 {
		t.Fatalf("seq after reconnect=%d err=%v", seqA, err)
	}
}

func TestScopeFailClosedThenNewEpochRecovery(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := ScopeKey{ProbeID: "probe-review-01", Iface: "eth0", Engine: "zeek", InstanceID: "zeek-01", Stream: "meta"}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if _, err := manager.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(root, "zeek", "zeek-01")
	if err := os.RemoveAll(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blocker, []byte("blocker"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.NextSeq(key, "conn-1", now); !errors.Is(err, ErrCheckpointWriteFail) {
		t.Fatalf("expected checkpoint write failure, got %v", err)
	}
	// Fail-closed stream rejects further seq allocation until a new epoch.
	if _, _, err := manager.NextSeq(key, "conn-1", now); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("expected fail-closed error, got %v", err)
	}
	// Recover on a new epoch: release connection, restore filesystem, open new epoch.
	if err := manager.Release(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := manager.OpenNewEpoch(key, 8, now); err != nil {
		t.Fatalf("open new epoch: %v", err)
	}
	if err := manager.Acquire(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	epoch, seq, err := manager.NextSeq(key, "conn-2", now)
	if err != nil || epoch != 8 || seq != 1 {
		t.Fatalf("new epoch first seq epoch=%d seq=%d err=%v", epoch, seq, err)
	}
}
