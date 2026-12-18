package scope

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func TestR3CheckpointContractMatchesGatewayRouting(t *testing.T) {
	r3 := os.Getenv("XBITS_R3_PACKAGE")
	if r3 == "" {
		r3 = "/root/xbits-NTM/local-docs/research/item105-v0.7-impl-acceptance-pack-v1"
	}
	data, err := os.ReadFile(filepath.Join(r3, "gateway-routing-v0.7.json"))
	if err != nil {
		t.Skipf("r3 package not available: %v", err)
	}
	var doc struct {
		SequenceReconciliation struct {
			Checkpoint struct {
				Scope           []string `json:"scope"`
				PathPattern     string   `json:"path_pattern"`
				Filesystem      string   `json:"filesystem"`
				ContentFields   []string `json:"content_fields"`
				ContainsPayload bool     `json:"contains_payload"`
			} `json:"checkpoint"`
		} `json:"sequence_reconciliation"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	cp := doc.SequenceReconciliation.Checkpoint
	if cp.PathPattern != "/run/xbits/<engine>/<instance_id>/<stream>.json" || cp.Filesystem != "tmpfs" || cp.ContainsPayload {
		t.Fatalf("r3 checkpoint contract drift: %+v", cp)
	}
	if !reflect.DeepEqual(cp.ContentFields, []string{"schema", "engine", "instance_id", "stream", "epoch", "last_seq", "updated_at"}) {
		t.Fatalf("r3 checkpoint fields drift: %v", cp.ContentFields)
	}
	if !reflect.DeepEqual(cp.Scope, []string{"engine", "instance_id", "stream"}) {
		t.Fatalf("r3 checkpoint scope drift: %v", cp.Scope)
	}
	path, err := CheckpointPath("/run/xbits", "suricata", "suri-01", "alert")
	if err != nil || path != "/run/xbits/suricata/suri-01/alert.json" {
		t.Fatalf("path=%q err=%v", path, err)
	}
}

func checkpointInode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("stat_t unavailable")
	}
	return stat.Ino
}

func TestR3CheckpointMissingButIdentityPresentIsLoss(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := testKey()
	now := testTime()
	if _, err := manager.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	path, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(path); !errors.Is(err, ErrInvalidCheckpoint) {
		t.Fatalf("missing checkpoint with identity must fail closed, got %v", err)
	}
}

func TestR3CheckpointDeleteRebuildGetsNewInodeAndIdentity(t *testing.T) {
	root := t.TempDir()
	path, err := CheckpointPath(root, "suricata", "suri-01", "alert")
	if err != nil {
		t.Fatal(err)
	}
	now := testTime()
	cp := Checkpoint{Schema: CheckpointSchemaV1, Engine: "suricata", InstanceID: "suri-01", Stream: "alert", Epoch: 1, LastSeq: 1, UpdatedAt: formatUpdatedAt(now)}
	if err := SaveCheckpoint(path, cp); err != nil {
		t.Fatal(err)
	}
	firstInode := checkpointInode(t, path)
	identityPath := checkpointIdentityPath(path)
	idInfo, err := os.Stat(identityPath)
	if err != nil || !os.SameFile(mustStat(t, path), idInfo) {
		t.Fatalf("checkpoint identity link missing or different inode: err=%v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// The identity hardlink pins the removed inode, so rebuilding must allocate
	// a new inode instead of silently reusing the deleted one.
	if err := SaveCheckpoint(path, cp); err != nil {
		t.Fatal(err)
	}
	secondInode := checkpointInode(t, path)
	if firstInode == secondInode {
		t.Fatalf("deleted checkpoint rebuilt with reused inode %d", firstInode)
	}
	if _, err := LoadCheckpoint(path); err != nil {
		t.Fatalf("rebuilt checkpoint must load: %v", err)
	}
}

func TestR3CheckpointReplaceAdoptsTruncateAndSymlinkFailClosed(t *testing.T) {
	root := t.TempDir()
	path, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
	now := testTime()
	cp := Checkpoint{Schema: CheckpointSchemaV1, Engine: "suricata", InstanceID: "suri-01", Stream: "alert", Epoch: 7, LastSeq: 2, UpdatedAt: formatUpdatedAt(now)}
	if err := SaveCheckpoint(path, cp); err != nil {
		t.Fatal(err)
	}
	snapshot, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(root, "old-checkpoint.json")
	if err := os.WriteFile(backup, snapshot, 0o600); err != nil {
		t.Fatal(err)
	}
	// Rename a different inode over the checkpoint: PM-approved completed
	// state is automatic adoption with a checkpoint_identity_adopted audit.
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(path); err != nil {
		t.Fatalf("renamed checkpoint must stay readable for adoption, got %v", err)
	}
	adopted, err := adoptCheckpointIdentity(path)
	if err != nil || !adopted {
		t.Fatalf("different inode must auto-adopt, adopted=%v err=%v", adopted, err)
	}
	if _, err := LoadCheckpoint(path); err != nil {
		t.Fatalf("adopted checkpoint must load: %v", err)
	}
	// Restore a valid checkpoint and truncate in place: parse/rollback is
	// rejected, never silently accepted.
	_ = os.Remove(path)
	_ = os.Remove(checkpointIdentityPath(path))
	if err := SaveCheckpoint(path, cp); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(path); !errors.Is(err, ErrInvalidCheckpoint) {
		t.Fatalf("truncated checkpoint must fail closed, got %v", err)
	}
	// Symlink at the checkpoint path is never followed.
	_ = os.Remove(checkpointIdentityPath(path))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target.json")
	if err := os.WriteFile(target, snapshot, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(path); !errors.Is(err, ErrInvalidCheckpoint) {
		t.Fatalf("symlink checkpoint must fail closed, got %v", err)
	}
}

func mustStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestR3CheckpointIdentityPublishFailureRemovesStaleIdentity(t *testing.T) {
	root := t.TempDir()
	path, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
	now := testTime()
	base := Checkpoint{Schema: CheckpointSchemaV1, Engine: "suricata", InstanceID: "suri-01", Stream: "alert", Epoch: 7, LastSeq: 1, UpdatedAt: formatUpdatedAt(now)}
	if err := SaveCheckpoint(path, base); err != nil {
		t.Fatal(err)
	}
	restore := checkpointIdentityPublish
	checkpointIdentityPublish = func(string) error { return errors.New("injected identity publish failure") }
	defer func() { checkpointIdentityPublish = restore }()
	next := base
	next.LastSeq = 2
	if err := SaveCheckpoint(path, next); err == nil {
		t.Fatal("identity publish failure must be reported")
	}
	if _, err := os.Lstat(checkpointIdentityPath(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed identity publish must remove stale identity, err=%v", err)
	}
	if cp, err := LoadCheckpoint(path); err != nil || cp.LastSeq != 2 {
		t.Fatalf("new checkpoint must remain loadable as legacy after identity removal: %+v err=%v", cp, err)
	}
	if _, err := adoptCheckpointIdentity(path); err != nil {
		t.Fatalf("restart identity adoption failed: %v", err)
	}
	if _, err := LoadCheckpoint(path); err != nil {
		t.Fatalf("adopted checkpoint identity must load: %v", err)
	}
}

func TestR3ResetScopeSucceedsAfterIdentityPublishFailure(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := testKey()
	now := testTime()
	if _, err := manager.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil {
		t.Fatal(err)
	}
	restore := checkpointIdentityPublish
	checkpointIdentityPublish = func(string) error { return errors.New("injected identity publish failure") }
	if _, _, err := manager.NextSeq(key, "conn-1", now); !errors.Is(err, ErrCheckpointWriteFail) {
		t.Fatalf("identity publish failure err=%v want ErrCheckpointWriteFail", err)
	}
	checkpointIdentityPublish = restore
	if err := manager.Release(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ResetScope(key, 7, now); err != nil {
		t.Fatalf("ResetScope after identity failure must succeed: %v", err)
	}
	if err := manager.Acquire(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.NextSeq(key, "conn-2", now); err != nil {
		t.Fatalf("send after reset must succeed: %v", err)
	}
}

func TestR3CheckpointIdentityAdoptionEmitsAuditEvent(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := testKey()
	now := testTime()
	if _, err := manager.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.NextSeq(key, "conn-1", now); err != nil {
		t.Fatal(err)
	}
	path, _ := CheckpointPath(root, "suricata", "suri-01", "alert")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	replacement := path + ".replacement"
	if err := os.WriteFile(replacement, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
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
	if !result.Resumed || result.FailClosed {
		t.Fatalf("different-inode completed state must resume after adoption, got %+v", result)
	}
	mustEventsContain(t, restarted.Events(), "checkpoint_identity_adopted")
}

func TestR3CheckpointDirSyncFailureFailClosesOnRestart(t *testing.T) {
	root := t.TempDir()
	manager, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, manager)
	key := testKey()
	now := testTime()
	if _, err := manager.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := manager.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	restore := checkpointDirSync
	checkpointDirSync = func(string) error { return errors.New("injected power-loss dir sync failure") }
	defer func() { checkpointDirSync = restore }()
	if _, _, err := manager.NextSeq(key, "conn-1", now); !errors.Is(err, ErrCheckpointWriteFail) {
		t.Fatalf("dir sync failure err=%v want ErrCheckpointWriteFail", err)
	}
	status, _ := manager.Status(key)
	if !status.FailClosed {
		t.Fatal("dir sync failure must fail closed")
	}
	checkpointDirSync = restore
	restarted, err := NewManager(root, false)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestManager(t, restarted)
	result, err := restarted.OpenScope(key, 7, now)
	if err != nil {
		t.Fatal(err)
	}
	if !result.FailClosed || !result.CheckpointLoss || !result.PriorTailUnknown {
		t.Fatalf("restart after dir sync failure must stay fail-closed, got %+v", result)
	}
}
