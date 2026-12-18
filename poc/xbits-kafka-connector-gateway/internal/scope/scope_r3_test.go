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

func TestR3CheckpointReplaceTruncateAndSymlinkFailClosed(t *testing.T) {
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
	// Rename a different inode over the checkpoint: identity mismatch.
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(path); !errors.Is(err, ErrInvalidCheckpoint) {
		t.Fatalf("renamed checkpoint inode must fail closed, got %v", err)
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
