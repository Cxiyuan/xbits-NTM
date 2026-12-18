package suppress

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProtectedOverrideActiveRejectsUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	regular := filepath.Join(dir, "override")
	if err := os.WriteFile(regular, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !protectedOverrideActive(regular, now, 0) {
		t.Fatal("regular root/euid-owned 0600 file must be active")
	}

	symlink := filepath.Join(dir, "override-link")
	if err := os.Symlink(regular, symlink); err != nil {
		t.Fatal(err)
	}
	if protectedOverrideActive(symlink, now, 0) {
		t.Fatal("symlink override must be rejected")
	}

	nonRegular := filepath.Join(dir, "override-dir")
	if err := os.Mkdir(nonRegular, 0o700); err != nil {
		t.Fatal(err)
	}
	if protectedOverrideActive(nonRegular, now, 0) {
		t.Fatal("non-regular override must be rejected")
	}

	writable := filepath.Join(dir, "override-writable")
	if err := os.WriteFile(writable, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o666); err != nil {
		t.Fatal(err)
	}
	if protectedOverrideActive(writable, now, 0) {
		t.Fatal("group/other-writable override must be rejected")
	}

	if err := os.Chtimes(regular, now, now); err != nil {
		t.Fatal(err)
	}
	if protectedOverrideActive(regular, now.Add(31*time.Second), 30*time.Second) {
		t.Fatal("expired heartbeat override must be rejected")
	}

	if os.Geteuid() == 0 {
		foreign := filepath.Join(dir, "override-foreign")
		if err := os.WriteFile(foreign, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(foreign, 1, 1); err != nil {
			t.Fatal(err)
		}
		if protectedOverrideActive(foreign, now, 0) {
			t.Fatal("foreign-owned override must be rejected")
		}
	}
}

func TestControlRuntimeSyncOnceExpiresTTLMonotonically(t *testing.T) {
	table := NewTable(Options{MaxEntries: 10})
	entry := Entry{
		SuppressionID: "22222222-2222-4222-8222-222222222222",
		Unit:          "rule_tuple", SID: 2100101, Rev: 1,
		Tuple:        Tuple{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Protocol: "tcp"},
		MonoDeadline: 10,
	}
	if err := table.SeedActive([]Entry{entry}); err != nil {
		t.Fatal(err)
	}
	runtime, err := NewControlRuntime(ControlRuntimeOptions{
		Table:          table,
		Now:            func() time.Time { return time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) },
		MonoNow:        func() int64 { return 9 },
		ExpireInterval: time.Hour, OverridePollInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime.SyncOnce()
	if table.ActiveCount() != 1 {
		t.Fatalf("TTL boundary must not expire early, active=%d", table.ActiveCount())
	}
	runtime, err = NewControlRuntime(ControlRuntimeOptions{
		Table:          table,
		Now:            func() time.Time { return time.Date(2026, 12, 18, 10, 0, 1, 0, time.UTC) },
		MonoNow:        func() int64 { return 10 },
		ExpireInterval: time.Hour, OverridePollInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime.SyncOnce()
	if table.ActiveCount() != 0 {
		t.Fatalf("monotonic TTL expiry must remove entry at/after deadline, active=%d", table.ActiveCount())
	}
}
