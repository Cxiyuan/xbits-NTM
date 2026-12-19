package settings

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	platformtls "github.com/Cxiyuan/xbits-NTM/poc/platform-tls"
)

func TestSavePlatformIPAuditsOldNewAndReadsBack(t *testing.T) {
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	ctx := context.Background()
	var changes []PlatformIPAuditEvent
	svc.SetPlatformIPAuditSink(func(_ context.Context, event PlatformIPAuditEvent) error {
		changes = append(changes, event)
		return nil
	})
	first, err := svc.SavePlatformIP(ctx, Principal{ID: "admin"}, "2001:DB8::1")
	if err != nil {
		t.Fatalf("first save: %v", err)
	}
	if first.NewIP != "2001:db8::1" || first.OldIP != "" || first.Actor != "admin" {
		t.Fatalf("first change = %+v", first)
	}
	second, err := svc.SavePlatformIP(ctx, Principal{ID: "operator"}, "10.0.0.5")
	if err != nil {
		t.Fatalf("second save: %v", err)
	}
	if second.OldIP != "2001:db8::1" || second.NewIP != "10.0.0.5" {
		t.Fatalf("second change = %+v", second)
	}
	if len(changes) != 4 || changes[2].OldIP != "2001:db8::1" || changes[2].NewIP != "10.0.0.5" {
		t.Fatalf("audit changes = %+v", changes)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Platform.PlatformIP == nil || *snapshot.Platform.PlatformIP != "10.0.0.5" || snapshot.Platform.PlatformIPUpdatedAt == nil {
		t.Fatalf("platform IP snapshot = %+v", snapshot.Platform)
	}
	if got, err := svc.SavedPlatformIP(ctx); err != nil || got != "10.0.0.5" {
		t.Fatalf("SavedPlatformIP = %q, %v", got, err)
	}
}

func TestSavePlatformIPAuditFailureLeavesStateUnchanged(t *testing.T) {
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	ctx := context.Background()
	svc.SetPlatformIPAuditSink(func(context.Context, PlatformIPAuditEvent) error { return nil })
	if _, err := svc.SavePlatformIP(ctx, Principal{ID: "admin"}, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	before, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetPlatformIPAuditSink(func(context.Context, PlatformIPAuditEvent) error { return errors.New("ledger down") })
	if _, err := svc.SavePlatformIP(ctx, Principal{ID: "admin"}, "10.0.0.6"); !errors.Is(err, ErrPlatformIPAuditUnavailable) {
		t.Fatalf("audit failure error = %v", err)
	}
	after, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before.Platform.PlatformIP == nil || after.Platform.PlatformIP == nil || *before.Platform.PlatformIP != *after.Platform.PlatformIP {
		t.Fatalf("failed audit changed platform IP: before=%+v after=%+v", before.Platform, after.Platform)
	}
	if before.Platform.PlatformIPUpdatedAt == nil || after.Platform.PlatformIPUpdatedAt == nil || !before.Platform.PlatformIPUpdatedAt.Equal(*after.Platform.PlatformIPUpdatedAt) {
		t.Fatalf("failed audit changed update time: before=%+v after=%+v", before.Platform.PlatformIPUpdatedAt, after.Platform.PlatformIPUpdatedAt)
	}
}

func TestSavePlatformIPWithoutAuditFailsClosed(t *testing.T) {
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	if _, err := svc.SavePlatformIP(context.Background(), Principal{ID: "admin"}, "10.0.0.5"); !errors.Is(err, ErrPlatformIPAuditUnavailable) {
		t.Fatalf("missing audit sink error = %v", err)
	}
	if _, err := svc.SavedPlatformIP(context.Background()); !errors.Is(err, ErrPlatformIPNotConfigured) {
		t.Fatalf("SavedPlatformIP without save error = %v", err)
	}
}

func TestSavePlatformIPRejectsInvalidLiterals(t *testing.T) {
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	svc.SetPlatformIPAuditSink(func(context.Context, PlatformIPAuditEvent) error { return nil })
	for _, value := range []string{"platform.example", "10.0.0.5:9092", "10.0.0.5/24", "2001:db8::1%eth0", "not-an-ip",
		"0.0.0.0", "::", "224.0.0.1", "255.255.255.255", "127.0.0.1", "::1", "fe80::1", "169.254.1.1"} {
		if _, err := svc.SavePlatformIP(context.Background(), Principal{ID: "admin"}, value); err == nil {
			t.Fatalf("invalid platform IP %q accepted", value)
		}
	}
	if _, err := svc.SavePlatformIP(context.Background(), Principal{ID: "admin"}, ""); err != nil {
		t.Fatalf("explicit clear must be accepted: %v", err)
	}
	if _, err := svc.SavedPlatformIP(context.Background()); !errors.Is(err, ErrPlatformIPNotConfigured) {
		t.Fatalf("cleared platform IP error = %v", err)
	}
}

func TestSavePlatformIPResultAuditFailureRollsBackExactBytes(t *testing.T) {
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	ctx := context.Background()
	svc.SetPlatformIPAuditSink(func(context.Context, PlatformIPAuditEvent) error { return nil })
	if _, err := svc.SavePlatformIP(ctx, Principal{ID: "admin"}, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	path := svc.platformIPFile()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetPlatformIPAuditSink(func(_ context.Context, event PlatformIPAuditEvent) error {
		if event.Phase == PlatformIPAuditResult {
			return errors.New("result ledger down")
		}
		return nil
	})
	if _, err := svc.SavePlatformIP(ctx, Principal{ID: "admin"}, "10.0.0.6"); !errors.Is(err, ErrPlatformIPAuditUnavailable) {
		t.Fatalf("result audit failure = %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("rollback bytes differ: before=%q after=%q", before, after)
	}
	if got, err := svc.SavedPlatformIP(ctx); err != nil || got != "10.0.0.5" {
		t.Fatalf("rollback value = %q, %v", got, err)
	}
}

func TestSavePlatformIPBusyReturnsConflictWithoutQueueing(t *testing.T) {
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	svc.SetPlatformIPAuditSink(func(context.Context, PlatformIPAuditEvent) error { return nil })
	path := svc.platformIPFile()
	unlock, err := lockPlatformIPFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := svc.SavePlatformIP(context.Background(), Principal{ID: "admin"}, "10.0.0.5"); !errors.Is(err, ErrPlatformIPBusy) {
		t.Fatalf("busy save error = %v", err)
	}
}

func TestPlatformIPFileIsAtomicAndReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "platform-tls", "platform-ip")
	if _, err := platformtls.WriteAtomic(path, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("platform IP mode = %o", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm()&0o022 != 0 {
		t.Fatalf("platform IP dir is group/world writable: %o", dirInfo.Mode().Perm())
	}
	value, _, err := platformtls.ReadFile(path)
	if err != nil || value != "10.0.0.5" {
		t.Fatalf("ReadFile = %q, %v", value, err)
	}
	if _, err := platformtls.WriteAtomic(path, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := platformtls.ReadFile(path); !errors.Is(err, platformtls.ErrPlatformIPNotSet) {
		t.Fatalf("cleared file error = %v", err)
	}
}

func TestSavePlatformIPRollbackFailureReturnsIndeterminate(t *testing.T) {
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	ctx := context.Background()
	svc.SetPlatformIPAuditSink(func(context.Context, PlatformIPAuditEvent) error { return nil })
	if _, err := svc.SavePlatformIP(ctx, Principal{ID: "admin"}, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	path := svc.platformIPFile()
	svc.SetPlatformIPAuditSink(func(_ context.Context, event PlatformIPAuditEvent) error {
		if event.Phase == PlatformIPAuditResult {
			_ = os.Remove(path)
			_ = os.Mkdir(path, 0o755)
			_ = os.WriteFile(filepath.Join(path, "keep"), []byte("x"), 0o600)
			return errors.New("result ledger down")
		}
		return nil
	})
	_, err := svc.SavePlatformIP(ctx, Principal{ID: "admin"}, "10.0.0.6")
	var incomplete *PlatformIPAuditIncompleteError
	if !errors.As(err, &incomplete) || incomplete.Reconcile == "" {
		t.Fatalf("rollback failure error = %v", err)
	}
}
