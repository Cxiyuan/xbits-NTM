package settings

import (
	"context"
	"errors"
	"testing"
)

func TestSavePlatformIPAuditsOldNewAndReadsBack(t *testing.T) {
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	ctx := context.Background()
	var changes []PlatformIPChange
	svc.SetPlatformIPAuditSink(func(_ context.Context, change PlatformIPChange) error {
		changes = append(changes, change)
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
	if len(changes) != 2 || changes[1].OldIP != "2001:db8::1" || changes[1].NewIP != "10.0.0.5" {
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
	svc.SetPlatformIPAuditSink(func(context.Context, PlatformIPChange) error { return nil })
	if _, err := svc.SavePlatformIP(ctx, Principal{ID: "admin"}, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	before, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetPlatformIPAuditSink(func(context.Context, PlatformIPChange) error { return errors.New("ledger down") })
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
	svc.SetPlatformIPAuditSink(func(context.Context, PlatformIPChange) error { return nil })
	for _, value := range []string{"", "platform.example", "10.0.0.5:9092", "10.0.0.5/24", "2001:db8::1%eth0", "not-an-ip"} {
		if _, err := svc.SavePlatformIP(context.Background(), Principal{ID: "admin"}, value); err == nil {
			t.Fatalf("invalid platform IP %q accepted", value)
		}
	}
}
