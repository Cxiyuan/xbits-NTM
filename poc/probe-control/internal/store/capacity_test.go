package store

import (
	"errors"
	"slices"
	"testing"
)

func TestCapacityRecordThresholds(t *testing.T) {
	cases := []struct {
		name       string
		count      int
		addingNew  bool
		wantLevel  CapacityLevel
		wantAccept bool
		wantReason CapacityReason
	}{
		{"below_warning", RecordsWarningCount - 1, true, CapacityOK, true, ""},
		{"warning_boundary", RecordsWarningCount, true, CapacityWarning, true, ReasonRecordsWarning},
		{"critical_boundary", RecordsCriticalCount, true, CapacityCritical, true, ReasonRecordsCritical},
		{"max_existing_update_allowed", RecordsMaxCount, false, CapacityBlocked, true, ""},
		{"max_new_command_id_blocked", RecordsMaxCount, true, CapacityBlocked, false, ReasonRecordsFull},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := EvaluateCapacity(CapacityInput{
				RecordCount:        tc.count,
				AddingNewCommandID: tc.addingNew,
			})
			if d.RecordsLevel != tc.wantLevel {
				t.Fatalf("level = %q, want %q", d.RecordsLevel, tc.wantLevel)
			}
			if d.AcceptNewState != tc.wantAccept {
				t.Fatalf("accept = %v, want %v", d.AcceptNewState, tc.wantAccept)
			}
			if d.ApplyNewRevision != tc.wantAccept {
				t.Fatalf("apply = %v, want %v", d.ApplyNewRevision, tc.wantAccept)
			}
			if tc.wantReason != "" && !slices.Contains(d.Reasons, tc.wantReason) {
				t.Fatalf("reasons %v missing %q", d.Reasons, tc.wantReason)
			}
			if tc.count >= RecordsCriticalCount && tc.addingNew && tc.count < RecordsMaxCount && d.AlertStorageDegraded {
				t.Fatal("record pressure must not masquerade as storage degraded alert")
			}
		})
	}
}

func TestCapacityHistoryThresholdsAndCarryForward(t *testing.T) {
	cases := []struct {
		name       string
		count      int
		addingNew  bool
		wantLevel  CapacityLevel
		wantAccept bool
		wantReason CapacityReason
	}{
		{"below_warning", HistoryWarningCount - 1, true, CapacityOK, true, ""},
		{"warning_boundary", HistoryWarningCount, true, CapacityWarning, true, ReasonHistoryWarning},
		{"critical_boundary", HistoryCriticalCount, true, CapacityCritical, true, ReasonHistoryCritical},
		{"max_carry_forward_allowed", HistoryMaxCount, false, CapacityBlocked, true, ""},
		{"max_new_entry_blocked", HistoryMaxCount, true, CapacityBlocked, false, ReasonHistoryFull},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := EvaluateCapacity(CapacityInput{
				HistoryCount:       tc.count,
				AddingHistoryEntry: tc.addingNew,
			})
			if d.HistoryLevel != tc.wantLevel {
				t.Fatalf("level = %q, want %q", d.HistoryLevel, tc.wantLevel)
			}
			if d.AcceptNewState != tc.wantAccept {
				t.Fatalf("accept = %v, want %v", d.AcceptNewState, tc.wantAccept)
			}
			if tc.wantReason != "" && !slices.Contains(d.Reasons, tc.wantReason) {
				t.Fatalf("reasons %v missing %q", d.Reasons, tc.wantReason)
			}
		})
	}
}

func TestCapacityStorageThresholdsSmallQuota(t *testing.T) {
	const quota = int64(1000)
	cases := []struct {
		name             string
		bytes            int64
		wantLevel        CapacityLevel
		wantAlert        bool
		wantAccept       bool
		wantCursor       bool
		wantDrain        bool
		wantReason       CapacityReason
		wantUsagePercent int64
	}{
		{"below_80", 799, CapacityOK, false, true, true, true, "", 79},
		{"at_80_warning", 800, CapacityWarning, true, true, true, true, ReasonStorageWarning, 80},
		{"below_90", 899, CapacityWarning, true, true, true, true, ReasonStorageWarning, 89},
		{"at_90_backpressure", 900, CapacityCritical, true, false, true, true, ReasonStorageBackpressure, 90},
		{"below_100", 999, CapacityCritical, true, false, true, true, ReasonStorageBackpressure, 99},
		{"at_100_full", 1000, CapacityBlocked, true, false, false, true, ReasonStorageFull, 100},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := EvaluateCapacity(CapacityInput{DirBytes: tc.bytes, QuotaBytes: quota})
			if d.StorageLevel != tc.wantLevel {
				t.Fatalf("level = %q, want %q", d.StorageLevel, tc.wantLevel)
			}
			if d.AlertStorageDegraded != tc.wantAlert {
				t.Fatalf("alert = %v, want %v", d.AlertStorageDegraded, tc.wantAlert)
			}
			if d.AcceptNewState != tc.wantAccept || d.ApplyNewRevision != tc.wantAccept {
				t.Fatalf("accept/apply = %v/%v, want %v", d.AcceptNewState, d.ApplyNewRevision, tc.wantAccept)
			}
			if d.AdvancePublishedCursor != tc.wantCursor {
				t.Fatalf("cursor advance = %v, want %v", d.AdvancePublishedCursor, tc.wantCursor)
			}
			if d.DrainExistingAudit != tc.wantDrain {
				t.Fatalf("drain = %v, want %v", d.DrainExistingAudit, tc.wantDrain)
			}
			if tc.wantReason != "" && !slices.Contains(d.Reasons, tc.wantReason) {
				t.Fatalf("reasons %v missing %q", d.Reasons, tc.wantReason)
			}
			if d.UsagePercent != tc.wantUsagePercent {
				t.Fatalf("usage = %d, want %d", d.UsagePercent, tc.wantUsagePercent)
			}
		})
	}
}

func TestCapacityDefaultQuotaIs256MiB(t *testing.T) {
	if DefaultDirQuotaBytes != 256*1024*1024 {
		t.Fatalf("default quota = %d", DefaultDirQuotaBytes)
	}
	mib := int64(1024 * 1024)
	warnBytes := (DefaultDirQuotaBytes*80 + 99) / 100
	backpressureBytes := (DefaultDirQuotaBytes*90 + 99) / 100
	cases := []struct {
		bytes  int64
		level  CapacityLevel
		accept bool
		cursor bool
	}{
		{warnBytes - 1, CapacityOK, true, true},
		{warnBytes, CapacityWarning, true, true},
		{backpressureBytes - 1, CapacityWarning, true, true},
		{backpressureBytes, CapacityCritical, false, true},
		{DefaultDirQuotaBytes - 1, CapacityCritical, false, true},
		{DefaultDirQuotaBytes, CapacityBlocked, false, false},
	}
	_ = mib
	for _, tc := range cases {
		d := EvaluateCapacity(CapacityInput{DirBytes: tc.bytes})
		if d.StorageLevel != tc.level || d.AcceptNewState != tc.accept || d.AdvancePublishedCursor != tc.cursor {
			t.Fatalf("bytes=%d got level=%q accept=%v cursor=%v usage=%d", tc.bytes, d.StorageLevel, d.AcceptNewState, d.AdvancePublishedCursor, d.UsagePercent)
		}
	}
}

func TestCapacitySizeErrorFailsClosed(t *testing.T) {
	d := EvaluateCapacity(CapacityInput{SizeErr: errors.New("stat denied")})
	if d.StorageLevel != CapacityBlocked {
		t.Fatalf("level = %q", d.StorageLevel)
	}
	if d.AcceptNewState || d.ApplyNewRevision || d.AdvancePublishedCursor {
		t.Fatalf("size error must block new state/apply/cursor: %+v", d)
	}
	if !d.DrainExistingAudit {
		t.Fatal("existing audit should still be drainable")
	}
	if !slices.Contains(d.Reasons, ReasonStorageStatUnavailable) {
		t.Fatalf("reasons = %v", d.Reasons)
	}
}
