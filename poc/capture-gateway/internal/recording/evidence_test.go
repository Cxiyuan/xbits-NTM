package recording

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func evidenceTuple() suppress.Tuple {
	return suppress.Tuple{
		SrcIP: "10.0.0.10", SrcPort: suppress.NullablePort{Set: true, Value: 54321},
		DstIP: "10.0.0.20", DstPort: suppress.NullablePort{Set: true, Value: 443},
		Protocol: suppress.ProtoTCP,
	}
}

func evidenceTableWithEntry() *suppress.Table {
	table := suppress.NewTable(suppress.Options{
		Scope:      suppress.Scope{Engine: "recorder", ProbeID: "probe-review-01", Iface: "eth0"},
		MaxEntries: 4096,
	})
	_ = table.SeedActive([]suppress.Entry{{
		SuppressionID: "22222222-2222-4222-8222-222222222222",
		Unit:          suppress.UnitRuleTuple,
		SID:           2100101,
		Rev:           1,
		Tuple:         evidenceTuple(),
		State:         "active",
		ReasonCode:    "R_FALSE_POSITIVE_WEB_SCANNER",
		Epoch:         7,
		Seq:           101,
		MonoDeadline:  int64(3600) * int64(time.Second),
	}})
	return table
}

func TestEvidenceRecorderSuppressedCreatesNoPcapAndCountsConserve(t *testing.T) {
	dir := t.TempDir()
	table := evidenceTableWithEntry()
	recorder, err := NewEvidenceRecorder(filepath.Join(dir, "evidence"), table,
		suppress.Scope{Engine: "recorder", ProbeID: "probe-review-01", Iface: "eth0"}, 7, 262144, 1<<20)
	if err != nil {
		t.Fatalf("new evidence recorder: %v", err)
	}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	recorder.SetClock(func() time.Time { return now }, func() int64 { return 0 })
	frames := []EvidenceFrame{{Timestamp: now, Data: make([]byte, 60)}}
	offer := suppress.Offer{OfferID: "offer-1", SID: 2100101, Rev: 1, Tuple: evidenceTuple(), State: "active"}
	result, err := recorder.OfferEvidence(offer, frames)
	if err != nil {
		t.Fatalf("offer evidence: %v", err)
	}
	if result.Capture == nil || result.Capture.PcapState != "pcap_suppressed" ||
		result.Capture.SuppressionID != "22222222-2222-4222-8222-222222222222" ||
		result.Capture.ReasonCode != "R_FALSE_POSITIVE_WEB_SCANNER" {
		t.Fatalf("capture = %+v", result.Capture)
	}
	if result.NewPcap || result.PcapPath != "" || result.Manifest != nil {
		t.Fatalf("suppressed offer must not create pcap: %+v", result)
	}
	if !result.AlertForwarded {
		t.Fatal("suppressed offer must still forward alert")
	}
	if _, err := os.Stat(filepath.Join(dir, "evidence", "offer-1.pcapng")); !os.IsNotExist(err) {
		t.Fatalf("suppressed pcap unexpectedly exists: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(dir, "evidence")); err == nil && len(entries) != 0 {
		t.Fatalf("suppressed offer wrote artifacts: %v", entries)
	}
	counts, err := recorder.Counts()
	if err != nil {
		t.Fatalf("counts invalid: %v", err)
	}
	if counts.EvidenceOffered != 1 || counts.EvidenceSuppressed != 1 || counts.EvidenceCaptured != 0 || counts.EvidenceFailed != 0 {
		t.Fatalf("counts = %+v", counts)
	}
	if counts.AlertsOffered != 1 || counts.AlertsEmitted != 1 || counts.AlertsFailed != 0 {
		t.Fatalf("alert counts = %+v", counts)
	}

	// Duplicate offer-id is idempotent: no new pcap/counts/audit.
	duplicate, err := recorder.OfferEvidence(offer, frames)
	if err != nil {
		t.Fatalf("duplicate offer: %v", err)
	}
	if !duplicate.DuplicateOffer {
		t.Fatal("duplicate offer must be flagged")
	}
	counts, _ = recorder.Counts()
	if counts.EvidenceOffered != 1 || counts.EvidenceSuppressed != 1 {
		t.Fatalf("duplicate offer changed counts: %+v", counts)
	}
}

func TestEvidenceRecorderOtherRuleSameTupleStillCapturedAndWriterFailureCounted(t *testing.T) {
	dir := t.TempDir()
	table := evidenceTableWithEntry()
	recorder, err := NewEvidenceRecorder(filepath.Join(dir, "evidence"), table,
		suppress.Scope{Engine: "recorder", ProbeID: "probe-review-01", Iface: "eth0"}, 7, 262144, 1<<20)
	if err != nil {
		t.Fatalf("new evidence recorder: %v", err)
	}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	recorder.SetClock(func() time.Time { return now }, func() int64 { return 0 })
	frames := []EvidenceFrame{
		{Timestamp: now, Data: make([]byte, 60)},
		{Timestamp: now.Add(time.Millisecond), Data: make([]byte, 64)},
	}
	captured, err := recorder.OfferEvidence(suppress.Offer{
		OfferID: "offer-r2", SID: 2100102, Rev: 4, Tuple: evidenceTuple(), State: "active",
	}, frames)
	if err != nil {
		t.Fatalf("offer r2: %v", err)
	}
	if captured.Capture == nil || captured.Capture.PcapState != "captured" || !captured.NewPcap {
		t.Fatalf("r2 capture = %+v", captured)
	}
	if captured.Manifest == nil || captured.Manifest.Packets != 2 || captured.Manifest.Format != "pcapng" {
		t.Fatalf("manifest = %+v", captured.Manifest)
	}
	if _, err := os.Stat(captured.PcapPath); err != nil {
		t.Fatalf("captured pcap missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evidence", "offer-r2.manifest.json")); err != nil {
		t.Fatalf("captured manifest missing: %v", err)
	}

	// No frames offered for an otherwise-captured rule must fail safely with
	// capture_failed + allowed reason and leave no empty pcap artifact.
	failed, err := recorder.OfferEvidence(suppress.Offer{
		OfferID: "offer-fail", SID: 2100103, Rev: 1, Tuple: evidenceTuple(), State: "active",
	}, nil)
	if err != nil {
		t.Fatalf("offer fail: %v", err)
	}
	if failed.Capture == nil || failed.Capture.PcapState != "capture_failed" ||
		failed.Capture.ReasonCode != "R_CAPTURE_LOSS" || failed.Capture.SuppressionID != "" {
		t.Fatalf("failed capture = %+v", failed.Capture)
	}
	if failed.NewPcap || !failed.AlertForwarded {
		t.Fatalf("failed result = %+v", failed)
	}
	if _, err := os.Stat(filepath.Join(dir, "evidence", "offer-fail.pcapng")); !os.IsNotExist(err) {
		t.Fatalf("failed capture left a pcap: %v", err)
	}
	counts, err := recorder.Counts()
	if err != nil {
		t.Fatalf("counts invalid: %v", err)
	}
	if counts.EvidenceOffered != 2 || counts.EvidenceCaptured != 1 || counts.EvidenceFailed != 1 || counts.EvidenceSuppressed != 0 {
		t.Fatalf("counts = %+v", counts)
	}
	if counts.AlertsOffered != 2 || counts.AlertsEmitted != 2 {
		t.Fatalf("alert conservation = %+v", counts)
	}
	breakdown := recorder.Breakdown()
	if len(breakdown) != 2 {
		t.Fatalf("breakdown rows = %d, want 2: %+v", len(breakdown), breakdown)
	}
}

func TestEvidenceRecorderNoCaptureBlockStaysUnresolved(t *testing.T) {
	dir := t.TempDir()
	table := suppress.NewTable(suppress.Options{Scope: suppress.Scope{Engine: "recorder"}, MaxEntries: 4096})
	recorder, err := NewEvidenceRecorder(dir, table, suppress.Scope{Engine: "recorder"}, 1, 262144, 1<<20)
	if err != nil {
		t.Fatalf("new evidence recorder: %v", err)
	}
	result, err := recorder.OfferEvidence(suppress.Offer{
		OfferID: "offer-unresolved", SID: 1, Rev: 1, Tuple: evidenceTuple(), State: "no_capture_block",
	}, nil)
	if err != nil {
		t.Fatalf("offer unresolved: %v", err)
	}
	if !result.CaptureAbsent || result.Capture != nil || result.EvidenceBucket != "unresolved" {
		t.Fatalf("unresolved result = %+v", result)
	}
	if !result.AlertForwarded || recorder.Unresolved() != 1 {
		t.Fatalf("unresolved alert/unresolved mismatch: %+v", result)
	}
	counts, err := recorder.Counts()
	if err != nil {
		t.Fatalf("counts: %v", err)
	}
	if counts.EvidenceOffered != 0 || counts.AlertsOffered != 1 || counts.AlertsEmitted != 1 {
		t.Fatalf("unresolved must not be counted as captured/failed: %+v", counts)
	}
}
