package recording

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func qaEvidenceRecorder(t *testing.T, dir string) (*EvidenceRecorder, time.Time) {
	t.Helper()
	table := evidenceTableWithEntry()
	recorder, err := NewEvidenceRecorder(filepath.Join(dir, "evidence"), table,
		suppress.Scope{Engine: "recorder", ProbeID: "probe-review-01", Iface: "eth0"}, 7, 262144, 1<<20)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	recorder.SetClock(func() time.Time { return now }, func() int64 { return 0 })
	return recorder, now
}

func TestB5PerRowConservationMutationTurnsRecorderMetricsRed(t *testing.T) {
	dir := t.TempDir()
	recorder, now := qaEvidenceRecorder(t, dir)
	frames := []EvidenceFrame{{Timestamp: now, Data: make([]byte, 60)}}
	if _, err := recorder.OfferEvidence(suppress.Offer{OfferID: "row-1", SID: 2100102, Rev: 4, Tuple: evidenceTuple(), State: "active"}, frames); err != nil {
		t.Fatalf("offer: %v", err)
	}
	if _, err := recorder.Counts(); err != nil {
		t.Fatalf("baseline counts invalid: %v", err)
	}
	// Mutate the actual recorder row (global aggregate stays balanced), as a
	// reverse mutation of the real recorder path rather than calling
	// ValidateCounts directly.
	key := EvidenceKey{SID: 2100102, Rev: 4, Tuple: evidenceTuple()}
	recorder.mu.Lock()
	recorder.byKey[key].Suppressed++
	recorder.mu.Unlock()
	if _, err := recorder.Counts(); err == nil || !strings.Contains(err.Error(), "per-row") {
		t.Fatalf("Counts must reject per-row imbalance, err=%v", err)
	}
	if err := recorder.ValidateBreakdown(); err == nil {
		t.Fatal("ValidateBreakdown must reject per-row imbalance")
	}
	metrics := recorder.Metrics()
	if metrics["conservation_ok"] != false || metrics["breakdown_ok"] != false {
		t.Fatalf("Metrics must report per-row imbalance red: %+v", metrics)
	}
	t.Logf("reverse mutation per-row red: err=%v metrics.conservation_ok=%v breakdown_ok=%v",
		metrics["conservation_error"], metrics["conservation_ok"], metrics["breakdown_ok"])
}

func TestB5SecondProducerInjectionDetectedCountedAndRejected(t *testing.T) {
	dir := t.TempDir()
	recorder, now := qaEvidenceRecorder(t, dir)
	frames := []EvidenceFrame{{Timestamp: now, Data: make([]byte, 60)}}
	if _, err := recorder.OfferEvidence(suppress.Offer{OfferID: "capture-a", SID: 2100102, Rev: 4, Tuple: evidenceTuple(), State: "active"}, frames); err != nil {
		t.Fatalf("offer: %v", err)
	}
	// Inject a second producer pcap directly into the evidence directory.
	extra := filepath.Join(dir, "evidence", "second-producer.pcapng")
	if err := os.WriteFile(extra, []byte("second producer pcapng bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	metrics := recorder.Metrics()
	if metrics["conservation_ok"] != false || metrics["integrity_ok"] != false {
		t.Fatalf("second producer must turn integrity red: %+v", metrics)
	}
	if metrics["second_producer_detected_total"].(int64) != 1 {
		t.Fatalf("second_producer_detected_total=%v", metrics["second_producer_detected_total"])
	}
	files, _ := metrics["second_producer_files"].([]string)
	if len(files) != 1 || files[0] != "second-producer.pcapng" {
		t.Fatalf("second_producer_files=%v", metrics["second_producer_files"])
	}
	if _, err := recorder.Counts(); err == nil {
		t.Fatal("Counts must fail while a second-producer pcap is present")
	}
	t.Logf("second producer detected: total=%v files=%v conservation_ok=%v",
		metrics["second_producer_detected_total"], metrics["second_producer_files"], metrics["conservation_ok"])
}

func TestB5DuplicatePcapContentRejectedAndExternalDuplicateDetected(t *testing.T) {
	dir := t.TempDir()
	recorder, now := qaEvidenceRecorder(t, dir)
	frames := []EvidenceFrame{{Timestamp: now, Data: make([]byte, 60)}}
	first, err := recorder.OfferEvidence(suppress.Offer{OfferID: "capture-a", SID: 2100102, Rev: 4, Tuple: evidenceTuple(), State: "active"}, frames)
	if err != nil {
		t.Fatalf("first offer: %v", err)
	}
	if first.Capture == nil || first.Capture.PcapState != "captured" {
		t.Fatalf("first capture=%+v", first)
	}
	second, err := recorder.OfferEvidence(suppress.Offer{OfferID: "capture-a-copy", SID: 2100102, Rev: 4, Tuple: evidenceTuple(), State: "active"}, frames)
	if err != nil {
		t.Fatalf("second offer: %v", err)
	}
	if second.Capture == nil || second.Capture.PcapState != "capture_failed" || second.NewPcap || second.PcapPath != "" {
		t.Fatalf("duplicate content must be rejected as capture_failed: %+v", second)
	}
	if _, err := os.Stat(filepath.Join(dir, "evidence", "capture-a-copy.pcapng")); !os.IsNotExist(err) {
		t.Fatalf("duplicate pcap artifact was not removed: %v", err)
	}
	metrics := recorder.Metrics()
	if metrics["duplicate_pcap_rejected_total"].(int64) != 1 {
		t.Fatalf("duplicate_pcap_rejected_total=%v", metrics["duplicate_pcap_rejected_total"])
	}
	if metrics["conservation_ok"] != true {
		t.Fatalf("after rejected duplicate, counts should still conserve: %+v", metrics)
	}
	// External duplicate content copy dropped into the directory must also be
	// detected by manifest/content reconciliation.
	original, err := os.ReadFile(filepath.Join(dir, "evidence", "capture-a.pcapng"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "evidence", "external-copy.pcapng"), original, 0o600); err != nil {
		t.Fatal(err)
	}
	metrics = recorder.Metrics()
	if metrics["conservation_ok"] != false || metrics["duplicate_pcap_detected_total"].(int64) == 0 {
		t.Fatalf("external duplicate pcap not detected: %+v", metrics)
	}
	t.Logf("duplicate pcap rejection/detection: rejected=%v detected=%v files=%v conservation_ok=%v",
		metrics["duplicate_pcap_rejected_total"], metrics["duplicate_pcap_detected_total"],
		metrics["duplicate_pcap_files"], metrics["conservation_ok"])
}

func TestB5ObjectManifestAndEvidenceReferenceReconciliation(t *testing.T) {
	dir := t.TempDir()
	recorder, now := qaEvidenceRecorder(t, dir)
	frames := []EvidenceFrame{{Timestamp: now, Data: make([]byte, 60)}}
	result, err := recorder.OfferEvidence(suppress.Offer{OfferID: "capture-a", SID: 2100102, Rev: 4, Tuple: evidenceTuple(), State: "active"}, frames)
	if err != nil || result.Manifest == nil {
		t.Fatalf("offer result=%+v err=%v", result, err)
	}
	manifestPath := filepath.Join(dir, "evidence", "capture-a.manifest.json")
	originalManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	// Mutate the manifest checksum -> object manifest reconciliation red.
	tampered := strings.Replace(string(originalManifest), result.Manifest.Checksum.Value, strings.Repeat("0", 64), 1)
	if err := os.WriteFile(manifestPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	metrics := recorder.Metrics()
	if metrics["conservation_ok"] != false || metrics["object_manifest_ok"] != false {
		t.Fatalf("manifest tamper not detected: %+v", metrics)
	}
	// Restore manifest, then remove the artifact -> evidence reference red.
	if err := os.WriteFile(manifestPath, originalManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "evidence", "capture-a.pcapng")); err != nil {
		t.Fatal(err)
	}
	metrics = recorder.Metrics()
	if metrics["conservation_ok"] != false || metrics["evidence_references_ok"] != false {
		t.Fatalf("missing evidence artifact not detected: %+v", metrics)
	}
	t.Logf("object manifest/reference reconciliation: manifest_ok=%v references_ok=%v errors=%v",
		metrics["object_manifest_ok"], metrics["evidence_references_ok"], metrics["evidence_reference_errors"])
}

func TestB5MetricsBreakdownIsJSONSerializableAndComplete(t *testing.T) {
	dir := t.TempDir()
	recorder, now := qaEvidenceRecorder(t, dir)
	frames := []EvidenceFrame{{Timestamp: now, Data: make([]byte, 60)}}
	if _, err := recorder.OfferEvidence(suppress.Offer{OfferID: "row-captured", SID: 2100102, Rev: 4, Tuple: evidenceTuple(), State: "active"}, frames); err != nil {
		t.Fatalf("offer captured: %v", err)
	}
	if _, err := recorder.OfferEvidence(suppress.Offer{OfferID: "row-suppressed", SID: 2100101, Rev: 1, Tuple: evidenceTuple(), State: "active"}, frames); err != nil {
		t.Fatalf("offer suppressed: %v", err)
	}

	metrics := recorder.Metrics()
	raw, err := json.Marshal(metrics)
	if err != nil {
		t.Fatalf("EvidenceRecorder.Metrics() must be JSON-serializable: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("metrics JSON invalid: %v body=%s", err, raw)
	}
	if decoded["conservation_ok"] != true {
		t.Fatalf("expected conservation_ok=true: %v", decoded["conservation_ok"])
	}
	breakdown, ok := decoded["breakdown"].([]any)
	if !ok || len(breakdown) != 2 {
		t.Fatalf("breakdown must be a 2-row JSON array, got %T %v", decoded["breakdown"], decoded["breakdown"])
	}
	for _, item := range breakdown {
		row, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("breakdown row is not an object: %v", item)
		}
		for _, field := range []string{"sid", "rev", "tuple", "evidence_offered", "evidence_captured", "evidence_suppressed", "evidence_failed", "alerts_offered", "alerts_emitted", "alerts_failed"} {
			if _, exists := row[field]; !exists {
				t.Fatalf("breakdown row missing %s: %v", field, row)
			}
		}
	}

	// Reverse mutation: an inconsistent row must still serialize (never panic or
	// produce invalid JSON) while conservation_ok/breakdown_ok turn red.
	key := EvidenceKey{SID: 2100102, Rev: 4, Tuple: evidenceTuple()}
	recorder.mu.Lock()
	recorder.byKey[key].Suppressed++
	recorder.mu.Unlock()
	mutated := recorder.Metrics()
	mutatedRaw, err := json.Marshal(mutated)
	if err != nil {
		t.Fatalf("mutated metrics must stay JSON-serializable: %v", err)
	}
	if err := json.Unmarshal(mutatedRaw, &decoded); err != nil {
		t.Fatalf("mutated metrics JSON invalid: %v body=%s", err, mutatedRaw)
	}
	if decoded["conservation_ok"] != false || decoded["breakdown_ok"] != false {
		t.Fatalf("mutated metrics must be red: conservation_ok=%v breakdown_ok=%v", decoded["conservation_ok"], decoded["breakdown_ok"])
	}
}
