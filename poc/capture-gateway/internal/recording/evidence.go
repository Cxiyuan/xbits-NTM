package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

// EvidenceFrame is one raw frame offered to the recorder evidence path. The
// recorder never parses frame payloads to infer suppression state; the alert
// sideband supplies offer metadata explicitly.
type EvidenceFrame struct {
	Timestamp time.Time
	Data      []byte
}

// EvidenceKey identifies one per-(rule x directional tuple) count row.
type EvidenceKey struct {
	SID   uint32         `json:"sid"`
	Rev   uint32         `json:"rev"`
	Tuple suppress.Tuple `json:"tuple"`
}

// EvidenceKeyCounts is the per-(rule x tuple) conservation row.
type EvidenceKeyCounts struct {
	Offered       int64 `json:"evidence_offered"`
	Captured      int64 `json:"evidence_captured"`
	Suppressed    int64 `json:"evidence_suppressed"`
	Failed        int64 `json:"evidence_failed"`
	AlertsOffered int64 `json:"alerts_offered"`
	AlertsEmitted int64 `json:"alerts_emitted"`
	AlertsFailed  int64 `json:"alerts_failed"`
}

func (row EvidenceKeyCounts) validate() error {
	if row.Offered < 0 || row.Captured < 0 || row.Suppressed < 0 || row.Failed < 0 ||
		row.AlertsOffered < 0 || row.AlertsEmitted < 0 || row.AlertsFailed < 0 {
		return errors.New("negative per-row counter value")
	}
	if residual := row.Offered - (row.Captured + row.Suppressed + row.Failed); residual != 0 {
		return fmt.Errorf("per-row evidence conservation violation: residual=%d", residual)
	}
	if residual := row.AlertsOffered - (row.AlertsEmitted + row.AlertsFailed); residual != 0 {
		return fmt.Errorf("per-row alert conservation violation: residual=%d", residual)
	}
	return nil
}

// EvidenceBreakdownRow is the JSON-safe per-(rule x tuple) conservation row
// shape used by Metrics(). A struct-keyed map is not JSON-encodable.
type EvidenceBreakdownRow struct {
	SID   uint32         `json:"sid"`
	Rev   uint32         `json:"rev"`
	Tuple suppress.Tuple `json:"tuple"`
	EvidenceKeyCounts
}

// EvidenceResult is the capture decision/artifact returned for one offer and
// copied by the sideband into xbits.capture.attest.v1 / xbits.event.v1 capture.
type EvidenceResult struct {
	OfferID        string                 `json:"offer_id"`
	Capture        *suppress.CaptureBlock `json:"capture,omitempty"`
	CaptureAbsent  bool                   `json:"capture_absent,omitempty"`
	NewPcap        bool                   `json:"new_pcap"`
	AlertForwarded bool                   `json:"alert_forwarded"`
	PcapPath       string                 `json:"pcap_path,omitempty"`
	Manifest       *Manifest              `json:"manifest,omitempty"`
	EvidenceBucket string                 `json:"evidence_bucket"`
	DuplicateOffer bool                   `json:"duplicate_offer,omitempty"`
	AuditReceipt   string                 `json:"audit_receipt,omitempty"`
	IntegrityError string                 `json:"integrity_error,omitempty"`
}

// EvidenceAudit is one structured audit record for the sideband/evidence path.
// Every record is persisted as JSONL under the evidence directory and carries
// the r3 §6.1 per-result counter / outcome code and correlation id.
type EvidenceAudit struct {
	Schema                string `json:"schema,omitempty"`
	AuditID               string `json:"audit_id"`
	OfferID               string `json:"offer_id,omitempty"`
	CorrelationID         string `json:"correlation_id,omitempty"`
	TransportConnectionID string `json:"transport_connection_id,omitempty"`
	Bucket                string `json:"bucket,omitempty"`
	Counter               string `json:"counter,omitempty"`
	OutcomeCode           string `json:"outcome_code,omitempty"`
	PcapState             string `json:"pcap_state,omitempty"`
	SuppressionID         string `json:"suppression_id,omitempty"`
	ReasonCode            string `json:"reason_code,omitempty"`
	EventTime             string `json:"event_time,omitempty"`
	Detail                string `json:"detail,omitempty"`
	At                    string `json:"at"`
	AuditReceipt          string `json:"audit_receipt"`
}

// CaptureAttestationCounterNames is the frozen r3 §6.1 capture-attestation
// per-result counter set exposed by the recorder/sideband audit path.
var CaptureAttestationCounterNames = []string{
	"accepted",
	"capture_attest_timeout_total",
	"capture_attest_duplicate_total",
	"capture_attest_orphan_total",
	"capture_attest_forged_total",
	"capture_attest_wrong_connection_total",
	"late_capture_attest_total",
	"capture_attest_rejected_total",
	"capture_attest_unknown_rejected_total",
	"capture_attest_suppression_mismatch_total",
}

// EvidenceIntegrity is the directory/object-manifest reconciliation snapshot.
type EvidenceIntegrity struct {
	OK                      bool     `json:"ok"`
	SecondProducerDetected  int64    `json:"second_producer_detected_total"`
	SecondProducerFiles     []string `json:"second_producer_files,omitempty"`
	DuplicatePcapDetected   int64    `json:"duplicate_pcap_detected_total"`
	DuplicatePcapFiles      []string `json:"duplicate_pcap_files,omitempty"`
	DuplicatePcapRejected   int64    `json:"duplicate_pcap_rejected_total"`
	ManifestErrors          []string `json:"manifest_errors,omitempty"`
	EvidenceReferenceErrors []string `json:"evidence_reference_errors,omitempty"`
	ObjectManifestOK        bool     `json:"object_manifest_ok"`
	EvidenceReferencesOK    bool     `json:"evidence_references_ok"`
	Error                   string   `json:"error,omitempty"`
}

// EvidenceRecorder is the recorder evidence-capture path. It asks the S1
// suppression table for a decision before creating any evidence pcapng:
// suppressed offers never create a pcap or empty artifact, while alerts remain
// forwarded. Counts are conserved per rule x tuple and globally.
type EvidenceRecorder struct {
	dir      string
	table    *suppress.Table
	scope    suppress.Scope
	counts   *suppress.Counts
	maxBytes uint64
	snaplen  uint32
	now      func() time.Time
	monoNow  func() int64

	mu            sync.Mutex
	results       []EvidenceResult
	byOfferID     map[string]int
	byKey         map[EvidenceKey]*EvidenceKeyCounts
	unresolved    int64
	artifacts     map[string]string // produced artifact basename -> sha256
	contentIdx    map[string]string // sha256 -> offer id
	audits        []EvidenceAudit
	auditSeq      int
	auditCounters map[string]int64
	auditPath     string
	auditLastErr  string

	// Reconciliation detection state (counts once per discovered file).
	secondSeen         map[string]bool
	duplicateSeen      map[string]bool
	secondTotal        int64
	duplicateTotal     int64
	rejectedDuplicates int64
}

// NewEvidenceRecorder creates the evidence capture path under dir.
func NewEvidenceRecorder(dir string, table *suppress.Table, scope suppress.Scope, epoch int64, snaplen uint32, maxBytes uint64) (*EvidenceRecorder, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("evidence directory is required")
	}
	if table == nil {
		return nil, errors.New("evidence recorder requires a suppression table")
	}
	if snaplen < 64 || snaplen > 262144 {
		snaplen = 262144
	}
	if maxBytes == 0 || maxBytes > MaxRecordingBytes {
		maxBytes = MaxRecordingBytes
	}
	base := time.Now()
	return &EvidenceRecorder{
		dir: dir, table: table, scope: scope,
		counts:        suppress.NewCounts(scope, epoch, suppress.DefaultMaxExpandedEntries),
		maxBytes:      maxBytes,
		snaplen:       snaplen,
		now:           func() time.Time { return time.Now().UTC() },
		monoNow:       func() int64 { return int64(time.Since(base)) },
		byOfferID:     make(map[string]int),
		byKey:         make(map[EvidenceKey]*EvidenceKeyCounts),
		artifacts:     make(map[string]string),
		contentIdx:    make(map[string]string),
		secondSeen:    make(map[string]bool),
		duplicateSeen: make(map[string]bool),
		auditCounters: make(map[string]int64),
		auditPath:     filepath.Join(filepath.Dir(dir), "capture-attest-audit.jsonl"),
	}, nil
}

// SetClock injects deterministic wall/monotonic clocks for tests or integration.
func (r *EvidenceRecorder) SetClock(now func() time.Time, mono func() int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now != nil {
		r.now = now
	}
	if mono != nil {
		r.monoNow = mono
	}
}

// OfferEvidence evaluates one alert-triggered evidence offer and, only when
// captured, writes a pcapng + manifest under the evidence directory. Duplicate
// offer IDs are idempotent: no second pcap, count, or audit event.
func (r *EvidenceRecorder) OfferEvidence(offer suppress.Offer, frames []EvidenceFrame) (EvidenceResult, error) {
	if strings.TrimSpace(offer.OfferID) == "" {
		return EvidenceResult{}, errors.New("evidence offer_id is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if index, exists := r.byOfferID[offer.OfferID]; exists {
		result := r.results[index]
		result.DuplicateOffer = true
		return result, nil
	}

	now := r.now()
	mono := r.monoNow()
	decision := r.table.DecideOffer(offer, mono, now)
	var manifest *Manifest
	var pcapPath string
	var integrityErr string

	if decision.Capture != nil && decision.Capture.PcapState == "captured" && decision.NewPcap {
		path, written, err := r.writeEvidencePcap(offer.OfferID, frames)
		if err == nil && written != nil {
			if existing, duplicate := r.contentIdx[written.Checksum.Value]; duplicate && existing != offer.OfferID {
				// Single evidence authority / no duplicate pcap copies: remove the
				// duplicate artifact and manifest, reject it, and count it.
				_ = os.Remove(path)
				_ = os.Remove(evidenceManifestPathFor(r.dir, offer.OfferID))
				r.rejectedDuplicates++
				integrityErr = fmt.Sprintf("duplicate pcap content matches offer %s; rejected", existing)
				decision = r.table.DecideOffer(suppress.Offer{
					OfferID: offer.OfferID, SID: offer.SID, Rev: offer.Rev,
					Tuple: offer.Tuple, State: "writer_error", ErrorReasonCode: "R_OBJECT_BACKPRESSURE",
				}, mono, now)
				if decision.Capture == nil || decision.Capture.PcapState != "capture_failed" {
					decision.Capture = &suppress.CaptureBlock{PcapState: "capture_failed", ReasonCode: "R_OBJECT_BACKPRESSURE"}
					decision.NewPcap = false
					decision.EvidenceBucket = "evidence_failed"
					decision.AlertForwarded = true
					decision.PcapProducer = "capture-gateway/recorder"
				}
			} else {
				manifest = written
				pcapPath = path
				r.artifacts[filepath.Base(path)] = written.Checksum.Value
				r.contentIdx[written.Checksum.Value] = offer.OfferID
			}
		} else {
			// Writer/capture failure is capture_failed with an allowed reason;
			// the alert is still forwarded and no empty/partial pcap is kept.
			decision = r.table.DecideOffer(suppress.Offer{
				OfferID: offer.OfferID, SID: offer.SID, Rev: offer.Rev,
				Tuple: offer.Tuple, State: "writer_error", ErrorReasonCode: "R_CAPTURE_LOSS",
			}, mono, now)
			if decision.Capture == nil || decision.Capture.PcapState != "capture_failed" {
				decision.Capture = &suppress.CaptureBlock{PcapState: "capture_failed", ReasonCode: "R_CAPTURE_LOSS"}
				decision.NewPcap = false
				decision.EvidenceBucket = "evidence_failed"
				decision.AlertForwarded = true
				decision.PcapProducer = "capture-gateway/recorder"
			}
		}
	}

	audit := r.appendEvidenceAuditLocked(offer, decision, now)
	result := EvidenceResult{
		OfferID: offer.OfferID, CaptureAbsent: decision.CaptureAbsent,
		NewPcap: decision.NewPcap && pcapPath != "", AlertForwarded: decision.AlertForwarded,
		PcapPath: pcapPath, Manifest: manifest, EvidenceBucket: decision.EvidenceBucket,
		AuditReceipt: audit.AuditReceipt, IntegrityError: integrityErr,
	}
	if decision.Capture != nil {
		copied := *decision.Capture
		result.Capture = &copied
	}

	key := EvidenceKey{SID: offer.SID, Rev: offer.Rev, Tuple: offer.Tuple}
	row := r.byKey[key]
	if row == nil {
		row = &EvidenceKeyCounts{}
		r.byKey[key] = row
	}
	row.AlertsOffered++
	if decision.AlertForwarded {
		row.AlertsEmitted++
	} else {
		row.AlertsFailed++
	}
	r.counts.RecordAlert(decision.AlertForwarded)
	if decision.EvidenceBucket == "unresolved" {
		r.unresolved++
	} else {
		if err := r.counts.RecordEvidence(decision.EvidenceBucket); err != nil {
			return EvidenceResult{}, fmt.Errorf("record evidence counts: %w", err)
		}
		switch decision.EvidenceBucket {
		case "evidence_captured":
			row.Offered++
			row.Captured++
		case "evidence_suppressed":
			row.Offered++
			row.Suppressed++
		case "evidence_failed":
			row.Offered++
			row.Failed++
		}
	}
	snapshot := r.table.StatusSnapshot()
	if snapshot.MaxEntries > 0 {
		r.counts.MaxEntries = int64(snapshot.MaxEntries)
	}
	r.counts.Epoch = snapshot.CurrentEpoch
	r.counts.SetActiveEntries(int64(snapshot.ActiveEntries))

	r.byOfferID[offer.OfferID] = len(r.results)
	r.results = append(r.results, result)
	return result, nil
}

func (r *EvidenceRecorder) appendEvidenceAuditLocked(offer suppress.Offer, decision suppress.Decision, now time.Time) EvidenceAudit {
	counter := "accepted"
	if decision.EvidenceBucket == "evidence_failed" {
		counter = "capture_attest_rejected_total"
	}
	audit := r.newEvidenceAuditLocked("CAPTURE_ATTEST_ACCEPTED", offer.OfferID, offer.OfferID, "", decision.EvidenceBucket, counter, offer.EventTime, "", now)
	if decision.Capture != nil {
		audit.PcapState = decision.Capture.PcapState
		audit.SuppressionID = decision.Capture.SuppressionID
		audit.ReasonCode = decision.Capture.ReasonCode
	}
	r.persistEvidenceAuditLocked(&audit)
	return audit
}

// RecordSidebandRejection persists a structured audit record and increments the
// r3 §6.1 per-result counter for a rejected/forged/malformed sideband path.
// The returned receipt is the persistent ledger receipt, never a synthesized
// placeholder.
func (r *EvidenceRecorder) RecordSidebandRejection(counter, outcomeCode, correlationID, transportConnectionID, detail string) EvidenceAudit {
	r.mu.Lock()
	defer r.mu.Unlock()
	if counter == "" {
		counter = "capture_attest_rejected_total"
	}
	if outcomeCode == "" {
		outcomeCode = "CAPTURE_ATTEST_REJECTED"
	}
	now := r.now()
	audit := r.newEvidenceAuditLocked(outcomeCode, correlationID, correlationID, transportConnectionID, "rejected", counter, "", detail, now)
	r.persistEvidenceAuditLocked(&audit)
	return audit
}

func (r *EvidenceRecorder) newEvidenceAuditLocked(outcomeCode, offerID, correlationID, transportConnectionID, bucket, counterName, eventTime, detail string, now time.Time) EvidenceAudit {
	r.auditSeq++
	receipt := fmt.Sprintf("audit:capture:%06d", r.auditSeq)
	return EvidenceAudit{
		Schema:                "xbits.capture.attest.audit.v1",
		AuditID:               fmt.Sprintf("capture-audit-%06d", r.auditSeq),
		OfferID:               offerID,
		CorrelationID:         correlationID,
		TransportConnectionID: transportConnectionID,
		Bucket:                bucket,
		Counter:               counterName,
		OutcomeCode:           outcomeCode,
		EventTime:             eventTime,
		Detail:                detail,
		At:                    now.UTC().Format(time.RFC3339Nano),
		AuditReceipt:          receipt,
	}
}

func (r *EvidenceRecorder) persistEvidenceAuditLocked(audit *EvidenceAudit) {
	r.audits = append(r.audits, *audit)
	if audit.Counter != "" {
		r.auditCounters[audit.Counter]++
	}
	if r.auditPath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(r.auditPath), 0o750); err != nil {
		r.auditLastErr = err.Error()
		return
	}
	file, err := os.OpenFile(r.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		r.auditLastErr = err.Error()
		return
	}
	encoded, err := json.Marshal(*audit)
	if err != nil {
		_ = file.Close()
		r.auditLastErr = err.Error()
		return
	}
	encoded = append(encoded, '\n')
	if _, err = file.Write(encoded); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		r.auditLastErr = err.Error()
		return
	}
	r.auditLastErr = ""
}

// AuditCounters returns the §6.1 per-result audit counters (including zeros).
func (r *EvidenceRecorder) AuditCounters() map[string]int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]int64, len(CaptureAttestationCounterNames))
	for _, name := range CaptureAttestationCounterNames {
		out[name] = r.auditCounters[name]
	}
	for name, value := range r.auditCounters {
		out[name] = value
	}
	return out
}

// AuditPath returns the persisted structured audit JSONL path.
func (r *EvidenceRecorder) AuditPath() string {
	return r.auditPath
}

func evidenceManifestPathFor(dir, offerID string) string {
	return filepath.Join(dir, evidenceFilename(offerID)+".manifest.json")
}

// writeEvidencePcap creates <id>.pcapng and <id>.manifest.json. On any failure
// it removes partial artifacts and returns an error so the offer becomes
// capture_failed instead of an empty/missing success artefact.
func (r *EvidenceRecorder) writeEvidencePcap(offerID string, frames []EvidenceFrame) (string, *Manifest, error) {
	if len(frames) == 0 {
		return "", nil, errors.New("no frames offered for evidence capture")
	}
	if err := os.MkdirAll(r.dir, 0o750); err != nil {
		return "", nil, err
	}
	base := evidenceFilename(offerID)
	path := filepath.Join(r.dir, base+".pcapng")
	manifestPath := filepath.Join(r.dir, base+".manifest.json")
	if _, err := os.Lstat(path); err == nil {
		if _, known := r.artifacts[filepath.Base(path)]; !known {
			// A pre-existing artifact with this name was not produced by this
			// recorder: reject as a second-producer file and count it.
			if !r.secondSeen[filepath.Base(path)] {
				r.secondSeen[filepath.Base(path)] = true
				r.secondTotal++
			}
			return "", nil, fmt.Errorf("refusing to overwrite unknown pre-existing pcap %s (second producer)", filepath.Base(path))
		}
	}
	writer, err := NewWriter(path, r.snaplen, r.maxBytes, 0)
	if err != nil {
		_ = os.Remove(path)
		_ = os.Remove(manifestPath)
		return "", nil, err
	}
	failureCleanup := func() {
		_, _ = writer.Close()
		_ = os.Remove(path)
		_ = os.Remove(manifestPath)
	}
	for _, frame := range frames {
		if err := writer.WriteFrame(frame.Timestamp, frame.Data); err != nil {
			failureCleanup()
			return "", nil, err
		}
	}
	summary, err := writer.Close()
	if err != nil {
		_ = os.Remove(path)
		_ = os.Remove(manifestPath)
		return "", nil, err
	}
	if summary.Packets == 0 {
		_ = os.Remove(path)
		_ = os.Remove(manifestPath)
		return "", nil, errors.New("evidence pcap contains no packets")
	}
	manifest := Manifest{
		RecordingID: offerID,
		Artifact:    filepath.Base(summary.Path),
		Format:      "pcapng",
		Bytes:       summary.Bytes,
		Packets:     summary.Packets,
		FirstPacket: summary.FirstPacket,
		LastPacket:  summary.LastPacket,
		Checksum:    Checksum{Algorithm: "sha256", Value: summary.SHA256},
		Complete:    true,
	}
	payload, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = os.Remove(path)
		return "", nil, err
	}
	if err := os.WriteFile(manifestPath, append(payload, '\n'), 0o600); err != nil {
		_ = os.Remove(path)
		return "", nil, err
	}
	return path, &manifest, nil
}

func evidenceFilename(offerID string) string {
	safe := true
	for _, character := range offerID {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' && character != '.' {
			safe = false
			break
		}
	}
	if safe && offerID != "." && offerID != ".." && len(offerID) <= 128 {
		return offerID
	}
	sum := sha256.Sum256([]byte(offerID))
	return hex.EncodeToString(sum[:16])
}

// ValidateBreakdown checks every (sid,rev) x tuple row and reconciles per-row
// aggregates against the global conservation snapshot.
func (r *EvidenceRecorder) ValidateBreakdown() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.validateBreakdownLocked()
}

func (r *EvidenceRecorder) validateBreakdownLocked() error {
	var offered, captured, suppressed, failed, alertsOffered, alertsEmitted, alertsFailed int64
	for key, row := range r.byKey {
		if row == nil {
			return fmt.Errorf("nil breakdown row for sid=%d rev=%d", key.SID, key.Rev)
		}
		if err := row.validate(); err != nil {
			return fmt.Errorf("row sid=%d rev=%d: %w", key.SID, key.Rev, err)
		}
		offered += row.Offered
		captured += row.Captured
		suppressed += row.Suppressed
		failed += row.Failed
		alertsOffered += row.AlertsOffered
		alertsEmitted += row.AlertsEmitted
		alertsFailed += row.AlertsFailed
	}
	if offered != r.counts.EvidenceOffered || captured != r.counts.EvidenceCaptured ||
		suppressed != r.counts.EvidenceSuppressed || failed != r.counts.EvidenceFailed ||
		alertsOffered != r.counts.AlertsOffered || alertsEmitted != r.counts.AlertsEmitted ||
		alertsFailed != r.counts.AlertsFailed {
		return fmt.Errorf("breakdown/global conservation mismatch: rows(offered=%d captured=%d suppressed=%d failed=%d alerts=%d/%d/%d) global(offered=%d captured=%d suppressed=%d failed=%d alerts=%d/%d/%d)",
			offered, captured, suppressed, failed, alertsOffered, alertsEmitted, alertsFailed,
			r.counts.EvidenceOffered, r.counts.EvidenceCaptured, r.counts.EvidenceSuppressed, r.counts.EvidenceFailed,
			r.counts.AlertsOffered, r.counts.AlertsEmitted, r.counts.AlertsFailed)
	}
	return nil
}

// reconcileDirectoryLocked performs second-producer detection, duplicate-content
// pcap detection, object manifest verification and evidence-reference
// reconciliation over the evidence directory.
func (r *EvidenceRecorder) reconcileDirectoryLocked() EvidenceIntegrity {
	integrity := EvidenceIntegrity{ObjectManifestOK: true, EvidenceReferencesOK: true, DuplicatePcapRejected: r.rejectedDuplicates}
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		if os.IsNotExist(err) {
			integrity.OK = true
			return integrity
		}
		integrity.OK = false
		integrity.Error = err.Error()
		return integrity
	}
	pcaps := map[string]string{}
	manifests := map[string]Manifest{}
	var pcapNames []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		path := filepath.Join(r.dir, name)
		if strings.HasSuffix(name, ".pcapng") {
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				integrity.ManifestErrors = append(integrity.ManifestErrors, fmt.Sprintf("%s: %v", name, readErr))
				continue
			}
			sum := sha256.Sum256(data)
			hash := hex.EncodeToString(sum[:])
			pcaps[name] = hash
			pcapNames = append(pcapNames, name)
			if _, known := r.artifacts[name]; !known {
				integrity.SecondProducerFiles = append(integrity.SecondProducerFiles, name)
				if !r.secondSeen[name] {
					r.secondSeen[name] = true
					r.secondTotal++
				}
			}
		}
		if strings.HasSuffix(name, ".manifest.json") {
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				integrity.ManifestErrors = append(integrity.ManifestErrors, fmt.Sprintf("%s: %v", name, readErr))
				continue
			}
			var manifest Manifest
			if jsonErr := json.Unmarshal(data, &manifest); jsonErr != nil {
				integrity.ManifestErrors = append(integrity.ManifestErrors, fmt.Sprintf("%s: %v", name, jsonErr))
				continue
			}
			manifests[name] = manifest
		}
	}
	sort.Strings(pcapNames)
	hashes := map[string][]string{}
	for _, name := range pcapNames {
		hash := pcaps[name]
		hashes[hash] = append(hashes[hash], name)
	}
	for hash, names := range hashes {
		if len(names) > 1 {
			sort.Strings(names)
			for _, name := range names {
				if !r.duplicateSeen[name] {
					r.duplicateSeen[name] = true
					r.duplicateTotal++
				}
			}
			integrity.DuplicatePcapFiles = append(integrity.DuplicatePcapFiles, fmt.Sprintf("%s:%s", hash[:16], strings.Join(names, ",")))
		}
	}
	sort.Strings(integrity.DuplicatePcapFiles)
	sort.Strings(integrity.SecondProducerFiles)
	// Verify every manifest matches exactly one existing artifact and checksum.
	for manifestName, manifest := range manifests {
		artifactName := manifest.Artifact
		hash, exists := pcaps[artifactName]
		if !exists {
			integrity.ManifestErrors = append(integrity.ManifestErrors, fmt.Sprintf("%s: artifact %s missing", manifestName, artifactName))
			integrity.ObjectManifestOK = false
			continue
		}
		if manifest.Checksum.Algorithm != "sha256" || manifest.Checksum.Value != hash {
			integrity.ManifestErrors = append(integrity.ManifestErrors, fmt.Sprintf("%s: checksum mismatch for %s", manifestName, artifactName))
			integrity.ObjectManifestOK = false
		}
		if !manifest.Complete || manifest.Format != "pcapng" {
			integrity.ManifestErrors = append(integrity.ManifestErrors, fmt.Sprintf("%s: incomplete/non-pcapng manifest", manifestName))
			integrity.ObjectManifestOK = false
		}
	}
	for _, name := range pcapNames {
		manifestName := strings.TrimSuffix(name, ".pcapng") + ".manifest.json"
		if _, ok := manifests[manifestName]; !ok {
			integrity.ManifestErrors = append(integrity.ManifestErrors, fmt.Sprintf("%s: missing manifest", name))
			integrity.ObjectManifestOK = false
		}
	}
	for manifestName := range manifests {
		artifactName := strings.TrimSuffix(manifestName, ".manifest.json") + ".pcapng"
		if _, ok := pcaps[artifactName]; !ok {
			integrity.ManifestErrors = append(integrity.ManifestErrors, fmt.Sprintf("%s: orphan manifest", manifestName))
			integrity.ObjectManifestOK = false
		}
	}
	// Every recorded evidence reference must resolve to an existing manifest and
	// artifact with matching checksum (one-to-one, no dangling references).
	for _, result := range r.results {
		if result.Manifest == nil {
			continue
		}
		manifestName := strings.TrimSuffix(result.Manifest.Artifact, ".pcapng") + ".manifest.json"
		manifest, ok := manifests[manifestName]
		if !ok {
			integrity.EvidenceReferenceErrors = append(integrity.EvidenceReferenceErrors,
				fmt.Sprintf("offer %s references missing manifest %s", result.OfferID, manifestName))
			continue
		}
		if manifest.Checksum.Value != result.Manifest.Checksum.Value {
			integrity.EvidenceReferenceErrors = append(integrity.EvidenceReferenceErrors,
				fmt.Sprintf("offer %s manifest checksum drift", result.OfferID))
		}
		if _, ok := pcaps[result.Manifest.Artifact]; !ok {
			integrity.EvidenceReferenceErrors = append(integrity.EvidenceReferenceErrors,
				fmt.Sprintf("offer %s references missing artifact %s", result.OfferID, result.Manifest.Artifact))
		}
	}
	if len(integrity.EvidenceReferenceErrors) > 0 {
		integrity.EvidenceReferencesOK = false
	}
	if len(integrity.ManifestErrors) > 0 {
		integrity.ObjectManifestOK = false
	}
	integrity.SecondProducerDetected = r.secondTotal
	integrity.DuplicatePcapDetected = r.duplicateTotal
	integrity.OK = integrity.ObjectManifestOK && integrity.EvidenceReferencesOK &&
		integrity.SecondProducerDetected == 0 && integrity.DuplicatePcapDetected == 0
	if !integrity.OK && integrity.Error == "" {
		if len(integrity.SecondProducerFiles) > 0 {
			integrity.Error = "second producer pcap file(s) detected: " + strings.Join(integrity.SecondProducerFiles, ", ")
		} else if len(integrity.DuplicatePcapFiles) > 0 {
			integrity.Error = "duplicate pcap content detected: " + strings.Join(integrity.DuplicatePcapFiles, ", ")
		} else if len(integrity.ManifestErrors) > 0 {
			integrity.Error = "object manifest reconciliation failed: " + strings.Join(integrity.ManifestErrors, "; ")
		} else if len(integrity.EvidenceReferenceErrors) > 0 {
			integrity.Error = "evidence reference reconciliation failed: " + strings.Join(integrity.EvidenceReferenceErrors, "; ")
		}
	}
	return integrity
}

// ReconciliationError is returned by Counts() when directory/object integrity
// or per-row conservation fails.
func (r *EvidenceRecorder) ReconciliationError() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	integrity := r.reconcileDirectoryLocked()
	if !integrity.OK {
		return errors.New(integrity.Error)
	}
	return nil
}

// Counts returns a validated conservation snapshot (global + per-row +
// directory integrity).
func (r *EvidenceRecorder) Counts() (suppress.Counts, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	snapshot := r.table.StatusSnapshot()
	r.counts.Epoch = snapshot.CurrentEpoch
	r.counts.MaxEntries = int64(snapshot.MaxEntries)
	r.counts.SetActiveEntries(int64(snapshot.ActiveEntries))
	copied := *r.counts
	if err := copied.Validate(); err != nil {
		return copied, err
	}
	if err := r.validateBreakdownLocked(); err != nil {
		return copied, err
	}
	if integrity := r.reconcileDirectoryLocked(); !integrity.OK {
		return copied, errors.New(integrity.Error)
	}
	return copied, nil
}

// Unresolved returns the count of offers with no capture block (evidence stays
// unresolved and is never counted as captured).
func (r *EvidenceRecorder) Unresolved() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.unresolved
}

// Breakdown returns per-(rule x tuple) counts for reconciliation. Callers that
// need validation use ValidateBreakdown/Counts/Metrics.
func (r *EvidenceRecorder) Breakdown() map[EvidenceKey]EvidenceKeyCounts {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make(map[EvidenceKey]EvidenceKeyCounts, len(r.byKey))
	for key, row := range r.byKey {
		result[key] = *row
	}
	return result
}

// Audits returns structured evidence/sideband audit records.
func (r *EvidenceRecorder) Audits() []EvidenceAudit {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]EvidenceAudit, len(r.audits))
	copy(out, r.audits)
	return out
}

// Metrics returns the status/evidence metric payload for the control status
// endpoint and management status, including per-row conservation and object
// integrity reconciliation results.
func (r *EvidenceRecorder) Metrics() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	snapshot := r.table.StatusSnapshot()
	r.counts.Epoch = snapshot.CurrentEpoch
	r.counts.MaxEntries = int64(snapshot.MaxEntries)
	r.counts.SetActiveEntries(int64(snapshot.ActiveEntries))
	counts := *r.counts
	globalErr := counts.Validate()
	breakdownErr := r.validateBreakdownLocked()
	integrity := r.reconcileDirectoryLocked()
	auditCounters := make(map[string]int64, len(CaptureAttestationCounterNames))
	for _, name := range CaptureAttestationCounterNames {
		auditCounters[name] = r.auditCounters[name]
	}
	for name, value := range r.auditCounters {
		auditCounters[name] = value
	}
	payload := map[string]any{
		"counts":                         counts,
		"capture_attestation":            auditCounters,
		"capture_attestation_audit_path": r.auditPath,
		"capture_attestation_audits":     len(r.audits),
		"unresolved":                     r.unresolved,
		"breakdown":                      r.breakdownRowsLocked(),
		"breakdown_ok":                   breakdownErr == nil,
		"integrity_ok":                   integrity.OK,
		"object_manifest_ok":             integrity.ObjectManifestOK,
		"evidence_references_ok":         integrity.EvidenceReferencesOK,
		"second_producer_detected_total": integrity.SecondProducerDetected,
		"second_producer_files":          integrity.SecondProducerFiles,
		"duplicate_pcap_detected_total":  integrity.DuplicatePcapDetected,
		"duplicate_pcap_files":           integrity.DuplicatePcapFiles,
		"duplicate_pcap_rejected_total":  integrity.DuplicatePcapRejected,
		"manifest_errors":                integrity.ManifestErrors,
		"evidence_reference_errors":      integrity.EvidenceReferenceErrors,
	}
	if breakdownErr != nil {
		payload["breakdown_error"] = breakdownErr.Error()
	}
	if integrity.Error != "" {
		payload["integrity_error"] = integrity.Error
	}
	switch {
	case globalErr != nil:
		payload["conservation_error"] = globalErr.Error()
		payload["conservation_ok"] = false
	case breakdownErr != nil:
		payload["conservation_error"] = breakdownErr.Error()
		payload["conservation_ok"] = false
	case !integrity.OK:
		payload["conservation_error"] = integrity.Error
		payload["conservation_ok"] = false
	default:
		payload["conservation_ok"] = true
	}
	return payload
}

func (r *EvidenceRecorder) breakdownRowsLocked() []EvidenceBreakdownRow {
	rows := make([]EvidenceBreakdownRow, 0, len(r.byKey))
	for key, row := range r.byKey {
		if row == nil {
			continue
		}
		rows = append(rows, EvidenceBreakdownRow{
			SID: key.SID, Rev: key.Rev, Tuple: key.Tuple, EvidenceKeyCounts: *row,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].SID != rows[j].SID {
			return rows[i].SID < rows[j].SID
		}
		if rows[i].Rev != rows[j].Rev {
			return rows[i].Rev < rows[j].Rev
		}
		left, _ := json.Marshal(rows[i].Tuple)
		right, _ := json.Marshal(rows[j].Tuple)
		return string(left) < string(right)
	})
	return rows
}
