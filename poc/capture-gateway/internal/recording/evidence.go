package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

	mu         sync.Mutex
	results    []EvidenceResult
	byOfferID  map[string]int
	byKey      map[EvidenceKey]*EvidenceKeyCounts
	unresolved int64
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
		counts:    suppress.NewCounts(scope, epoch, suppress.DefaultMaxExpandedEntries),
		maxBytes:  maxBytes,
		snaplen:   snaplen,
		now:       func() time.Time { return time.Now().UTC() },
		monoNow:   func() int64 { return int64(time.Since(base)) },
		byOfferID: make(map[string]int),
		byKey:     make(map[EvidenceKey]*EvidenceKeyCounts),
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

	if decision.Capture != nil && decision.Capture.PcapState == "captured" && decision.NewPcap {
		path, written, err := r.writeEvidencePcap(offer.OfferID, frames)
		if err != nil {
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
		} else {
			manifest = written
			pcapPath = path
		}
	}

	result := EvidenceResult{
		OfferID: offer.OfferID, CaptureAbsent: decision.CaptureAbsent,
		NewPcap: decision.NewPcap && pcapPath != "", AlertForwarded: decision.AlertForwarded,
		PcapPath: pcapPath, Manifest: manifest, EvidenceBucket: decision.EvidenceBucket,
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
	if snapshot := r.table.StatusSnapshot(); snapshot.MaxEntries > 0 {
		r.counts.MaxEntries = int64(snapshot.MaxEntries)
	}
	r.counts.Epoch = r.table.StatusSnapshot().CurrentEpoch
	r.counts.SetActiveEntries(int64(r.table.StatusSnapshot().ActiveEntries))

	r.byOfferID[offer.OfferID] = len(r.results)
	r.results = append(r.results, result)
	return result, nil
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

// Counts returns a validated-free copy of the global conservation snapshot.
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
	return copied, nil
}

// Unresolved returns the count of offers with no capture block (evidence stays
// unresolved and is never counted as captured).
func (r *EvidenceRecorder) Unresolved() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.unresolved
}

// Breakdown returns per-(rule x tuple) counts for reconciliation.
func (r *EvidenceRecorder) Breakdown() map[EvidenceKey]EvidenceKeyCounts {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make(map[EvidenceKey]EvidenceKeyCounts, len(r.byKey))
	for key, row := range r.byKey {
		result[key] = *row
	}
	return result
}

// Metrics returns the status/evidence metric payload for the mTLS status
// endpoint and management status.
func (r *EvidenceRecorder) Metrics() map[string]any {
	counts, err := r.Counts()
	payload := map[string]any{
		"counts":     counts,
		"unresolved": r.Unresolved(),
		"breakdown":  r.Breakdown(),
	}
	if err != nil {
		payload["conservation_error"] = err.Error()
	} else {
		payload["conservation_ok"] = true
	}
	return payload
}
