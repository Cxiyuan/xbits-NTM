package suppress

import (
	"fmt"
	"sync"
)

// ReplayStatus is the outcome of evaluating epoch/seq/request-id strictness.
type ReplayStatus string

const (
	ReplayAccept        ReplayStatus = "accept"
	ReplayDuplicate     ReplayStatus = "duplicate"
	ReplayEpochMismatch ReplayStatus = "epoch_mismatch"
	ReplaySeqReplay     ReplayStatus = "seq_replay"
)

// AppliedStateRecord mirrors the per-request digest record used by the review
// state fixture (s1-review-state.json).
type AppliedStateRecord struct {
	RequestID    string `json:"request_id"`
	Epoch        int64  `json:"epoch"`
	Seq          int64  `json:"seq"`
	DigestSHA256 string `json:"digest_sha256"`
	// WireDigestSHA256 is optional in the review state fixture; when present
	// the exact wire bytes are part of idempotency matching.
	// TODO(r3): confirm raw-wire-bytes vs canonical-digest idempotency rule.
	WireDigestSHA256 string `json:"wire_digest_sha256,omitempty"`
}

// ReplayState mirrors s1-review-state.json for seeding tests/skeletons.
type ReplayState struct {
	Schema          string               `json:"schema"`
	CurrentEpoch    int64                `json:"current_epoch"`
	LastAppliedSeq  int64                `json:"last_applied_seq"`
	MaxEntries      int                  `json:"max_entries"`
	ActiveEntries   int                  `json:"active_entries"`
	AppliedRequests []AppliedStateRecord `json:"applied_requests"`
}

// ReplayResult is the decision returned by ReplayGuard.Evaluate.
type ReplayResult struct {
	Status      ReplayStatus
	ExistingAck *Ack
	Reason      string
}

type requestKey struct {
	requestID string
	epoch     int64
	seq       int64
}

type appliedRecord struct {
	RequestID        string
	Epoch            int64
	Seq              int64
	DigestSHA256     string
	WireDigestSHA256 string
	Ack              Ack
}

// ReplayGuard implements v1 strict sequencing: no out-of-order window, only
// seq == last_applied_seq+1 is accepted, and a byte/content-identical retry
// with the same request_id/epoch/seq returns the prior ACK.
type ReplayGuard struct {
	mu             sync.Mutex
	currentEpoch   int64
	lastAppliedSeq int64
	byRequestID    map[string]appliedRecord
	byKey          map[requestKey]appliedRecord
}

// NewReplayGuard creates a guard for the given control epoch.
func NewReplayGuard(currentEpoch int64) *ReplayGuard {
	return &ReplayGuard{
		currentEpoch: currentEpoch,
		byRequestID:  make(map[string]appliedRecord),
		byKey:        make(map[requestKey]appliedRecord),
	}
}

// BeginEpoch opens a fresh control session epoch. It clears the idempotency
// map and resets last_applied_seq to zero (seq is scoped per epoch).
func (g *ReplayGuard) BeginEpoch(epoch int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.currentEpoch = epoch
	g.lastAppliedSeq = 0
	g.byRequestID = make(map[string]appliedRecord)
	g.byKey = make(map[requestKey]appliedRecord)
}

// LoadAppliedState seeds the guard from a review state fixture or restored
// control state.
//
// TODO(r3): confirm whether control-plane state restoration is allowed to carry
// request digests across reconnects; suppression entries themselves stay
// memory-only and are never restored.
func (g *ReplayGuard) LoadAppliedState(currentEpoch, lastAppliedSeq int64, records []AppliedStateRecord) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.currentEpoch = currentEpoch
	g.lastAppliedSeq = lastAppliedSeq
	g.byRequestID = make(map[string]appliedRecord)
	g.byKey = make(map[requestKey]appliedRecord)
	for _, record := range records {
		ack := Ack{
			Schema:          SchemaAckV1,
			RequestID:       record.RequestID,
			Disposition:     "duplicate",
			OutcomeCode:     "SUP_DUPLICATE_ACK",
			Epoch:           record.Epoch,
			Seq:             record.Seq,
			RejectionReason: nil,
		}
		applied := appliedRecord{
			RequestID:        record.RequestID,
			Epoch:            record.Epoch,
			Seq:              record.Seq,
			DigestSHA256:     record.DigestSHA256,
			WireDigestSHA256: record.WireDigestSHA256,
			Ack:              ack,
		}
		g.byRequestID[record.RequestID] = applied
		g.byKey[requestKey{requestID: record.RequestID, epoch: record.Epoch, seq: record.Seq}] = applied
	}
}

// Evaluate applies the strict replay rule to an already-authenticated command.
// digest is the digest of the complete command (including sig), matching the
// review state fixture digest_sha256. Callers that have the wire bytes should
// use EvaluateWithWire so a byte-different retry is rejected.
func (g *ReplayGuard) Evaluate(epoch, seq int64, requestID, digest string) ReplayResult {
	return g.EvaluateWithWire(epoch, seq, requestID, digest, "")
}

// EvaluateWithWire additionally compares the exact wire-byte digest when both
// the recorded entry and the incoming command provide one.
func (g *ReplayGuard) EvaluateWithWire(epoch, seq int64, requestID, digest, wireDigest string) ReplayResult {
	g.mu.Lock()
	defer g.mu.Unlock()

	if epoch != g.currentEpoch {
		return ReplayResult{Status: ReplayEpochMismatch, Reason: fmt.Sprintf("epoch %d != current %d", epoch, g.currentEpoch)}
	}
	if existing, ok := g.byRequestID[requestID]; ok {
		contentSame := existing.Epoch == epoch && existing.Seq == seq && existing.DigestSHA256 == digest
		wireSame := existing.WireDigestSHA256 == "" || wireDigest == "" || existing.WireDigestSHA256 == wireDigest
		if contentSame && wireSame {
			ackCopy := existing.Ack
			ackCopy.Disposition = "duplicate"
			ackCopy.OutcomeCode = "SUP_DUPLICATE_ACK"
			return ReplayResult{Status: ReplayDuplicate, ExistingAck: &ackCopy}
		}
		return ReplayResult{Status: ReplaySeqReplay, Reason: "request_id reused with different epoch/seq/content/bytes"}
	}
	if seq <= g.lastAppliedSeq {
		return ReplayResult{Status: ReplaySeqReplay, Reason: fmt.Sprintf("seq %d <= last_applied_seq %d", seq, g.lastAppliedSeq)}
	}
	if seq != g.lastAppliedSeq+1 {
		return ReplayResult{Status: ReplaySeqReplay, Reason: fmt.Sprintf("seq %d != last_applied_seq+1 (%d)", seq, g.lastAppliedSeq+1)}
	}
	return ReplayResult{Status: ReplayAccept}
}

// RecordApplied commits the accepted command's sequence and ACK after the
// command has been applied successfully. Duplicate retries and business
// rejections do not advance last_applied_seq.
//
// TODO(r3): confirm whether a business-rejected command consumes seq; current
// skeleton leaves last_applied_seq unchanged so the platform can resend the
// corrected command under the same seq+1 slot.
func (g *ReplayGuard) RecordApplied(requestID string, epoch, seq int64, digest string, ack Ack, wireDigests ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	wireDigest := ""
	if len(wireDigests) > 0 {
		wireDigest = wireDigests[0]
	}
	record := appliedRecord{
		RequestID:        requestID,
		Epoch:            epoch,
		Seq:              seq,
		DigestSHA256:     digest,
		WireDigestSHA256: wireDigest,
		Ack:              ack,
	}
	g.byRequestID[requestID] = record
	g.byKey[requestKey{requestID: requestID, epoch: epoch, seq: seq}] = record
	if seq > g.lastAppliedSeq {
		g.lastAppliedSeq = seq
	}
}

func (g *ReplayGuard) CurrentEpoch() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.currentEpoch
}

func (g *ReplayGuard) LastAppliedSeq() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastAppliedSeq
}
