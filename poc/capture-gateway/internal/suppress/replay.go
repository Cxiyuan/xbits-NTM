package suppress

import (
	"fmt"
	"sync"
)

// ReplayStatus is the outcome of evaluating epoch/seq/request-id strictness.
type ReplayStatus string

const (
	ReplayAccept                ReplayStatus = "accept"
	ReplayDuplicate             ReplayStatus = "duplicate"
	ReplayEpochMismatch         ReplayStatus = "epoch_mismatch"
	ReplaySeqReplay             ReplayStatus = "seq_replay"
	ReplaySeqOutOfOrder         ReplayStatus = "seq_out_of_order"
	ReplayRequestDigestConflict ReplayStatus = "request_digest_conflict"
	ReplayRequestIDReuse        ReplayStatus = "request_id_reuse"
)

// AppliedStateRecord mirrors the per-request digest record used by the review
// state fixture (s1-review-state.json).
type AppliedStateRecord struct {
	RequestID    string `json:"request_id"`
	Epoch        int64  `json:"epoch"`
	Seq          int64  `json:"seq"`
	DigestSHA256 string `json:"digest_sha256"`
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
	RequestID    string
	Epoch        int64
	Seq          int64
	DigestSHA256 string
	Ack          Ack
}

// ReplayGuard implements the PM-decided v1 contract:
//   - no out-of-order window: successful commands require seq == last_applied_seq+1;
//   - business rejections and security failures do not advance last_applied_seq;
//   - idempotency compares JCS canonical bytes including sig (represented by
//     DigestSHA256 of CanonicalWithSig), never raw wire bytes; identical
//     canonical bytes with the same request_id/epoch/seq return the prior ACK,
//     while canonical differences are handled by seq/signature replay rules.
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
// Note: state seeding mirrors r3 fixtures; suppression entries themselves stay
// memory-only and are never restored across restart.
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
			RequestID:    record.RequestID,
			Epoch:        record.Epoch,
			Seq:          record.Seq,
			DigestSHA256: record.DigestSHA256,
			Ack:          ack,
		}
		g.byRequestID[record.RequestID] = applied
		g.byKey[requestKey{requestID: record.RequestID, epoch: record.Epoch, seq: record.Seq}] = applied
	}
}

// Evaluate applies the strict replay rule to an already-authenticated command.
// digest is the SHA-256 of JCS canonical bytes of the complete command
// (including sig), matching s1-review-state digest_sha256. Raw wire bytes are
// deliberately not compared: whitespace/key-order differences that canonicalize
// to the same bytes are idempotent retries; canonical differences fall through
// to the epoch/seq replay rules.
func (g *ReplayGuard) Evaluate(epoch, seq int64, requestID, digest string) ReplayResult {
	g.mu.Lock()
	defer g.mu.Unlock()

	if epoch != g.currentEpoch {
		return ReplayResult{Status: ReplayEpochMismatch, Reason: fmt.Sprintf("epoch %d != current %d", epoch, g.currentEpoch)}
	}
	if existing, ok := g.byRequestID[requestID]; ok {
		if existing.Epoch == epoch && existing.Seq == seq {
			if existing.DigestSHA256 == digest {
				ackCopy := existing.Ack
				ackCopy.Disposition = "duplicate"
				ackCopy.OutcomeCode = "SUP_DUPLICATE_ACK"
				return ReplayResult{Status: ReplayDuplicate, ExistingAck: &ackCopy}
			}
			return ReplayResult{Status: ReplayRequestDigestConflict, Reason: "same request_id/epoch/seq with different canonical digest"}
		}
		return ReplayResult{Status: ReplayRequestIDReuse, Reason: "request_id reused across epoch/seq"}
	}
	if seq <= g.lastAppliedSeq {
		return ReplayResult{Status: ReplaySeqReplay, Reason: fmt.Sprintf("seq %d <= last_applied_seq %d", seq, g.lastAppliedSeq)}
	}
	if seq != g.lastAppliedSeq+1 {
		return ReplayResult{Status: ReplaySeqOutOfOrder, Reason: fmt.Sprintf("seq %d != last_applied_seq+1 (%d)", seq, g.lastAppliedSeq+1)}
	}
	return ReplayResult{Status: ReplayAccept}
}

// ClearAppliedState clears the applied-request ledger on control-plane security
// failure while preserving current_epoch and last_applied_seq (r3 S1 contract).
func (g *ReplayGuard) ClearAppliedState() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	cleared := len(g.byRequestID)
	g.byRequestID = make(map[string]appliedRecord)
	g.byKey = make(map[requestKey]appliedRecord)
	return cleared
}

func (g *ReplayGuard) AppliedCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.byRequestID)
}

// RecordApplied commits the accepted command's sequence and ACK after the
// command has been applied successfully. PM decision: seq advances only on
// successful application (last_applied_seq = seq); duplicate retries and all
// business rejections leave last_applied_seq unchanged, and security failures
// clear the suppression table while preserving epoch and last_applied_seq.
func (g *ReplayGuard) RecordApplied(requestID string, epoch, seq int64, digest string, ack Ack) {
	g.mu.Lock()
	defer g.mu.Unlock()
	applied := appliedRecord{
		RequestID:    requestID,
		Epoch:        epoch,
		Seq:          seq,
		DigestSHA256: digest,
		Ack:          ack,
	}
	g.byRequestID[requestID] = applied
	g.byKey[requestKey{requestID: requestID, epoch: epoch, seq: seq}] = applied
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
