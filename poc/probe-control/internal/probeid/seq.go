package probeid

import (
	"errors"
	"math"
	"os"
	"sync"
	"time"
)

const (
	SchemaRequestSeq = "xbits.probe-control.request-seq.v1"
	MaxSeqReceipts   = 256
	SeqReceiptTTL    = 24 * time.Hour
)

const (
	CommitDone        = "done"
	CommitInProgress  = "in_progress"
	CommitNotExecuted = "not_executed"
	CommitUnknown     = "unknown"
)

type seqReceipt struct {
	KeyID      string `json:"key_id"`
	Seq        uint64 `json:"seq"`
	Digest     string `json:"digest"`
	Receipt    []byte `json:"receipt"`
	RecordedAt string `json:"recorded_at"`
}

type seqRecord struct {
	Schema            string       `json:"schema"`
	ProbeID           string       `json:"probe_id"`
	ReservedHighWater uint64       `json:"reserved_high_water"`
	AppliedWatermark  uint64       `json:"applied_watermark"`
	Receipts          []seqReceipt `json:"receipts,omitempty"`
	// Legacy single-watermark fields are read for compatibility and rewritten
	// on the next write.
	RequestSeq uint64 `json:"request_seq,omitempty"`
	LastDigest string `json:"last_digest,omitempty"`
	LastKeyID  string `json:"last_key_id,omitempty"`
}

type CommitResult struct {
	State          string
	Receipt        []byte
	NextRequestSeq uint64
	Idempotent     bool
}

// ResultUnknownError means the sequence is at or below the applied watermark
// but its receipt is gone. The operation may have executed; automatic retry is
// forbidden and only reconciliation is allowed.
type ResultUnknownError struct {
	KeyID  string
	Seq    uint64
	Digest string
}

func (e *ResultUnknownError) Error() string {
	return "probe_result_unknown: seq <= applied watermark without receipt"
}
func (e *ResultUnknownError) Unwrap() error {
	return &Error{Code: CodeResultUnknown, Field: "request_seq"}
}

// CloneConflictError is the AC-11 clone/forgery signal: same key and seq with
// a different digest. It is not a resync condition and must not be executed.
type CloneConflictError struct {
	KeyID string
	Seq   uint64
}

func (e *CloneConflictError) Error() string {
	return "probe_clone_conflict: same key and seq with a different digest"
}
func (e *CloneConflictError) Unwrap() error {
	return &Error{Code: CodeCloneConflict, Field: "request_seq"}
}

// InProgressError means the sequence was reserved but has no applied receipt:
// the original attempt is still running or crashed before completion. Do not
// execute it again.
type InProgressError struct{ NextRequestSeq uint64 }

func (e *InProgressError) Error() string {
	return "probe_in_progress: request is reserved without an applied receipt"
}
func (e *InProgressError) Unwrap() error { return &Error{Code: CodeInProgress, Field: "request_seq"} }

type SeqHighWater interface {
	Current() (uint64, error)
	CurrentState() (uint64, string, error)
	CheckAndAdvance(seq uint64) error
	Commit(keyID string, seq uint64, digest string, receipt []byte, now time.Time) (CommitResult, error)
}

type SeqStoreAPI interface {
	SeqHighWater
	Reserve() (uint64, error)
	EnsureAtLeast(seq uint64) error
}

type SeqStore struct {
	path    string
	lock    string
	probeID string
	mu      sync.Mutex
}

func OpenSeqStore(path, probeID string) (*SeqStore, error) {
	if path == "" || probeID == "" {
		return nil, fail(CodeConfig, "seq")
	}
	if err := ensureProtectedDir(dirOf(path)); err != nil {
		return nil, err
	}
	s := &SeqStore{path: path, lock: path + ".lock", probeID: probeID}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.readNoLock(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *SeqStore) Current() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.readNoLock()
	return rec.ReservedHighWater, err
}

func (s *SeqStore) CurrentState() (uint64, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.readNoLock()
	if err != nil {
		return 0, "", err
	}
	return rec.ReservedHighWater, rec.LastDigest, nil
}

func (s *SeqStore) readNoLock() (seqRecord, error) {
	lock, err := acquireLock(s.lock)
	if err != nil {
		return seqRecord{}, err
	}
	defer lock.release()
	return s.readLocked()
}

func (s *SeqStore) readLocked() (seqRecord, error) {
	raw, err := readFileNoFollow(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return seqRecord{Schema: SchemaRequestSeq, ProbeID: s.probeID}, nil
	}
	if err != nil {
		return seqRecord{}, failWrap(CodeSeqCorrupt, "seq.read", err)
	}
	var rec seqRecord
	if err := decodeStrictJSON(raw, 256*1024, &rec); err != nil {
		return seqRecord{}, failWrap(CodeSeqCorrupt, "seq.parse", err)
	}
	if rec.Schema != SchemaRequestSeq || rec.ProbeID != s.probeID {
		return seqRecord{}, failDetail(CodeSeqCorrupt, "seq.identity", "mismatch")
	}
	if rec.ReservedHighWater == 0 && rec.RequestSeq != 0 {
		rec.ReservedHighWater = rec.RequestSeq
	}
	if rec.AppliedWatermark == 0 && rec.LastDigest != "" {
		rec.AppliedWatermark = rec.RequestSeq
		rec.Receipts = append(rec.Receipts, seqReceipt{KeyID: rec.LastKeyID, Seq: rec.RequestSeq, Digest: rec.LastDigest, RecordedAt: formatTimestamp(time.Now())})
	}
	rec.Receipts = pruneReceipts(rec.Receipts, time.Now())
	return rec, nil
}

func pruneReceipts(in []seqReceipt, now time.Time) []seqReceipt {
	out := make([]seqReceipt, 0, len(in))
	cutoff := now.UTC().Add(-SeqReceiptTTL)
	for _, r := range in {
		at, err := parseTimestamp(r.RecordedAt)
		if err == nil && at.Before(cutoff) {
			continue
		}
		out = append(out, r)
	}
	if len(out) > MaxSeqReceipts {
		out = out[len(out)-MaxSeqReceipts:]
	}
	return out
}

func (s *SeqStore) writeLocked(rec seqRecord) error {
	rec.Schema = SchemaRequestSeq
	rec.ProbeID = s.probeID
	rec.RequestSeq = 0
	rec.LastDigest = ""
	rec.LastKeyID = ""
	raw, err := marshalCanonical(rec)
	if err != nil {
		return failWrap(CodeSeqPersist, "seq.marshal", err)
	}
	if err := atomicWriteProtected(s.path, raw); err != nil {
		return failWrap(CodeSeqPersist, "seq.write", err)
	}
	return nil
}

func (s *SeqStore) Reserve() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireLock(s.lock)
	if err != nil {
		return 0, err
	}
	defer lock.release()
	rec, err := s.readLocked()
	if err != nil {
		return 0, err
	}
	if rec.ReservedHighWater == math.MaxUint64 {
		return 0, fail(CodeSeqPersist, "seq.overflow")
	}
	rec.ReservedHighWater++
	if err := s.writeLocked(rec); err != nil {
		return 0, err
	}
	return rec.ReservedHighWater, nil
}

func (s *SeqStore) EnsureAtLeast(seq uint64) error {
	if seq == 0 {
		return fail(CodeSeqPersist, "seq.zero")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireLock(s.lock)
	if err != nil {
		return err
	}
	defer lock.release()
	rec, err := s.readLocked()
	if err != nil {
		return err
	}
	if seq <= rec.ReservedHighWater {
		return nil
	}
	rec.ReservedHighWater = seq
	return s.writeLocked(rec)
}

func (s *SeqStore) CheckAndAdvance(seq uint64) error {
	if seq == 0 {
		return fail(CodeSeqReplay, "request_seq")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireLock(s.lock)
	if err != nil {
		return err
	}
	defer lock.release()
	rec, err := s.readLocked()
	if err != nil {
		return err
	}
	if seq <= rec.ReservedHighWater {
		return failDetail(CodeSeqReplay, "request_seq", "not_above_high_water")
	}
	rec.ReservedHighWater = seq
	rec.AppliedWatermark = seq
	return s.writeLocked(rec)
}

// Commit updates applied_watermark and the receipt in one atomic file write.
// Same key + seq + digest with a retained receipt returns the exact receipt.
// A missing receipt at/below applied is result-unknown, never a retryable
// "not executed" conflict.
func (s *SeqStore) Commit(keyID string, seq uint64, digest string, receipt []byte, now time.Time) (CommitResult, error) {
	if keyID == "" || seq == 0 {
		return CommitResult{}, fail(CodeSeqReplay, "request_seq")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireLock(s.lock)
	if err != nil {
		return CommitResult{}, err
	}
	defer lock.release()
	rec, err := s.readLocked()
	if err != nil {
		return CommitResult{}, err
	}
	rec.Receipts = pruneReceipts(rec.Receipts, now)
	found := -1
	otherAtSeq := false
	for i := range rec.Receipts {
		r := &rec.Receipts[i]
		if r.Seq != seq {
			continue
		}
		if r.KeyID != keyID {
			otherAtSeq = true
			continue
		}
		if r.Digest != digest {
			return CommitResult{}, &CloneConflictError{KeyID: keyID, Seq: seq}
		}
		found = i
	}
	if otherAtSeq && found < 0 {
		return CommitResult{}, &CloneConflictError{KeyID: keyID, Seq: seq}
	}
	if seq <= rec.AppliedWatermark {
		if found >= 0 {
			return CommitResult{State: CommitDone, Receipt: append([]byte(nil), rec.Receipts[found].Receipt...), Idempotent: true}, nil
		}
		return CommitResult{}, &ResultUnknownError{KeyID: keyID, Seq: seq, Digest: digest}
	}
	if seq <= rec.ReservedHighWater && found < 0 {
		return CommitResult{}, &SeqConflictError{NextRequestSeq: rec.AppliedWatermark + 1}
	}
	rec.AppliedWatermark = seq
	if seq > rec.ReservedHighWater {
		rec.ReservedHighWater = seq
	}
	if found < 0 {
		rec.Receipts = append(rec.Receipts, seqReceipt{KeyID: keyID, Seq: seq, Digest: digest, Receipt: append([]byte(nil), receipt...), RecordedAt: formatTimestamp(now)})
	}
	if err := s.writeLocked(rec); err != nil {
		return CommitResult{}, err
	}
	return CommitResult{State: CommitDone, Receipt: append([]byte(nil), receipt...)}, nil
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			if i == 0 {
				return "/"
			}
			return path[:i]
		}
	}
	return "."
}
