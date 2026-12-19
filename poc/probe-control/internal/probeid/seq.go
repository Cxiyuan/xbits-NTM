package probeid

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"time"
)

const (
	SchemaRequestSeq    = "xbits.probe-control.request-seq.v1"
	MaxSeqReceipts      = 256
	SeqReceiptTTL       = 24 * time.Hour
	MaxControlBodyBytes = 1024 * 1024
	// MaxSeqReceiptBytes caps the base64-encoded receipt payload in the
	// sequence record, leaving room for JSON metadata below MaxControlBodyBytes.
	MaxSeqReceiptBytes = 200 * 1024
	// MaxSeqRecordBytes is deliberately above MaxSeqReceiptBytes so a legacy
	// record with an over-budget receipt can still be read, pruned and reported
	// as unknown instead of infecting the whole store as corrupt.
	MaxSeqRecordBytes = MaxControlBodyBytes

	// SeqRequestTimeout is the frozen upper bound for handling one control
	// request. The in-flight lease is that timeout plus a fixed safety margin;
	// a lease longer than this would let a crashed request block a key forever.
	SeqRequestTimeout = 20 * time.Second
	SeqLeaseMargin    = 10 * time.Second
	SeqLeaseDuration  = SeqRequestTimeout + SeqLeaseMargin
)

const (
	CommitDone        = "done"
	CommitInProgress  = "in_progress"
	CommitNotExecuted = "not_executed"
	CommitUnknown     = "unknown"
)

// seqReceipt is both a completed result and the durable in-progress record.
// The owner/started_at pair is the only liveness lease: an in-flight entry is
// live only in the same process and only until started_at+SeqLeaseDuration.
type seqReceipt struct {
	KeyID      string `json:"key_id"`
	Seq        uint64 `json:"seq"`
	Digest     string `json:"digest"`
	Receipt    []byte `json:"receipt,omitempty"`
	RecordedAt string `json:"recorded_at"`
	Owner      string `json:"owner,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
}

type seqRecord struct {
	Schema            string       `json:"schema"`
	ProbeID           string       `json:"probe_id"`
	ReservedHighWater uint64       `json:"reserved_high_water"`
	AppliedWatermark  uint64       `json:"applied_watermark"`
	Receipts          []seqReceipt `json:"receipts,omitempty"`
	Pending           []seqReceipt `json:"pending,omitempty"`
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
	// Warning means the result is committed but the directory fsync failed;
	// the bytes were read back and matched before this warning was set.
	Warning error
}

// Reservation is the durable server-side in-flight token returned by Begin.
// Complete must use the same key, sequence and digest from the same process.
type Reservation struct {
	KeyID     string
	Seq       uint64
	Digest    string
	Owner     string
	StartedAt time.Time
	Warning   error
}

// ResultUnknownError means the request outcome cannot be proven. It is used
// for a converged crashed in-flight request and for a sequence at or below the
// applied watermark whose receipt is missing or uncomparable. The operation may
// have executed; automatic retry is forbidden and only reconciliation is
// allowed.
type ResultUnknownError struct {
	KeyID  string
	Seq    uint64
	Digest string
}

func (e *ResultUnknownError) Error() string {
	return "probe_result_unknown: outcome cannot be proven"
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

// InProgressError is the busy signal: another request for the same
// (probe_id,key_id) still owns the durable lease. It is returned before any
// watermark or receipt mutation and maps to 503 plus Retry-After.
type InProgressError struct {
	KeyID          string
	Seq            uint64
	RetryAfter     time.Duration
	NextRequestSeq uint64
}

func (e *InProgressError) Error() string {
	return "probe_in_progress: another request owns this key"
}
func (e *InProgressError) Unwrap() error { return &Error{Code: CodeInProgress, Field: "request_seq"} }

type SeqHighWater interface {
	Current() (uint64, error)
	CurrentState() (uint64, string, error)
	CheckAndAdvance(seq uint64) error
	Commit(keyID string, seq uint64, digest string, receipt []byte, now time.Time) (CommitResult, error)
}

// SeqReserver is the two-phase server API. Commit remains the one-shot helper;
// Begin covers the window from accepted request through handler completion.
type SeqReserver interface {
	Begin(keyID string, seq uint64, digest string, now time.Time) (Reservation, *CommitResult, error)
	Complete(res Reservation, receipt []byte, now time.Time) (CommitResult, error)
}

// SeqAbandoner lets an authorization failure release a freshly reserved
// request as request_outcome_unknown without executing it.
type SeqAbandoner interface {
	Abandon(res Reservation, now time.Time) error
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
	owner   string
	mu      sync.Mutex
}

var seqProcessOwner = newSeqProcessOwner()

func newSeqProcessOwner() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("pid-%d", os.Getpid())
	}
	return fmt.Sprintf("%d-%s", os.Getpid(), hex.EncodeToString(b[:]))
}

// OpenSeqStore opens a store owned by this process. On open, unresolved
// entries left by another process (or whose lease expired) are converged to
// request_outcome_unknown before the store accepts a new sequence.
func OpenSeqStore(path, probeID string) (*SeqStore, error) {
	return OpenSeqStoreWithOwner(path, probeID, seqProcessOwner)
}

// OpenSeqStoreWithOwner is the restart/test entry point. Passing a different
// owner converges a previous process's unresolved entry to unknown.
func OpenSeqStoreWithOwner(path, probeID, owner string) (*SeqStore, error) {
	if path == "" || probeID == "" || owner == "" {
		return nil, fail(CodeConfig, "seq")
	}
	if err := ensureProtectedDir(dirOf(path)); err != nil {
		return nil, err
	}
	s := &SeqStore{path: path, lock: path + ".lock", probeID: probeID, owner: owner}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireLock(s.lock)
	if err != nil {
		return nil, err
	}
	defer lock.release()
	rec, err := s.readLocked()
	if err != nil {
		return nil, err
	}
	if s.convergeForeignLocked(&rec) {
		if err := s.writeLocked(rec); err != nil {
			return nil, err
		}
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
	if err := decodeStrictJSON(raw, MaxSeqRecordBytes, &rec); err != nil {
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

func receiptBudget(r seqReceipt) int {
	// JSON stores []byte as base64; include a fixed allowance for the field
	// names and metadata around each receipt.
	return base64.StdEncoding.EncodedLen(len(r.Receipt)) + 256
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
	total := 0
	for i := len(out) - 1; i >= 0; i-- {
		total += receiptBudget(out[i])
		if total > MaxSeqReceiptBytes {
			// Drop the oldest receipt and everything before it. If one receipt
			// alone is over budget it is dropped too, yielding unknown rather
			// than a corrupt-store error.
			out = out[i+1:]
			break
		}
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
	if len(raw) > MaxSeqRecordBytes {
		return fail(CodeSeqPersist, "seq.record_too_large")
	}
	if err := atomicWriteProtected(s.path, raw); err != nil {
		var dirErr *DirSyncError
		if errors.As(err, &dirErr) {
			return err
		}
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

// leaseLive reports whether a persisted in-flight record still belongs to this
// process and is inside the request-handling lease. Nothing in memory is used.
func (s *SeqStore) leaseLive(p seqReceipt, now time.Time) bool {
	if p.Owner == "" || p.StartedAt == "" || p.Owner != s.owner {
		return false
	}
	started, err := parseTimestamp(p.StartedAt)
	if err != nil || started.After(now) {
		return false
	}
	return now.Sub(started) <= SeqLeaseDuration
}

func (s *SeqStore) leaseRemaining(p seqReceipt, now time.Time) time.Duration {
	started, err := parseTimestamp(p.StartedAt)
	if err != nil || started.After(now) {
		return SeqLeaseDuration
	}
	remaining := SeqLeaseDuration - now.Sub(started)
	if remaining <= 0 {
		return time.Second
	}
	return remaining
}

// convergeLocked turns any non-live in-flight entry for keyID (all keys when
// keyID is empty) into request_outcome_unknown. The applied watermark advances
// to the converged sequence, so a later same-seq retry is still unknown rather
// than a retryable 409. It reports whether the record changed.
// convergeForeignLocked is the restart convergence: only an entry owned by a
// different process is turned into unknown. An expired entry owned by this
// process is left for the next Begin, which has the request clock.
func (s *SeqStore) convergeForeignLocked(rec *seqRecord) bool {
	changed := false
	kept := rec.Pending[:0]
	for _, p := range rec.Pending {
		if p.Owner == s.owner && p.Owner != "" {
			kept = append(kept, p)
			continue
		}
		if p.Seq > rec.AppliedWatermark {
			rec.AppliedWatermark = p.Seq
		}
		changed = true
	}
	rec.Pending = kept
	return changed
}

func (s *SeqStore) convergeLocked(rec *seqRecord, keyID string, now time.Time) bool {
	changed := false
	kept := rec.Pending[:0]
	for _, p := range rec.Pending {
		if keyID != "" && p.KeyID != keyID {
			kept = append(kept, p)
			continue
		}
		if s.leaseLive(p, now) {
			kept = append(kept, p)
			continue
		}
		if p.Seq > rec.AppliedWatermark {
			rec.AppliedWatermark = p.Seq
		}
		changed = true
	}
	rec.Pending = kept
	return changed
}

func (s *SeqStore) findReceiptLocked(rec *seqRecord, keyID string, seq uint64) (int, int) {
	match, other := -1, -1
	for i := range rec.Receipts {
		if rec.Receipts[i].Seq != seq {
			continue
		}
		if rec.Receipts[i].KeyID == keyID {
			match = i
		} else if other < 0 {
			other = i
		}
	}
	return match, other
}

func (s *SeqStore) findPendingLocked(rec *seqRecord, keyID string) int {
	for i := range rec.Pending {
		if rec.Pending[i].KeyID == keyID {
			return i
		}
	}
	return -1
}

// Begin is the durable server-side serialization gate. It only creates the
// in-flight record after the receipt/watermark decision table says this is a
// normal request. A live unresolved request for the same key returns busy
// before any mutation.
func (s *SeqStore) Begin(keyID string, seq uint64, digest string, now time.Time) (Reservation, *CommitResult, error) {
	if keyID == "" || seq == 0 || digest == "" {
		return Reservation{}, nil, fail(CodeSeqReplay, "request_seq")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireLock(s.lock)
	if err != nil {
		return Reservation{}, nil, err
	}
	defer lock.release()
	rec, err := s.readLocked()
	if err != nil {
		return Reservation{}, nil, err
	}
	rec.Receipts = pruneReceipts(rec.Receipts, now)
	if s.convergeLocked(&rec, keyID, now) {
		if err := s.writeLocked(rec); err != nil {
			return Reservation{}, nil, err
		}
	}
	if idx := s.findPendingLocked(&rec, keyID); idx >= 0 {
		p := rec.Pending[idx]
		return Reservation{}, nil, &InProgressError{
			KeyID: keyID, Seq: p.Seq, RetryAfter: s.leaseRemaining(p, now),
		}
	}
	if match, other := s.findReceiptLocked(&rec, keyID, seq); match >= 0 {
		if rec.Receipts[match].Digest != digest {
			return Reservation{}, nil, &CloneConflictError{KeyID: keyID, Seq: seq}
		}
		return Reservation{}, &CommitResult{State: CommitDone, Receipt: append([]byte(nil), rec.Receipts[match].Receipt...), Idempotent: true}, nil
	} else if other >= 0 {
		return Reservation{}, nil, &CloneConflictError{KeyID: keyID, Seq: seq}
	}
	if seq <= rec.AppliedWatermark {
		return Reservation{}, nil, &ResultUnknownError{KeyID: keyID, Seq: seq, Digest: digest}
	}
	if seq <= rec.ReservedHighWater {
		return Reservation{}, nil, &SeqConflictError{NextRequestSeq: nextRequestSeq(rec)}
	}
	if seq > rec.ReservedHighWater {
		rec.ReservedHighWater = seq
	}
	started := formatTimestamp(now)
	rec.Pending = append(rec.Pending, seqReceipt{
		KeyID: keyID, Seq: seq, Digest: digest, RecordedAt: started,
		Owner: s.owner, StartedAt: started,
	})
	reservation := Reservation{KeyID: keyID, Seq: seq, Digest: digest, Owner: s.owner, StartedAt: now.UTC()}
	if err := s.writeLocked(rec); err != nil {
		var dirErr *DirSyncError
		if errors.As(err, &dirErr) {
			reservation.Warning = err
			return reservation, nil, nil
		}
		return Reservation{}, nil, err
	}
	return reservation, nil, nil
}

// Complete resolves a Begin reservation. A missing/expired/foreign reservation
// is result-unknown, never a retryable in-progress signal.
func (s *SeqStore) Complete(res Reservation, receipt []byte, now time.Time) (CommitResult, error) {
	if res.KeyID == "" || res.Seq == 0 || res.Digest == "" {
		return CommitResult{}, fail(CodeSeqReplay, "request_seq")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireLock(s.lock)
	if err != nil {
		return CommitResult{}, err
	}
	defer lock.release()
	if receiptBudget(seqReceipt{Receipt: receipt}) > MaxSeqReceiptBytes {
		return CommitResult{}, fail(CodeSeqPersist, "receipt_too_large")
	}
	rec, err := s.readLocked()
	if err != nil {
		return CommitResult{}, err
	}
	rec.Receipts = pruneReceipts(rec.Receipts, now)
	idx := -1
	for i := range rec.Pending {
		if rec.Pending[i].KeyID == res.KeyID && rec.Pending[i].Seq == res.Seq {
			idx = i
			break
		}
	}
	if idx < 0 {
		if match, _ := s.findReceiptLocked(&rec, res.KeyID, res.Seq); match >= 0 {
			if rec.Receipts[match].Digest != res.Digest {
				return CommitResult{}, &CloneConflictError{KeyID: res.KeyID, Seq: res.Seq}
			}
			return CommitResult{State: CommitDone, Receipt: append([]byte(nil), rec.Receipts[match].Receipt...), Idempotent: true}, nil
		}
		if res.Seq <= rec.AppliedWatermark {
			return CommitResult{}, &ResultUnknownError{KeyID: res.KeyID, Seq: res.Seq, Digest: res.Digest}
		}
		if res.Seq <= rec.ReservedHighWater {
			return CommitResult{}, &SeqConflictError{NextRequestSeq: nextRequestSeq(rec)}
		}
		return CommitResult{}, &ResultUnknownError{KeyID: res.KeyID, Seq: res.Seq, Digest: res.Digest}
	}
	pending := rec.Pending[idx]
	if res.Owner != "" && pending.Owner != res.Owner {
		rec.Pending = append(rec.Pending[:idx], rec.Pending[idx+1:]...)
		if pending.Seq > rec.AppliedWatermark {
			rec.AppliedWatermark = pending.Seq
		}
		if err := s.writeLocked(rec); err != nil {
			return CommitResult{}, err
		}
		return CommitResult{}, &ResultUnknownError{KeyID: res.KeyID, Seq: res.Seq, Digest: res.Digest}
	}
	if pending.Digest != res.Digest {
		return CommitResult{}, &CloneConflictError{KeyID: res.KeyID, Seq: res.Seq}
	}
	if !s.leaseLive(pending, now) {
		rec.Pending = append(rec.Pending[:idx], rec.Pending[idx+1:]...)
		if pending.Seq > rec.AppliedWatermark {
			rec.AppliedWatermark = pending.Seq
		}
		if err := s.writeLocked(rec); err != nil {
			return CommitResult{}, err
		}
		return CommitResult{}, &ResultUnknownError{KeyID: res.KeyID, Seq: res.Seq, Digest: res.Digest}
	}
	rec.Pending = append(rec.Pending[:idx], rec.Pending[idx+1:]...)
	rec.Receipts = append(rec.Receipts, seqReceipt{
		KeyID: res.KeyID, Seq: res.Seq, Digest: res.Digest,
		Receipt: append([]byte(nil), receipt...), RecordedAt: formatTimestamp(now),
		Owner: pending.Owner, StartedAt: pending.StartedAt,
	})
	rec.Receipts = pruneReceipts(rec.Receipts, now)
	if res.Seq > rec.AppliedWatermark {
		rec.AppliedWatermark = res.Seq
	}
	if rec.ReservedHighWater < res.Seq {
		rec.ReservedHighWater = res.Seq
	}
	result := CommitResult{State: CommitDone, Receipt: append([]byte(nil), receipt...)}
	if err := s.writeLocked(rec); err != nil {
		var dirErr *DirSyncError
		if errors.As(err, &dirErr) {
			result.Warning = err
			return result, nil
		}
		return CommitResult{}, err
	}
	return result, nil
}

// Abandon releases a reservation that will never execute, recording it as
// request_outcome_unknown by advancing the applied watermark.
func (s *SeqStore) Abandon(res Reservation, now time.Time) error {
	if res.KeyID == "" || res.Seq == 0 {
		return fail(CodeSeqReplay, "request_seq")
	}
	if now.IsZero() {
		now = time.Now().UTC()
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
	for i := range rec.Pending {
		p := rec.Pending[i]
		if p.KeyID != res.KeyID || p.Seq != res.Seq {
			continue
		}
		if p.Owner != res.Owner {
			return &ResultUnknownError{KeyID: res.KeyID, Seq: res.Seq, Digest: res.Digest}
		}
		rec.Pending = append(rec.Pending[:i], rec.Pending[i+1:]...)
		if p.Seq > rec.AppliedWatermark {
			rec.AppliedWatermark = p.Seq
		}
		return s.writeLocked(rec)
	}
	return &ResultUnknownError{KeyID: res.KeyID, Seq: res.Seq, Digest: res.Digest}
}

// Commit is the one-shot server helper: Begin (durable in-flight) then
// Complete (durable result). A concurrent second request observes the in-flight
// record and gets busy rather than executing alongside the first.
func (s *SeqStore) Commit(keyID string, seq uint64, digest string, receipt []byte, now time.Time) (CommitResult, error) {
	if receiptBudget(seqReceipt{Receipt: receipt}) > MaxSeqReceiptBytes {
		return CommitResult{}, fail(CodeSeqPersist, "receipt_too_large")
	}
	res, existing, err := s.Begin(keyID, seq, digest, now)
	if err != nil {
		return CommitResult{}, err
	}
	if existing != nil {
		return *existing, nil
	}
	return s.Complete(res, receipt, now)
}

// nextRequestSeq returns the first sequence that is above both the reserved
// high-water and the applied watermark. A 409 that echoed applied+1 could
// collide with an already-reserved but unfinished request.
func nextRequestSeq(rec seqRecord) uint64 {
	next := rec.ReservedHighWater
	if rec.AppliedWatermark > next {
		next = rec.AppliedWatermark
	}
	if next == math.MaxUint64 {
		return 0
	}
	return next + 1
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
