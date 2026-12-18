package probeid

import (
	"errors"
	"math"
	"os"
	"sync"
)

const SchemaRequestSeq = "xbits.probe-control.request-seq.v1"

type seqRecord struct {
	Schema     string `json:"schema"`
	ProbeID    string `json:"probe_id"`
	RequestSeq uint64 `json:"request_seq"`
	LastDigest string `json:"last_digest,omitempty"`
	LastKeyID  string `json:"last_key_id,omitempty"`
}

type seqState struct {
	seq    uint64
	digest string
	keyID  string
}

// SeqHighWater is the durable replay boundary. Current* are read-only; every
// write method must persist before returning. A caller that cannot persist must
// not send a signed request.
type SeqHighWater interface {
	Current() (uint64, error)
	CurrentState() (uint64, string, error)
	CheckAndAdvance(seq uint64) error
	// Commit first enforces the global monotonic high-water, then (only for
	// the same key + same seq + same digest) returns an idempotent retry. A
	// cross-key reuse of the current seq is a monotonicity violation and is
	// never treated as idempotent.
	Commit(keyID string, seq uint64, digest string) (bool, error)
}

// SeqStoreAPI is the client-side reserve plus verifier-side high-water.
type SeqStoreAPI interface {
	SeqHighWater
	Reserve() (uint64, error)
	EnsureAtLeast(seq uint64) error
}

// SeqStore is a file-backed durable request-sequence high-water. Writes use
// temp + fsync + rename + fsync(parent), and a cross-process flock protects the
// read-modify-write.
type SeqStore struct {
	path    string
	lock    string
	probeID string
	mu      sync.Mutex
}

// OpenSeqStore opens (or creates) a sequence store. A missing file means zero;
// a corrupt file fails closed and is never silently reset.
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

// Current returns the last durably reserved/consumed sequence.
func (s *SeqStore) Current() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.readNoLock()
	return state.seq, err
}

// CurrentState returns the global sequence and its last request digest.
func (s *SeqStore) CurrentState() (uint64, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.readNoLock()
	return state.seq, state.digest, err
}

func (s *SeqStore) readNoLock() (seqState, error) {
	lock, err := acquireLock(s.lock)
	if err != nil {
		return seqState{}, err
	}
	defer lock.release()
	return s.readLocked()
}

func (s *SeqStore) readLocked() (seqState, error) {
	raw, err := readFileNoFollow(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return seqState{}, nil
	}
	if err != nil {
		return seqState{}, failWrap(CodeSeqCorrupt, "seq.read", err)
	}
	var rec seqRecord
	if err := decodeStrictJSON(raw, 4096, &rec); err != nil {
		return seqState{}, failWrap(CodeSeqCorrupt, "seq.parse", err)
	}
	if rec.Schema != SchemaRequestSeq || rec.ProbeID != s.probeID {
		return seqState{}, failDetail(CodeSeqCorrupt, "seq.identity", "mismatch")
	}
	return seqState{seq: rec.RequestSeq, digest: rec.LastDigest, keyID: rec.LastKeyID}, nil
}

func (s *SeqStore) writeLocked(seq uint64, digest, keyID string) error {
	rec := seqRecord{Schema: SchemaRequestSeq, ProbeID: s.probeID, RequestSeq: seq, LastDigest: digest, LastKeyID: keyID}
	raw, err := marshalCanonical(rec)
	if err != nil {
		return failWrap(CodeSeqPersist, "seq.marshal", err)
	}
	if err := atomicWriteProtected(s.path, raw); err != nil {
		return failWrap(CodeSeqPersist, "seq.write", err)
	}
	return nil
}

// Reserve durably advances the high-water and returns the reserved sequence.
// Any read/validation/write failure returns an error and no sequence: the
// caller must not sign or send the request (fail closed). A crash after the
// durable write leaves a gap, never a reuse.
func (s *SeqStore) Reserve() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireLock(s.lock)
	if err != nil {
		return 0, err
	}
	defer lock.release()
	state, err := s.readLocked()
	if err != nil {
		return 0, err
	}
	if state.seq == math.MaxUint64 {
		return 0, fail(CodeSeqPersist, "seq.overflow")
	}
	next := state.seq + 1
	if err := s.writeLocked(next, "", ""); err != nil {
		return 0, err
	}
	return next, nil
}

// EnsureAtLeast durably advances the local high-water to seq without ever
// lowering it. It is used to resynchronise after a 409 next_request_seq and
// fails closed if the write cannot be persisted.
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
	state, err := s.readLocked()
	if err != nil {
		return err
	}
	if seq <= state.seq {
		return nil
	}
	return s.writeLocked(seq, "", "")
}

// CheckAndAdvance is the verifier-side compare-and-swap. It rejects any
// sequence at or below the durable high-water, including after a server
// restart, and fails closed if the new high-water cannot be persisted.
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
	state, err := s.readLocked()
	if err != nil {
		return err
	}
	if seq <= state.seq {
		return failDetail(CodeSeqReplay, "request_seq", "not_above_high_water")
	}
	return s.writeLocked(seq, "", "")
}

// Commit enforces the global high-water first:
//   - seq < high-water: replay (CodeSeqReplay)
//   - seq == high-water: only same key + same digest is an idempotent retry;
//     any other request (including a different key reusing the seq) is a
//     monotonicity conflict with 409 next_request_seq.
//   - seq > high-water: durable advance with that key/digest.
func (s *SeqStore) Commit(keyID string, seq uint64, digest string) (bool, error) {
	if keyID == "" || seq == 0 {
		return false, fail(CodeSeqReplay, "request_seq")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireLock(s.lock)
	if err != nil {
		return false, err
	}
	defer lock.release()
	state, err := s.readLocked()
	if err != nil {
		return false, err
	}
	if seq < state.seq {
		return false, failDetail(CodeSeqReplay, "request_seq", "below_high_water")
	}
	if seq == state.seq {
		if keyID == state.keyID && digest != "" && digest == state.digest {
			return true, nil
		}
		return false, &SeqConflictError{NextRequestSeq: state.seq + 1}
	}
	if err := s.writeLocked(seq, digest, keyID); err != nil {
		return false, err
	}
	return false, nil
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
