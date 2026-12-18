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
}

// SeqHighWater is the durable replay boundary. Current is read-only; the
// write methods must persist before returning. A caller that cannot persist
// must not send a signed request.
type SeqHighWater interface {
	Current() (uint64, error)
	CheckAndAdvance(seq uint64) error
}

// SeqStoreAPI is the client-side reserve plus verifier-side high-water.
type SeqStoreAPI interface {
	SeqHighWater
	Reserve() (uint64, error)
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
	if _, err := s.currentLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// Current returns the last durably reserved/consumed sequence.
func (s *SeqStore) Current() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentLocked()
}

func (s *SeqStore) currentLocked() (uint64, error) {
	lock, err := acquireLock(s.lock)
	if err != nil {
		return 0, err
	}
	defer lock.release()
	return s.readLocked()
}

func (s *SeqStore) readLocked() (uint64, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, failWrap(CodeSeqCorrupt, "seq.read", err)
	}
	var rec seqRecord
	if err := decodeStrictJSON(raw, 4096, &rec); err != nil {
		return 0, failWrap(CodeSeqCorrupt, "seq.parse", err)
	}
	if rec.Schema != SchemaRequestSeq || rec.ProbeID != s.probeID {
		return 0, failDetail(CodeSeqCorrupt, "seq.identity", "mismatch")
	}
	return rec.RequestSeq, nil
}

func (s *SeqStore) writeLocked(seq uint64) error {
	rec := seqRecord{Schema: SchemaRequestSeq, ProbeID: s.probeID, RequestSeq: seq}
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
	current, err := s.readLocked()
	if err != nil {
		return 0, err
	}
	if current == math.MaxUint64 {
		return 0, fail(CodeSeqPersist, "seq.overflow")
	}
	next := current + 1
	if err := s.writeLocked(next); err != nil {
		return 0, err
	}
	return next, nil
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
	current, err := s.readLocked()
	if err != nil {
		return err
	}
	if seq <= current {
		return failDetail(CodeSeqReplay, "request_seq", "not_above_high_water")
	}
	if err := s.writeLocked(seq); err != nil {
		return err
	}
	return nil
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
