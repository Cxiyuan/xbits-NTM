package probeid

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestSeqReservePersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "request-seq.json")
	s1, err := OpenSeqStore(path, "probe-1")
	if err != nil {
		t.Fatal(err)
	}
	for want := uint64(1); want <= 3; want++ {
		got, err := s1.Reserve()
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("reserve = %d, want %d", got, want)
		}
	}
	s2, err := OpenSeqStore(path, "probe-1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.Reserve()
	if err != nil {
		t.Fatal(err)
	}
	if got != 4 {
		t.Fatalf("after reopen reserve = %d, want 4", got)
	}
}

func TestSeqCheckAndAdvanceRejectsReplayAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "request-seq.json")
	s1, _ := OpenSeqStore(path, "probe-1")
	if err := s1.CheckAndAdvance(5); err != nil {
		t.Fatal(err)
	}
	if err := s1.CheckAndAdvance(5); CodeOf(err) != CodeSeqReplay {
		t.Fatalf("same seq code = %q", CodeOf(err))
	}
	s2, _ := OpenSeqStore(path, "probe-1")
	if err := s2.CheckAndAdvance(5); CodeOf(err) != CodeSeqReplay {
		t.Fatalf("restart replay code = %q", CodeOf(err))
	}
	if err := s2.CheckAndAdvance(6); err != nil {
		t.Fatal(err)
	}
}

func TestSeqConcurrentReserveUnique(t *testing.T) {
	s := testSeqStore(t)
	const n = 40
	var wg sync.WaitGroup
	results := make(chan uint64, n)
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seq, err := s.Reserve()
			if err != nil {
				errs <- err
				return
			}
			results <- seq
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatalf("reserve: %v", err)
	}
	seen := make(map[uint64]bool, n)
	for seq := range results {
		if seq == 0 || seq > n {
			t.Fatalf("seq out of range: %d", seq)
		}
		if seen[seq] {
			t.Fatalf("duplicate seq: %d", seq)
		}
		seen[seq] = true
	}
	if len(seen) != n {
		t.Fatalf("unique seqs = %d, want %d", len(seen), n)
	}
}

func TestSeqWriteFailureReturnsNoSequence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "request-seq.json")
	s, err := OpenSeqStore(path, "probe-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if seq, err := s.Reserve(); err == nil || seq != 0 {
		t.Fatalf("reserve returned seq=%d err=%v, want fail-closed", seq, err)
	}
}

func TestSeqCorruptFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "request-seq.json")
	if err := atomicWriteProtected(path, []byte("not-json")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSeqStore(path, "probe-1"); CodeOf(err) != CodeSeqCorrupt {
		t.Fatalf("code = %q, want %q", CodeOf(err), CodeSeqCorrupt)
	}
}

func TestSeqReadRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real-seq.json")
	if err := atomicWriteProtected(real, []byte(`{"schema":"xbits.probe-control.request-seq.v1","probe_id":"probe-1","request_seq":1}`)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "request-seq.json")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSeqStore(link, "probe-1"); CodeOf(err) != CodeSeqCorrupt {
		t.Fatalf("symlink code = %q", CodeOf(err))
	}
}

func TestSeqGlobalHighWaterAndKeyScopedIdempotency(t *testing.T) {
	s := testSeqStore(t)
	if r, err := s.Commit("old-key", 1, "digest-old", []byte("receipt-old"), testNow); err != nil || r.State != CommitDone || r.Idempotent {
		t.Fatalf("first commit = %+v, %v", r, err)
	}
	if r, err := s.Commit("old-key", 1, "digest-old", []byte("ignored"), testNow); err != nil || !r.Idempotent || string(r.Receipt) != "receipt-old" {
		t.Fatalf("same key/seq/digest = %+v, %v", r, err)
	}
	if _, err := s.Commit("old-key", 1, "different", nil, testNow); CodeOf(err) != CodeCloneConflict {
		t.Fatalf("same key/different digest code = %q", CodeOf(err))
	}
	if _, err := s.Commit("new-key", 1, "digest-new", nil, testNow); CodeOf(err) != CodeCloneConflict {
		t.Fatalf("cross-key same seq code = %q", CodeOf(err))
	}
	if r, err := s.Commit("new-key", 2, "digest-new", []byte("receipt-new"), testNow); err != nil || r.Idempotent {
		t.Fatalf("new key next seq = %+v, %v", r, err)
	}
}
