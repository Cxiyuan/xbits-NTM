package probeid

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

func TestSeqReceiptCountBoundIsOutcomeUnknown(t *testing.T) {
	s := testSeqStore(t)
	for i := 1; i <= MaxSeqReceipts+1; i++ {
		if _, err := s.Commit("key", uint64(i), fmt.Sprintf("digest-%d", i), []byte(fmt.Sprintf("receipt-%d", i)), testNow); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
	}
	// The first receipt fell out of the 256-entry bound, so its result cannot
	// be proven: report outcome unknown, never a retryable 409.
	_, err := s.Commit("key", 1, "digest-1", nil, testNow)
	var unknown *ResultUnknownError
	if !errors.As(err, &unknown) || unknown.Seq != 1 {
		t.Fatalf("oldest evicted = %#v, %v", err, err)
	}
	if CodeOf(err) != CodeResultUnknown || HTTPStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("oldest evicted code/status = %q/%d", CodeOf(err), HTTPStatus(err))
	}
	// A receipt still inside the bound is byte-identical and idempotent.
	latest := MaxSeqReceipts + 1
	result, err := s.Commit("key", uint64(latest), fmt.Sprintf("digest-%d", latest), []byte("ignored"), testNow)
	if err != nil || !result.Idempotent || string(result.Receipt) != fmt.Sprintf("receipt-%d", latest) {
		t.Fatalf("retained receipt = %#v, %v", result, err)
	}
}

func TestSeqReadEnforcesOwnerModeAndSingleLink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "request-seq.json")
	s, err := OpenSeqStore(path, "probe-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSeqStore(path, "probe-1"); CodeOf(err) != CodeSeqCorrupt {
		t.Fatalf("0644 code = %q", CodeOf(err))
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "seq-hardlink.json")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSeqStore(link, "probe-1"); CodeOf(err) != CodeSeqCorrupt {
		t.Fatalf("nlink2 code = %q", CodeOf(err))
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenSeqStore(path, "probe-1"); CodeOf(err) != CodeSeqCorrupt {
			t.Fatalf("non-root owner code = %q", CodeOf(err))
		}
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

func readSeqRecord(t *testing.T, s *SeqStore) seqRecord {
	t.Helper()
	rec, err := s.readNoLock()
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestSeqDecisionTableFiveStates(t *testing.T) {
	s := testSeqStore(t)
	// seq > reserved_high_water: normal execution and receipt.
	first, err := s.Commit("key", 1, "digest-1", []byte("receipt-1"), testNow)
	if err != nil || first.State != CommitDone || first.Idempotent {
		t.Fatalf("normal first = %#v, %v", first, err)
	}
	// done + receipt: exact bytes, idempotent, never re-execute.
	retry, err := s.Commit("key", 1, "digest-1", []byte("ignored"), testNow)
	if err != nil || !retry.Idempotent || string(retry.Receipt) != "receipt-1" {
		t.Fatalf("idempotent retry = %#v, %v", retry, err)
	}
	// same key+seq, different digest: AC-11 clone conflict, not 409 next_seq.
	_, err = s.Commit("key", 1, "digest-2", nil, testNow)
	var clone *CloneConflictError
	if !errors.As(err, &clone) || CodeOf(err) != CodeCloneConflict || HTTPStatus(err) != http.StatusConflict {
		t.Fatalf("clone conflict = %#v, %v", err, err)
	}
	// applied < seq <= reserved without an in-flight record: 409 next_seq.
	reservedGap := testSeqStore(t)
	if _, err := reservedGap.Reserve(); err != nil {
		t.Fatal(err)
	}
	_, err = reservedGap.Commit("key", 1, "digest", []byte("r"), testNow)
	var conflict *SeqConflictError
	if !errors.As(err, &conflict) || conflict.NextRequestSeq != 2 {
		t.Fatalf("reserved gap = %#v", err)
	}
	if CodeOf(err) != CodeSeqConflict || HTTPStatus(err) != http.StatusConflict {
		t.Fatalf("reserved gap code/status = %q/%d", CodeOf(err), HTTPStatus(err))
	}
	// seq <= applied and receipt missing/evicted: outcome unknown, not 409.
	_, err = s.Commit("key", 1, "digest-1", nil, testNow.Add(25*time.Hour))
	var unknown *ResultUnknownError
	if !errors.As(err, &unknown) || unknown.Seq != 1 {
		t.Fatalf("missing receipt = %#v", err)
	}
	if CodeOf(err) != CodeResultUnknown || HTTPStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("missing receipt code/status = %q/%d", CodeOf(err), HTTPStatus(err))
	}
}

func TestSeqLiveInProgressIsBusyAndDoesNotMutate(t *testing.T) {
	s := testSeqStore(t)
	res, existing, err := s.Begin("key", 1, "digest-1", testNow)
	if err != nil || existing != nil {
		t.Fatalf("Begin = %#v, %#v, %v", res, existing, err)
	}
	before := readSeqRecord(t, s)
	// A second request for the same key is busy regardless of seq/digest.
	for _, tc := range []struct {
		seq    uint64
		digest string
	}{{2, "digest-2"}, {1, "digest-1"}} {
		_, _, err := s.Begin("key", tc.seq, tc.digest, testNow)
		var busy *InProgressError
		if !errors.As(err, &busy) || busy.RetryAfter <= 0 || busy.Seq != 1 {
			t.Fatalf("busy Begin(%d,%s) = %#v", tc.seq, tc.digest, err)
		}
		if CodeOf(err) != CodeInProgress || HTTPStatus(err) != http.StatusServiceUnavailable {
			t.Fatalf("busy code/status = %q/%d", CodeOf(err), HTTPStatus(err))
		}
		if _, err := s.Commit("key", tc.seq, tc.digest, []byte("r"), testNow); CodeOf(err) != CodeInProgress {
			t.Fatalf("busy Commit(%d,%s) code = %q", tc.seq, tc.digest, CodeOf(err))
		}
	}
	after := readSeqRecord(t, s)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("busy request mutated the record:\nbefore=%+v\nafter=%+v", before, after)
	}
	if _, err := s.Complete(res, []byte("receipt-1"), testNow); err != nil {
		t.Fatal(err)
	}
	// After the owner resolves, a different sequence is accepted normally.
	result, err := s.Commit("key", 2, "digest-2", []byte("receipt-2"), testNow)
	if err != nil || result.State != CommitDone {
		t.Fatalf("post-busy normal = %#v, %v", result, err)
	}
}

func TestPlatformSerializesConcurrentRequestAndExecutesOnce(t *testing.T) {
	s := testSeqStore(t)
	var hits int32
	handle := func(seq uint64, digest string) error {
		res, existing, err := s.Begin("key", seq, digest, testNow)
		if err != nil {
			return err
		}
		if existing != nil {
			return nil
		}
		atomic.AddInt32(&hits, 1)
		_, err = s.Complete(res, []byte(fmt.Sprintf("receipt-%d", seq)), testNow)
		return err
	}
	// The first request owns the durable in-flight record and is executing.
	res, existing, err := s.Begin("key", 1, "digest-1", testNow)
	if err != nil || existing != nil {
		t.Fatalf("first Begin = %#v, %#v, %v", res, existing, err)
	}
	atomic.AddInt32(&hits, 1)
	// Both a different seq and the same seq+digest are rejected before the
	// handler can run.
	if err := handle(2, "digest-2"); CodeOf(err) != CodeInProgress {
		t.Fatalf("different seq code = %q", CodeOf(err))
	}
	if err := handle(1, "digest-1"); CodeOf(err) != CodeInProgress {
		t.Fatalf("same seq/digest code = %q", CodeOf(err))
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("platform hits = %d, want 1", got)
	}
	if _, err := s.Complete(res, []byte("receipt-1"), testNow); err != nil {
		t.Fatal(err)
	}
	if err := handle(2, "digest-2"); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("platform hits after resolve = %d, want 2", got)
	}
}

func TestSeqCrashRestartConvergesUnknownThenNormal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "request-seq.json")
	before, err := OpenSeqStoreWithOwner(path, "probe-1", "process-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, existing, err := before.Begin("key", 1, "digest-1", testNow); err != nil || existing != nil {
		t.Fatalf("crash Begin = %#v, %v", existing, err)
	}
	// A restart under a different owner must first turn the unresolved entry
	// into outcome-unknown, then accept a new sequence.
	after, err := OpenSeqStoreWithOwner(path, "probe-1", "process-b")
	if err != nil {
		t.Fatal(err)
	}
	rec := readSeqRecord(t, after)
	if rec.AppliedWatermark != 1 || len(rec.Pending) != 0 {
		t.Fatalf("restart did not converge: %+v", rec)
	}
	_, err = after.Commit("key", 1, "digest-1", nil, testNow)
	var unknown *ResultUnknownError
	if !errors.As(err, &unknown) {
		t.Fatalf("converged retry = %#v", err)
	}
	result, err := after.Commit("key", 2, "digest-2", []byte("receipt-2"), testNow)
	if err != nil || result.State != CommitDone {
		t.Fatalf("post-restart normal = %#v, %v", result, err)
	}
}

func TestSeqSameOwnerReopenKeepsInFlight(t *testing.T) {
	path := filepath.Join(t.TempDir(), "request-seq.json")
	first, err := OpenSeqStoreWithOwner(path, "probe-1", "process-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := first.Begin("key", 1, "digest-1", testNow); err != nil {
		t.Fatal(err)
	}
	second, err := OpenSeqStoreWithOwner(path, "probe-1", "process-a")
	if err != nil {
		t.Fatal(err)
	}
	rec := readSeqRecord(t, second)
	if len(rec.Pending) != 1 || rec.AppliedWatermark != 0 {
		t.Fatalf("same-owner reopen converged an owned request: %+v", rec)
	}
	if _, _, err := second.Begin("key", 2, "digest-2", testNow); CodeOf(err) != CodeInProgress {
		t.Fatalf("same-owner reopen lost serialization: %q", CodeOf(err))
	}
}

func TestSeqLeaseExpiryConvergesUnknownThenNormal(t *testing.T) {
	s := testSeqStore(t)
	if _, _, err := s.Begin("key", 1, "digest-1", testNow); err != nil {
		t.Fatal(err)
	}
	// Before the lease ends the same key is still busy.
	if _, err := s.Commit("key", 2, "digest-2", nil, testNow.Add(SeqLeaseDuration-time.Second)); CodeOf(err) != CodeInProgress {
		t.Fatalf("pre-expiry busy code = %q", CodeOf(err))
	}
	// After the lease ends the old result is unknown, never retryable.
	_, err := s.Commit("key", 1, "digest-1", nil, testNow.Add(SeqLeaseDuration+time.Second))
	var unknown *ResultUnknownError
	if !errors.As(err, &unknown) {
		t.Fatalf("expired lease = %#v", err)
	}
	result, err := s.Commit("key", 2, "digest-2", []byte("receipt-2"), testNow.Add(SeqLeaseDuration+2*time.Second))
	if err != nil || result.State != CommitDone {
		t.Fatalf("post-expiry normal = %#v, %v", result, err)
	}
}

func TestSeqAppliedWatermarkIsMonotonic(t *testing.T) {
	s := testSeqStore(t)
	if _, err := s.Commit("key", 5, "digest-5", []byte("r5"), testNow); err != nil {
		t.Fatal(err)
	}
	rec := readSeqRecord(t, s)
	if rec.AppliedWatermark != 5 || rec.ReservedHighWater != 5 {
		t.Fatalf("first watermarks = %+v", rec)
	}
	// An old unknown result must not lower the applied watermark.
	if _, err := s.Commit("key", 3, "digest-3", nil, testNow); CodeOf(err) != CodeResultUnknown {
		t.Fatalf("old unknown code = %q", CodeOf(err))
	}
	rec = readSeqRecord(t, s)
	if rec.AppliedWatermark != 5 {
		t.Fatalf("applied watermark moved backwards: %+v", rec)
	}
	if _, err := s.Commit("key", 6, "digest-6", []byte("r6"), testNow); err != nil {
		t.Fatal(err)
	}
	rec = readSeqRecord(t, s)
	if rec.AppliedWatermark != 6 || rec.ReservedHighWater != 6 {
		t.Fatalf("final watermarks = %+v", rec)
	}
}

func TestSeqReceiptWriteBudget(t *testing.T) {
	s := testSeqStore(t)
	large := bytes.Repeat([]byte("x"), 200*1024)
	if _, err := s.Commit("key", 1, "digest-large", large, testNow); CodeOf(err) != CodeSeqPersist {
		t.Fatalf("single >200KiB receipt code = %q", CodeOf(err))
	}
	if current, _ := s.Current(); current != 0 {
		t.Fatalf("rejected oversized receipt advanced high-water to %d", current)
	}
	if _, err := s.Commit("key", 1, "digest-1", []byte("receipt-1"), testNow); err != nil {
		t.Fatalf("normal receipt after rejection: %v", err)
	}
	for i := 2; i <= MaxSeqReceipts+1; i++ {
		receipt := bytes.Repeat([]byte("r"), 1024)
		if _, err := s.Commit("key", uint64(i), fmt.Sprintf("digest-%d", i), receipt, testNow); err != nil {
			t.Fatalf("1KiB receipt %d: %v", i, err)
		}
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > MaxSeqRecordBytes {
		t.Fatalf("sequence record = %d bytes, over read limit %d", len(raw), MaxSeqRecordBytes)
	}
	rec := readSeqRecord(t, s)
	total := 0
	for _, r := range rec.Receipts {
		total += receiptBudget(r)
	}
	if total > MaxSeqReceiptBytes {
		t.Fatalf("receipt budget = %d, over cap %d", total, MaxSeqReceiptBytes)
	}
	_, err = s.Commit("key", 1, "digest-1", nil, testNow)
	var unknown *ResultUnknownError
	if !errors.As(err, &unknown) {
		t.Fatalf("evicted oldest receipt = %#v, want unknown", err)
	}
}

func TestSeqDirSyncEIOReadbackReturnsCommittedWarning(t *testing.T) {
	s := testSeqStore(t)
	old := fsyncDirFile
	fsyncDirFile = func(f *os.File) error { return errors.New("injected directory fsync EIO") }
	defer func() { fsyncDirFile = old }()
	result, err := s.Commit("key", 1, "digest-1", []byte("receipt-1"), testNow)
	if err != nil {
		t.Fatalf("committed write reported failure: %v", err)
	}
	if result.Warning == nil {
		t.Fatal("missing committed-warning")
	}
	var dirErr *DirSyncError
	if !errors.As(result.Warning, &dirErr) {
		t.Fatalf("warning = %#v, want DirSyncError", result.Warning)
	}
	if !bytes.Equal(result.Receipt, []byte("receipt-1")) {
		t.Fatalf("receipt = %q", result.Receipt)
	}
	fsyncDirFile = old
	rec := readSeqRecord(t, s)
	if len(rec.Receipts) != 1 || !bytes.Equal(rec.Receipts[0].Receipt, []byte("receipt-1")) {
		t.Fatalf("readback did not confirm the receipt: %+v", rec.Receipts)
	}
}
