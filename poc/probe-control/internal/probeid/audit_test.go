package probeid

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestAuditChainAppendAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditTokenIssued, ProbeID: "probe-1", KeyID: "key-1", Reason: "issue", RemoteIP: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditEnrolled, ProbeID: "probe-1", KeyID: "key-1", Reason: "approved"}); err != nil {
		t.Fatal(err)
	}
	events, last, err := l.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Seq != 1 || events[1].Seq != 2 {
		t.Fatalf("events = %+v", events)
	}
	if events[1].PrevHash != events[0].EntryHash || last != events[1].EntryHash {
		t.Fatal("chain linkage broken")
	}
	raw, _ := os.ReadFile(path)
	for _, forbidden := range []string{"BEGIN PRIVATE KEY", "X-Xbits-Signature", "sha256-v1$"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("audit contains secret marker %q", forbidden)
		}
	}
}

func TestAuditFirstCreateFsyncsParentDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe-identity-audit.jsonl")
	var synced []string
	old := fsyncDirFile
	fsyncDirFile = func(f *os.File) error {
		synced = append(synced, filepath.Clean(f.Name()))
		return old(f)
	}
	defer func() { fsyncDirFile = old }()
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(synced) != 0 {
		t.Fatalf("opening an empty ledger fsynced %v", synced)
	}
	if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
		t.Fatal(err)
	}
	if len(synced) == 0 || synced[len(synced)-1] != filepath.Clean(dir) {
		t.Fatalf("first append did not fsync the parent directory: %v", synced)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != protectedFileMode {
		t.Fatalf("new ledger mode = %o", info.Mode().Perm())
	}
}

func TestAuditDetectsTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	tampered := bytes.Replace(raw, []byte(`"reason":""`), []byte(`"reason":"x"`), 1)
	if bytes.Equal(raw, tampered) {
		// reason is omitted when empty; append an event with a reason to tamper.
		if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1", Reason: "ok"}); err != nil {
			t.Fatal(err)
		}
		raw, _ = os.ReadFile(path)
		tampered = bytes.Replace(raw, []byte(`"reason":"ok"`), []byte(`"reason":"no"`), 1)
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.ReadAll(); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("tamper code = %q", CodeOf(err))
	}
}

func TestAuditReadRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real-audit.jsonl")
	l, err := OpenAuditLog(real)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK}); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAuditLog(link); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("symlink code = %q", CodeOf(err))
	}
}

func TestAuditReadRejectsNonRootOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owner enforcement needs root to chown a test file")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAuditLog(path); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("non-root owner code = %q", CodeOf(err))
	}
}

func TestAuditReadRejectsBadModeAndHardlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAuditLog(path); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("0644 code = %q", CodeOf(err))
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "hardlink.jsonl")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAuditLog(link); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("nlink2 code = %q", CodeOf(err))
	}
}

func TestAuditRotationPreservesGenerationsAndChain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	l.limit = 2048
	for i := 0; i < 12; i++ {
		if err := l.Append(AuditEvent{
			OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK,
			ProbeID: "probe-1", KeyID: "key-1", Reason: "event",
		}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() > l.limit {
			t.Fatalf("active generation = %d, over write-time limit %d", info.Size(), l.limit)
		}
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("first rotation generation missing: %v", err)
	}
	events, last, err := l.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 12 {
		t.Fatalf("events after rotation = %d, want 12", len(events))
	}
	for i, e := range events {
		if e.Seq != int64(i+1) {
			t.Fatalf("cross-generation seq[%d] = %d", i, e.Seq)
		}
	}
	if last != events[len(events)-1].EntryHash {
		t.Fatal("cross-generation chain tail mismatch")
	}
	// A second rotation must not delete the previous generation.
	for i := 0; i < 8; i++ {
		if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(path + ".2"); err != nil {
		t.Fatalf("second rotation generation missing: %v", err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotation deleted the previous generation: %v", err)
	}
	// Reopen (restart) must validate the whole cross-generation chain.
	reopened, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	events, _, err = reopened.ReadAll()
	if err != nil || len(events) != 20 {
		t.Fatalf("restart read = %d, %v", len(events), err)
	}
	if err := reopened.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
		t.Fatalf("append after restart: %v", err)
	}
}

func TestAuditReadsHistoryAcrossFourMiBBoundary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	var old []byte
	prev := zeroAuditHash
	seq := int64(1)
	for len(old) < MaxAuditBytes-2048 {
		e := AuditEvent{
			Schema: SchemaIdentityAudit, Seq: seq, EventID: "event",
			OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK,
			ProbeID: "probe-1", KeyID: "key-1", PrevHash: prev,
		}
		e.EntryHash = auditHash(e)
		line, err := marshalCanonical(e)
		if err != nil {
			t.Fatal(err)
		}
		old = append(old, line...)
		old = append(old, '\n')
		prev = e.EntryHash
		seq++
	}
	if err := atomicWriteProtected(l.generationPath(1), old); err != nil {
		t.Fatal(err)
	}
	var current []byte
	for i := 0; i < 3; i++ {
		e := AuditEvent{
			Schema: SchemaIdentityAudit, Seq: seq, EventID: "event",
			OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK,
			ProbeID: "probe-1", KeyID: "key-1", PrevHash: prev,
		}
		e.EntryHash = auditHash(e)
		line, err := marshalCanonical(e)
		if err != nil {
			t.Fatal(err)
		}
		current = append(current, line...)
		current = append(current, '\n')
		prev = e.EntryHash
		seq++
	}
	if err := atomicWriteProtected(path, current); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenAuditLog(path)
	if err != nil {
		t.Fatalf("restart over a >4MiB history: %v", err)
	}
	events, _, err := reopened.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(events)) != seq-1 || events[len(events)-1].Seq != seq-1 {
		t.Fatalf("history length = %d, want %d", len(events), seq-1)
	}
}

func TestAuditNilFailsClosed(t *testing.T) {
	var l *AuditLog
	if err := l.Append(AuditEvent{Type: AuditAuthOK}); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("nil Append code = %q", CodeOf(err))
	}
	if err := l.Record(AuditAuthOK, "", "", "", "", testNow); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("nil Record code = %q", CodeOf(err))
	}
	if _, err := OpenAuditLog(""); CodeOf(err) != CodeConfig {
		t.Fatalf("empty path code = %q", CodeOf(err))
	}
	if _, _, err := l.ReadAll(); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("nil ReadAll code = %q", CodeOf(err))
	}
}

func buildAuditChainFile(t *testing.T, path string, targetBytes int64) int64 {
	t.Helper()
	var raw []byte
	prev := zeroAuditHash
	seq := int64(1)
	for int64(len(raw)) < targetBytes {
		e := AuditEvent{
			Schema: SchemaIdentityAudit, Seq: seq, EventID: "event",
			OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK,
			ProbeID: "probe-1", KeyID: "key-1", PrevHash: prev,
		}
		e.EntryHash = auditHash(e)
		line, err := marshalCanonical(e)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, line...)
		raw = append(raw, '\n')
		prev = e.EntryHash
		seq++
	}
	if err := atomicWriteProtected(path, raw); err != nil {
		t.Fatal(err)
	}
	return seq - 1
}

func TestAuditAppendPreRotatesAtProductionLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe-identity-audit.jsonl")
	count := buildAuditChainFile(t, path, MaxAuditBytes-1024)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Size() > MaxAuditBytes {
		t.Fatalf("fixture already over limit: %d", before.Size())
	}
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.Stat(path + ".1")
	if err != nil {
		t.Fatalf("production-limit append did not rotate: %v", err)
	}
	if sealed.Size() > MaxAuditBytes {
		t.Fatalf("sealed generation = %d, over %d", sealed.Size(), MaxAuditBytes)
	}
	active, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if active.Size() > MaxAuditBytes {
		t.Fatalf("active generation = %d, over %d", active.Size(), MaxAuditBytes)
	}
	events, _, err := l.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(events)) != count+1 {
		t.Fatalf("events after production crossing = %d, want %d", len(events), count+1)
	}
	reopened, err := OpenAuditLog(path)
	if err != nil {
		t.Fatalf("restart after production crossing: %v", err)
	}
	if events, _, err = reopened.ReadAll(); err != nil || int64(len(events)) != count+1 {
		t.Fatalf("restart chain = %d, %v", len(events), err)
	}
}

func TestAuditAppendUsesInMemoryTail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	l.limit = 2048
	for i := 0; i < 12; i++ {
		if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
			t.Fatal(err)
		}
	}
	calls := l.readAllCalls
	if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
		t.Fatal(err)
	}
	if l.readAllCalls != calls {
		t.Fatalf("Append re-read the ledger: calls %d -> %d", calls, l.readAllCalls)
	}
}

func TestAuditOpenRotatesAlreadyOverLimitLedger(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe-identity-audit.jsonl")
	count := buildAuditChainFile(t, path, MaxAuditBytes+1024)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Size() <= MaxAuditBytes {
		t.Fatalf("fixture did not exceed limit: %d", before.Size())
	}
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatalf("open over-limit ledger: %v", err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("open did not rotate the over-limit file: %v", err)
	}
	events, _, err := l.ReadAll()
	if err != nil || int64(len(events)) != count {
		t.Fatalf("over-limit history = %d, %v", len(events), err)
	}
	reopened, err := OpenAuditLog(path)
	if err != nil {
		t.Fatalf("second restart: %v", err)
	}
	if events, _, err = reopened.ReadAll(); err != nil || int64(len(events)) != count {
		t.Fatalf("second restart history = %d, %v", len(events), err)
	}
}

func auditEqualEvent() AuditEvent {
	return AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1", Reason: "same-length"}
}

func TestAuditTailCacheDetectsEqualSizeRotationAcrossInstances(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-identity-audit.jsonl")
	l1, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l1.Append(auditEqualEvent()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	l1.limit = info.Size() + 400
	l2, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	// l1 rotates on the next equal-length event; the new active file has the
	// same size as l2's cached file but a different inode.
	if err := l1.Append(auditEqualEvent()); err != nil {
		t.Fatal(err)
	}
	if err := l2.Append(auditEqualEvent()); err != nil {
		t.Fatal(err)
	}
	events, _, err := l2.ReadAll()
	if err != nil {
		t.Fatalf("cross-instance equal-size rotation corrupted chain: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3", len(events))
	}
	for i, e := range events {
		if e.Seq != int64(i+1) {
			t.Fatalf("seq[%d] = %d", i, e.Seq)
		}
	}
	reopened, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if events, _, err = reopened.ReadAll(); err != nil || len(events) != 3 {
		t.Fatalf("restart chain = %d, %v", len(events), err)
	}
}

func TestAuditConcurrentInstancesKeepChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-identity-audit.jsonl")
	const writers = 4
	const perWriter = 12
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		l, err := OpenAuditLog(path)
		if err != nil {
			t.Fatal(err)
		}
		l.limit = 1024
		wg.Add(1)
		go func(l *AuditLog) {
			defer wg.Done()
			for j := 0; j < perWriter; j++ {
				if err := l.Append(auditEqualEvent()); err != nil {
					errs <- err
					return
				}
			}
		}(l)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent append: %v", err)
	}
	final, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	events, _, err := final.ReadAll()
	if err != nil {
		t.Fatalf("concurrent chain: %v", err)
	}
	if len(events) != writers*perWriter {
		t.Fatalf("events = %d, want %d", len(events), writers*perWriter)
	}
	for i, e := range events {
		if e.Seq != int64(i+1) {
			t.Fatalf("concurrent seq[%d] = %d", i, e.Seq)
		}
	}
}

func TestAuditCleansStaleRotateTemps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	stale := path + ".rotate-tmp-stale"
	if err := atomicWriteProtected(stale, []byte("stale")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAuditLog(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("Open did not clean a stale rotate temp")
	}
	if err := atomicWriteProtected(stale, []byte("stale")); err != nil {
		t.Fatal(err)
	}
	l.limit = 1024
	for i := 0; i < 8; i++ {
		if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("rotation did not clean a stale rotate temp")
	}
}

func rewriteSingleEventReason(t *testing.T, path, oldReason, newReason string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	if len(lines) != 1 {
		t.Fatalf("expected one event, got %d", len(lines))
	}
	var event AuditEvent
	if err := decodeStrictJSON(lines[0], 16*1024, &event); err != nil {
		t.Fatal(err)
	}
	if event.Reason != oldReason {
		t.Fatalf("reason = %q, want %q", event.Reason, oldReason)
	}
	event.Reason = newReason
	event.EntryHash = auditHash(event)
	line, err := marshalCanonical(event)
	if err != nil {
		t.Fatal(err)
	}
	return append(line, '\n')
}

func TestAuditTailCacheDetectsSameSizeRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	event := AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1", Reason: "AAAA"}
	if err := l.Append(event); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	alternate := rewriteSingleEventReason(t, path, "AAAA", "BBBB")
	if len(alternate) != len(before) {
		t.Fatalf("alternate length = %d, want same-size %d", len(alternate), len(before))
	}
	if err := os.WriteFile(path, alternate, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, testNow, testNow.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	event.Reason = "CCCC"
	if err := l.Append(event); err != nil {
		t.Fatal(err)
	}
	events, _, err := l.ReadAll()
	if err != nil {
		t.Fatalf("same-size rewrite corrupted chain: %v", err)
	}
	if len(events) != 2 || events[1].PrevHash != events[0].EntryHash {
		t.Fatalf("same-size rewrite tail = %+v", events)
	}
}

func TestAuditTailCacheDetectsTruncateRewriteSameSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	event := AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1", Reason: "AAAA"}
	if err := l.Append(event); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	alternate := rewriteSingleEventReason(t, path, "AAAA", "BBBB")
	if len(alternate) != len(before) {
		t.Fatalf("alternate length = %d, want same-size %d", len(alternate), len(before))
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, alternate, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, testNow, testNow.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	event.Reason = "CCCC"
	if err := l.Append(event); err != nil {
		t.Fatal(err)
	}
	events, _, err := l.ReadAll()
	if err != nil {
		t.Fatalf("truncate/rewrite corrupted chain: %v", err)
	}
	if len(events) != 2 || events[1].PrevHash != events[0].EntryHash {
		t.Fatalf("truncate/rewrite tail = %+v", events)
	}
}

func TestAuditTailCacheDetectsCtimeRestoredRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	event := AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1", Reason: "AAAA"}
	if err := l.Append(event); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	originalMtime := info.ModTime()
	alternate := rewriteSingleEventReason(t, path, "AAAA", "BBBB")
	time.Sleep(2 * time.Millisecond)
	if err := os.WriteFile(path, alternate, 0o600); err != nil {
		t.Fatal(err)
	}
	// Restore the mtime that the cache saw; ctime still changes.
	if err := os.Chtimes(path, originalMtime, originalMtime); err != nil {
		t.Fatal(err)
	}
	event.Reason = "CCCC"
	if err := l.Append(event); err != nil {
		t.Fatal(err)
	}
	events, _, err := l.ReadAll()
	if err != nil {
		t.Fatalf("ctime-restored rewrite corrupted chain: %v", err)
	}
	if len(events) != 2 || events[1].PrevHash != events[0].EntryHash {
		t.Fatalf("ctime-restored rewrite tail = %+v", events)
	}
}

func auditWithSealedGenerations(t *testing.T) (*AuditLog, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "probe-identity-audit.jsonl")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	l.limit = 1024
	for i := 0; i < 60; i++ {
		if err := l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path + ".3"); err == nil {
			break
		}
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("fixture has no newest sealed generation: %v", err)
	}
	if _, err := os.Stat(path + ".3"); err != nil {
		t.Fatalf("fixture has no oldest sealed generation: %v", err)
	}
	return l, path
}

func assertGenerationSetChanged(t *testing.T, l *AuditLog, path string) {
	t.Helper()
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	nextSeq, lastHash := l.nextSeq, l.lastHash
	err = l.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"})
	if err == nil {
		t.Fatal("Append silently reused the tail after the sealed generation set changed")
	}
	if CodeOf(err) != CodeAuditFailed {
		t.Fatalf("sealed-change code = %q, err=%v", CodeOf(err), err)
	}
	var probeErr *Error
	if !errors.As(err, &probeErr) || probeErr.Detail != "generation_set_changed" {
		t.Fatalf("sealed-change detail = %#v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != before.Size() {
		t.Fatalf("active file changed on sealed-set error: %d -> %d", before.Size(), after.Size())
	}
	if l.nextSeq != nextSeq || l.lastHash != lastHash {
		t.Fatalf("tail advanced on sealed-set error: %d/%s -> %d/%s", nextSeq, lastHash, l.nextSeq, l.lastHash)
	}
}

func TestAuditTailCacheDetectsDeletedNewestSealedGeneration(t *testing.T) {
	l, path := auditWithSealedGenerations(t)
	if err := os.Remove(path + ".1"); err != nil {
		t.Fatal(err)
	}
	assertGenerationSetChanged(t, l, path)
}

func TestAuditTailCacheDetectsDeletedOldestSealedGeneration(t *testing.T) {
	l, path := auditWithSealedGenerations(t)
	oldest := 0
	for n := 1; ; n++ {
		if _, err := os.Stat(path + "." + strconv.Itoa(n)); err != nil {
			break
		}
		oldest = n
	}
	if oldest < 2 {
		t.Fatalf("fixture has only %d sealed generation(s)", oldest)
	}
	if err := os.Remove(path + "." + strconv.Itoa(oldest)); err != nil {
		t.Fatal(err)
	}
	assertGenerationSetChanged(t, l, path)
}

func TestAuditTailCacheDetectsReplacedOldestSealedGeneration(t *testing.T) {
	l, path := auditWithSealedGenerations(t)
	oldest := 0
	for n := 1; ; n++ {
		if _, err := os.Stat(path + "." + strconv.Itoa(n)); err != nil {
			break
		}
		oldest = n
	}
	oldestPath := path + "." + strconv.Itoa(oldest)
	raw, err := os.ReadFile(oldestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(oldestPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	assertGenerationSetChanged(t, l, path)
}

func replaceGenerationFile(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAuditTailCacheDetectsMiddleGenerationReplaced(t *testing.T) {
	l, path := auditWithSealedGenerations(t)
	middle := path + ".2"
	dir := filepath.Dir(path)
	fileInfo, err := os.Stat(middle)
	if err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(middle)
	if err != nil {
		t.Fatal(err)
	}
	tmp := middle + ".replace-tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Rename-overwrite creates a new inode, then restore both the generation
	// and the directory mtime; ctime still changes and the digest must catch it.
	if err := os.Rename(tmp, middle); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(middle, fileInfo.ModTime(), fileInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dir, dirInfo.ModTime(), dirInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	assertGenerationSetChanged(t, l, path)
}

func fileCtimeNanos(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("%s has no syscall stat identity", path)
	}
	return st.Ctim.Sec*1e9 + st.Ctim.Nsec
}

// rewriteAuditGenerationInPlace overwrites one generation with the same bytes
// through the same path, which keeps the inode and the size and is exactly the
// mutation the full-generation digest must catch.
func rewriteAuditGenerationInPlace(t *testing.T, path string, raw []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestAuditTailCacheDetectsSealedGenerationCtimeOnlyRewrite covers the narrowest
// sealed-generation mutation: an in-place rewrite that keeps the same inode,
// size and mtime, and then restores the directory mtime so the directory
// identity differs only by ctime. The full-generation digest is the only
// detector here, and it must therefore include the generation ctime; with
// ctime removed from the digest this case is silently accepted.
func TestAuditTailCacheDetectsSealedGenerationCtimeOnlyRewrite(t *testing.T) {
	l, path := auditWithSealedGenerations(t)
	target := path + ".2"
	dir := filepath.Dir(path)
	fileInfo, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	beforeCtime := fileCtimeNanos(t, target)
	// Re-apply the byte-identical in-place rewrite until the generation ctime
	// actually moves, instead of assuming a fixed settle delay: a filesystem
	// with a coarse ctime clock then costs a bounded number of polls rather
	// than a false failure, while a ctime that never moves still fails loudly.
	const pollAttempts, pollInterval = 50, 5 * time.Millisecond
	moved := false
	for attempt := 0; attempt < pollAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(pollInterval)
		}
		rewriteAuditGenerationInPlace(t, target, raw)
		if fileCtimeNanos(t, target) != beforeCtime {
			moved = true
			break
		}
	}
	if !moved {
		t.Fatalf("sealed-generation ctime stayed at %d after %d in-place rewrites over %v; the case would not exercise ctime", beforeCtime, pollAttempts, time.Duration(pollAttempts-1)*pollInterval)
	}
	// Restore the mtimes the tail cache saw, for the generation and for the
	// directory, so ctime is the only identity component that still differs.
	if err := os.Chtimes(target, fileInfo.ModTime(), fileInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dir, dirInfo.ModTime(), dirInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(fileInfo, after) {
		t.Fatal("in-place rewrite replaced the inode")
	}
	if after.Size() != fileInfo.Size() {
		t.Fatalf("in-place rewrite changed the size: %d -> %d", fileInfo.Size(), after.Size())
	}
	if !after.ModTime().Equal(fileInfo.ModTime()) {
		t.Fatalf("mtime was not restored: %v -> %v", fileInfo.ModTime(), after.ModTime())
	}
	assertGenerationSetChanged(t, l, path)
}

func TestAuditTailCacheDetectsMiddleReplacementWithRestoredDirMtime(t *testing.T) {
	l, path := auditWithSealedGenerations(t)
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	originalMtime := info.ModTime()
	replaceGenerationFile(t, path+".2")
	if err := os.Chtimes(dir, originalMtime, originalMtime); err != nil {
		t.Fatal(err)
	}
	assertGenerationSetChanged(t, l, path)
}
