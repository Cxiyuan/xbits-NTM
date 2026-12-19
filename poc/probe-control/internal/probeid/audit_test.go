package probeid

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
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
