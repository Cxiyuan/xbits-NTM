package probeid

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	MaxAuditBytes = 4 * 1024 * 1024
	// MaxAuditGenerationBytes leaves one bounded append of read margin so a
	// legacy generation that crossed the old check can still be read, rotated
	// and repaired instead of making the whole ledger unreadable.
	MaxAuditGenerationBytes = MaxAuditBytes + 16*1024
	AuditAppendReserveMax   = 4096

	SchemaIdentityAudit = "xbits.probe-control.probe-identity-audit.v1"
	auditDomain         = SchemaIdentityAudit + "\n"
	zeroAuditHash       = "0000000000000000000000000000000000000000000000000000000000000000"
)

// Audit event names. They are deliberately non-secret and stable so operators
// can query the local ledger without exposing tokens, private keys or
// signatures.
const (
	AuditTokenIssued         = "enrollment.token_issued"
	AuditTokenConsumed       = "enrollment.token_consumed"
	AuditEnrolled            = "probe.enrolled"
	AuditAuthOK              = "probe.auth_ok"
	AuditAuthFailed          = "probe.auth_failed"
	AuditReplay              = "probe.replay"
	AuditRejected            = "probe.rejected"
	AuditEnrollCleanupFailed = "probe.enroll_cleanup_failed"
	AuditRequestIntent       = "probe.request_intent"
	AuditRequestOutcome      = "probe.request_outcome"
)

var auditEventTypes = map[string]struct{}{
	AuditTokenIssued: {}, AuditTokenConsumed: {}, AuditEnrolled: {},
	AuditAuthOK: {}, AuditAuthFailed: {}, AuditReplay: {}, AuditRejected: {},
	AuditEnrollCleanupFailed: {}, AuditRequestIntent: {}, AuditRequestOutcome: {},
}

// AuditEvent is one local identity audit record. It contains no token,
// private-key or signature bytes by construction.
type AuditEvent struct {
	Schema     string `json:"schema"`
	Seq        int64  `json:"seq"`
	EventID    string `json:"event_id"`
	OccurredAt string `json:"occurred_at"`
	Type       string `json:"type"`
	ProbeID    string `json:"probe_id,omitempty"`
	KeyID      string `json:"key_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	PrevHash   string `json:"prev_hash"`
	EntryHash  string `json:"entry_hash"`
}

// AuditLog is an append-only, fsynced, hash-chained JSONL ledger at a
// root-only path. It is independent of the frozen control audit batch so the
// identity PR does not change frozen contract bytes.
type AuditLog struct {
	path              string
	lock              string
	limit             int64
	initialized       bool
	nextSeq           int64
	lastHash          string
	activeSize        int64
	activeDev         uint64
	activeIno         uint64
	activeMtime       int64
	activeCtime       int64
	sealedCount       int
	sealedOldestDev   uint64
	sealedOldestIno   uint64
	sealedOldestSize  int64
	sealedOldestMtime int64
	sealedNewestDev   uint64
	sealedNewestIno   uint64
	sealedNewestSize  int64
	sealedNewestMtime int64
	dirMtime          int64
	readAllCalls      int
}

func (l *AuditLog) sizeLimit() int64 {
	if l == nil || l.limit <= 0 {
		return MaxAuditBytes
	}
	return l.limit
}

func auditReserve(limit int64) int64 {
	reserve := limit / 64
	if reserve > AuditAppendReserveMax {
		reserve = AuditAppendReserveMax
	}
	if reserve < 256 {
		reserve = 256
	}
	return reserve
}

type auditActiveIdentity struct {
	size  int64
	dev   uint64
	ino   uint64
	mtime int64
	ctime int64
}

type auditSealedIdentity struct {
	count       int
	oldestDev   uint64
	oldestIno   uint64
	oldestSize  int64
	oldestMtime int64
	newestDev   uint64
	newestIno   uint64
	newestSize  int64
	newestMtime int64
}

func auditSealedFileIdentity(path string) (dev, ino uint64, size, mtime int64, err error) {
	info, statErr := os.Lstat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		return 0, 0, 0, 0, nil
	}
	if statErr != nil {
		return 0, 0, 0, 0, failWrap(CodeAuditFailed, "audit.generation.stat", statErr)
	}
	size, mtime = info.Size(), info.ModTime().UnixNano()
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		dev, ino = uint64(st.Dev), uint64(st.Ino)
	}
	return dev, ino, size, mtime, nil
}

func (l *AuditLog) activeIdentityLocked() (auditActiveIdentity, error) {
	info, err := os.Stat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return auditActiveIdentity{}, nil
	}
	if err != nil {
		return auditActiveIdentity{}, failWrap(CodeAuditFailed, "audit.stat", err)
	}
	identity := auditActiveIdentity{size: info.Size(), mtime: info.ModTime().UnixNano()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		identity.dev = uint64(st.Dev)
		identity.ino = uint64(st.Ino)
		identity.ctime = st.Ctim.Sec*1e9 + st.Ctim.Nsec
	}
	return identity, nil
}

func (l *AuditLog) dirMtimeLocked() (int64, error) {
	info, err := os.Stat(filepath.Dir(l.path))
	if err != nil {
		return 0, failWrap(CodeAuditFailed, "audit.dir.stat", err)
	}
	return info.ModTime().UnixNano(), nil
}

func (l *AuditLog) sealedIdentityLocked() (auditSealedIdentity, error) {
	gens, err := l.generationsLocked()
	if err != nil {
		return auditSealedIdentity{}, err
	}
	identity := auditSealedIdentity{count: len(gens)}
	oldest, newest := 0, 0
	for n := range gens {
		if n > oldest {
			oldest = n
		}
		if newest == 0 || n < newest {
			newest = n
		}
	}
	if oldest != 0 {
		identity.oldestDev, identity.oldestIno, identity.oldestSize, identity.oldestMtime, err = auditSealedFileIdentity(l.generationPath(oldest))
		if err != nil {
			return auditSealedIdentity{}, err
		}
	}
	if newest != 0 {
		identity.newestDev, identity.newestIno, identity.newestSize, identity.newestMtime, err = auditSealedFileIdentity(l.generationPath(newest))
		if err != nil {
			return auditSealedIdentity{}, err
		}
	}
	return identity, nil
}

// ensureTailLocked builds or refreshes the in-memory append tail. Append uses
// this tail instead of re-reading the whole multi-generation ledger each time.
// Active-identity changes (dev/inode/size/mtime/ctime) trigger one bounded full
// validation. A changed sealed-generation set is a hard pre-write error because
// the retained prefix is gone. On open an already-over-limit active file is
// rotated first.
// cleanupRotateTempsLocked removes leftovers from a crash between writing the
// new generation and its rename. They are 0600 root files and are never read as
// a ledger generation.
func (l *AuditLog) cleanupRotateTempsLocked() error {
	dir := filepath.Dir(l.path)
	prefix := filepath.Base(l.path) + ".rotate-tmp-"
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return failWrap(CodeAuditFailed, "audit.tmp.list", err)
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return failWrap(CodeAuditFailed, "audit.tmp.stat", err)
		}
		if err := protectedMetadata(path, info); err != nil {
			return failWrap(CodeAuditFailed, "audit.tmp", err)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return failWrap(CodeAuditFailed, "audit.tmp.remove", err)
		}
	}
	return nil
}

func (l *AuditLog) ensureTailLocked() error {
	active, err := l.activeIdentityLocked()
	if err != nil {
		return err
	}
	if active.size > l.sizeLimit() {
		if err := l.rotateLocked(); err != nil {
			return err
		}
		active, err = l.activeIdentityLocked()
		if err != nil {
			return err
		}
	}
	dirMtime, err := l.dirMtimeLocked()
	if err != nil {
		return err
	}
	if l.initialized && active.size == l.activeSize && active.dev == l.activeDev && active.ino == l.activeIno && active.mtime == l.activeMtime && active.ctime == l.activeCtime {
		if dirMtime == l.dirMtime {
			return nil
		}
		sealed, sealedErr := l.sealedIdentityLocked()
		if sealedErr != nil {
			return sealedErr
		}
		if sealed.count == l.sealedCount && sealed.oldestDev == l.sealedOldestDev && sealed.oldestIno == l.sealedOldestIno && sealed.oldestSize == l.sealedOldestSize && sealed.oldestMtime == l.sealedOldestMtime && sealed.newestDev == l.sealedNewestDev && sealed.newestIno == l.sealedNewestIno && sealed.newestSize == l.sealedNewestSize && sealed.newestMtime == l.sealedNewestMtime {
			l.dirMtime = dirMtime
			return nil
		}
		return failDetail(CodeAuditFailed, "audit", "generation_set_changed")
	}
	events, last, err := l.readAllLocked()
	if err != nil {
		return err
	}
	active, err = l.activeIdentityLocked()
	if err != nil {
		return err
	}
	sealed, err := l.sealedIdentityLocked()
	if err != nil {
		return err
	}
	dirMtime, err = l.dirMtimeLocked()
	if err != nil {
		return err
	}
	l.nextSeq = int64(len(events)) + 1
	l.lastHash = last
	l.activeSize = active.size
	l.activeDev = active.dev
	l.activeIno = active.ino
	l.activeMtime = active.mtime
	l.activeCtime = active.ctime
	l.sealedCount = sealed.count
	l.sealedOldestDev = sealed.oldestDev
	l.sealedOldestIno = sealed.oldestIno
	l.sealedOldestSize = sealed.oldestSize
	l.sealedOldestMtime = sealed.oldestMtime
	l.sealedNewestDev = sealed.newestDev
	l.sealedNewestIno = sealed.newestIno
	l.sealedNewestSize = sealed.newestSize
	l.sealedNewestMtime = sealed.newestMtime
	l.dirMtime = dirMtime
	l.initialized = true
	return nil
}

// OpenAuditLog validates or creates the local audit ledger.
func OpenAuditLog(path string) (*AuditLog, error) {
	if path == "" {
		return nil, fail(CodeConfig, "audit.path")
	}
	if err := ensureProtectedDir(dirOf(path)); err != nil {
		return nil, err
	}
	l := &AuditLog{path: path, lock: path + ".lock", limit: MaxAuditBytes}
	lock, err := acquireLock(l.lock)
	if err != nil {
		return nil, err
	}
	defer lock.release()
	if err := l.cleanupRotateTempsLocked(); err != nil {
		return nil, err
	}
	if err := l.ensureTailLocked(); err != nil {
		return nil, err
	}
	return l, nil
}

func auditHash(e AuditEvent) string {
	base := e
	base.EntryHash = ""
	raw, _ := marshalCanonical(base)
	sum := sha256.Sum256(append([]byte(auditDomain), raw...))
	return hex.EncodeToString(sum[:])
}

// Append validates and durably appends one event. Any failure is returned and
// the caller must treat the action as not durably audited.
func (l *AuditLog) Append(event AuditEvent) error {
	if l == nil {
		return fail(CodeAuditFailed, "audit.nil")
	}
	if _, ok := auditEventTypes[event.Type]; !ok {
		return fail(CodeAuditFailed, "audit.type")
	}
	lock, err := acquireLock(l.lock)
	if err != nil {
		return err
	}
	defer lock.release()
	if err := l.ensureTailLocked(); err != nil {
		return err
	}
	if event.OccurredAt == "" {
		event.OccurredAt = formatTimestamp(time.Now())
	} else if _, err := parseTimestamp(event.OccurredAt); err != nil {
		return fail(CodeAuditFailed, "audit.occurred_at")
	}
	if event.EventID == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return failWrap(CodeAuditFailed, "audit.event_id", err)
		}
		event.EventID = hex.EncodeToString(b[:])
	}
	if strings.ContainsAny(event.EventID+event.ProbeID+event.KeyID+event.Reason+event.RemoteIP, "\r\n") {
		return fail(CodeAuditFailed, "audit.text")
	}
	event.Schema = SchemaIdentityAudit
	event.Seq = l.nextSeq
	event.PrevHash = l.lastHash
	event.EntryHash = auditHash(event)
	raw, err := marshalCanonical(event)
	if err != nil {
		return failWrap(CodeAuditFailed, "audit.marshal", err)
	}
	if len(raw) > 16*1024 {
		return fail(CodeAuditFailed, "audit.size")
	}
	line := append(raw, '\n')
	limit := l.sizeLimit()
	reserve := auditReserve(limit)
	if int64(len(line))+reserve > limit {
		return failDetail(CodeAuditFailed, "audit", "event_exceeds_generation")
	}
	rotated := false
	if l.activeSize > limit || l.activeSize+int64(len(line))+reserve > limit {
		if err := l.rotateLocked(); err != nil {
			return err
		}
		rotated = true
		l.activeSize = 0
		l.activeDev = 0
		l.activeIno = 0
		l.activeMtime = 0
		l.activeCtime = 0
		l.sealedCount = 0
		l.sealedOldestDev = 0
		l.sealedOldestIno = 0
		l.sealedOldestSize = 0
		l.sealedOldestMtime = 0
		l.sealedNewestDev = 0
		l.sealedNewestIno = 0
		l.sealedNewestSize = 0
		l.sealedNewestMtime = 0
		l.dirMtime = 0
	}
	fd, err := syscall.Open(l.path, syscall.O_WRONLY|syscall.O_APPEND|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(protectedFileMode))
	if err != nil {
		return failWrap(CodeAuditFailed, "audit.open", err)
	}
	f := os.NewFile(uintptr(fd), l.path)
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return failWrap(CodeAuditFailed, "audit.write", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return failWrap(CodeAuditFailed, "audit.fsync", err)
	}
	if err := f.Close(); err != nil {
		return failWrap(CodeAuditFailed, "audit.close", err)
	}
	l.nextSeq++
	l.lastHash = event.EntryHash
	if active, statErr := l.activeIdentityLocked(); statErr == nil {
		l.activeSize = active.size
		l.activeDev = active.dev
		l.activeIno = active.ino
		l.activeMtime = active.mtime
		l.activeCtime = active.ctime
	} else {
		l.activeSize += int64(len(line))
	}
	if rotated {
		sealed, sealedErr := l.sealedIdentityLocked()
		if sealedErr != nil {
			l.initialized = false
		} else {
			l.sealedCount = sealed.count
			l.sealedOldestDev = sealed.oldestDev
			l.sealedOldestIno = sealed.oldestIno
			l.sealedOldestSize = sealed.oldestSize
			l.sealedOldestMtime = sealed.oldestMtime
			l.sealedNewestDev = sealed.newestDev
			l.sealedNewestIno = sealed.newestIno
			l.sealedNewestSize = sealed.newestSize
			l.sealedNewestMtime = sealed.newestMtime
		}
	}
	if dirMtime, dirErr := l.dirMtimeLocked(); dirErr == nil {
		l.dirMtime = dirMtime
	}
	if err := syncDirPath(dirOf(l.path)); err != nil {
		return failWrap(CodeAuditFailed, "audit.dir.fsync", err)
	}
	return nil
}

// ReadAll validates the entire chain and returns all events.
func (l *AuditLog) ReadAll() ([]AuditEvent, string, error) {
	if l == nil {
		return nil, "", fail(CodeAuditFailed, "audit.nil")
	}
	lock, err := acquireLock(l.lock)
	if err != nil {
		return nil, "", err
	}
	defer lock.release()
	events, last, err := l.readAllLocked()
	if err != nil {
		return nil, "", err
	}
	active, identityErr := l.activeIdentityLocked()
	if identityErr != nil {
		return nil, "", identityErr
	}
	sealed, sealedErr := l.sealedIdentityLocked()
	if sealedErr != nil {
		return nil, "", sealedErr
	}
	dirMtime, dirErr := l.dirMtimeLocked()
	if dirErr != nil {
		return nil, "", dirErr
	}
	l.nextSeq = int64(len(events)) + 1
	l.lastHash = last
	l.activeSize = active.size
	l.activeDev = active.dev
	l.activeIno = active.ino
	l.activeMtime = active.mtime
	l.activeCtime = active.ctime
	l.sealedCount = sealed.count
	l.sealedOldestDev = sealed.oldestDev
	l.sealedOldestIno = sealed.oldestIno
	l.sealedOldestSize = sealed.oldestSize
	l.sealedOldestMtime = sealed.oldestMtime
	l.sealedNewestDev = sealed.newestDev
	l.sealedNewestIno = sealed.newestIno
	l.sealedNewestSize = sealed.newestSize
	l.sealedNewestMtime = sealed.newestMtime
	l.dirMtime = dirMtime
	l.initialized = true
	return events, last, nil
}

func (l *AuditLog) generationPath(n int) string {
	return l.path + "." + strconv.Itoa(n)
}

func (l *AuditLog) generationsLocked() (map[int]string, error) {
	dir := filepath.Dir(l.path)
	base := filepath.Base(l.path)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return map[int]string{}, nil
	}
	if err != nil {
		return nil, failWrap(CodeAuditFailed, "audit.list", err)
	}
	gens := make(map[int]string)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, base+".") {
			continue
		}
		suffix := strings.TrimPrefix(name, base+".")
		n, err := strconv.Atoi(suffix)
		if err != nil || n < 1 {
			continue
		}
		gens[n] = filepath.Join(dir, name)
	}
	return gens, nil
}

func (l *AuditLog) ledgerPathsLocked() ([]string, error) {
	gens, err := l.generationsLocked()
	if err != nil {
		return nil, err
	}
	nums := make([]int, 0, len(gens))
	for n := range gens {
		nums = append(nums, n)
	}
	// Oldest generation has the largest suffix; append the live file last.
	sort.Sort(sort.Reverse(sort.IntSlice(nums)))
	paths := make([]string, 0, len(nums)+1)
	for _, n := range nums {
		paths = append(paths, gens[n])
	}
	if _, err := os.Lstat(l.path); err == nil {
		paths = append(paths, l.path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, failWrap(CodeAuditFailed, "audit.stat", err)
	}
	return paths, nil
}

// rotateLocked starts a new ledger generation without deleting any older one.
// The new active file is written and fsynced first, then the old active file is
// shifted to .1 and the new file is atomically renamed into place. A crash
// leaves either the old or the new file readable; readAllLocked also accepts a
// missing live file and reads the rotated generations.
func (l *AuditLog) rotateLocked() error {
	if err := l.cleanupRotateTempsLocked(); err != nil {
		return err
	}
	gens, err := l.generationsLocked()
	if err != nil {
		return err
	}
	max := 0
	for n := range gens {
		if n > max {
			max = n
		}
	}
	for n := max; n >= 1; n-- {
		from, ok := gens[n]
		if !ok {
			continue
		}
		to := l.generationPath(n + 1)
		if _, err := os.Lstat(to); err == nil {
			return failDetail(CodeAuditFailed, "audit.rotate", "target_exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return failWrap(CodeAuditFailed, "audit.rotate.stat", err)
		}
		if err := os.Rename(from, to); err != nil {
			return failWrap(CodeAuditFailed, "audit.rotate.shift", err)
		}
	}
	suffix, err := randomSuffix()
	if err != nil {
		return err
	}
	tmp := l.path + ".rotate-tmp-" + suffix
	fd, err := syscall.Open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(protectedFileMode))
	if err != nil {
		return failWrap(CodeAuditFailed, "audit.rotate.tmp", err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return failWrap(CodeAuditFailed, "audit.rotate.fsync", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return failWrap(CodeAuditFailed, "audit.rotate.close", err)
	}
	if _, err := os.Lstat(l.path); err == nil {
		if err := os.Rename(l.path, l.generationPath(1)); err != nil {
			_ = os.Remove(tmp)
			return failWrap(CodeAuditFailed, "audit.rotate.active", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(tmp)
		return failWrap(CodeAuditFailed, "audit.rotate.stat", err)
	}
	if err := os.Rename(tmp, l.path); err != nil {
		return failWrap(CodeAuditFailed, "audit.rotate.switch", err)
	}
	if err := syncDirPath(filepath.Dir(l.path)); err != nil {
		return failWrap(CodeAuditFailed, "audit.rotate.fsync", err)
	}
	return nil
}

func (l *AuditLog) readAllLocked() ([]AuditEvent, string, error) {
	l.readAllCalls++
	paths, err := l.ledgerPathsLocked()
	if err != nil {
		return nil, "", err
	}
	events := make([]AuditEvent, 0, 256)
	prev := zeroAuditHash
	expectedSeq := int64(1)
	for _, path := range paths {
		raw, err := readFileNoFollow(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, "", failWrap(CodeAuditFailed, "audit.read", err)
		}
		if int64(len(raw)) > MaxAuditGenerationBytes {
			return nil, "", failDetail(CodeAuditFailed, "audit", "generation_too_large")
		}
		if len(raw) == 0 {
			continue
		}
		if raw[len(raw)-1] != '\n' {
			return nil, "", failDetail(CodeAuditFailed, "audit", "truncated")
		}
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		for _, line := range lines {
			var e AuditEvent
			if err := decodeStrictJSON([]byte(line), 16*1024, &e); err != nil {
				return nil, "", failWrap(CodeAuditFailed, "audit.parse", err)
			}
			if e.Schema != SchemaIdentityAudit || e.Seq != expectedSeq || e.PrevHash != prev {
				return nil, "", failDetail(CodeAuditFailed, "audit.chain", "sequence_or_prev_hash")
			}
			if _, ok := auditEventTypes[e.Type]; !ok {
				return nil, "", failDetail(CodeAuditFailed, "audit.type", "unknown")
			}
			if auditHash(e) != e.EntryHash {
				return nil, "", failDetail(CodeAuditFailed, "audit.chain", "entry_hash")
			}
			prev = e.EntryHash
			expectedSeq++
			events = append(events, e)
		}
	}
	return events, prev, nil
}

// Record is the convenience path used by the client/verifier. It returns the
// append error so callers fail closed: a required security event is never
// silently dropped when the ledger is full or its chain is broken.
func (l *AuditLog) Record(eventType, probeID, keyID, reason, remoteIP string, now time.Time) error {
	if l == nil {
		return fail(CodeAuditFailed, "audit.nil")
	}
	return l.Append(AuditEvent{
		OccurredAt: formatTimestamp(now),
		Type:       eventType,
		ProbeID:    probeID,
		KeyID:      keyID,
		Reason:     reason,
		RemoteIP:   remoteIP,
	})
}
