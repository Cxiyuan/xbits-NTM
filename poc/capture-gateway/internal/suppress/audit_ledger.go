package suppress

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// DefaultAuditLedgerPath is the protected local control-plane audit ledger
// path (r3 B1). It is an append-only control-plane audit ledger, not an engine
// data-plane log; it never stores alert/event payload bytes.
const DefaultAuditLedgerPath = "/var/lib/xbits-ntm/suppress-audit.jsonl"

const AuditLedgerDirMode os.FileMode = 0o700
const AuditLedgerFileMode os.FileMode = 0o600

var (
	ErrAuditLedgerSymlink     = errors.New("audit ledger path must not be a symlink")
	ErrAuditLedgerPermissions = errors.New("audit ledger permissions must be 0700 dir / 0600 file")
	ErrAuditLedgerCorrupt     = errors.New("audit ledger verification failed")
)

// AuditReceipt is the external append-only audit receipt returned by an
// AuditLedger only after the record has been written and fsynced. ACK
// audit_receipt carries Receipt verbatim.
type AuditReceipt struct {
	Receipt      string `json:"audit_receipt"`
	AuditID      string `json:"audit_id"`
	LedgerSeq    int64  `json:"ledger_seq"`
	RecordSHA256 string `json:"record_sha256"`
	Path         string `json:"path,omitempty"`
	AppendedAt   string `json:"appended_at,omitempty"`
}

// AuditLedger is the synchronous append-only control-plane audit store. A
// successful Append is the precondition for applying a suppression command.
// Implementations must be durable before returning a receipt.
type AuditLedger interface {
	Append(event AuditEvent) (AuditReceipt, error)
	ReadAll() ([]AuditEvent, error)
	Verify() error
	Stats() AuditLedgerStats
}

type AuditLedgerStats struct {
	Path      string `json:"path,omitempty"`
	Entries   int64  `json:"entries"`
	Bytes     int64  `json:"bytes"`
	LastError string `json:"last_error,omitempty"`
}

type auditLedgerRecord struct {
	AuditEvent
	LedgerSeq   int64  `json:"ledger_seq"`
	PrevSHA256  string `json:"prev_sha256"`
	EntrySHA256 string `json:"entry_sha256"`
}

type auditHashInput struct {
	LedgerSeq  int64      `json:"ledger_seq"`
	PrevSHA256 string     `json:"prev_sha256"`
	Event      AuditEvent `json:"event"`
}

func auditEntryHash(seq int64, prev string, event AuditEvent) (string, error) {
	copyEvent := event
	copyEvent.AuditReceipt = ""
	copyEvent.Schema = auditSchemaOrDefault(copyEvent.Schema)
	payload, err := json.Marshal(auditHashInput{LedgerSeq: seq, PrevSHA256: prev, Event: copyEvent})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

func auditReceiptString(seq int64, entryHash string) string {
	return fmt.Sprintf("audit:ledger:%06d:%s", seq, entryHash)
}

func auditSchemaOrDefault(schema string) string {
	if schema == "" {
		return "xbits.suppress_audit.v1"
	}
	return schema
}

// FileAuditLedger is the production protected local append-only JSONL ledger.
// Each record is hashed chained, written with O_APPEND and fsynced before a
// receipt is returned; the containing directory is fsynced when the file is
// created. The path is opened with O_NOFOLLOW and its parent directory must be
// 0700 with the file 0600.
type FileAuditLedger struct {
	mu       sync.Mutex
	path     string
	dir      string
	file     *os.File
	offset   int64
	seq      int64
	lastHash string
	closed   bool
	lastErr  string

	// Identity captured at open time; every Append revalidates the path, the
	// opened fd, permissions, ownership and the full hash chain before writing.
	dirUID  uint32
	dirDev  uint64
	dirIno  uint64
	fileDev uint64
	fileIno uint64
	fileUID uint32
}

// OpenFileAuditLedger opens or creates the local append-only ledger and
// verifies any existing hash chain. Any unreadable/corrupt/tampered file is an
// error (r3 B4 ledger_unavailable_fail_open).
func OpenFileAuditLedger(path string) (*FileAuditLedger, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultAuditLedgerPath
	}
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if err := ensureProtectedLedgerDir(dir); err != nil {
		return nil, err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	dirDev, dirIno, dirUID, ok := ledgerIdentity(dirInfo)
	if !ok || !ledgerOwnerAllowed(dirUID) {
		return nil, fmt.Errorf("%w: directory %s owner %d not allowed", ErrAuditLedgerPermissions, dir, dirUID)
	}
	existed := false
	var lstatDev, lstatIno uint64
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, ErrAuditLedgerSymlink
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("audit ledger %q is not a regular file", clean)
		}
		if info.Mode().Perm() != AuditLedgerFileMode {
			return nil, fmt.Errorf("%w: file %s mode %o", ErrAuditLedgerPermissions, clean, info.Mode().Perm())
		}
		fileDev, fileIno, fileUID, ok := ledgerIdentity(info)
		if !ok || !ledgerOwnerAllowed(fileUID) {
			return nil, fmt.Errorf("%w: file %s owner %d not allowed", ErrAuditLedgerPermissions, clean, fileUID)
		}
		lstatDev, lstatIno = fileDev, fileIno
		existed = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	flags := os.O_WRONLY | os.O_CREATE | os.O_APPEND | syscall.O_NOFOLLOW
	file, err := os.OpenFile(clean, flags, AuditLedgerFileMode)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("audit ledger %q is not a regular file", clean)
	}
	if info.Mode().Perm() != AuditLedgerFileMode {
		_ = file.Close()
		return nil, fmt.Errorf("%w: file %s mode %o (want 0600)", ErrAuditLedgerPermissions, clean, info.Mode().Perm())
	}
	fileDev, fileIno, fileUID, ok := ledgerIdentity(info)
	if !ok || !ledgerOwnerAllowed(fileUID) {
		_ = file.Close()
		return nil, fmt.Errorf("%w: file %s owner %d not allowed", ErrAuditLedgerPermissions, clean, fileUID)
	}
	if existed && (fileDev != lstatDev || fileIno != lstatIno) {
		_ = file.Close()
		return nil, fmt.Errorf("%w: audit ledger path identity changed during open", ErrAuditLedgerCorrupt)
	}
	if !existed {
		if err := syncDirectory(dir); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("fsync audit ledger directory: %w", err)
		}
	}
	ledger := &FileAuditLedger{
		path: clean, dir: dir, file: file, offset: info.Size(),
		dirUID: dirUID, dirDev: dirDev, dirIno: dirIno,
		fileDev: fileDev, fileIno: fileIno, fileUID: fileUID,
	}
	if err := ledger.loadAndVerifyLocked(); err != nil {
		_ = file.Close()
		return nil, err
	}
	return ledger, nil
}

func ledgerIdentity(info os.FileInfo) (uint64, uint64, uint32, bool) {
	if info == nil {
		return 0, 0, 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return 0, 0, 0, false
	}
	return uint64(stat.Dev), uint64(stat.Ino), stat.Uid, true
}

func ledgerOwnerAllowed(uid uint32) bool {
	return uid == 0 || uid == uint32(os.Geteuid())
}

// NewFileAuditLedger is an alias for OpenFileAuditLedger retained for callers
// that construct a fresh ledger handle.
func NewFileAuditLedger(path string) (*FileAuditLedger, error) {
	return OpenFileAuditLedger(path)
}

func ensureProtectedLedgerDir(dir string) error {
	if dir == "" {
		return errors.New("audit ledger directory is required")
	}
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return ErrAuditLedgerSymlink
		}
		if !info.IsDir() {
			return fmt.Errorf("audit ledger parent %q is not a directory", dir)
		}
		if info.Mode().Perm() != AuditLedgerDirMode {
			return fmt.Errorf("%w: dir %s mode %o (want 0700)", ErrAuditLedgerPermissions, dir, info.Mode().Perm())
		}
		_, _, uid, ok := ledgerIdentity(info)
		if !ok || !ledgerOwnerAllowed(uid) {
			return fmt.Errorf("%w: dir %s owner %d not allowed", ErrAuditLedgerPermissions, dir, uid)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, AuditLedgerDirMode); err != nil {
		return err
	}
	if err := os.Chmod(dir, AuditLedgerDirMode); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(dir))
}

func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

func (l *FileAuditLedger) loadAndVerifyLocked() error {
	if l == nil || l.file == nil {
		return errors.New("audit ledger is closed")
	}
	return l.verifyFromDiskLocked()
}

func (l *FileAuditLedger) verifyFromDiskLocked() error {
	info, err := os.Lstat(l.path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrAuditLedgerSymlink
	}
	if !info.Mode().IsRegular() {
		return errors.New("audit ledger is not a regular file")
	}
	if info.Mode().Perm() != AuditLedgerFileMode {
		return fmt.Errorf("%w: mode %o", ErrAuditLedgerPermissions, info.Mode().Perm())
	}
	_, _, uid, ok := ledgerIdentity(info)
	if !ok || !ledgerOwnerAllowed(uid) {
		return fmt.Errorf("%w: owner %d not allowed", ErrAuditLedgerPermissions, uid)
	}
	file, err := os.OpenFile(l.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var seq int64
	prev := ""
	var offset int64
	for scanner.Scan() {
		line := scanner.Bytes()
		offset += int64(len(line)) + 1
		if len(strings.TrimSpace(string(line))) == 0 {
			return fmt.Errorf("%w: empty ledger line at offset %d", ErrAuditLedgerCorrupt, offset)
		}
		var record auditLedgerRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return fmt.Errorf("%w: decode ledger record: %v", ErrAuditLedgerCorrupt, err)
		}
		if record.LedgerSeq != seq+1 {
			return fmt.Errorf("%w: ledger sequence %d != expected %d", ErrAuditLedgerCorrupt, record.LedgerSeq, seq+1)
		}
		if record.PrevSHA256 != prev {
			return fmt.Errorf("%w: prev hash mismatch at seq %d", ErrAuditLedgerCorrupt, record.LedgerSeq)
		}
		computed, err := auditEntryHash(record.LedgerSeq, record.PrevSHA256, record.AuditEvent)
		if err != nil {
			return err
		}
		if computed != record.EntrySHA256 || record.AuditReceipt != auditReceiptString(record.LedgerSeq, computed) {
			return fmt.Errorf("%w: entry hash mismatch at seq %d", ErrAuditLedgerCorrupt, record.LedgerSeq)
		}
		seq = record.LedgerSeq
		prev = computed
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if info.Size() != offset {
		return fmt.Errorf("%w: file size %d != scanned offset %d", ErrAuditLedgerCorrupt, info.Size(), offset)
	}
	l.seq = seq
	l.lastHash = prev
	l.offset = offset
	return nil
}

// verifyBeforeAppendLocked revalidates the ledger directory/file identity,
// permissions, ownership, fd identity and the complete hash chain before every
// append. Any post-open tamper (same-size rewrite, chmod, rename replacement,
// symlink swap) fails here instead of returning a receipt for unverified state.
func (l *FileAuditLedger) verifyBeforeAppendLocked() error {
	dirInfo, err := os.Lstat(l.dir)
	if err != nil {
		return err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return fmt.Errorf("%w: audit ledger directory %s changed type", ErrAuditLedgerCorrupt, l.dir)
	}
	if dirInfo.Mode().Perm() != AuditLedgerDirMode {
		return fmt.Errorf("%w: dir %s mode %o", ErrAuditLedgerPermissions, l.dir, dirInfo.Mode().Perm())
	}
	dirDev, dirIno, dirUID, ok := ledgerIdentity(dirInfo)
	if !ok || !ledgerOwnerAllowed(dirUID) || dirUID != l.dirUID || dirDev != l.dirDev || dirIno != l.dirIno {
		return fmt.Errorf("%w: audit ledger directory %s identity/owner changed", ErrAuditLedgerPermissions, l.dir)
	}
	info, err := os.Lstat(l.path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrAuditLedgerSymlink
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: audit ledger %s is not a regular file", ErrAuditLedgerCorrupt, l.path)
	}
	if info.Mode().Perm() != AuditLedgerFileMode {
		return fmt.Errorf("%w: file %s mode %o", ErrAuditLedgerPermissions, l.path, info.Mode().Perm())
	}
	pathDev, pathIno, pathUID, ok := ledgerIdentity(info)
	if !ok || !ledgerOwnerAllowed(pathUID) || pathUID != l.fileUID || pathDev != l.fileDev || pathIno != l.fileIno {
		return fmt.Errorf("%w: audit ledger %s identity/owner changed", ErrAuditLedgerCorrupt, l.path)
	}
	if info.Size() != l.offset {
		return fmt.Errorf("%w: size %d != expected %d", ErrAuditLedgerCorrupt, info.Size(), l.offset)
	}
	fdInfo, err := l.file.Stat()
	if err != nil {
		return err
	}
	fdDev, fdIno, fdUID, ok := ledgerIdentity(fdInfo)
	if !ok || !ledgerOwnerAllowed(fdUID) || fdUID != l.fileUID || fdDev != l.fileDev || fdIno != l.fileIno {
		return fmt.Errorf("%w: open audit ledger fd identity/owner changed", ErrAuditLedgerCorrupt)
	}
	if !fdInfo.Mode().IsRegular() || fdInfo.Mode().Perm() != AuditLedgerFileMode {
		return fmt.Errorf("%w: open audit ledger fd mode changed", ErrAuditLedgerPermissions)
	}
	if fdInfo.Size() != l.offset {
		return fmt.Errorf("%w: open fd size %d != expected %d", ErrAuditLedgerCorrupt, fdInfo.Size(), l.offset)
	}
	if err := l.verifyFromDiskLocked(); err != nil {
		return err
	}
	if l.offset != info.Size() {
		return fmt.Errorf("%w: replayed ledger offset %d != stat size %d", ErrAuditLedgerCorrupt, l.offset, info.Size())
	}
	return nil
}

// Append writes one hashed record with O_APPEND, fsyncs it, and only then
// returns the external receipt.
func (l *FileAuditLedger) Append(event AuditEvent) (AuditReceipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.file == nil {
		return AuditReceipt{}, errors.New("audit ledger is closed")
	}
	if err := l.verifyBeforeAppendLocked(); err != nil {
		l.lastErr = err.Error()
		return AuditReceipt{}, err
	}
	event.Schema = auditSchemaOrDefault(event.Schema)
	event.AuditReceipt = ""
	nextSeq := l.seq + 1
	entryHash, err := auditEntryHash(nextSeq, l.lastHash, event)
	if err != nil {
		return AuditReceipt{}, err
	}
	receiptString := auditReceiptString(nextSeq, entryHash)
	event.AuditReceipt = receiptString
	record := auditLedgerRecord{
		AuditEvent:  event,
		LedgerSeq:   nextSeq,
		PrevSHA256:  l.lastHash,
		EntrySHA256: entryHash,
	}
	line, err := json.Marshal(record)
	if err != nil {
		return AuditReceipt{}, err
	}
	line = append(line, '\n')
	if err := writeFull(l.file, line); err != nil {
		l.lastErr = err.Error()
		return AuditReceipt{}, err
	}
	if err := l.file.Sync(); err != nil {
		l.lastErr = err.Error()
		return AuditReceipt{}, err
	}
	l.seq = nextSeq
	l.lastHash = entryHash
	l.offset += int64(len(line))
	return AuditReceipt{
		Receipt:      receiptString,
		AuditID:      event.AuditID,
		LedgerSeq:    nextSeq,
		RecordSHA256: entryHash,
		Path:         l.path,
		AppendedAt:   event.At,
	}, nil
}

func writeFull(file *os.File, data []byte) error {
	for len(data) > 0 {
		written, err := file.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func (l *FileAuditLedger) ReadAll() ([]AuditEvent, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.verifyFromDiskLocked(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(l.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	events := []AuditEvent{}
	for scanner.Scan() {
		var record auditLedgerRecord
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			return nil, err
		}
		events = append(events, record.AuditEvent)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return events, nil
}

func (l *FileAuditLedger) Verify() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.verifyFromDiskLocked()
}

func (l *FileAuditLedger) Stats() AuditLedgerStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return AuditLedgerStats{Path: l.path, Entries: l.seq, Bytes: l.offset, LastError: l.lastErr}
}

func (l *FileAuditLedger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.file == nil {
		return nil
	}
	l.closed = true
	err := l.file.Close()
	l.file = nil
	return err
}

// MemoryAuditLedger is a test double only; production constructors wire
// FileAuditLedger. It mimics hash-chain receipts without touching disk.
type MemoryAuditLedger struct {
	mu    sync.Mutex
	seq   int64
	prev  string
	items []AuditEvent
}

func NewMemoryAuditLedger() *MemoryAuditLedger { return &MemoryAuditLedger{} }

func (l *MemoryAuditLedger) Append(event AuditEvent) (AuditReceipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	event.Schema = auditSchemaOrDefault(event.Schema)
	event.AuditReceipt = ""
	seq := l.seq + 1
	hash, err := auditEntryHash(seq, l.prev, event)
	if err != nil {
		return AuditReceipt{}, err
	}
	receipt := auditReceiptString(seq, hash)
	event.AuditReceipt = receipt
	l.seq = seq
	l.prev = hash
	l.items = append(l.items, event)
	return AuditReceipt{Receipt: receipt, AuditID: event.AuditID, LedgerSeq: seq, RecordSHA256: hash, Path: "memory://suppress-audit", AppendedAt: event.At}, nil
}

func (l *MemoryAuditLedger) ReadAll() ([]AuditEvent, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]AuditEvent, len(l.items))
	copy(out, l.items)
	return out, nil
}

func (l *MemoryAuditLedger) Verify() error { return nil }

func (l *MemoryAuditLedger) Stats() AuditLedgerStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return AuditLedgerStats{Path: "memory://suppress-audit", Entries: l.seq}
}

// UnavailableAuditLedger reports a ledger open/verification failure. Every
// Append fails, forcing r3 §4.4 fail-open with ledger_unavailable_fail_open.
type UnavailableAuditLedger struct {
	Reason error
}

func NewUnavailableAuditLedger(reason error) *UnavailableAuditLedger {
	return &UnavailableAuditLedger{Reason: reason}
}

func (l *UnavailableAuditLedger) Append(AuditEvent) (AuditReceipt, error) {
	return AuditReceipt{}, fmt.Errorf("audit ledger unavailable: %w", l.Reason)
}

func (l *UnavailableAuditLedger) ReadAll() ([]AuditEvent, error) {
	return nil, fmt.Errorf("audit ledger unavailable: %w", l.Reason)
}

func (l *UnavailableAuditLedger) Verify() error {
	return fmt.Errorf("audit ledger unavailable: %w", l.Reason)
}

func (l *UnavailableAuditLedger) Stats() AuditLedgerStats {
	return AuditLedgerStats{LastError: l.Reason.Error()}
}

// DiscardAuditSink is the explicit no-op async mirror sink for deployments
// where the Kafka connector gateway socket is not configured. It never
// replaces the synchronous local audit ledger.
type DiscardAuditSink struct{}

func NewDiscardAuditSink() *DiscardAuditSink { return &DiscardAuditSink{} }

func (DiscardAuditSink) Publish(context.Context, AuditEvent) error { return nil }

func (DiscardAuditSink) Stats() AuditQueueStats { return AuditQueueStats{} }
