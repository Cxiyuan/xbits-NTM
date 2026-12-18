package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type faultRecorder struct {
	mu     sync.Mutex
	points []FaultPoint
	cutAt  int
	cutErr error
}

func (r *faultRecorder) Check(p FaultPoint) error {
	r.mu.Lock()
	r.points = append(r.points, p)
	cutAt, cutErr := r.cutAt, r.cutErr
	r.mu.Unlock()
	if cutAt > 0 && p.Step == cutAt {
		if cutErr != nil {
			return cutErr
		}
		return ErrPowerCut
	}
	return nil
}

func (r *faultRecorder) snapshot() []FaultPoint {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]FaultPoint, len(r.points))
	copy(out, r.points)
	return out
}

func testFS(fault FaultInjector) *rawFS {
	return newRawFS(Owner{}, fault)
}

func makeProtectedDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	return dir
}

func TestEnsureProtectedDirPermissionsAndTypes(t *testing.T) {
	fs := testFS(nil)
	parent := makeProtectedDir(t)
	dir := filepath.Join(parent, "state")
	if err := fs.EnsureProtectedDir(dir, true); err != nil {
		t.Fatalf("create protected dir: %v", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %04o, want 0700", info.Mode().Perm())
	}
	if err := fs.EnsureProtectedDir(dir, false); err != nil {
		t.Fatalf("verify existing dir: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fs.EnsureProtectedDir(dir, false); !errors.Is(err, ErrPermission) {
		t.Fatalf("loose dir mode error = %v, want ErrPermission", err)
	}
	linkDir := filepath.Join(parent, "link")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := fs.EnsureProtectedDir(linkDir, false); !errors.Is(err, ErrSymlink) {
		t.Fatalf("symlink dir error = %v, want ErrSymlink", err)
	}
	fileDir := filepath.Join(parent, "not-a-dir")
	if err := os.WriteFile(fileDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fs.EnsureProtectedDir(fileDir, false); !errors.Is(err, ErrUnexpectedType) {
		t.Fatalf("non-dir error = %v, want ErrUnexpectedType", err)
	}
	missing := filepath.Join(parent, "missing")
	if err := fs.EnsureProtectedDir(missing, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing dir error = %v, want ErrNotExist", err)
	}
}

func TestOwnerInjectionAndOwnershipVerification(t *testing.T) {
	var calls []string
	owner := Owner{
		UID:     1234,
		GID:     5678,
		Enforce: true,
		Chown: func(path string, uid, gid int) error {
			calls = append(calls, path)
			if uid != 1234 || gid != 5678 {
				t.Fatalf("chown args = %d:%d, want 1234:5678", uid, gid)
			}
			return nil
		},
	}
	fs := newRawFS(owner, nil)
	if err := fs.owner.chown(fs, "/tmp/example"); err != nil {
		t.Fatalf("injected chown: %v", err)
	}
	if len(calls) != 1 || calls[0] != "/tmp/example" {
		t.Fatalf("chown calls = %v", calls)
	}

	parent := makeProtectedDir(t)
	dir := filepath.Join(parent, "owned")
	if err := testFS(nil).EnsureProtectedDir(dir, true); err != nil {
		t.Fatal(err)
	}
	// Directory exists with a different UID/GID than the configured owner: the
	// injectable ownership parameters must make verification fail closed.
	wrongOwner := newRawFS(Owner{UID: os.Getuid() + 4242, GID: os.Getgid() + 4242, Enforce: true}, nil)
	if err := wrongOwner.EnsureProtectedDir(dir, false); !errors.Is(err, ErrPermission) {
		t.Fatalf("owner mismatch error = %v, want ErrPermission", err)
	}
	sameOwner := newRawFS(Owner{UID: os.Getuid(), GID: os.Getgid(), Enforce: true}, nil)
	if err := sameOwner.EnsureProtectedDir(dir, false); err != nil {
		t.Fatalf("matching owner rejected: %v", err)
	}
}

func TestProtectedFileReadWriteAndSymlinkHardlinkRejection(t *testing.T) {
	fs := testFS(nil)
	dir := makeProtectedDir(t)
	if err := fs.WriteFileAtomic(dir, "state.json", []byte("complete-new-state")); err != nil {
		t.Fatalf("atomic write: %v", err)
	}
	path := filepath.Join(dir, "state.json")
	data, err := fs.ReadProtectedFile(path, filepath.Base(path))
	if err != nil {
		t.Fatalf("read protected: %v", err)
	}
	if string(data) != "complete-new-state" {
		t.Fatalf("content = %q", data)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %04o, want 0600", info.Mode().Perm())
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.ReadProtectedFile(path, filepath.Base(path)); !errors.Is(err, ErrPermission) {
		t.Fatalf("loose file mode error = %v, want ErrPermission", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.ReadProtectedFile(link, filepath.Base(link)); err != nil && !errors.Is(err, ErrSymlink) {
		// O_NOFOLLOW returns ELOOP; either way a symlink must not read.
		t.Fatalf("symlink read error = %v, want fail-closed", err)
	}
	if data, err := fs.ReadProtectedFile(link, filepath.Base(link)); err == nil {
		t.Fatalf("symlink read unexpectedly succeeded: %q", data)
	}
	hard := filepath.Join(dir, "hard.json")
	if err := os.Link(path, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.ReadProtectedFile(path, filepath.Base(path)); !errors.Is(err, ErrHardlink) {
		t.Fatalf("hardlink error = %v, want ErrHardlink", err)
	}
}

func TestWriteFileAtomicRejectsBadNames(t *testing.T) {
	fs := testFS(nil)
	dir := makeProtectedDir(t)
	for _, name := range []string{"", ".", "..", "a/b", `a\b`} {
		if err := fs.WriteFileAtomic(dir, name, []byte("x")); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("name %q error = %v, want ErrPathEscape", name, err)
		}
	}
}

func TestWriteFileAtomicCrashPointMatrix(t *testing.T) {
	dir := makeProtectedDir(t)
	oldContent := []byte("old-complete-file")
	newContent := []byte("new-complete-file-with-different-length")
	name := "state.json"
	finalPath := filepath.Join(dir, name)
	base := testFS(nil)
	if err := base.WriteFileAtomic(dir, name, oldContent); err != nil {
		t.Fatal(err)
	}

	rec := &faultRecorder{}
	fs := testFS(rec)
	if err := fs.WriteFileAtomic(dir, name, []byte("probe-layout")); err != nil {
		t.Fatal(err)
	}
	// Restore old content for the matrix.
	if err := base.WriteFileAtomic(dir, name, oldContent); err != nil {
		t.Fatal(err)
	}
	points := rec.snapshot()
	var sawRenameBefore, sawRenameAfter, sawDirSyncBefore, sawDirSyncAfter bool
	for _, p := range points {
		switch {
		case p.Op == OpRename && p.Phase == Before:
			sawRenameBefore = true
		case p.Op == OpRename && p.Phase == After:
			sawRenameAfter = true
		case p.Op == OpFsyncDir && p.Phase == Before:
			sawDirSyncBefore = true
		case p.Op == OpFsyncDir && p.Phase == After:
			sawDirSyncAfter = true
		}
	}
	if !sawRenameBefore || !sawRenameAfter || !sawDirSyncBefore || !sawDirSyncAfter {
		t.Fatalf("fault ledger missing critical rename/fsync boundaries: %+v", points)
	}
	if len(points) < 10 {
		t.Fatalf("unexpectedly small fault ledger: %+v", points)
	}

	for cut := 1; cut <= len(points); cut++ {
		cut := cut
		t.Run("", func(t *testing.T) {
			runRec := &faultRecorder{cutAt: cut}
			runFS := testFS(runRec)
			err := runFS.WriteFileAtomic(dir, name, newContent)
			if !errors.Is(err, ErrPowerCut) {
				t.Fatalf("cut %d: error = %v, want ErrPowerCut", cut, err)
			}
			got, readErr := os.ReadFile(finalPath)
			if readErr != nil {
				t.Fatalf("cut %d: final file missing: %v", cut, readErr)
			}
			if string(got) != string(oldContent) && string(got) != string(newContent) {
				t.Fatalf("cut %d: partial file %q", cut, got)
			}
			info, err := os.Lstat(finalPath)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("cut %d: final mode %04o", cut, info.Mode().Perm())
			}
			removed, err := base.CleanupTempFiles(dir)
			if err != nil {
				t.Fatalf("cut %d: cleanup temp: %v", cut, err)
			}
			if len(removed) > 1 {
				t.Fatalf("cut %d: unexpected temp files: %v", cut, removed)
			}
			after, err := os.ReadFile(finalPath)
			if err != nil || string(after) != string(got) {
				t.Fatalf("cut %d: cleanup changed final file", cut)
			}
			// Reset to old content for the next cut.
			if string(got) == string(newContent) {
				if err := base.WriteFileAtomic(dir, name, oldContent); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestWriteFileAtomicFailureCleanupAndOldFilePreserved(t *testing.T) {
	dir := makeProtectedDir(t)
	fs := testFS(nil)
	name := "state.json"
	oldContent := []byte("old-valid-state")
	if err := fs.WriteFileAtomic(dir, name, oldContent); err != nil {
		t.Fatal(err)
	}
	// Inject a disk-full style error before the fsync boundary; temp file must
	// be cleaned up and the old protected file must remain intact.
	diskFull := errors.New("injected disk full")
	probeErr := errors.New("probe stop")
	var injectAt int
	find := &faultFuncAdapter{fn: func(p FaultPoint) error {
		if p.Op == OpFsync && p.Phase == Before {
			injectAt = p.Step
			return probeErr
		}
		return nil
	}}
	if err := testFS(find).WriteFileAtomic(dir, name, []byte("new")); !errors.Is(err, probeErr) {
		t.Fatalf("probe error = %v, want %v", err, probeErr)
	}
	if injectAt == 0 {
		t.Fatal("did not observe fsync-before boundary")
	}
	rec := &faultRecorder{cutErr: diskFull, cutAt: injectAt}
	runFS := testFS(rec)
	err := runFS.WriteFileAtomic(dir, name, []byte("new-state"))
	if !errors.Is(err, diskFull) {
		t.Fatalf("error = %v, want injected disk full", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(got) != string(oldContent) {
		t.Fatalf("old state changed: %q err=%v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if tempFilePattern.MatchString(entry.Name()) {
			t.Fatalf("temp file not cleaned up: %s", entry.Name())
		}
	}
}

type faultFuncAdapter struct{ fn func(FaultPoint) error }

func (a *faultFuncAdapter) Check(p FaultPoint) error { return a.fn(p) }

func TestAppendLineAtomicGrowthAndCrashPoints(t *testing.T) {
	dir := makeProtectedDir(t)
	fs := testFS(nil)
	path := filepath.Join(dir, "audit.jsonl")
	if err := fs.WriteFileAtomic(dir, "audit.jsonl", []byte("line1\n")); err != nil {
		t.Fatal(err)
	}
	if err := fs.AppendLine(path, []byte("line2\n")); err != nil {
		t.Fatalf("append line: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "line1\nline2\n" {
		t.Fatalf("content = %q", data)
	}
	if err := fs.AppendLine(path, []byte("missing-newline")); err == nil {
		t.Fatal("append without LF unexpectedly succeeded")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fs.AppendLine(path, []byte("line3\n")); !errors.Is(err, ErrPermission) {
		t.Fatalf("append to loose file error = %v, want ErrPermission", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	// Fault at every append boundary: the resulting file contains complete
	// lines only (old prefix or old prefix plus the full new line).
	rec := &faultRecorder{}
	testFS(rec).AppendLine(path, []byte("line3\n"))
	points := rec.snapshot()
	for cut := 1; cut <= len(points); cut++ {
		if err := os.WriteFile(path, []byte("line1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runFS := testFS(&faultRecorder{cutAt: cut})
		err := runFS.AppendLine(path, []byte("line2\n"))
		if !errors.Is(err, ErrPowerCut) {
			t.Fatalf("cut %d: error = %v", cut, err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "line1\n" && string(got) != "line1\nline2\n" {
			t.Fatalf("cut %d: partial append %q", cut, got)
		}
	}
	// Restore valid content for subsequent test helpers.
	if err := os.WriteFile(path, []byte("line1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupTempFilesOnlyTouchesStoreTempPattern(t *testing.T) {
	dir := makeProtectedDir(t)
	fs := testFS(nil)
	names := []string{
		".state.json.tmp-0123456789abcdef",
		".audit.jsonl.tmp-fedcba9876543210",
		".unrelated.tmp-short",
		"unexpected.json",
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := fs.CleanupTempFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 2 {
		t.Fatalf("removed = %v, want 2 store temp files", removed)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".unrelated.tmp-short")); err != nil {
		t.Fatalf("unrelated temp-like file removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "unexpected.json")); err != nil {
		t.Fatalf("unexpected file removed: %v", err)
	}
}

func TestConcurrentAtomicWritesDifferentFilesRace(t *testing.T) {
	dir := makeProtectedDir(t)
	fs := testFS(nil)
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := "file-" + string(rune('a'+i)) + ".bin"
			content := []byte("content-" + name)
			if err := fs.WriteFileAtomic(dir, name, content); err != nil {
				errCh <- err
				return
			}
			got, err := fs.ReadProtectedFile(filepath.Join(dir, name), name)
			if err != nil {
				errCh <- err
				return
			}
			if string(got) != string(content) {
				errCh <- errors.New("content mismatch")
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestInjectHardlinkAndSymlinkAtStoreLock(t *testing.T) {
	parent := makeProtectedDir(t)
	root := filepath.Join(parent, "state")
	fs := testFS(nil)
	if err := fs.EnsureProtectedDir(root, true); err != nil {
		t.Fatal(err)
	}
	realLock := filepath.Join(root, "real-lock")
	if err := os.WriteFile(realLock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realLock, filepath.Join(root, "lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Root: root}); err == nil {
		t.Fatal("Open accepted symlink lock file")
	}
	if err := os.Remove(filepath.Join(root, "lock")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(realLock, filepath.Join(root, "lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Root: root}); err == nil {
		t.Fatal("Open accepted hard-linked lock file")
	}
}

func TestRenameEntryCrashMatrixNeverLeavesHalfDirectory(t *testing.T) {
	fs := testFS(nil)
	parent := makeProtectedDir(t)
	formal := filepath.Join(parent, "probe-control")
	staging := filepath.Join(parent, ".probe-control-init-a")
	prev := filepath.Join(parent, ".probe-control-init-prev-a")
	writeDir := func(dir, content string) {
		t.Helper()
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "identity.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reset := func() {
		_ = os.RemoveAll(formal)
		_ = os.RemoveAll(staging)
		_ = os.RemoveAll(prev)
		writeDir(formal, "old-identity")
		writeDir(staging, "new-identity")
	}

	rec := &faultRecorder{}
	reset()
	runFS := testFS(rec)
	if err := runFS.RenameEntry(formal, prev); err != nil {
		t.Fatal(err)
	}
	if err := runFS.RenameEntry(staging, formal); err != nil {
		t.Fatal(err)
	}
	points := rec.snapshot()
	if len(points) < 8 {
		t.Fatalf("rename fault ledger too small: %+v", points)
	}

	state := func() string {
		read := func(dir string) string {
			data, err := os.ReadFile(filepath.Join(dir, "identity.json"))
			if err != nil {
				return ""
			}
			return string(data)
		}
		switch {
		case read(formal) == "new-identity":
			return "after_second_rename"
		case read(formal) == "" && read(prev) == "old-identity":
			return "between_renames"
		case read(formal) == "old-identity" && read(prev) == "":
			return "before_first_rename"
		default:
			return "half_or_corrupt"
		}
	}

	for cut := 1; cut <= len(points); cut++ {
		reset()
		runFS := testFS(&faultRecorder{cutAt: cut})
		err1 := runFS.RenameEntry(formal, prev)
		err2 := error(nil)
		if err1 == nil {
			err2 = runFS.RenameEntry(staging, formal)
		}
		if !errors.Is(err1, ErrPowerCut) && !errors.Is(err2, ErrPowerCut) {
			t.Fatalf("cut %d: expected power cut, got err1=%v err2=%v", cut, err1, err2)
		}
		got := state()
		if got == "half_or_corrupt" {
			t.Fatalf("cut %d: half directory state observed", cut)
		}
	}
	_ = fs
}
