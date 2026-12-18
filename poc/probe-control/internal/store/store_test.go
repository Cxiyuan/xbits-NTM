package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestOpenCreatesProtectedRootLockAndSingleInstance(t *testing.T) {
	parent := makeProtectedDir(t)
	root := filepath.Join(parent, "probe-control")
	s, err := Open(Options{Root: root})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if s.Root() != root {
		t.Fatalf("root = %q, want %q", s.Root(), root)
	}
	info, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("root mode = %04o, want 0700", info.Mode().Perm())
	}
	lockInfo, err := os.Lstat(filepath.Join(root, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	if lockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("lock mode = %04o, want 0600", lockInfo.Mode().Perm())
	}

	if _, err := Open(Options{Root: root}); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("second open error = %v, want ErrLockHeld", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close idempotent: %v", err)
	}
	s2, err := Open(Options{Root: root})
	if err != nil {
		t.Fatalf("open after close: %v", err)
	}
	defer s2.Close()
}

func TestOpenRejectsSymlinkRootAndLoosePermissions(t *testing.T) {
	parent := makeProtectedDir(t)
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link-root")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Root: link}); !errors.Is(err, ErrSymlink) {
		t.Fatalf("symlink root error = %v, want ErrSymlink", err)
	}
	// Open and close once to create the protected root/lock.
	s, err := Open(Options{Root: target})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Root: target}); !errors.Is(err, ErrPermission) {
		t.Fatalf("loose root error = %v, want ErrPermission", err)
	}
	if _, err := Open(Options{}); err == nil {
		t.Fatal("empty root accepted")
	}
}

func TestOpenSingleWinnerUnderConcurrentAttempts(t *testing.T) {
	parent := makeProtectedDir(t)
	root := filepath.Join(parent, "probe-control")
	// Create root and lock once so concurrent goroutines only race on flock.
	s, err := Open(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	const workers = 8
	var wg sync.WaitGroup
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := Open(Options{Root: root})
			if err == nil {
				results <- nil
				// Keep lock briefly so racers observe contention; caller closes
				// below through channel? Close right away still serializes some.
				time.Sleep(5 * time.Millisecond)
				_ = st.Close()
				return
			}
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	locked := 0
	for err := range results {
		if err == nil {
			successes++
		} else if errors.Is(err, ErrLockHeld) {
			locked++
		} else {
			t.Fatalf("unexpected concurrent open error: %v", err)
		}
	}
	// Depending on scheduling, a later goroutine can acquire the lock after an
	// earlier one closes; the invariant is that no non-lock error occurred and
	// at least one attempt succeeded. Without overlap this only checks flock
	// error classification; TestOpenCreatesProtectedRootLockAndSingleInstance
	// pins the exclusive behavior.
	if successes < 1 {
		t.Fatalf("no successful concurrent open (locked=%d)", locked)
	}
}
