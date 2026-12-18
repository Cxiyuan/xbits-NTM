package platformtrust

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestIntent(t *testing.T, dir string, intent Intent) string {
	t.Helper()
	path := filepath.Join(dir, "apply.json")
	if err := WriteIntentAtomic(path, intent, WriteOptions{Mode: 0o640, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write intent: %v", err)
	}
	return path
}

func testIntent(t *testing.T, action IntentAction, trust *Trust) Intent {
	t.Helper()
	return Intent{
		SchemaVersion: IntentSchemaVersion,
		Action:        action,
		Trust:         trust,
		RequestedAt:   time.Now().UTC(),
		Actor:         "test-operator",
	}
}

func TestApplyBindsThenRevokes(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	_, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	intentPath := writeTestIntent(t, dir, testIntent(t, ActionBind, &trust))

	outcome, err := ApplyIntent(ApplyOptions{
		IntentPath: intentPath, TrustPath: trustPath, Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
	})
	if err != nil || outcome != OutcomeBound {
		t.Fatalf("bind outcome=%q err=%v", outcome, err)
	}
	loaded, err := Load(trustPath)
	if err != nil {
		t.Fatalf("load bound trust: %v", err)
	}
	if !loaded.SamePeer(trust) || loaded.Actor != "test-operator" {
		t.Fatalf("bound trust = %+v", loaded)
	}

	// Re-applying the same intent is idempotent.
	outcome, err = ApplyIntent(ApplyOptions{
		IntentPath: intentPath, TrustPath: trustPath, Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
	})
	if err != nil || outcome != OutcomeUnchanged {
		t.Fatalf("replay outcome=%q err=%v", outcome, err)
	}

	revokePath := writeTestIntent(t, dir, testIntent(t, ActionRevoke, nil))
	outcome, err = ApplyIntent(ApplyOptions{
		IntentPath: revokePath, TrustPath: trustPath, Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
	})
	if err != nil || outcome != OutcomeRevoked {
		t.Fatalf("revoke outcome=%q err=%v", outcome, err)
	}
	if _, err := Load(trustPath); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("trust survived revoke: %v", err)
	}
	// Revoking twice is idempotent.
	if outcome, err = ApplyIntent(ApplyOptions{
		IntentPath: revokePath, TrustPath: trustPath, Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
	}); err != nil || outcome != OutcomeRevoked {
		t.Fatalf("second revoke outcome=%q err=%v", outcome, err)
	}
}

func TestApplyPlatformIPChangeInvalidatesOldTrust(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	_, oldCert := mustCert(t, certOptions{})
	oldTrust := mustTrust(t, oldCert)
	firstPath := writeTestIntent(t, dir, testIntent(t, ActionBind, &oldTrust))
	if _, err := ApplyIntent(ApplyOptions{
		IntentPath: firstPath, TrustPath: trustPath, Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
	}); err != nil {
		t.Fatalf("first bind: %v", err)
	}

	_, newCert := mustCert(t, certOptions{ips: []string{"172.16.196.78"}})
	newTrust, err := New("172.16.196.78", newCert, time.Now().UTC(), "test-operator")
	if err != nil {
		t.Fatalf("new trust: %v", err)
	}
	secondPath := writeTestIntent(t, dir, testIntent(t, ActionBind, &newTrust))
	if _, err := ApplyIntent(ApplyOptions{
		IntentPath: secondPath, TrustPath: trustPath, Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
	}); err != nil {
		t.Fatalf("second bind: %v", err)
	}
	loaded, err := Load(trustPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.PlatformIP != "172.16.196.78" {
		t.Fatalf("platform ip = %q", loaded.PlatformIP)
	}
	if loaded.SamePeer(oldTrust) {
		t.Fatal("old trust survived the IP change")
	}
}

func TestApplyRejectsExpiredOrStaleIntent(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	_, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	stale := testIntent(t, ActionBind, &trust)
	stale.RequestedAt = time.Now().Add(-25 * time.Hour)
	intentPath := writeTestIntent(t, dir, stale)
	_, err := ApplyIntent(ApplyOptions{
		IntentPath: intentPath, TrustPath: trustPath, Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
		Now: time.Now,
	})
	if err == nil {
		t.Fatal("stale intent was applied")
	}
	if _, statErr := os.Stat(trustPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("stale intent wrote a trust: %v", statErr)
	}
}

func TestApplyRejectsUnsafeIntentFile(t *testing.T) {
	dir := t.TempDir()
	_, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	intentPath := writeTestIntent(t, dir, testIntent(t, ActionBind, &trust))
	if err := os.Chmod(intentPath, 0o646); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := ApplyIntent(ApplyOptions{
		IntentPath: intentPath, TrustPath: filepath.Join(dir, "trust.json"),
	}); err == nil {
		t.Fatal("world-writable intent was applied")
	}

	link := filepath.Join(dir, "apply-link.json")
	if err := os.Symlink(intentPath, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ApplyIntent(ApplyOptions{
		IntentPath: link, TrustPath: filepath.Join(dir, "trust.json"),
	}); err == nil {
		t.Fatal("symlinked intent was applied")
	}
}

func TestApplyDryRunDoesNotWrite(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	_, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	intentPath := writeTestIntent(t, dir, testIntent(t, ActionBind, &trust))
	outcome, err := ApplyIntent(ApplyOptions{
		IntentPath: intentPath, TrustPath: trustPath, DryRun: true, UID: os.Getuid(), GID: os.Getgid(),
	})
	if err != nil || outcome != OutcomeBound {
		t.Fatalf("dry run outcome=%q err=%v", outcome, err)
	}
	if _, err := os.Stat(trustPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry run wrote trust: %v", err)
	}
}

func TestApplyProductionDefaultRejectsStaleIntent(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	_, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	stale := testIntent(t, ActionBind, &trust)
	stale.RequestedAt = time.Now().Add(-25 * time.Hour)
	intentPath := writeTestIntent(t, dir, stale)
	// No Now override: this is the production root-helper path.
	if _, err := ApplyIntent(ApplyOptions{
		IntentPath: intentPath, TrustPath: trustPath, Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
	}); err == nil {
		t.Fatal("stale intent was applied on the production default clock")
	}
	if _, err := os.Stat(trustPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale production intent wrote a trust: %v", err)
	}
}

func TestApplyProductionDefaultRejectsExpiredCertificate(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	_, cert := mustCert(t, certOptions{
		notBefore: now.Add(-48 * time.Hour),
		notAfter:  now.Add(-24 * time.Hour),
	})
	// Build the record while it is still inside its window, then move the
	// production clock past it.
	boundAt := now.Add(-36 * time.Hour)
	trust, err := New(testPlatformIP, cert, boundAt, "test-operator")
	if err != nil {
		t.Fatalf("trust: %v", err)
	}
	intentPath := writeTestIntent(t, dir, testIntent(t, ActionBind, &trust))
	trustPath := filepath.Join(dir, "trust.json")
	if _, err := ApplyIntent(ApplyOptions{
		IntentPath: intentPath, TrustPath: trustPath, Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
	}); !errors.Is(err, ErrTrustExpired) {
		t.Fatalf("expired production intent error = %v, want ErrTrustExpired", err)
	}
	if _, err := os.Stat(trustPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired production intent wrote a trust: %v", err)
	}
}
