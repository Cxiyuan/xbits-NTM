package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

func TestRecoverStartupFreshInstallIsUninitialized(t *testing.T) {
	s := openTestStore(t, nil)
	result, err := s.RecoverStartup(context.Background())
	if err != nil {
		t.Fatalf("RecoverStartup: %v", err)
	}
	if result.FinalState != contract.StatusUninitialized {
		t.Fatalf("final state = %q, want UNINITIALIZED", result.FinalState)
	}
	if result.FirstFailClosed != nil {
		t.Fatalf("fresh install must not fail closed: %v", result.FirstFailClosed)
	}
	if result.RootReinitRequired {
		t.Fatal("fresh install must not require root reinit")
	}
	if !result.FreshInstall {
		t.Fatal("fresh install must be reported as FreshInstall")
	}
	if result.IntegrityKeyAvailable {
		t.Fatal("fresh install has no integrity key yet")
	}
	assertTrace(t, result.Trace, RecoveryStageOrder())
	wantDeferred := RecoveryStageOrder()[2:]
	assertTrace(t, result.Deferred, wantDeferred)
}

func TestRecoverStartupKeyWithoutIdentityIsIncomplete(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	result, err := s.RecoverStartup(context.Background())
	if errorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("RecoverStartup error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.FirstFailClosed == nil || result.FirstFailClosed.Code != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("FirstFailClosed = %v", result.FirstFailClosed)
	}
	if !result.IntegrityKeyAvailable {
		t.Fatal("the injected 32-byte key must be validated")
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:3])
	if result.RootReinitRequired {
		t.Fatal("an incomplete init is not a lost key")
	}
	if result.FreshInstall {
		t.Fatal("a probe with an integrity key is not a fresh install")
	}
}

func TestRecoverStartupLostKeyRequiresRootReinit(t *testing.T) {
	s := openTestStore(t, nil)
	// Identity exists but the key file does not: fail closed and require evidence
	// plus root reinit instead of regenerating the key in place.
	if err := os.WriteFile(s.path(FileNameIdentity), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write identity: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if errorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("RecoverStartup error = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
	if !result.RootReinitRequired {
		t.Fatal("a lost key must require root reinit")
	}
	if result.FreshInstall {
		t.Fatal("a present identity is never a fresh install")
	}
	if result.IntegrityKeyAvailable {
		t.Fatal("no key is available")
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:3])
	if result.FinalState != contract.StatusUninitialized {
		t.Fatalf("fail-closed recovery must not claim a live state: %q", result.FinalState)
	}
}

func TestRecoverStartupLeftoverStateWithoutKeyRequiresRootReinit(t *testing.T) {
	s := openTestStore(t, nil)
	// No key and no identity, but a durable document exists: the probe was
	// initialized before and lost its key, so this is not a fresh install.
	if err := os.WriteFile(s.path(FileNameStateFile), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write state.json: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if errorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("RecoverStartup error = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
	if !result.RootReinitRequired {
		t.Fatal("leftover state without a key must require root reinit")
	}
	if result.FreshInstall {
		t.Fatal("leftover state is not a fresh install")
	}
}

func TestRecoverStartupLeftoverInitSwapRequiresRootReinit(t *testing.T) {
	s := openTestStore(t, nil)
	// init-swap is a parent sibling; its presence means an init was in flight.
	parent := filepath.Dir(s.root)
	if err := os.WriteFile(filepath.Join(parent, FileNameInitSwap), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write parent init-swap: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if errorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("RecoverStartup error = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
	if !result.RootReinitRequired || result.FreshInstall {
		t.Fatalf("leftover init-swap must require root reinit: %+v", result)
	}
}

func TestRecoverStartupCorruptKeyRequiresRootReinit(t *testing.T) {
	s := openTestStore(t, nil)
	if err := os.WriteFile(s.path(FileNameIntegrityKey), make([]byte, IntegrityKeySize-1), 0o600); err != nil {
		t.Fatalf("write short key: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if errorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("RecoverStartup error = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
	if !result.RootReinitRequired {
		t.Fatal("a wrong-length key must require root reinit")
	}
	if result.FreshInstall {
		t.Fatal("a present key file is never a fresh install")
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:3])
}

func TestRecoverStartupInitializedIdentity(t *testing.T) {
	key := contracttest.PublicTestOnlyIntegrityKey()
	s := openTestStore(t, key)
	writeGoldenIdentity(t, s, false)

	result, err := s.RecoverStartup(context.Background())
	if err != nil {
		t.Fatalf("RecoverStartup: %v", err)
	}
	if result.FinalState != contract.StatusInitialized {
		t.Fatalf("final state = %q, want INITIALIZED", result.FinalState)
	}
	if result.FirstFailClosed != nil {
		t.Fatalf("unexpected fail-closed: %v", result.FirstFailClosed)
	}
	if !result.IntegrityKeyAvailable {
		t.Fatal("key must be validated")
	}
	if result.RootReinitRequired {
		t.Fatal("initialized probe must not require root reinit")
	}
	if result.FreshInstall {
		t.Fatal("initialized probe must not be reported as a fresh install")
	}
	assertTrace(t, result.Trace, RecoveryStageOrder())
	// Identity/key is implemented; stages after it remain explicitly deferred.
	assertTrace(t, result.Deferred, RecoveryStageOrder()[3:])
}

func TestRecoverStartupRequiresHeldLock(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if errorCodeOf(err) != contract.ERR_STORAGE_BACKPRESSURE {
		t.Fatalf("RecoverStartup error = %v, want ERR_STORAGE_BACKPRESSURE", err)
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:1])
}

func TestRecoverStartupRejectsLooseDirectory(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	if err := os.Chmod(s.root, 0o755); err != nil {
		t.Fatalf("chmod root: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if errorCodeOf(err) != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("RecoverStartup error = %v, want ERR_DISK_INTEGRITY", err)
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:2])
}

func TestRecoverStartupRejectsCanceledContext(t *testing.T) {
	s := openTestStore(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := s.RecoverStartup(ctx)
	if errorCodeOf(err) != contract.ERR_STORAGE_BACKPRESSURE {
		t.Fatalf("canceled context error = %v, want ERR_STORAGE_BACKPRESSURE", err)
	}
	if len(result.Trace) != 0 {
		t.Fatalf("canceled recovery must not run a stage: %v", result.Trace)
	}
}

func assertTrace(t *testing.T, got, want []RecoveryStage) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("trace = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("trace[%d] = %q, want %q (trace %v)", i, got[i], want[i], got)
		}
	}
}

func TestRecoveryPlanOrdering(t *testing.T) {
	assertPhases := []RootReinitPhase{
		RootReinitArchiving,
		RootReinitArchived,
		RootReinitNewDirReady,
		RootReinitCommitted,
	}
	gotPhases := RootReinitPhases()
	if len(gotPhases) != len(assertPhases) {
		t.Fatalf("RootReinitPhases = %v", gotPhases)
	}
	for i := range assertPhases {
		if gotPhases[i] != assertPhases[i] {
			t.Fatalf("RootReinitPhases[%d] = %q, want %q", i, gotPhases[i], assertPhases[i])
		}
	}
	for i := 0; i+1 < len(assertPhases); i++ {
		next, ok := NextRootReinitPhase(assertPhases[i])
		if !ok || next != assertPhases[i+1] {
			t.Fatalf("NextRootReinitPhase(%q) = %q,%v", assertPhases[i], next, ok)
		}
	}
	if next, ok := NextRootReinitPhase(RootReinitCommitted); ok || next != "" {
		t.Fatalf("COMMITTED must be terminal, got %q,%v", next, ok)
	}
	if next, ok := NextRootReinitPhase("UNKNOWN"); ok || next != "" {
		t.Fatalf("unknown phase must have no successor, got %q,%v", next, ok)
	}

	windows := InitSwapWindows()
	if len(windows) != 3 {
		t.Fatalf("InitSwapWindows = %v, want 3 windows", windows)
	}
	for i, want := range []InitSwapWindow{InitSwapBeforeFirstRename, InitSwapBetweenRenames, InitSwapAfterSecondRename} {
		got, ok := InitSwapWindowAt(i)
		if !ok || got != want {
			t.Fatalf("InitSwapWindowAt(%d) = %q,%v, want %q", i, got, ok, want)
		}
	}
	if _, ok := InitSwapWindowAt(3); ok {
		t.Fatal("3 renames must not map to a window")
	}
	if _, ok := InitSwapWindowAt(-1); ok {
		t.Fatal("-1 renames must not map to a window")
	}

	cleanup := SwapCleanupOrder()
	if len(cleanup) != 2 || cleanup[0] != SwapCleanupPrevThenFsync || cleanup[1] != SwapCleanupSwapThenFsync {
		t.Fatalf("SwapCleanupOrder = %v, want prev+fsync then swap+fsync", cleanup)
	}

	// A6 local document and resume orders are frozen and only reference known
	// protected names (12 local files plus the special items).
	known := make(map[string]struct{})
	for _, name := range LocalFileNames() {
		known[name] = struct{}{}
	}
	for _, name := range SpecialFileNames() {
		known[name] = struct{}{}
	}
	assertLocalOrder := func(got, want []string, label string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s = %v, want %v", label, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s[%d] = %q, want %q", label, i, got[i], want[i])
			}
			if _, ok := known[got[i]]; !ok {
				t.Fatalf("%s contains %q which is not a protected item", label, got[i])
			}
		}
	}
	assertLocalOrder(LocalDocumentOrder(), []string{
		FileNameProgress,
		FileNameKeyring,
		FileNameHistory,
		FileNameStateFile,
		FileNameApplied,
		FileNameStateTxn,
	}, "LocalDocumentOrder")
	assertLocalOrder(ResumeTxnOrder(), []string{
		FileNameAckTxn,
		FileNameKeyringTxn,
		FileNameResetMarker,
		FileNameStateTxn,
	}, "ResumeTxnOrder")
}
