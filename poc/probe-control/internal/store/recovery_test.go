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
	if result.Ready {
		t.Fatal("a fresh install with deferred stages must not be Ready")
	}
	if result.RecoveryPending {
		t.Fatal("fresh install must not be recovery-pending")
	}
	assertTrace(t, result.Trace, RecoveryStageOrder())
	// IDENTITY_AND_KEY is implemented; only AUDIT_CHAIN onward is deferred.
	assertTrace(t, result.Deferred, RecoveryStageOrder()[3:])
}

func TestRecoverStartupDiskKeyWithoutIdentityIsIncomplete(t *testing.T) {
	// A key file on disk but no identity: this is residue without identity, so
	// the frozen §6.2 table requires INCOMPLETE_INITIALIZATION (not A8
	// INTEGRITY_KEY_UNAVAILABLE, which is reserved for "identity exists").
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("RecoverStartup error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.FirstFailClosed == nil || result.FirstFailClosed.Code != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("FirstFailClosed = %v", result.FirstFailClosed)
	}
	if !result.IntegrityKeyAvailable {
		t.Fatal("the disk key must be validated")
	}
	if result.FinalState != contract.StatusResetRequired {
		t.Fatalf("final state = %q, want RESET_REQUIRED", result.FinalState)
	}
	if !result.RootReinitRequired {
		t.Fatal("identity missing with key residue must require root reinit")
	}
	if result.FreshInstall {
		t.Fatal("a probe with an integrity key is not a fresh install")
	}
	if result.Ready {
		t.Fatal("fail-closed recovery must not be Ready")
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:3])
}

func TestRecoverStartupLostKeyRequiresRootReinit(t *testing.T) {
	s := openTestStore(t, nil)
	// Identity exists but the key file does not: frozen §6.2 requires
	// RESET_REQUIRED + INTEGRITY_KEY_UNAVAILABLE + evidence/root reinit, never
	// in-place key regeneration.
	if err := os.WriteFile(s.path(contract.LocalIdentityFile), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write identity: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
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
	if result.FinalState != contract.StatusResetRequired {
		t.Fatalf("fail-closed recovery must be RESET_REQUIRED, got %q", result.FinalState)
	}
	if result.Ready {
		t.Fatal("fail-closed recovery must not be Ready")
	}
}

func TestRecoverStartupLeftoverStateWithoutKeyIsIncomplete(t *testing.T) {
	s := openTestStore(t, nil)
	// No key and no identity, but a durable document exists: identity missing
	// with residue is INCOMPLETE_INITIALIZATION per the frozen §6.2 table.
	if err := os.WriteFile(s.path(contract.LocalStateFile), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write state.json: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("RecoverStartup error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if !result.RootReinitRequired {
		t.Fatal("leftover state without identity must require root reinit")
	}
	if result.FinalState != contract.StatusResetRequired {
		t.Fatalf("final state = %q, want RESET_REQUIRED", result.FinalState)
	}
	if result.FreshInstall {
		t.Fatal("leftover state is not a fresh install")
	}
}

func TestRecoverStartupUnexpectedStagingRequiresRootReinit(t *testing.T) {
	s := openTestStore(t, nil)
	parent := filepath.Dir(s.root)
	// Ordinary staging residue without a legitimate swap record (A6 L639/641).
	if err := os.Mkdir(filepath.Join(parent, contract.InitStagingDirPrefix+"11111111-1111-4111-8111-111111111111"), 0o700); err != nil {
		t.Fatalf("mkdir staging: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("RecoverStartup error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.FinalState != contract.StatusResetRequired || !result.RootReinitRequired {
		t.Fatalf("staging residue result = %+v", result)
	}
	if result.FreshInstall || result.Ready {
		t.Fatalf("staging residue must not be a fresh/ready install: %+v", result)
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:2])
	if len(result.SiblingLeftovers) != 1 {
		t.Fatalf("SiblingLeftovers = %v", result.SiblingLeftovers)
	}
}

func TestRecoverStartupInitSwapWindowsFailClosed(t *testing.T) {
	const swapID = "abababab-abab-4bab-8bab-abababababab"
	stagingName, err := initStagingName(swapID)
	if err != nil {
		t.Fatalf("initStagingName: %v", err)
	}
	prevName, err := initPrevName(swapID)
	if err != nil {
		t.Fatalf("initPrevName: %v", err)
	}
	cases := []struct {
		name   string
		mkdirs []string
		want   InitSwapWindow
	}{
		{"before_first_rename", []string{stagingName}, InitSwapBeforeFirstRename},
		{"between_renames", []string{stagingName, prevName}, InitSwapBetweenRenames},
		{"after_second_rename", []string{prevName}, InitSwapAfterSecondRename},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := openTestStore(t, nil)
			parent := filepath.Dir(s.root)
			if err := os.WriteFile(filepath.Join(parent, contract.InitSwapFileName), []byte("{}\n"), 0o600); err != nil {
				t.Fatalf("write swap: %v", err)
			}
			for _, dir := range tc.mkdirs {
				if err := os.Mkdir(filepath.Join(parent, dir), 0o700); err != nil {
					t.Fatalf("mkdir %s: %v", dir, err)
				}
			}
			result, err := s.RecoverStartup(context.Background())
			if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
				t.Fatalf("RecoverStartup error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
			}
			if result.InitSwapWindow != tc.want {
				t.Fatalf("InitSwapWindow = %q, want %q", result.InitSwapWindow, tc.want)
			}
			if result.FreshInstall || !result.RootReinitRequired {
				t.Fatalf("init-swap probe must not be fresh and must require root reinit: %+v", result)
			}
			if result.FinalState != contract.StatusResetRequired {
				t.Fatalf("final state = %q, want RESET_REQUIRED", result.FinalState)
			}
			// LAYOUT identifies the window and passes; the identity/key gate
			// then refuses to treat an in-flight init as a live key.
			assertTrace(t, result.Trace, RecoveryStageOrder()[:3])
		})
	}
}

func TestRecoverStartupBadInitSwapTreeFailsClosed(t *testing.T) {
	s := openTestStore(t, nil)
	parent := filepath.Dir(s.root)
	if err := os.WriteFile(filepath.Join(parent, contract.InitSwapFileName), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write swap: %v", err)
	}
	for _, id := range []string{
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
	} {
		name, err := initStagingName(id)
		if err != nil {
			t.Fatalf("initStagingName: %v", err)
		}
		if err := os.Mkdir(filepath.Join(parent, name), 0o700); err != nil {
			t.Fatalf("mkdir staging: %v", err)
		}
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("RecoverStartup error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.FinalState != contract.StatusResetRequired || !result.RootReinitRequired {
		t.Fatalf("bad swap tree result = %+v", result)
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:2])
}

func TestRecoverStartupCorruptKeyWithIdentityRequiresRootReinit(t *testing.T) {
	s := openTestStore(t, nil)
	if err := os.WriteFile(s.path(contract.LocalIdentityFile), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write identity: %v", err)
	}
	if err := os.WriteFile(s.path(contract.LocalIntegrityKeyFile), make([]byte, contract.IntegrityKeySize-1), 0o600); err != nil {
		t.Fatalf("write short key: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("RecoverStartup error = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
	if !result.RootReinitRequired || result.FinalState != contract.StatusResetRequired {
		t.Fatalf("short key result = %+v", result)
	}
	if result.FreshInstall || result.IntegrityKeyAvailable {
		t.Fatalf("short key must not be fresh/available: %+v", result)
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:3])
}

func TestRecoverStartupTamperedIdentityMACIsA8Failure(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	writeGoldenIdentity(t, s, true)
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("RecoverStartup error = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
	if result.FinalState != contract.StatusResetRequired || !result.RootReinitRequired {
		t.Fatalf("tampered identity result = %+v", result)
	}
	if result.Ready || result.FreshInstall {
		t.Fatalf("tampered identity must not be ready/fresh: %+v", result)
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:3])
}

// writeGoldenRecoveryReceipt writes the frozen golden receipt as canonical
// JCS+LF into the protected directory.
func writeGoldenRecoveryReceipt(t *testing.T, s *Store, mutate func(contract.Value) contract.Value) {
	t.Helper()
	v := goldenValue(t, "recovery", "receipt")
	if mutate != nil {
		v = mutate(v)
	}
	raw, verr := contract.Canonicalize(v)
	if verr != nil {
		t.Fatalf("canonicalize receipt: %v", verr)
	}
	if err := os.WriteFile(s.path(contract.LocalRecoveryReceiptFile), append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write receipt: %v", err)
	}
}

func TestRecoverStartupReceiptOnlyIsRecoveryPending(t *testing.T) {
	s := openTestStore(t, nil)
	writeGoldenRecoveryReceipt(t, s, nil)

	result, err := s.RecoverStartup(context.Background())
	if err != nil {
		t.Fatalf("receipt-only recovery must not fail: %v", err)
	}
	if result.FinalState != contract.StatusUninitialized {
		t.Fatalf("final state = %q, want UNINITIALIZED", result.FinalState)
	}
	if !result.RecoveryPending {
		t.Fatal("a valid receipt-only directory must be RecoveryPending")
	}
	if result.RootReinitRequired {
		t.Fatal("receipt-only must not require root reinit (init loop)")
	}
	if result.FreshInstall {
		t.Fatal("receipt-only is not a fresh install")
	}
	if result.Ready {
		t.Fatal("receipt-only with deferred stages must not be Ready")
	}
	if result.IntegrityKeyAvailable {
		t.Fatal("receipt-only has no integrity key yet")
	}
	assertTrace(t, result.Trace, RecoveryStageOrder())
	assertTrace(t, result.Deferred, RecoveryStageOrder()[3:])
}

func TestRecoverStartupBadReceiptIsIncomplete(t *testing.T) {
	s := openTestStore(t, nil)
	writeGoldenRecoveryReceipt(t, s, func(v contract.Value) contract.Value {
		return v.WithField("schema", contract.StringValue("xbits.probe-control.recovery-receipt.v0"))
	})
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("bad receipt error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.FinalState != contract.StatusResetRequired || !result.RootReinitRequired {
		t.Fatalf("bad receipt result = %+v", result)
	}
	if result.RecoveryPending || result.FreshInstall {
		t.Fatalf("bad receipt must not be pending/fresh: %+v", result)
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:3])
}

func TestRecoverStartupReceiptWithResidueIsIncomplete(t *testing.T) {
	s := openTestStore(t, nil)
	writeGoldenRecoveryReceipt(t, s, nil)
	if err := os.WriteFile(s.path(contract.LocalStateFile), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write state.json: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("receipt+residue error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.FinalState != contract.StatusResetRequired || !result.RootReinitRequired {
		t.Fatalf("receipt+residue result = %+v", result)
	}
	if result.RecoveryPending || result.FreshInstall {
		t.Fatalf("receipt+residue must not be pending/fresh: %+v", result)
	}
}

func TestRecoverStartupEvidenceOnlyIsIncomplete(t *testing.T) {
	s := openTestStore(t, nil)
	if err := os.Mkdir(s.path(contract.LocalEvidenceDir), 0o700); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("evidence-only error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.FinalState != contract.StatusResetRequired || !result.RootReinitRequired {
		t.Fatalf("evidence-only result = %+v", result)
	}
	if result.FreshInstall {
		t.Fatal("evidence-only must never be a fresh install")
	}
}

func TestRecoverStartupUnknownFileIsIncomplete(t *testing.T) {
	s := openTestStore(t, nil)
	if err := os.WriteFile(s.path("unknown.bin"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write unknown file: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("unknown file error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.FreshInstall || !result.RootReinitRequired {
		t.Fatalf("unknown file result = %+v", result)
	}
}

func TestRecoverStartupReceiptLooseModeIsIncomplete(t *testing.T) {
	s := openTestStore(t, nil)
	writeGoldenRecoveryReceipt(t, s, nil)
	if err := os.Chmod(s.path(contract.LocalRecoveryReceiptFile), 0o644); err != nil {
		t.Fatalf("chmod receipt: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("loose receipt error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.FinalState != contract.StatusResetRequired || !result.RootReinitRequired {
		t.Fatalf("loose receipt result = %+v", result)
	}
	if result.RecoveryPending {
		t.Fatal("a loose receipt must not be treated as valid")
	}
}

func TestRecoverStartupIgnoresParentSwapTempFile(t *testing.T) {
	s := openTestStore(t, nil)
	parent := filepath.Dir(s.root)
	swapID := "abababab-abab-4bab-8bab-abababababab"
	stagingName, err := initStagingName(swapID)
	if err != nil {
		t.Fatalf("initStagingName: %v", err)
	}
	if err := os.WriteFile(filepath.Join(parent, contract.InitSwapFileName), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write swap: %v", err)
	}
	if err := os.Mkdir(filepath.Join(parent, stagingName), 0o700); err != nil {
		t.Fatalf("mkdir staging: %v", err)
	}
	// Atomic-write leftover next to the swap record must not be mistaken for a
	// staging sibling (would otherwise fail with BAD_INIT_SWAP_TREE).
	if err := os.WriteFile(filepath.Join(parent, contract.InitSwapFileName+".tmp-0123456789abcdef"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write temp: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("swap temp error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	if result.InitSwapWindow != InitSwapBeforeFirstRename {
		t.Fatalf("InitSwapWindow = %q, want BEFORE_FIRST_RENAME (temp file ignored)", result.InitSwapWindow)
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:3])
}

func TestRecoverStartupDeferredStagesFailClosed(t *testing.T) {
	key := contracttest.PublicTestOnlyIntegrityKey()
	s := openTestStore(t, key)
	writeGoldenIdentity(t, s, false)

	result, err := s.RecoverStartup(context.Background())
	if err == nil {
		t.Fatal("an unimplemented recovery stage must not return nil")
	}
	if contract.ErrorCodeOf(err) != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("RecoverStartup error = %v, want ERR_INCOMPLETE_INITIALIZATION", err)
	}
	verr, ok := err.(*contract.ValidationError)
	if !ok {
		t.Fatalf("error type = %T, want *contract.ValidationError", err)
	}
	if verr.DetailCode != "RECOVERY_STAGE_UNIMPLEMENTED" {
		t.Fatalf("detail = %q, want RECOVERY_STAGE_UNIMPLEMENTED", verr.DetailCode)
	}
	if result.FinalState != contract.StatusResetRequired {
		t.Fatalf("final state = %q, want RESET_REQUIRED (must not claim INITIALIZED)", result.FinalState)
	}
	if result.Ready {
		t.Fatal("deferred recovery must not be Ready")
	}
	if result.RootReinitRequired {
		t.Fatal("an unimplemented stage is not an A8 root reinit condition")
	}
	if !result.IntegrityKeyAvailable {
		t.Fatal("key must be validated before the deferred stage")
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:4])
	assertTrace(t, result.Deferred, RecoveryStageOrder()[3:4])
}

func TestRecoverStartupRequiresHeldLock(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	result, err := s.RecoverStartup(context.Background())
	if contract.ErrorCodeOf(err) != contract.ERR_STORAGE_BACKPRESSURE {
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
	if contract.ErrorCodeOf(err) != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("RecoverStartup error = %v, want ERR_DISK_INTEGRITY", err)
	}
	assertTrace(t, result.Trace, RecoveryStageOrder()[:2])
}

func TestRecoverStartupRejectsCanceledContext(t *testing.T) {
	s := openTestStore(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := s.RecoverStartup(ctx)
	if contract.ErrorCodeOf(err) != contract.ERR_STORAGE_BACKPRESSURE {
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
		contract.LocalProgressFile,
		contract.LocalKeyringFile,
		contract.LocalHistoryFile,
		contract.LocalStateFile,
		contract.LocalAppliedFile,
		contract.LocalStateTxnFile,
	}, "LocalDocumentOrder")
	assertLocalOrder(ResumeTxnOrder(), []string{
		contract.LocalResetMarkerFile,
		contract.LocalAckTxnFile,
		contract.LocalKeyringTxnFile,
		contract.LocalStateTxnFile,
	}, "ResumeTxnOrder")
	if ResumeTxnOrder()[0] != contract.LocalResetMarkerFile {
		t.Fatal("reset.marker must be resumed first (frozen L693)")
	}
}

func TestScanSwapSiblingsDistinguishesPrevFromStaging(t *testing.T) {
	parent := t.TempDir()
	staging := contract.InitStagingDirPrefix + "11111111-1111-4111-8111-111111111111"
	prev := contract.InitPrevDirPrefix + "22222222-2222-4222-8222-222222222222"
	badSuffix := contract.InitStagingDirPrefix + "not-a-uuid"
	// The staging prefix is a prefix of the prev prefix: a prev directory must
	// never be misread as a staging directory, and vice versa.
	for _, name := range []string{staging, prev, badSuffix} {
		if err := os.Mkdir(filepath.Join(parent, name), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
	}
	// An atomic-write leftover next to the swap record is not a sibling.
	temp := "..probe-control-init-swap.json.tmp-0123456789abcdef"
	if err := os.WriteFile(filepath.Join(parent, temp), []byte("{}"), 0o600); err != nil {
		t.Fatalf("write temp leftover: %v", err)
	}
	gotStaging, gotPrev, unexpected, err := scanSwapSiblings(parent)
	if err != nil {
		t.Fatalf("scanSwapSiblings: %v", err)
	}
	if len(gotStaging) != 1 || gotStaging[0] != staging {
		t.Fatalf("staging = %v, want [%s]", gotStaging, staging)
	}
	if len(gotPrev) != 1 || gotPrev[0] != prev {
		t.Fatalf("prev = %v, want [%s]", gotPrev, prev)
	}
	if len(unexpected) != 1 || unexpected[0] != badSuffix {
		t.Fatalf("unexpected = %v, want [%s]", unexpected, badSuffix)
	}
}
