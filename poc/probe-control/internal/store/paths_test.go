package store

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

func TestA4LocalFileNamesAreExact(t *testing.T) {
	want := []string{
		"state.json",
		"state.prev.json",
		"history.json",
		"applied.json",
		"outbox.json",
		"quarantine.json",
		"alerts.json",
		"txn.json",
		"reset.marker",
		"ack.txn.json",
		"keyring.txn.json",
		"platform-signing-keys.json",
	}
	got := LocalFileNames()
	if len(got) != len(want) {
		t.Fatalf("LocalFileNames() has %d names, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("LocalFileNames()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	// Mutating the returned slice must not change the frozen set.
	got[0] = "mutated"
	if LocalFileNames()[0] != want[0] {
		t.Fatalf("LocalFileNames() returned an aliased slice")
	}
	// The special items are not part of the 12 LOCAL_FILE_MAC files.
	for _, name := range LocalFileNames() {
		if name == contract.LocalIdentityFile || name == contract.LocalProgressFile || name == contract.LocalIntegrityKeyFile {
			t.Fatalf("special item %q must not be in the 12 local file names", name)
		}
	}
}

func TestA4SpecialItemFinalNames(t *testing.T) {
	want := []string{
		"identity.json",
		"progress.json",
		"integrity.key",
		"audit.jsonl",
		"lock",
		"recovery-receipt.json",
	}
	got := SpecialFileNames()
	if len(got) != len(want) {
		t.Fatalf("SpecialFileNames() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("SpecialFileNames()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	// reset.marker must not gain a .json suffix, and schema names never imply
	// file names.
	if contract.LocalResetMarkerFile != "reset.marker" {
		t.Fatalf("contract.LocalResetMarkerFile = %q", contract.LocalResetMarkerFile)
	}
	if contract.LocalKeyringFile != "platform-signing-keys.json" {
		t.Fatalf("contract.LocalKeyringFile = %q", contract.LocalKeyringFile)
	}
}

func TestA4ParentSiblingsAndNonStateLocations(t *testing.T) {
	if contract.InitSwapFileName != ".probe-control-init-swap.json" {
		t.Fatalf("contract.InitSwapFileName = %q, want a leading-dot parent sibling", contract.InitSwapFileName)
	}
	if InitSwapPath() != DefaultParentDir+"/.probe-control-init-swap.json" {
		t.Fatalf("InitSwapPath = %q", InitSwapPath())
	}
	if filepath.Dir(InitSwapPath()) != DefaultParentDir {
		t.Fatalf("init-swap must live in the parent, not the state directory")
	}
	if contract.FixedRecoveryTxnMode != 0o640 {
		t.Fatalf("contract.FixedRecoveryTxnMode = %#o, want 0640", contract.FixedRecoveryTxnMode)
	}
	if EvidenceRoot() != "/var/lib/xbits-ntm/probe-control-evidence" {
		t.Fatalf("EvidenceRoot = %q", EvidenceRoot())
	}
	if EvidenceDir() != StateDir()+"/evidence" {
		t.Fatalf("EvidenceDir = %q", EvidenceDir())
	}
	if EtcDir != "/etc/xbits/probe-control" || EtcConfigFile != "config.yaml" {
		t.Fatalf("etc layout = %q/%q", EtcDir, EtcConfigFile)
	}
	if EtcConfigFileMode != 0o640 || EtcKeyringBootstrapFileMode != 0o644 {
		t.Fatalf("etc modes = %#o/%#o", EtcConfigFileMode, EtcKeyringBootstrapFileMode)
	}
	if EtcKeyringBootstrapFile != "platform-signing-keys.bootstrap.json" {
		t.Fatalf("bootstrap keyring = %q", EtcKeyringBootstrapFile)
	}
	if RuntimeDir != "/run/xbits-probe-control" {
		t.Fatalf("RuntimeDir = %q", RuntimeDir)
	}
	if RuntimeDirMode != 0o750 || RuntimeSocketMode != 0o660 || RuntimeVerifiedStateMode != 0o640 {
		t.Fatalf("runtime modes = %#o/%#o/%#o", RuntimeDirMode, RuntimeSocketMode, RuntimeVerifiedStateMode)
	}
	if RuntimeAdminSocket != "admin.sock" || RuntimeGatewaySocket != "gateway.sock" || RuntimeVerifiedState != "verified-state.json" {
		t.Fatalf("runtime names = %q/%q/%q", RuntimeAdminSocket, RuntimeGatewaySocket, RuntimeVerifiedState)
	}
}

func TestSpecialFileNamesAreDisjointAndSingleElement(t *testing.T) {
	local := make(map[string]struct{})
	for _, name := range LocalFileNames() {
		local[name] = struct{}{}
	}
	special := SpecialFileNames()
	if len(special) == 0 {
		t.Fatal("SpecialFileNames returned no names")
	}
	seen := make(map[string]struct{}, len(special))
	for _, name := range special {
		if name == "" {
			t.Fatal("special file name must not be empty")
		}
		if filepath.Base(name) != name {
			t.Fatalf("special item %q must be a single path element", name)
		}
		if _, dup := local[name]; dup {
			t.Fatalf("special item %q collides with the 12 local files", name)
		}
		if _, dup := seen[name]; dup {
			t.Fatalf("special item %q is duplicated", name)
		}
		seen[name] = struct{}{}
	}
}

func TestA4StateDirAndRecoveryTxnPaths(t *testing.T) {
	if StateDir() != contract.FixedStateDir {
		t.Fatalf("StateDir() = %q, want contract.FixedStateDir %q", StateDir(), contract.FixedStateDir)
	}
	if StateDir() != "/var/lib/xbits-ntm/probe-control" {
		t.Fatalf("StateDir() = %q, want /var/lib/xbits-ntm/probe-control", StateDir())
	}
	if RecoveryTxnPath() != contract.FixedRecoveryTxn {
		t.Fatalf("RecoveryTxnPath() = %q, want contract.FixedRecoveryTxn", RecoveryTxnPath())
	}
	// The external recovery txn is a sibling of the state directory, not inside
	// it (A4 lists it separately).
	if filepath.Dir(RecoveryTxnPath()) == StateDir() {
		t.Fatalf("recovery txn must not live inside the protected state directory")
	}
	if DefaultParentDir != filepath.Dir(StateDir()) {
		t.Fatalf("DefaultParentDir = %q, want %q", DefaultParentDir, filepath.Dir(StateDir()))
	}
}

func TestA4Permissions(t *testing.T) {
	if DirMode != 0o700 {
		t.Fatalf("DirMode = %#o, want 0700", DirMode)
	}
	if FileMode != 0o600 {
		t.Fatalf("FileMode = %#o, want 0600", FileMode)
	}
}

func TestInitSwapSiblingNamesRejectTraversal(t *testing.T) {
	const swapID = "abababab-abab-4bab-8bab-abababababab"
	staging, err := initStagingName(swapID)
	if err != nil {
		t.Fatalf("initStagingName: %v", err)
	}
	prev, err := initPrevName(swapID)
	if err != nil {
		t.Fatalf("initPrevName: %v", err)
	}
	if staging != ".probe-control-init-"+swapID {
		t.Fatalf("initStagingName = %q", staging)
	}
	if prev != ".probe-control-init-prev-"+swapID {
		t.Fatalf("initPrevName = %q", prev)
	}
	if staging == prev {
		t.Fatalf("staging and prev names collide")
	}
	for _, name := range []string{staging, prev} {
		if filepath.Base(name) != name {
			t.Fatalf("%q must be a single path element", name)
		}
	}

	// The builder must reject anything that could escape the parent directory
	// instead of returning a traversable name.
	bad := []string{
		"../../escape",
		"..",
		"",
		"abababab-abab-4bab-8bab-abababababab/../../x",
		"ABABABAB-ABAB-4BAB-8BAB-ABABABABABAB", // uppercase rejected
		"abababab-abab-3bab-8bab-abababababab", // wrong version
		"abababab-abab-4bab-cbab-abababababab", // wrong variant
		"abababababab4bab8bababababababababab", // no separators
	}
	for _, id := range bad {
		if name, err := initStagingName(id); err == nil {
			t.Fatalf("initStagingName(%q) = %q, want error", id, name)
		} else if !errors.Is(err, ErrBadInitSwapID) {
			t.Fatalf("initStagingName(%q) error = %v, want ErrBadInitSwapID", id, err)
		}
		if name, err := initPrevName(id); err == nil {
			t.Fatalf("initPrevName(%q) = %q, want error", id, name)
		} else if !errors.Is(err, ErrBadInitSwapID) {
			t.Fatalf("initPrevName(%q) error = %v, want ErrBadInitSwapID", id, err)
		}
	}
}

func TestRecoveryTxnBasenameMatchesContract(t *testing.T) {
	if filepath.Base(RecoveryTxnPath()) != contract.RecoveryTxnFileName {
		t.Fatalf("contract.RecoveryTxnFileName = %q, want %q", contract.RecoveryTxnFileName, filepath.Base(RecoveryTxnPath()))
	}
	if filepath.Dir(RecoveryTxnPath()) != DefaultParentDir {
		t.Fatalf("recovery txn must live in %q, got %q", DefaultParentDir, filepath.Dir(RecoveryTxnPath()))
	}
}

// TestA4LayoutIsTheContractExport locks R7: the store owns no A4 literal. Every
// name, path and mode must be the P1 export, so the provisional names cannot
// drift from the frozen layout again.
func TestA4LayoutIsTheContractExport(t *testing.T) {
	if DefaultParentDir != contract.FixedStateParentDir {
		t.Fatalf("DefaultParentDir = %q", DefaultParentDir)
	}
	if DirMode != contract.FixedStateDirMode || FileMode != contract.FixedLocalFileMode {
		t.Fatalf("modes = %#o/%#o", DirMode, FileMode)
	}
	if StateDir() != contract.FixedStateDir {
		t.Fatalf("StateDir = %q", StateDir())
	}
	if RecoveryTxnPath() != contract.FixedRecoveryTxn {
		t.Fatalf("RecoveryTxnPath = %q", RecoveryTxnPath())
	}
	if InitSwapPath() != contract.FixedInitSwapPath {
		t.Fatalf("InitSwapPath = %q", InitSwapPath())
	}
	if EvidenceRoot() != contract.FixedEvidenceRoot {
		t.Fatalf("EvidenceRoot = %q", EvidenceRoot())
	}
	if EvidenceDir() != contract.LocalEvidenceDirPath {
		t.Fatalf("EvidenceDir = %q", EvidenceDir())
	}
	if EtcDir != contract.FixedConfigDir || RuntimeDir != contract.FixedRuntimeDir {
		t.Fatalf("config/runtime dirs = %q/%q", EtcDir, RuntimeDir)
	}
	if RuntimeAdminSocket != contract.RuntimeAdminSocketFileName ||
		RuntimeGatewaySocket != contract.RuntimeGatewaySocketFileName ||
		RuntimeVerifiedState != contract.RuntimeVerifiedStateFileName {
		t.Fatalf("runtime names = %q/%q/%q", RuntimeAdminSocket, RuntimeGatewaySocket, RuntimeVerifiedState)
	}
	if RuntimeDirGroup != contract.RuntimeDirGroup ||
		RuntimeGatewayGroup != contract.RuntimeGatewaySocketGroup ||
		RuntimeAdminGroup != contract.RuntimeAdminSocketGroup {
		t.Fatalf("runtime groups = %q/%q/%q", RuntimeDirGroup, RuntimeGatewayGroup, RuntimeAdminGroup)
	}
	if RuntimeGatewayDirACL != contract.RuntimeGatewayTraverseACL {
		t.Fatalf("runtime ACL = %q", RuntimeGatewayDirACL)
	}
}
