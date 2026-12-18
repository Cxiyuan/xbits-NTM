package store

import (
	"path/filepath"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// This file freezes the A4 protected local layout. It intentionally contains no
// schema field lists, no JSON structs and no contract documents: the P1
// contract package stays the only owner of frozen wire schemas.
//
// A4 rules that apply to every name below:
//   - the state directory is 0700 and never a symlink (EnsureProtectedDir),
//   - every protected file is 0600, link count 1 and opened with O_NOFOLLOW,
//   - all writes go through WriteFileAtomic (temp -> fsync -> rename ->
//     fsync dir) and all reads through ReadProtectedFile.

const (
	// DefaultParentDir is the fixed parent that contains the protected state
	// directory and its init-staging/init-swap siblings.
	DefaultParentDir = "/var/lib/xbits-ntm"

	// DirMode and FileMode are the only accepted permissions for protected
	// state (A4).
	DirMode  = 0o700
	FileMode = 0o600
)

// Fixed absolute paths the P1 contract owns.
const (
	stateDir        = contract.FixedStateDir
	recoveryTxnPath = contract.FixedRecoveryTxn
	evidenceRoot    = contract.FixedEvidenceRoot
)

// StateDir returns the fixed protected state directory (A4). The authoritative
// literal lives in the P1 contract package so there is a single source of
// truth.
func StateDir() string { return stateDir }

// RecoveryTxnPath returns the external root-reinit recovery transaction path
// (outside the state directory, listed separately from the 12 local files).
func RecoveryTxnPath() string { return recoveryTxnPath }

// EvidenceRoot returns the independent root-reinit evidence root. It is a
// sibling of the state directory, never inside it.
func EvidenceRoot() string { return evidenceRoot }

// EvidenceDir returns the evidence subdirectory inside the protected state
// directory.
func EvidenceDir() string { return filepath.Join(stateDir, EvidenceDirName) }

// InitSwapPath returns the absolute parent-sibling init-swap record path.
func InitSwapPath() string { return filepath.Join(DefaultParentDir, FileNameInitSwap) }

// The 12 A4 local files whose anchor_mac uses DOMAIN_LOCAL_FILE_MAC. Names are
// literal and must not be extended, shortened or given a different extension.
// Schema names never imply file names: reset.marker has no .json suffix and the
// keyring file is platform-signing-keys.json (schema names are reset-marker /
// signing-keyring).
const (
	FileNameStateFile   = "state.json"
	FileNameStatePrev   = "state.prev.json"
	FileNameHistory     = "history.json"
	FileNameApplied     = "applied.json"
	FileNameOutbox      = "outbox.json"
	FileNameQuarantine  = "quarantine.json"
	FileNameAlerts      = "alerts.json"
	FileNameStateTxn    = "txn.json"
	FileNameResetMarker = "reset.marker"
	FileNameAckTxn      = "ack.txn.json"
	FileNameKeyringTxn  = "keyring.txn.json"
	FileNameKeyring     = "platform-signing-keys.json"
)

// Special local items are NOT part of the 12 DOMAIN_LOCAL_FILE_MAC files. The
// names below are the consultant-confirmed A4 finals; P1B re-exports them so the
// store keeps a single source of truth after rebase.
const (
	FileNameIdentity        = "identity.json"
	FileNameProgress        = "progress.json"
	FileNameIntegrityKey    = "integrity.key"
	FileNameAudit           = "audit.jsonl"
	FileNameLock            = "lock"
	FileNameRecoveryReceipt = "recovery-receipt.json"
	// EvidenceDirName is the evidence subdirectory inside the protected state
	// directory (archive/manifest scratch space).
	EvidenceDirName = "evidence"
)

// Parent-sibling items (A4): they live in DefaultParentDir, not inside the
// protected state directory. The root-only recovery transaction keeps its own
// 0640 root-owned mode.
const (
	// FileNameInitSwap is the init-swap record; note the leading dot.
	FileNameInitSwap = ".probe-control-init-swap.json"
	// RecoveryTxnMode is the root-only 0640 mode of the external recovery txn.
	RecoveryTxnMode = 0o640
	// EvidenceRootName is the independent root-reinit evidence root under the
	// parent; the authoritative absolute path comes from the contract.
	EvidenceRootName = "probe-control-evidence"
)

// Non-state configuration and runtime locations (A4). They are fixed paths only;
// the store never owns their contents in this PR.
const (
	// EtcDir holds the protected service configuration: config.yaml is
	// root-owned 0640, the bootstrap keyring template is public root-owned 0644.
	EtcDir                      = "/etc/xbits/probe-control"
	EtcConfigFile               = "config.yaml"
	EtcConfigFileMode           = 0o640
	EtcKeyringBootstrapFile     = "platform-signing-keys.bootstrap.json"
	EtcKeyringBootstrapFileMode = 0o644

	// RuntimeDir holds local management sockets and the read-only verified-state
	// mirror. Directory 0750, sockets 0660, mirrored state 0640.
	RuntimeDir               = "/run/xbits-probe-control"
	RuntimeDirMode           = 0o750
	RuntimeSocketMode        = 0o660
	RuntimeVerifiedStateMode = 0o640
	RuntimeAdminSocket       = "admin.sock"
	RuntimeGatewaySocket     = "gateway.sock"
	RuntimeVerifiedState     = "verified-state.json"
)

// The client live private key and CSR paths are deliberately NOT defined here:
// A4 has not frozen them and the store must not invent those constants.

// Init-swap sibling directory names (A4/A6). They live next to the state
// directory in DefaultParentDir. The format is validated by the P1 contract
// InitSwap parser, so it is frozen; it is repeated here only because P1 does not
// export a name builder yet.
//
// TODO(P1B): replace with the exported contract name builders on rebase.
const (
	InitStagingPrefix = ".probe-control-init-"
	InitPrevPrefix    = ".probe-control-init-prev-"
)

// InitStagingName returns the staging sibling directory name for a swap id.
func InitStagingName(swapID string) string { return InitStagingPrefix + swapID }

// InitPrevName returns the previous-generation sibling directory name for a
// swap id.
func InitPrevName(swapID string) string { return InitPrevPrefix + swapID }

// LocalFileNames returns the 12 A4 DOMAIN_LOCAL_FILE_MAC names in declaration
// order. The slice is a copy; callers cannot mutate the frozen set.
func LocalFileNames() []string {
	out := make([]string, len(localFileNames))
	copy(out, localFileNames[:])
	return out
}

// SpecialFileNames returns the root-level special local items that are not part
// of the 12 DOMAIN_LOCAL_FILE_MAC files. The names are the consultant-confirmed
// A4 finals; P1B re-exports them so the store can drop this copy on rebase.
func SpecialFileNames() []string {
	out := make([]string, len(specialFileNames))
	copy(out, specialFileNames[:])
	return out
}

var localFileNames = [...]string{
	FileNameStateFile,
	FileNameStatePrev,
	FileNameHistory,
	FileNameApplied,
	FileNameOutbox,
	FileNameQuarantine,
	FileNameAlerts,
	FileNameStateTxn,
	FileNameResetMarker,
	FileNameAckTxn,
	FileNameKeyringTxn,
	FileNameKeyring,
}

// specialFileNames lists the root-level special items. Parent siblings
// (FileNameInitSwap, the init staging/prev dirs, the recovery txn and the
// evidence root) are intentionally not part of this list.
var specialFileNames = [...]string{
	FileNameIdentity,
	FileNameProgress,
	FileNameIntegrityKey,
	FileNameAudit,
	FileNameLock,
	FileNameRecoveryReceipt,
}
