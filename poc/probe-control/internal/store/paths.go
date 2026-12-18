package store

import (
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// This file freezes the A4 protected local layout. It intentionally contains no
// schema field lists, no JSON structs and no contract documents: the P1
// contract package stays the only owner of frozen wire schemas and A4 names.
//
// A4 rules that apply to every name below:
//   - the state directory is 0700 and never a symlink (EnsureProtectedDir),
//   - every protected file is 0600, link count 1 and opened with O_NOFOLLOW,
//   - all writes go through WriteFileAtomic (temp -> fsync -> rename ->
//     fsync dir) and all reads through ReadProtectedFile.
//
// Every literal lives in the P1 contract package (filenames.go). The store
// aliases them instead of repeating them, so there is a single source of truth
// and no provisional name can drift from the frozen layout.

const (
	// DefaultParentDir is the fixed parent that contains the protected state
	// directory and its init-staging/init-swap siblings.
	DefaultParentDir = contract.FixedStateParentDir

	// DirMode and FileMode are the only accepted permissions for protected
	// state (A4).
	DirMode  = contract.FixedStateDirMode
	FileMode = contract.FixedLocalFileMode
)

// Fixed absolute paths the P1 contract owns.
const (
	stateDir        = contract.FixedStateDir
	recoveryTxnPath = contract.FixedRecoveryTxn
	evidenceRoot    = contract.FixedEvidenceRoot
)

// StateDir returns the fixed protected state directory (A4).
func StateDir() string { return stateDir }

// RecoveryTxnPath returns the external root-reinit recovery transaction path
// (outside the state directory, listed separately from the 12 local files).
func RecoveryTxnPath() string { return recoveryTxnPath }

// EvidenceRoot returns the independent root-reinit evidence root. It is a
// sibling of the state directory, never inside it.
func EvidenceRoot() string { return evidenceRoot }

// EvidenceDir returns the evidence subdirectory inside the protected state
// directory.
func EvidenceDir() string { return contract.LocalEvidenceDirPath }

// InitSwapPath returns the absolute parent-sibling init-swap record path.
func InitSwapPath() string { return contract.FixedInitSwapPath }

// Non-state configuration and runtime locations (A4). They are fixed paths only;
// the store never owns their contents in this PR.
const (
	// EtcDir holds the protected service configuration: config.yaml is
	// root-owned 0640, the bootstrap keyring template is public root-owned 0644.
	EtcDir                      = contract.FixedConfigDir
	EtcConfigFile               = contract.ConfigFileName
	EtcConfigFileMode           = contract.ConfigFileMode
	EtcKeyringBootstrapFile     = contract.PlatformSigningKeysBootstrapFileName
	EtcKeyringBootstrapFileMode = contract.PlatformSigningKeysBootstrapFileMode

	// RuntimeDir holds local management sockets and the read-only verified-state
	// mirror. Directory 0750, sockets 0660, mirrored state 0640.
	RuntimeDir               = contract.FixedRuntimeDir
	RuntimeDirMode           = contract.RuntimeDirMode
	RuntimeSocketMode        = contract.RuntimeSocketMode
	RuntimeVerifiedStateMode = contract.RuntimeVerifiedStateMode
	RuntimeAdminSocket       = contract.RuntimeAdminSocketFileName
	RuntimeGatewaySocket     = contract.RuntimeGatewaySocketFileName
	RuntimeVerifiedState     = contract.RuntimeVerifiedStateFileName
)

// The client live private key and CSR paths are deliberately NOT defined here:
// A4 has not frozen them and the store must not invent those constants.

// initStagingName returns the staging sibling directory name for a swap id.
// The id is validated as a lowercase UUIDv4 so the builder can never produce a
// path traversal or a name outside the parent directory. The prefix is the
// frozen contract constant.
func initStagingName(swapID string) (string, error) {
	if !isLowerUUIDv4(swapID) {
		return "", ErrBadInitSwapID
	}
	return contract.InitStagingDirPrefix + swapID, nil
}

// initPrevName returns the previous-generation sibling directory name for a
// swap id. Input validation is identical to initStagingName.
func initPrevName(swapID string) (string, error) {
	if !isLowerUUIDv4(swapID) {
		return "", ErrBadInitSwapID
	}
	return contract.InitPrevDirPrefix + swapID, nil
}

// isLowerUUIDv4 reports whether s is exactly a lowercase RFC 4122 version-4
// UUID. It mirrors the frozen init-swap name rule (lowercase UUIDv4, no path
// separators) without pulling in any schema or file-name knowledge.
func isLowerUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// LocalFileNames returns the 12 A4 DOMAIN_LOCAL_FILE_MAC names in declaration
// order. The slice is a copy; callers cannot mutate the frozen set.
func LocalFileNames() []string { return contract.LocalMACFileNames() }

// SpecialFileNames returns the root-level special local items that are not part
// of the 12 DOMAIN_LOCAL_FILE_MAC files.
func SpecialFileNames() []string { return contract.SpecialLocalFileNames() }
