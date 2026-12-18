package contract

// Frozen local control-plane storage layout (A4, final advisor ruling
// 2026-12-18).
//
// Roots are fixed; nothing else may be created:
//   - FixedStateDir       (/var/lib/xbits-ntm/probe-control, 0700)
//   - FixedStateParentDir (/var/lib/xbits-ntm: init swap/staging siblings, the
//     external recovery txn and the root-reinit evidence root)
//   - FixedConfigDir      (/etc/xbits/probe-control: readonly config and the
//     public keyring bootstrap template)
//   - FixedRuntimeDir     (/run/xbits-probe-control: group-owned sockets and the
//     verified-state mirror)
//
// All names and modes below are additive layout constants: they change no
// frozen schema, no golden byte, and no validation rule. Schema names are NOT
// reversed into file names (reset-marker -> reset.marker, signing-keyring ->
// platform-signing-keys.json). Client live private-key and CSR paths are
// deliberately not defined here: the frozen text leaves them undefined
// (G4-3), so this package must not invent them.
const (
	// FixedStateParentDir is the parent of FixedStateDir. P2 must not create or
	// chown beyond it.
	FixedStateParentDir = "/var/lib/xbits-ntm"

	// FixedStateDirMode and FixedLocalFileMode are the only accepted modes for
	// the protected state directory and every file in it.
	FixedStateDirMode  = 0o700
	FixedLocalFileMode = 0o600
)

// The twelve A4 live files in FixedStateDir whose bodies carry anchor_mac
// under DOMAIN_LOCAL_FILE_MAC. identity and progress are separate special files
// with their own domains. P2 must not invent, rename or re-suffix any name.
const (
	LocalStateFile       = "state.json"
	LocalStatePrevFile   = "state.prev.json"
	LocalHistoryFile     = "history.json"
	LocalAppliedFile     = "applied.json"
	LocalOutboxFile      = "outbox.json"
	LocalQuarantineFile  = "quarantine.json"
	LocalAlertsFile      = "alerts.json"
	LocalStateTxnFile    = "txn.json"
	LocalResetMarkerFile = "reset.marker"
	LocalAckTxnFile      = "ack.txn.json"
	LocalKeyringTxnFile  = "keyring.txn.json"
	LocalKeyringFile     = "platform-signing-keys.json"
)

// Special files in FixedStateDir. They are deliberately not part of the twelve
// DOMAIN_LOCAL_FILE_MAC files: identity and progress use their own MAC domain,
// integrity.key is the raw 32-byte key (no newline, no hex wrapper, exactly
// IntegrityKeySize bytes), audit.jsonl is an append-only line log (its name
// matches the archived live-log name in the frozen recovery vectors), lock is
// the single-instance flock file (no extension), and the recovery receipt is
// unkeyed lazy metadata retained after init.
const (
	LocalIdentityFile        = "identity.json"
	LocalProgressFile        = "progress.json"
	LocalIntegrityKeyFile    = "integrity.key"
	LocalAuditLogFile        = "audit.jsonl"
	LocalLockFile            = "lock"
	LocalRecoveryReceiptFile = "recovery-receipt.json"

	// LocalEvidenceDir is the reset-archive directory inside FixedStateDir.
	// Its children are named "reset-<new_reset_generation>-<reset_id>". The
	// root-reinit evidence root is the separate FixedEvidenceRoot path.
	LocalEvidenceDir         = "evidence"
	LocalEvidenceDirPath     = FixedStateDir + "/" + LocalEvidenceDir
	LocalEvidenceResetPrefix = "reset-"
	LocalEvidenceDirMode     = 0o700
	LocalEvidenceRecordMode  = 0o600
)

// Parent-directory items. The init swap record and both init sibling
// directories carry a leading dot and live beside the state directory, not
// inside it; the external recovery transaction is root-exclusive 0640. The
// init-swap anchor_mac uses the staging generation's new integrity.key under
// DOMAIN_LOCAL_FILE_MAC (frozen InitSwap parser).
const (
	InitSwapFileName  = ".probe-control-init-swap.json"
	FixedInitSwapPath = FixedStateParentDir + "/" + InitSwapFileName
	InitSwapFileMode  = 0o600

	InitStagingDirPrefix = ".probe-control-init-"
	InitPrevDirPrefix    = ".probe-control-init-prev-"
	InitStagingDirMode   = 0o700
	InitPrevDirMode      = 0o700

	RecoveryTxnFileName  = ".probe-control-recovery.txn.json"
	FixedRecoveryTxnMode = 0o640
)

// Root-reinit evidence layout under FixedEvidenceRoot. An archive
// subdirectory is named "<previous_identity_epoch|no-epoch>-reinit-<UTC
// seconds>-<txid>" and contains manifest.json plus the archived state/
// directory. The frozen recovery vector uses a short 12-hex txid suffix; the
// exact truncation is part of the archive step, so only the literal pieces are
// frozen here.
const (
	EvidenceManifestFile = "manifest.json"
	EvidenceStateDirName = "state"
	EvidenceNoEpochLabel = "no-epoch"
	EvidenceArchiveInfix = "-reinit-"

	EvidenceRootMode         = 0o750
	EvidenceArchiveDirMode   = 0o550
	EvidenceArchivedFileMode = 0o400
	EvidenceManifestFileMode = 0o440
	EvidenceStateDirMode     = 0o550
)

// Read-only configuration under FixedConfigDir. The bootstrap keyring file is a
// public template, never the protected platform-signing-keys.json. config.yaml
// is 0640 root:xbits-probe-control; the bootstrap template is 0644 root.
const (
	FixedConfigDir = "/etc/xbits/probe-control"

	ConfigFileName                       = "config.yaml"
	PlatformSigningKeysBootstrapFileName = "platform-signing-keys.bootstrap.json"

	FixedConfigPath           = FixedConfigDir + "/" + ConfigFileName
	FixedKeyringBootstrapPath = FixedConfigDir + "/" + PlatformSigningKeysBootstrapFileName

	ConfigFileMode                       = 0o640
	PlatformSigningKeysBootstrapFileMode = 0o644
)

// Runtime directory (tmpfs). The directory is
// xbits-probe-control:xbits-probe-admin 0750; L169 fixes the directory group
// while L807 only fixes the socket/verified-state groups. admin.sock is the
// xbits-probe-admin group, gateway.sock and verified-state.json are the
// xbits-capture-gateway group. gateway still needs traverse-only access to the
// 0750 directory, granted by the POSIX ACL below (no read/write, no admin.sock
// access); if ACLs are unacceptable the documented fallback is adding the
// gateway service account to xbits-probe-admin (broader). P2 must cover this
// with a real connect test: gateway connects to gateway.sock but not
// admin.sock.
const (
	FixedRuntimeDir = "/run/xbits-probe-control"

	RuntimeAdminSocketFileName   = "admin.sock"
	RuntimeGatewaySocketFileName = "gateway.sock"
	RuntimeVerifiedStateFileName = "verified-state.json"

	FixedRuntimeAdminSocketPath   = FixedRuntimeDir + "/" + RuntimeAdminSocketFileName
	FixedRuntimeGatewaySocketPath = FixedRuntimeDir + "/" + RuntimeGatewaySocketFileName
	FixedRuntimeVerifiedStatePath = FixedRuntimeDir + "/" + RuntimeVerifiedStateFileName

	RuntimeDirMode           = 0o750
	RuntimeSocketMode        = 0o660
	RuntimeVerifiedStateMode = 0o640

	RuntimeDirOwner           = "xbits-probe-control"
	RuntimeDirGroup           = "xbits-probe-admin"
	RuntimeGatewayTraverseACL = "g:xbits-capture-gateway:--x"

	RuntimeAdminSocketGroup   = "xbits-probe-admin"
	RuntimeGatewaySocketGroup = "xbits-capture-gateway"
	RuntimeVerifiedStateGroup = "xbits-capture-gateway"
)

// LocalMACFileNames returns the twelve A4 live file names in a stable order.
func LocalMACFileNames() []string {
	return []string{
		LocalStateFile,
		LocalStatePrevFile,
		LocalHistoryFile,
		LocalAppliedFile,
		LocalOutboxFile,
		LocalQuarantineFile,
		LocalAlertsFile,
		LocalStateTxnFile,
		LocalResetMarkerFile,
		LocalAckTxnFile,
		LocalKeyringTxnFile,
		LocalKeyringFile,
	}
}

// SpecialLocalFileNames returns the special files that live in FixedStateDir
// but are not part of the twelve-file matrix. The evidence directory, init swap
// record, external recovery transaction and evidence root are separate paths
// and do not appear here.
func SpecialLocalFileNames() []string {
	return []string{
		LocalIdentityFile,
		LocalProgressFile,
		LocalIntegrityKeyFile,
		LocalAuditLogFile,
		LocalLockFile,
		LocalRecoveryReceiptFile,
	}
}

// IsLocalMACFileName reports whether name is one of the twelve A4 live files.
func IsLocalMACFileName(name string) bool {
	switch name {
	case LocalStateFile, LocalStatePrevFile, LocalHistoryFile, LocalAppliedFile,
		LocalOutboxFile, LocalQuarantineFile, LocalAlertsFile, LocalStateTxnFile,
		LocalResetMarkerFile, LocalAckTxnFile, LocalKeyringTxnFile, LocalKeyringFile:
		return true
	default:
		return false
	}
}

// LocalFilePath resolves a known A4 file name against FixedStateDir. Unknown
// names yield "" so a caller cannot smuggle an arbitrary path through it.
func LocalFilePath(name string) string {
	if !IsLocalMACFileName(name) {
		found := false
		for _, special := range SpecialLocalFileNames() {
			if name == special {
				found = true
				break
			}
		}
		if !found {
			return ""
		}
	}
	return FixedStateDir + "/" + name
}

// IsFixedStateDir reports whether root is the frozen production state dir. P2
// may use a temporary root in tests, but production Roots must match this.
func IsFixedStateDir(root string) bool {
	return root == FixedStateDir
}
