package contract

// Frozen local control-plane storage layout (A4).
//
// Directory: FixedStateDir, mode 0700, no symlinks, files 0600 and opened with
// O_NOFOLLOW. The twelve names in the first block are the live protected files
// whose bodies carry anchor_mac (DOMAIN_LOCAL_FILE_MAC, except identity and
// progress which use their own domains). They are listed here so the store
// layer never invents or renames a live file.
//
// The names are additive layout constants only: they change no frozen schema,
// no golden byte, and no validation rule.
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

// Special local items. They are deliberately not part of the twelve
// DOMAIN_LOCAL_FILE_MAC files: identity and progress use their own MAC domain,
// integrity.key is the raw 32-byte key, audit.jsonl is an append-only line log,
// and lock is the single-instance flock file. init-swap is listed here because
// it lives in FixedStateDir but is outside the twelve-file matrix; the external
// recovery transaction (FixedRecoveryTxn) and the evidence archive
// (FixedEvidenceRoot) are separate fixed paths in recovery.go.
//
// audit.jsonl matches the evidence manifest's archived live-log name in the
// frozen recovery vectors (recovery.manifest.files[].path == "audit.jsonl").
const (
	LocalIdentityFile        = "identity.json"
	LocalProgressFile        = "progress.json"
	LocalIntegrityKeyFile    = "integrity.key"
	LocalAuditLogFile        = "audit.jsonl"
	LocalLockFile            = "lock"
	LocalRecoveryReceiptFile = "recovery-receipt.json"
	LocalInitSwapFile        = "init-swap.json"
)

// FixedStateParentDir is the parent of FixedStateDir. P2 must not create or
// chown beyond it.
const FixedStateParentDir = "/var/lib/xbits-ntm"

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

// SpecialLocalFileNames returns the special items that live in FixedStateDir
// but are not part of the twelve-file matrix. Evidence lives in
// FixedEvidenceRoot and the external recovery transaction is FixedRecoveryTxn,
// so neither appears here.
func SpecialLocalFileNames() []string {
	return []string{
		LocalIdentityFile,
		LocalProgressFile,
		LocalIntegrityKeyFile,
		LocalAuditLogFile,
		LocalLockFile,
		LocalRecoveryReceiptFile,
		LocalInitSwapFile,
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
