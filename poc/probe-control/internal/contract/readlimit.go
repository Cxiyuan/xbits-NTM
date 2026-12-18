package contract

import "io"

// Per-file read budgets for protected local control files.
//
// P1 already pins the parse limits of each document class (SmallParseLimits
// 32 KiB for identity/keyring-style files, DefaultParseLimits 4 MiB for state
// and history), the A8 rule that integrity.key is exactly 32 bytes, and the §9
// control-directory quota. The store layer's protected reader
// (ReadProtectedFile) must apply these budgets before parsing, so an oversized
// file fails closed with an exact contract error instead of being read into
// memory or truncated silently.
const (
	// MaxLocalFileBytes is the default per-file read budget for ordinary
	// documents and equals the frozen DefaultParseLimits.MaxBytes. It is NOT the
	// audit-log budget: audit.jsonl is never truncated.
	MaxLocalFileBytes int64 = 4 * 1024 * 1024
	// MaxLocalSmallFileBytes matches SmallParseLimits and covers the small
	// live documents (identity, progress, keyring, and the transaction files).
	MaxLocalSmallFileBytes int64 = 32 * 1024
	// MaxControlDirBytes is the frozen control-directory quota (§9 L815).
	// audit.jsonl is exempt from the 4 MiB document cap: the audit chain is
	// never truncated (L606/L666) and the whole chain is verified at start, so
	// its budget is the directory quota rather than a single-document limit.
	MaxControlDirBytes int64 = 256 * 1024 * 1024
)

// LocalFileMaxBytes returns the read budget for a protected local file. Known
// A4 names get their document-class budget; unknown names fall back to
// MaxLocalFileBytes so a new file can never be unbounded by accident. Parent
// directory items are addressed by their base name (InitSwapFileName,
// RecoveryTxnFileName).
//
// audit.jsonl is special: it returns MaxControlDirBytes because the audit log
// must be read as a whole chain (never truncated) and must not be treated as a
// small JSON document or handed a 4 MiB budget. The store still owns streaming
// and memory strategy; this budget is the hard upper bound, not a target.
func LocalFileMaxBytes(name string) int64 {
	switch name {
	case LocalIdentityFile, LocalProgressFile, LocalKeyringFile, LocalAckTxnFile,
		LocalResetMarkerFile, LocalKeyringTxnFile, InitSwapFileName,
		RecoveryTxnFileName, LocalRecoveryReceiptFile:
		return MaxLocalSmallFileBytes
	case LocalIntegrityKeyFile:
		return IntegrityKeySize
	case LocalAuditLogFile:
		return MaxControlDirBytes
	default:
		return MaxLocalFileBytes
	}
}

func localFileTooLarge(name string) *ValidationError {
	// A8: every integrity-key entry point reports an unavailable key, never a
	// generic limit, so a corrupt key file can only lead to root reinit.
	if name == LocalIntegrityKeyFile {
		return fail(ERR_INTEGRITY_KEY_UNAVAILABLE, "integrity.key")
	}
	return failDetail(ERR_LIMIT, "local_file."+name, "LOCAL_FILE_TOO_LARGE")
}

// effectiveLocalFileLimit applies the per-file budget. An explicit maxBytes can
// only tighten that budget; it never raises it. This keeps integrity.key at
// exactly 32 bytes and prevents a caller from lifting the audit log above the
// control-directory quota.
func effectiveLocalFileLimit(name string, maxBytes int64) int64 {
	limit := LocalFileMaxBytes(name)
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}
	return limit
}

// ValidateLocalFileSize checks a known size against the budget. A non-positive
// maxBytes selects the per-name default from LocalFileMaxBytes; a positive
// maxBytes only lowers it (min(explicit, LocalFileMaxBytes(name))).
func ValidateLocalFileSize(name string, size, maxBytes int64) *ValidationError {
	if size < 0 {
		return fail(ERR_SCHEMA, "local_file."+name)
	}
	if size > effectiveLocalFileLimit(name, maxBytes) {
		return localFileTooLarge(name)
	}
	return nil
}

// ReadLocalFile reads one protected local control file body from r under a
// hard size cap. It never reads more than the effective cap+1 bytes, so an
// oversized file is rejected with the exact error from ValidateLocalFileSize
// instead of exhausting memory. A non-positive maxBytes selects the per-name
// default; a positive maxBytes only lowers it, never raises it.
//
// This function deliberately does no filesystem work: O_NOFOLLOW, ownership
// and 0600 checks stay in the store layer, which must call ReadLocalFile (or
// apply LocalFileMaxBytes itself) right after opening the protected file. Read
// errors from r are returned unchanged so the store can map its own I/O
// sentinels.
//
// LocalAuditLogFile uses the control-directory quota as its budget because the
// audit chain is never truncated; the store must read it through the whole-chain
// audit reader (ParseAuditLines/streaming), not treat it as a small document.
func ReadLocalFile(name string, r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, fail(ERR_SCHEMA, "local_file."+name)
	}
	maxBytes = effectiveLocalFileLimit(name, maxBytes)
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, localFileTooLarge(name)
	}
	return data, nil
}
