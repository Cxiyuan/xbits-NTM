package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// RecoverStartup is the single startup recovery entry point (A6). Open only
// acquires the lifecycle lock and validates the directory; every recovery
// decision - in-process or after a crash - goes through this one function, which
// returns the final state plus the first fail-closed reason.
//
// The fixed order is:
//
//	lock -> directory/link -> identity+key -> audit chain ->
//	progress/keyring/history/state/applied/txn ->
//	resume reset.marker/ack/keyring/state transactions -> state machine ->
//	component last-trusted -> platform sync (always last)
//
// Fail-closed rule: a stage whose full implementation has not landed yet must
// never return nil or leave FinalState=INITIALIZED. This PR implements the lock,
// layout and A8 identity/key gate; every later stage therefore stops recovery
// with ERR_INCOMPLETE_INITIALIZATION and RESET_REQUIRED instead of reporting a
// healthy probe (Ready stays false).
func (s *Store) RecoverStartup(ctx context.Context) (RecoverResult, error) {
	result := RecoverResult{FinalState: contract.StatusUninitialized}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, stage := range recoveryStageOrder {
		if err := ctx.Err(); err != nil {
			verr := contract.NewErrorDetail(contract.ERR_STORAGE_BACKPRESSURE, "recovery.context", "CONTEXT_CANCELED")
			result.FirstFailClosed = verr
			result.Ready = false
			return result, verr
		}
		result.Trace = append(result.Trace, stage)
		if result.FreshInstall || result.RecoveryPending {
			// A never-initialized probe (empty directory, or a valid receipt-only
			// directory waiting for init) has nothing to recover; the trace still
			// proves the A6 order, but deferred stages must not claim Ready.
			result.Deferred = append(result.Deferred, stage)
			continue
		}
		verr, deferred := s.runRecoveryStage(ctx, stage, &result)
		if deferred {
			result.Deferred = append(result.Deferred, stage)
			if !result.FreshInstall && !result.RecoveryPending {
				// Unimplemented stage: fail closed. It must not look like a
				// completed recovery to the caller/status/sync paths.
				verr = failClosedDeferredStage(stage)
				result.FinalState = contract.StatusResetRequired
			}
		}
		if verr != nil {
			result.FirstFailClosed = verr
			result.Ready = false
			return result, verr
		}
	}
	result.Ready = result.FirstFailClosed == nil && len(result.Deferred) == 0
	return result, nil
}

// RecoveryStage is one ordered stage of the single recovery entry point.
type RecoveryStage string

const (
	StageLock                 RecoveryStage = "LOCK"
	StageLayout               RecoveryStage = "LAYOUT"
	StageIdentityAndKey       RecoveryStage = "IDENTITY_AND_KEY"
	StageAuditChain           RecoveryStage = "AUDIT_CHAIN"
	StageLocalDocuments       RecoveryStage = "LOCAL_DOCUMENTS"
	StageResumeTransactions   RecoveryStage = "RESUME_TRANSACTIONS"
	StageStateMachine         RecoveryStage = "STATE_MACHINE"
	StageComponentLastTrusted RecoveryStage = "COMPONENT_LAST_TRUSTED"
	StagePlatformSync         RecoveryStage = "PLATFORM_SYNC"
)

var recoveryStageOrder = [...]RecoveryStage{
	StageLock,
	StageLayout,
	StageIdentityAndKey,
	StageAuditChain,
	StageLocalDocuments,
	StageResumeTransactions,
	StageStateMachine,
	StageComponentLastTrusted,
	StagePlatformSync,
}

// RecoveryStageOrder returns the frozen A6 stage order.
func RecoveryStageOrder() []RecoveryStage {
	out := make([]RecoveryStage, len(recoveryStageOrder))
	copy(out, recoveryStageOrder[:])
	return out
}

// RecoverResult is the outcome of RecoverStartup.
type RecoverResult struct {
	// FinalState is the state the probe may report after recovery. It is
	// UNINITIALIZED only for a fresh install; any fail-closed outcome sets
	// RESET_REQUIRED and never claims INITIALIZED.
	FinalState contract.StatusState
	// FirstFailClosed is the first reason recovery stopped. It is always a
	// *contract.ValidationError and it is returned as the function error too.
	FirstFailClosed *contract.ValidationError
	// Trace lists every stage attempted, in A6 order.
	Trace []RecoveryStage
	// Deferred lists stages that ran in order but whose full fault matrix is
	// landing in follow-up PRs. A non-empty Deferred list always means the
	// probe is not ready and, for an initialized probe, recovery failed closed.
	Deferred []RecoveryStage
	// Ready is true only when every stage completed and nothing failed closed.
	// It is false for fresh/receipt-only directories because later stages stay
	// deferred; the init gate must use FinalState==UNINITIALIZED (+ this
	// RecoveryPending flag), never Ready alone.
	Ready bool
	// RootReinitRequired is set when A8/init residue handling applies: evidence
	// collection plus root reinitialization, never in-place repair.
	RootReinitRequired bool
	// IntegrityKeyAvailable reports that a disk-backed 32-byte epoch key was
	// validated.
	IntegrityKeyAvailable bool
	// FreshInstall marks a probe with an empty directory (only the lifecycle
	// lock): recovery is a no-op with state UNINITIALIZED and no error.
	FreshInstall bool
	// RecoveryPending marks a directory that contains exactly one valid
	// recovery-receipt.json and therefore waits for init (frozen §6.2: state
	// UNINITIALIZED, status may carry recovery_pending=true). Recovery is a
	// no-op with no error, but the probe is not a fresh install.
	RecoveryPending bool
	// InitSwapWindow records the init-swap crash window when a swap record is
	// present in the parent directory. The skeleton identifies the window and
	// then fails closed because resuming the swap is not implemented yet.
	InitSwapWindow InitSwapWindow
	// SiblingLeftovers lists init staging/prev sibling directory names found in
	// the parent directory (read-only evidence for root reinit).
	SiblingLeftovers []string

	// initSwapPresent records that the parent init-swap record exists.
	initSwapPresent bool
}

func (s *Store) runRecoveryStage(ctx context.Context, stage RecoveryStage, result *RecoverResult) (*contract.ValidationError, bool) {
	switch stage {
	case StageLock:
		return s.recoveryStageLock(ctx, result)
	case StageLayout:
		return s.recoveryStageLayout(ctx, result)
	case StageIdentityAndKey:
		return s.recoveryStageIdentityAndKey(ctx, result)
	case StageAuditChain:
		// TODO(follow-up): read audit.jsonl through
		// contract.ReadLocalFile(contract.LocalAuditLogFile) and run
		// contract.ParseAuditLines/ValidateAuditChain against the disk key and
		// identity epoch. Deferred must stay fail-closed until then.
		return nil, true
	case StageLocalDocuments:
		// TODO(follow-up): read progress/keyring/history/state/applied/txn in
		// that order through the typed bridge, require presence for an
		// initialized probe, and fail closed on the first contract error.
		return nil, true
	case StageResumeTransactions:
		// TODO(follow-up): resume a present reset.marker first (marker-first,
		// §6.3), then ack/keyring/state transactions, using the init-swap
		// windows (InitSwapWindowAt) and the "prev+fsync then swap+fsync"
		// cleanup order (SwapCleanupOrder).
		return nil, true
	case StageStateMachine:
		// TODO(follow-up): derive the state machine result from identity,
		// progress and transactions instead of trusting whatever is on disk.
		return nil, true
	case StageComponentLastTrusted:
		// TODO(follow-up): consult the component's last-trusted state only after
		// local durable state has been validated.
		return nil, true
	case StagePlatformSync:
		// TODO(follow-up): platform sync is always the last stage and must never
		// run before local recovery has completed.
		return nil, true
	default:
		return contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, "recovery.stage"), false
	}
}

// failClosedDeferredStage turns an unimplemented stage into a hard failure.
func failClosedDeferredStage(stage RecoveryStage) *contract.ValidationError {
	return contract.NewErrorDetail(contract.ERR_INCOMPLETE_INITIALIZATION,
		"recovery."+strings.ToLower(string(stage)), "RECOVERY_STAGE_UNIMPLEMENTED")
}

// a8Failure is the frozen A8 classification for an unusable identity/key pair:
// RESET_REQUIRED + ERR_INTEGRITY_KEY_UNAVAILABLE + evidence/root reinit.
func a8Failure(detail string) *contract.ValidationError {
	return contract.NewErrorDetail(contract.ERR_INTEGRITY_KEY_UNAVAILABLE, "integrity_key", detail)
}

// incompleteIdentityFailure is the frozen §6.2 classification for "identity
// missing with residue" and ordinary staging residue.
func incompleteIdentityFailure(field, detail string) *contract.ValidationError {
	return contract.NewErrorDetail(contract.ERR_INCOMPLETE_INITIALIZATION, field, detail)
}

// recoveryStageLock verifies that the single-instance lifecycle lock is held for
// this process and that the lock file is still protected.
func (s *Store) recoveryStageLock(_ context.Context, _ *RecoverResult) (*contract.ValidationError, bool) {
	if s == nil || s.lock == nil || s.lock.file == nil {
		return contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, "store.lock"), false
	}
	if _, err := s.fs.VerifyProtectedFile(s.lock.path); err != nil {
		return mapStoreError(err), false
	}
	return nil, false
}

// recoveryStageLayout re-verifies the 0700 directory, the absence of symlinks,
// the parent chain and the init staging/prev siblings before any document is
// trusted.
func (s *Store) recoveryStageLayout(_ context.Context, result *RecoverResult) (*contract.ValidationError, bool) {
	if s == nil {
		return contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, "store"), false
	}
	if err := s.fs.EnsureProtectedDir(s.root, false); err != nil {
		return mapStoreError(err), false
	}
	parent := filepath.Dir(s.root)
	info, err := os.Lstat(parent)
	if err != nil {
		return mapStoreError(&OpError{Op: "lstat-parent", Path: parent, Err: err}), false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return contract.NewErrorDetail(contract.ERR_DISK_INTEGRITY, "store.parent", "PARENT_NOT_A_DIRECTORY"), false
	}
	// Production (Owner.Enforce) additionally requires the fixed parent to be
	// root-owned. The parent group is not frozen (implementation note): the
	// security property is that the parent is never group/world writable, which
	// is enforced regardless of Owner.Enforce.
	if verr := verifyParentProtection(info, 0, s.fs.owner.Enforce); verr != nil {
		return verr, false
	}

	staging, prev, unexpected, scanErr := scanSwapSiblings(parent)
	if scanErr != nil {
		return mapStoreError(scanErr), false
	}
	result.SiblingLeftovers = append(append(append([]string{}, staging...), prev...), unexpected...)
	if len(unexpected) > 0 {
		result.FinalState = contract.StatusResetRequired
		result.RootReinitRequired = true
		return incompleteIdentityFailure("store.init_swap", "BAD_INIT_SWAP_TREE"), false
	}

	swapPresent, presentErr := pathPresent(filepath.Join(parent, contract.InitSwapFileName))
	if presentErr != nil {
		return presentErr, false
	}
	if swapPresent {
		result.initSwapPresent = true
		window, ok := detectInitSwapWindow(staging, prev)
		if !ok {
			result.FinalState = contract.StatusResetRequired
			result.RootReinitRequired = true
			return incompleteIdentityFailure("store.init_swap", "BAD_INIT_SWAP_TREE"), false
		}
		result.InitSwapWindow = window
		return nil, false
	}
	if len(staging) > 0 || len(prev) > 0 {
		// A6 L639/L641: staging/prev without a legitimate swap record is
		// ordinary first-init residue -> fail closed, never fresh install.
		result.FinalState = contract.StatusResetRequired
		result.RootReinitRequired = true
		return incompleteIdentityFailure("store.staging", "NO_VALID_INIT_SWAP"), false
	}
	return nil, false
}

// recoveryStageIdentityAndKey validates the A8 identity/key gate. Only these
// combinations are allowed:
//   - no identity, no key, no residue: fresh install, state UNINITIALIZED;
//   - identity present but key missing/unreadable/wrong length, or identity MAC
//     failure: RESET_REQUIRED + ERR_INTEGRITY_KEY_UNAVAILABLE + evidence/root
//     reinit (frozen §6.2);
//   - identity missing with any residue (key/state/txn/staging/swap):
//     RESET_REQUIRED + ERR_INCOMPLETE_INITIALIZATION + evidence/root reinit
//     (frozen §6.2), never INTEGRITY_KEY_UNAVAILABLE;
//   - key present but identity missing or not initialized: INCOMPLETE.
func (s *Store) recoveryStageIdentityAndKey(_ context.Context, result *RecoverResult) (*contract.ValidationError, bool) {
	identityPresent, statErr := s.protectedFileExists(contract.LocalIdentityFile)
	if statErr != nil {
		return statErr, false
	}

	// The on-disk integrity.key is the only key source (no injection).
	key, keyErr := s.LoadIntegrityKey()
	if keyErr != nil {
		if identityPresent {
			// Frozen L644 row: identity exists but key missing/corrupt, or the
			// identity MAC cannot be verified.
			result.FinalState = contract.StatusResetRequired
			result.RootReinitRequired = true
			return a8Failure("KEY_OR_IDENTITY_UNUSABLE"), false
		}
		if result.initSwapPresent {
			result.FinalState = contract.StatusResetRequired
			result.RootReinitRequired = true
			return incompleteIdentityFailure("store.init_swap", "INIT_SWAP_PENDING"), false
		}
		// Enumerate the protected directory ignoring only the always-present
		// lifecycle lock. A fixed allow-list of names is wrong: a receipt-only
		// directory is a valid pre-init state, while evidence/ or any unknown
		// entry is residue (frozen §6.2 L639).
		state, stateErr := s.inspectStateDir()
		if stateErr != nil {
			return stateErr, false
		}
		switch state {
		case stateDirEmpty:
			result.FinalState = contract.StatusUninitialized
			result.FreshInstall = true
			return nil, false
		case stateDirReceiptOnly:
			if verr := s.validatePendingRecoveryReceipt(); verr != nil {
				result.FinalState = contract.StatusResetRequired
				result.RootReinitRequired = true
				return verr, false
			}
			// Frozen §6.2: a valid receipt-only directory is UNINITIALIZED and
			// waits for init. It must short-circuit like a fresh install so the
			// later (still unimplemented) stages cannot turn init into a
			// root-reinit loop; it is not a fresh install and needs no reinit.
			result.FinalState = contract.StatusUninitialized
			result.RecoveryPending = true
			result.RootReinitRequired = false
			return nil, false
		default:
			// Frozen L644 row: identity missing with any residue (key, state,
			// audit, txn, staging, evidence/, unknown file) is
			// INCOMPLETE_INITIALIZATION, not INTEGRITY_KEY_UNAVAILABLE.
			result.FinalState = contract.StatusResetRequired
			result.RootReinitRequired = true
			return incompleteIdentityFailure("identity", "IDENTITY_MISSING_WITH_RESIDUE"), false
		}
	}

	result.IntegrityKeyAvailable = true

	if !identityPresent {
		result.FinalState = contract.StatusResetRequired
		result.RootReinitRequired = true
		return incompleteIdentityFailure("identity", "IDENTITY_MISSING_WITH_RESIDUE"), false
	}
	identity, present, err := readLocal(s, identityCodec, key)
	if err != nil {
		verr := mapStoreError(err)
		result.FinalState = contract.StatusResetRequired
		result.RootReinitRequired = true
		if verr.Code == contract.ERR_DISK_INTEGRITY {
			// Frozen §6.2: identity MAC failure is the A8 key/identity class.
			return a8Failure("IDENTITY_MAC_FAILURE"), false
		}
		return verr, false
	}
	if !present {
		result.FinalState = contract.StatusResetRequired
		result.RootReinitRequired = true
		return incompleteIdentityFailure("identity", "IDENTITY_MISSING_WITH_RESIDUE"), false
	}
	if !identity.Initialized {
		result.FinalState = contract.StatusResetRequired
		result.RootReinitRequired = true
		return incompleteIdentityFailure("identity.initialized", "IDENTITY_NOT_INITIALIZED"), false
	}
	// The state machine stage later refines this; it can never downgrade a
	// validated initialized identity below INITIALIZED.
	result.FinalState = contract.StatusInitialized
	return nil, false
}

// stateDirState classifies the protected directory when neither identity nor
// key is present.
type stateDirState int

const (
	// stateDirEmpty means only the lifecycle lock exists.
	stateDirEmpty stateDirState = iota
	// stateDirReceiptOnly means exactly one recovery-receipt.json exists.
	stateDirReceiptOnly
	// stateDirResidue means any other file or directory exists.
	stateDirResidue
)

// inspectStateDir enumerates the protected directory, ignoring only the
// lifecycle lock. Everything else counts: a temporary file, evidence/, an
// unknown name, or a receipt plus any other entry is residue.
func (s *Store) inspectStateDir() (stateDirState, *contract.ValidationError) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return stateDirResidue, mapStoreError(&OpError{Op: "read-dir", Path: s.root, Err: err})
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Name() == contract.LocalLockFile {
			continue
		}
		names = append(names, entry.Name())
	}
	switch {
	case len(names) == 0:
		return stateDirEmpty, nil
	case len(names) == 1 && names[0] == contract.LocalRecoveryReceiptFile:
		return stateDirReceiptOnly, nil
	default:
		return stateDirResidue, nil
	}
}

// validatePendingRecoveryReceipt validates the single receipt of a receipt-only
// directory: protected-file metadata first (0600, regular, no link, owner),
// then strict JSON and the frozen receipt parser (which enforces schema, null
// groupings and the fixed evidence root). Manifest/evidence byte cross-check is
// a follow-up recovery step; a malformed path/schema is never accepted here.
func (s *Store) validatePendingRecoveryReceipt() *contract.ValidationError {
	path := s.path(contract.LocalRecoveryReceiptFile)
	if _, err := s.fs.VerifyProtectedFile(path); err != nil {
		return incompleteIdentityFailure("recovery_receipt", "RECEIPT_PROTECTION")
	}
	data, err := s.fs.ReadProtectedFile(path, contract.LocalRecoveryReceiptFile)
	if err != nil {
		return incompleteIdentityFailure("recovery_receipt", "RECEIPT_UNREADABLE")
	}
	v, verr := contract.ParseStrictJSON(data, contract.SmallParseLimits)
	if verr != nil {
		return incompleteIdentityFailure("recovery_receipt", "RECEIPT_INVALID")
	}
	receipt, verr := contract.ParseRecoveryReceiptValue(v)
	if verr != nil {
		return incompleteIdentityFailure("recovery_receipt", "RECEIPT_INVALID")
	}
	if receipt.EvidencePath != nil {
		if verr := verifyEvidencePathNoSymlink(*receipt.EvidencePath); verr != nil {
			return verr
		}
	}
	return nil
}

// verifyEvidencePathNoSymlink confirms that an existing evidence path below the
// frozen evidence root has no symlink component. Missing components are left to
// the follow-up manifest/evidence cross-check.
func verifyEvidencePathNoSymlink(path string) *contract.ValidationError {
	root := contract.FixedEvidenceRoot
	if path != root && !strings.HasPrefix(path, root+"/") {
		return incompleteIdentityFailure("recovery_receipt.evidence_path", "RECEIPT_EVIDENCE_PATH")
	}
	cur := string(os.PathSeparator)
	for _, part := range strings.Split(strings.TrimPrefix(path, string(os.PathSeparator)), string(os.PathSeparator)) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return incompleteIdentityFailure("recovery_receipt.evidence_path", "RECEIPT_EVIDENCE_PATH")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return incompleteIdentityFailure("recovery_receipt.evidence_path", "RECEIPT_EVIDENCE_SYMLINK")
		}
	}
	return nil
}

// verifyParentProtection enforces the parent directory rule: it must never be
// group/world writable, and in production (checkOwner) must be root-owned. The
// parent group is not frozen; group-writability is the security-relevant check.
func verifyParentProtection(info os.FileInfo, wantUID int, checkOwner bool) *contract.ValidationError {
	if info.Mode().Perm()&0o022 != 0 {
		return contract.NewErrorDetail(contract.ERR_DISK_INTEGRITY, "store.parent", "PARENT_GROUP_OR_WORLD_WRITABLE")
	}
	if !checkOwner {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return contract.NewErrorDetail(contract.ERR_DISK_INTEGRITY, "store.parent", "PARENT_METADATA")
	}
	if int(st.Uid) != wantUID {
		return contract.NewErrorDetail(contract.ERR_DISK_INTEGRITY, "store.parent", "PARENT_NOT_ROOT_OWNED")
	}
	return nil
}

// scanSwapSiblings lists init staging/prev sibling directories in the parent.
// The init-swap record itself is skipped (its name shares the staging prefix);
// names with the prefix but an invalid UUID suffix, or non-directories, are
// returned as unexpected so the caller fails closed instead of guessing.
func scanSwapSiblings(parent string) (staging, prev, unexpected []string, err error) {
	entries, readErr := os.ReadDir(parent)
	if readErr != nil {
		return nil, nil, nil, &OpError{Op: "read-dir", Path: parent, Err: readErr}
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == contract.InitSwapFileName {
			continue
		}
		// Atomic-write leftovers next to the swap record (for example
		// .probe-control-init-swap.json.tmp-<16hex>) are not staging siblings.
		// Cleanup stays a follow-up recovery step; the scan must not misclassify
		// them.
		if tempFilePattern.MatchString(name) {
			continue
		}
		// The staging prefix is a prefix of the prev prefix, so prev must be
		// matched first; the suffix is then an exact lowercase UUIDv4.
		switch {
		case strings.HasPrefix(name, contract.InitPrevDirPrefix):
			if entry.IsDir() && isLowerUUIDv4(strings.TrimPrefix(name, contract.InitPrevDirPrefix)) {
				prev = append(prev, name)
			} else {
				unexpected = append(unexpected, name)
			}
		case strings.HasPrefix(name, contract.InitStagingDirPrefix):
			if entry.IsDir() && isLowerUUIDv4(strings.TrimPrefix(name, contract.InitStagingDirPrefix)) {
				staging = append(staging, name)
			} else {
				unexpected = append(unexpected, name)
			}
		}
	}
	sort.Strings(staging)
	sort.Strings(prev)
	sort.Strings(unexpected)
	return staging, prev, unexpected, nil
}

// detectInitSwapWindow maps the sibling directories present next to a valid
// init-swap record to one of the three crash windows.
func detectInitSwapWindow(staging, prev []string) (InitSwapWindow, bool) {
	switch {
	case len(staging) == 1 && len(prev) == 0:
		return InitSwapBeforeFirstRename, true
	case len(staging) == 1 && len(prev) == 1:
		return InitSwapBetweenRenames, true
	case len(staging) == 0 && len(prev) == 1:
		return InitSwapAfterSecondRename, true
	default:
		return "", false
	}
}
