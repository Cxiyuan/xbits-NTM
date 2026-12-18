package store

import (
	"context"
	"os"
	"path/filepath"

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
//	resume ack/keyring/reset/state transactions -> state machine ->
//	component last-trusted -> platform sync (always last)
//
// This PR wires the structure, the first two stages and the identity+key gate
// (A8). The remaining stages are explicit, ordered deferrals: they must not be
// implemented outside this entry point.
func (s *Store) RecoverStartup(ctx context.Context) (RecoverResult, error) {
	result := RecoverResult{FinalState: contract.StatusUninitialized}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, stage := range recoveryStageOrder {
		if err := ctx.Err(); err != nil {
			verr := bridgeError(contract.ERR_STORAGE_BACKPRESSURE, "recovery.context")
			result.FirstFailClosed = verr
			return result, verr
		}
		result.Trace = append(result.Trace, stage)
		if result.FreshInstall {
			// A never-initialized probe has nothing to recover; every later
			// stage stays deferred so the trace still proves the A6 order.
			result.Deferred = append(result.Deferred, stage)
			continue
		}
		verr, deferred := s.runRecoveryStage(ctx, stage, &result)
		if deferred {
			result.Deferred = append(result.Deferred, stage)
		}
		if verr != nil {
			result.FirstFailClosed = verr
			return result, verr
		}
	}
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
	// UNINITIALIZED for a fresh install and never upgraded by a deferred stage.
	FinalState contract.StatusState
	// FirstFailClosed is the first reason recovery stopped. It is always a
	// *contract.ValidationError and it is returned as the function error too.
	FirstFailClosed *contract.ValidationError
	// Trace lists every stage attempted, in A6 order.
	Trace []RecoveryStage
	// Deferred lists stages that ran in order but whose full fault matrix is
	// landing in follow-up PRs (see the TODO on each stage).
	Deferred []RecoveryStage
	// RootReinitRequired is set when A8 lost-key handling applies: evidence
	// collection plus root reinitialization, never in-place key replacement.
	RootReinitRequired bool
	// IntegrityKeyAvailable reports that a 32-byte epoch key was validated.
	IntegrityKeyAvailable bool
	// FreshInstall marks a probe with neither identity nor key: recovery is a
	// no-op and the remaining stages stay deferred.
	FreshInstall bool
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
		// TODO(P1B/follow-up): read the protected audit file with its own size
		// budget and run contract.ParseAuditLines/ValidateAuditChain against the
		// reloaded key and identity epoch. Audit file naming is a P1B special
		// item (FileNameAudit is provisional).
		return nil, true
	case StageLocalDocuments:
		// TODO(follow-up): read progress/keyring/history/state/applied/txn in
		// that order through the typed bridge, require presence for an
		// initialized probe, and fail closed on the first contract error.
		return nil, true
	case StageResumeTransactions:
		// TODO(follow-up): continue ack/keyring/reset/state transactions using
		// the frozen init-swap windows (InitSwapWindows) and the "prev+fsync then
		// swap+fsync" cleanup order (SwapCleanupOrder).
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
		// TODO(follow-up): platform sync is always the last stage and never
		// blocks local fail-closed recovery.
		return nil, true
	default:
		return bridgeError(contract.ERR_STORAGE_BACKPRESSURE, "recovery.stage"), false
	}
}

// recoveryStageLock verifies that the single-instance lifecycle lock is held for
// this process and that the lock file is still protected.
func (s *Store) recoveryStageLock(_ context.Context, _ *RecoverResult) (*contract.ValidationError, bool) {
	if s == nil || s.lock == nil || s.lock.file == nil {
		return bridgeError(contract.ERR_STORAGE_BACKPRESSURE, "store.lock"), false
	}
	if _, err := s.fs.VerifyProtectedFile(s.lock.path); err != nil {
		return mapStoreError(err), false
	}
	return nil, false
}

// recoveryStageLayout re-verifies the 0700 directory, the absence of symlinks
// and the parent chain before any document is trusted.
func (s *Store) recoveryStageLayout(_ context.Context, _ *RecoverResult) (*contract.ValidationError, bool) {
	if s == nil {
		return bridgeError(contract.ERR_STORAGE_BACKPRESSURE, "store"), false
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
		return bridgeError(contract.ERR_DISK_INTEGRITY, "store.parent"), false
	}
	return nil, false
}

// recoveryStageIdentityAndKey validates the A8 identity/key gate. Only these
// combinations are allowed:
//   - neither identity nor key: a fresh install, state UNINITIALIZED (not an
//     error, remaining stages deferred);
//   - key absent but any protected document present, or key unreadable/wrong
//     length: fail closed with ERR_INTEGRITY_KEY_UNAVAILABLE and require evidence
//     plus root reinit;
//   - key present but identity missing/uninitialized: ERR_INCOMPLETE_INITIALIZATION.
func (s *Store) recoveryStageIdentityAndKey(_ context.Context, result *RecoverResult) (*contract.ValidationError, bool) {
	key := s.epochKey()
	if len(key) == 0 {
		keyPresent, statErr := s.protectedFileExists(FileNameIntegrityKey)
		if statErr != nil {
			return statErr, false
		}
		if keyPresent {
			loaded, err := s.LoadIntegrityKey()
			if err != nil {
				// A8: an unusable key (missing bytes, wrong length, unsafe
				// protection) is only evidence plus root reinitialization;
				// never regenerate it in place.
				result.RootReinitRequired = true
				return mapStoreError(err), false
			}
			key = loaded
		} else {
			// No key file. Any leftover protected document means this probe was
			// already initialized and lost its key (A8 evidence + root reinit);
			// only a completely empty directory is a fresh install.
			leftover, presentErr := s.anyProtectedItemPresent()
			if presentErr != nil {
				return presentErr, false
			}
			if leftover {
				result.RootReinitRequired = true
				return bridgeError(contract.ERR_INTEGRITY_KEY_UNAVAILABLE, "integrity_key"), false
			}
			result.FinalState = contract.StatusUninitialized
			result.FreshInstall = true
			return nil, true
		}
	}
	if verr := ValidateIntegrityKey(key); verr != nil {
		return verr, false
	}
	result.IntegrityKeyAvailable = true
	identity, present, err := readLocal(s, identityCodec, key)
	if err != nil {
		return mapStoreError(err), false
	}
	if !present {
		return bridgeError(contract.ERR_INCOMPLETE_INITIALIZATION, "identity"), false
	}
	if !identity.Initialized {
		return bridgeError(contract.ERR_INCOMPLETE_INITIALIZATION, "identity.initialized"), false
	}
	// The state machine stage later refines this; it can never downgrade a
	// validated initialized identity below INITIALIZED.
	result.FinalState = contract.StatusInitialized
	return nil, false
}
