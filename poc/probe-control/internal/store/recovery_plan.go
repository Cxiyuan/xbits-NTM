package store

import "github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"

// A6 recovery sub-transactions. This file freezes ordering only; the actions of
// each phase/window land with the full recovery PR. Keeping the order in one
// place means the crash matrix can later assert it instead of re-deriving it.

// RootReinitPhase is one phase of a root reinitialization transaction. The four
// literals are the frozen recovery_txn phase values that
// contract.ParseRecoveryTxnValue accepts; P1 exports the document but no phase
// constants, so the store keeps the ordering symbols here.
type RootReinitPhase string

const (
	RootReinitArchiving   RootReinitPhase = "ARCHIVING"
	RootReinitArchived    RootReinitPhase = "ARCHIVED"
	RootReinitNewDirReady RootReinitPhase = "NEW_DIR_READY"
	RootReinitCommitted   RootReinitPhase = "COMMITTED"
)

var rootReinitOrder = [...]RootReinitPhase{
	RootReinitArchiving,
	RootReinitArchived,
	RootReinitNewDirReady,
	RootReinitCommitted,
}

// RootReinitPhases returns the frozen root reinit phase order.
func RootReinitPhases() []RootReinitPhase {
	out := make([]RootReinitPhase, len(rootReinitOrder))
	copy(out, rootReinitOrder[:])
	return out
}

// NextRootReinitPhase returns the phase that follows current. COMMITTED has no
// successor.
func NextRootReinitPhase(current RootReinitPhase) (RootReinitPhase, bool) {
	for i, phase := range rootReinitOrder {
		if phase != current {
			continue
		}
		if i+1 < len(rootReinitOrder) {
			return rootReinitOrder[i+1], true
		}
		return "", false
	}
	return "", false
}

// InitSwapWindow is one of the three init-swap crash windows. renamesDone is the
// number of completed directory renames: 0 = before the first rename, 1 =
// between the two renames, 2 = after the second rename.
type InitSwapWindow string

const (
	InitSwapBeforeFirstRename InitSwapWindow = "BEFORE_FIRST_RENAME"
	InitSwapBetweenRenames    InitSwapWindow = "BETWEEN_RENAMES"
	InitSwapAfterSecondRename InitSwapWindow = "AFTER_SECOND_RENAME"
)

var initSwapWindowOrder = [...]InitSwapWindow{
	InitSwapBeforeFirstRename,
	InitSwapBetweenRenames,
	InitSwapAfterSecondRename,
}

// InitSwapWindows returns the three init-swap windows in order.
func InitSwapWindows() []InitSwapWindow {
	out := make([]InitSwapWindow, len(initSwapWindowOrder))
	copy(out, initSwapWindowOrder[:])
	return out
}

// InitSwapWindowAt maps the number of completed renames to a window. Any value
// outside 0..2 has no window and must fail closed.
func InitSwapWindowAt(renamesDone int) (InitSwapWindow, bool) {
	if renamesDone < 0 || renamesDone >= len(initSwapWindowOrder) {
		return "", false
	}
	return initSwapWindowOrder[renamesDone], true
}

// SwapCleanupStep is one ordered step of post-swap cleanup.
type SwapCleanupStep string

const (
	// SwapCleanupPrevThenFsync removes the previous-generation directory and
	// fsyncs before the staging/live swap is touched.
	SwapCleanupPrevThenFsync SwapCleanupStep = "PREV_THEN_FSYNC"
	// SwapCleanupSwapThenFsync then removes the swap directory and fsyncs.
	SwapCleanupSwapThenFsync SwapCleanupStep = "SWAP_THEN_FSYNC"
)

var swapCleanupOrder = [...]SwapCleanupStep{
	SwapCleanupPrevThenFsync,
	SwapCleanupSwapThenFsync,
}

// SwapCleanupOrder returns the frozen cleanup order: prev+fsync first, then
// swap+fsync.
func SwapCleanupOrder() []SwapCleanupStep {
	out := make([]SwapCleanupStep, len(swapCleanupOrder))
	copy(out, swapCleanupOrder[:])
	return out
}

// A6 local document order inside the recovery entry point: progress, keyring,
// history, state, applied, txn. Recovery must process them in exactly this
// order so the first fail-closed reason is stable.
var localDocumentOrder = [...]string{
	contract.LocalProgressFile,
	contract.LocalKeyringFile,
	contract.LocalHistoryFile,
	contract.LocalStateFile,
	contract.LocalAppliedFile,
	contract.LocalStateTxnFile,
}

// LocalDocumentOrder returns the frozen local document recovery order.
func LocalDocumentOrder() []string {
	out := make([]string, len(localDocumentOrder))
	copy(out, localDocumentOrder[:])
	return out
}

// A6 resume order for interrupted sub-transactions. A present reset marker is
// always resumed first: frozen §6.3 (L693) requires "每次重启先续完已存在
// marker，再决定其他恢复", and while a marker exists the probe stays
// RESET_REQUIRED with only status/read-only evidence allowed. Resuming ACK or
// keyring progress before the marker would advance durable state inside an
// unfinished reset window (§5.6/§6.2), so the marker-first rule overrides the
// L633 enumeration order. The remaining three keep the §6.2 relative order
// ack -> keyring -> state txn.
var resumeTxnOrder = [...]string{
	contract.LocalResetMarkerFile,
	contract.LocalAckTxnFile,
	contract.LocalKeyringTxnFile,
	contract.LocalStateTxnFile,
}

// ResumeTxnOrder returns the frozen resume order for interrupted transactions.
func ResumeTxnOrder() []string {
	out := make([]string, len(resumeTxnOrder))
	copy(out, resumeTxnOrder[:])
	return out
}
