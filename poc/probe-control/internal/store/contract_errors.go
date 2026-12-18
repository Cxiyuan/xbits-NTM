package store

import (
	"errors"
	"os"
	"syscall"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// ErrP1BBuildPending marks write paths whose P1 contract Build* constructor has
// not merged yet (P1B small PR). It exists so an unfinished bridge fails closed
// and is obvious in review instead of silently hand-assembling schema fields.
//
// TODO(P1B): delete this sentinel together with the nil build entries in
// contract_bridge.go once the constructors are exported and merged.
var ErrP1BBuildPending = errors.New("store: P1 contract build constructor is not merged (P1B)")

// pendingBuildError reports one document whose typed write bridge is pending.
type pendingBuildError struct {
	op   string
	name string
}

func (e *pendingBuildError) Error() string {
	return e.op + " " + e.name + ": " + ErrP1BBuildPending.Error()
}

func (e *pendingBuildError) Unwrap() error { return ErrP1BBuildPending }

// bridgeError builds the contract error for an error code the storage layer
// owns. It never copies frozen message text: the canonical message table stays
// private to the contract package.
//
// TODO(P1B): replace with contract.NewError(code, field) once it is exported
// (PM 口径 ①); at that point Message becomes the frozen canonical text.
func bridgeError(code contract.ErrorCode, field string) *contract.ValidationError {
	return &contract.ValidationError{Code: code, Field: field}
}

// bridgeErrorDetail adds a non-sensitive machine-readable detail code. It is
// used where the frozen error code alone would hide which internal guard fired
// (for example an unimplemented recovery stage).
func bridgeErrorDetail(code contract.ErrorCode, field, detail string) *contract.ValidationError {
	e := bridgeError(code, field)
	e.DetailCode = detail
	return e
}

// ErrorCodeOf mirrors contract.CodeOf for storage-layer call sites. It is a
// single indirection point so P1B can swap in contract.ErrorCodeOf without
// touching every caller.
//
// TODO(P1B): delete once contract exports ErrorCodeOf (PM 口径 ①).
func errorCodeOf(err error) contract.ErrorCode { return contract.CodeOf(err) }

// mapStoreError converts a storage-layer failure into a frozen contract error.
// A *contract.ValidationError is returned unchanged: recovery receipts and other
// contract parsers already pick the precise code (a bad receipt stays
// ERR_INCOMPLETE_INITIALIZATION), and wrapping it would break the
// contract.CodeOf direct type assertion.
func mapStoreError(err error) *contract.ValidationError {
	if err == nil {
		return nil
	}
	var verr *contract.ValidationError
	if errors.As(err, &verr) {
		return verr
	}
	field := storeErrorField(err)
	switch {
	case errors.Is(err, ErrSymlink),
		errors.Is(err, ErrUnexpectedType),
		errors.Is(err, ErrHardlink),
		errors.Is(err, ErrPermission),
		errors.Is(err, ErrPathEscape):
		return bridgeError(contract.ERR_DISK_INTEGRITY, field)
	case errors.Is(err, ErrLockHeld):
		return bridgeError(contract.ERR_STORAGE_BACKPRESSURE, field)
	case errors.Is(err, ErrPartialWrite), errors.Is(err, ErrPowerCut):
		return bridgeError(contract.ERR_DISK_WRITE, field)
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return bridgeError(contract.ERR_STORAGE_BACKPRESSURE, field)
	case errors.Is(err, os.ErrNotExist):
		// A required durable document vanished after the layout check.
		return bridgeError(contract.ERR_STATE_LOST, field)
	default:
		return bridgeError(contract.ERR_DISK_WRITE, field)
	}
}

// storeErrorField derives a non-sensitive field path from a storage error. It
// never exposes the absolute path, which may contain deployment detail.
func storeErrorField(err error) string {
	var opErr *OpError
	if errors.As(err, &opErr) && opErr.Op != "" {
		return "store." + opErr.Op
	}
	return "store"
}
