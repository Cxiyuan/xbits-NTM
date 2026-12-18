package store

import (
	"errors"
	"os"
	"syscall"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// This file maps storage-layer failures onto the frozen contract error codes.
// Error construction and code extraction stay in the P1 contract package
// (contract.NewError / contract.NewErrorDetail / contract.ErrorCodeOf): the
// store never keeps a copy of the canonical message table.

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
		return contract.NewError(contract.ERR_DISK_INTEGRITY, field)
	case errors.Is(err, ErrLockHeld):
		return contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, field)
	case errors.Is(err, ErrPartialWrite), errors.Is(err, ErrPowerCut):
		return contract.NewError(contract.ERR_DISK_WRITE, field)
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, field)
	case errors.Is(err, os.ErrNotExist):
		// A required durable document vanished after the layout check.
		return contract.NewError(contract.ERR_STATE_LOST, field)
	default:
		return contract.NewError(contract.ERR_DISK_WRITE, field)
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
