package store

import (
	"errors"
	"fmt"
	"syscall"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

func TestMapStoreErrorCodes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code contract.ErrorCode
	}{
		{"symlink", &OpError{Op: "verify-file", Err: ErrSymlink}, contract.ERR_DISK_INTEGRITY},
		{"type", &OpError{Op: "verify-file", Err: ErrUnexpectedType}, contract.ERR_DISK_INTEGRITY},
		{"permission", &OpError{Op: "verify-file", Err: ErrPermission}, contract.ERR_DISK_INTEGRITY},
		{"hardlink", &OpError{Op: "verify-file", Err: ErrHardlink}, contract.ERR_DISK_INTEGRITY},
		{"escape", &OpError{Op: "write-atomic", Err: ErrPathEscape}, contract.ERR_DISK_INTEGRITY},
		{"lock-held", &OpError{Op: "flock", Err: ErrLockHeld}, contract.ERR_STORAGE_BACKPRESSURE},
		{"short-write", &OpError{Op: "write", Err: ErrPartialWrite}, contract.ERR_DISK_WRITE},
		{"power-cut", &OpError{Op: "write", Err: ErrPowerCut}, contract.ERR_DISK_WRITE},
		{"disk-full", &OpError{Op: "write", Err: syscall.ENOSPC}, contract.ERR_STORAGE_BACKPRESSURE},
		{"quota", &OpError{Op: "write", Err: syscall.EDQUOT}, contract.ERR_STORAGE_BACKPRESSURE},
		{"io", &OpError{Op: "fsync", Err: fmt.Errorf("wrapped: %w", syscall.EIO)}, contract.ERR_DISK_WRITE},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mapped := mapStoreError(tc.err)
			if mapped == nil {
				t.Fatalf("mapStoreError(%v) = nil", tc.err)
			}
			if mapped.Code != tc.code {
				t.Fatalf("code = %q, want %q", mapped.Code, tc.code)
			}
			if code := contract.ErrorCodeOf(mapped); code != tc.code {
				t.Fatalf("contract code of mapped error = %q, want %q", code, tc.code)
			}
			if mapped.Field == "" {
				t.Fatalf("mapped error has an empty field")
			}
			if mapped.Field != "store" && len(mapped.Field) < len("store.") {
				t.Fatalf("mapped field %q is not a store field path", mapped.Field)
			}
		})
	}
	if got := mapStoreError(nil); got != nil {
		t.Fatalf("mapStoreError(nil) = %v, want nil", got)
	}
}

func TestMapStoreErrorPreservesContractValidationError(t *testing.T) {
	// A bad recovery receipt must stay the precise contract code
	// (ERR_INCOMPLETE_INITIALIZATION, recovery.go frozen behavior). The store
	// must never re-map or wrap it.
	gv := goldenValue(t, "recovery", "receipt")

	if _, verr := contract.ParseRecoveryReceiptValue(gv); verr != nil {
		t.Fatalf("unmodified golden receipt must parse: %v", verr)
	}
	mutated := gv.WithField("schema", contract.StringValue("xbits.probe-control.recovery-receipt.v0"))
	_, verr := contract.ParseRecoveryReceiptValue(mutated)
	if verr == nil {
		t.Fatal("bad receipt schema must fail closed")
	}
	if verr.Code != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("bad receipt code = %q, want %q", verr.Code, contract.ERR_INCOMPLETE_INITIALIZATION)
	}
	mapped := mapStoreError(verr)
	if mapped != verr {
		t.Fatalf("mapStoreError must return the same *ValidationError, got %v", mapped)
	}
	if code := contract.CodeOf(mapped); code != contract.ERR_INCOMPLETE_INITIALIZATION {
		t.Fatalf("CodeOf(mapped) = %q, want %q", code, contract.ERR_INCOMPLETE_INITIALIZATION)
	}
}

func TestNewErrorKeepsFrozenCodeMessageAndField(t *testing.T) {
	err := contract.NewError(contract.ERR_INTEGRITY_KEY_UNAVAILABLE, "integrity_key")
	if err == nil {
		t.Fatal("contract.NewError returned nil")
	}
	if err.Code != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("code = %q", err.Code)
	}
	if err.Field != "integrity_key" {
		t.Fatalf("field = %q", err.Field)
	}
	if err.Message == "" {
		t.Fatal("the canonical frozen message must be populated")
	}
	if contract.CodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("contract.CodeOf lost the code")
	}
	if contract.ErrorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("contract.ErrorCodeOf lost the code")
	}
	if err.Error() == "" {
		t.Fatal("error text must not be empty")
	}

	detailed := contract.NewErrorDetail(contract.ERR_LIMIT, "local_file.progress.json", "LOCAL_FILE_TOO_LARGE")
	if detailed.DetailCode != "LOCAL_FILE_TOO_LARGE" {
		t.Fatalf("detail = %q", detailed.DetailCode)
	}
	if detailed.Message == "" {
		t.Fatal("the detailed error must carry the canonical frozen message")
	}
}

func TestErrorCodeOfUnwrapsStoreError(t *testing.T) {
	mapped := mapStoreError(&OpError{Op: "verify-file", Err: ErrSymlink})
	wrapped := fmt.Errorf("bridge write: %w", mapped)
	if code := contract.ErrorCodeOf(wrapped); code != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("ErrorCodeOf(wrapped) = %q, want %q", code, contract.ERR_DISK_INTEGRITY)
	}
}

func TestStoreErrorFieldNeverLeaksPath(t *testing.T) {
	err := &OpError{Op: "fsync-dir", Path: "/var/lib/xbits-ntm/probe-control", Err: ErrPermission}
	mapped := mapStoreError(err)
	if mapped.Field != "store.fsync-dir" {
		t.Fatalf("field = %q, want store.fsync-dir", mapped.Field)
	}
	if errors.Is(mapped, ErrPermission) {
		t.Fatalf("contract error must not alias the storage sentinel")
	}
}
