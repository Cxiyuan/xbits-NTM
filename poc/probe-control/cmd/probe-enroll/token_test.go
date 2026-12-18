package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/probeid"
)

func TestTokenCommandBrokenLedgerLeavesNoTokenRecord(t *testing.T) {
	dir := t.TempDir()
	paths := probeid.DefaultPaths(dir)
	if err := os.WriteFile(paths.Audit, []byte("broken-ledger\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tokenCommand([]string{"--dir", dir}); probeid.CodeOf(err) != probeid.CodeAuditFailed {
		t.Fatalf("code = %q, err=%v", probeid.CodeOf(err), err)
	}
	if _, err := os.Stat(paths.Enrollment); !os.IsNotExist(err) {
		t.Fatal("broken ledger left a usable token record")
	}
	if _, err := os.Stat(filepath.Join(dir, probeid.IdentityAuditFileName)); err != nil {
		// The broken ledger itself is expected; this branch only documents the
		// path is the audited location.
		_ = err
	}
}
