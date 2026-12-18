package platformtrust

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestApplyResultRoundTripAndStrictDecode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "last-apply.json")
	result := ApplyResult{
		SchemaVersion: ApplyResultSchemaVersion,
		Outcome:       "bound",
		AppliedAt:     time.Now().UTC(),
		IntentSHA256:  "a",
	}
	if err := WriteApplyResultAtomic(path, result, os.Getgid()); err != nil {
		t.Fatalf("write apply result: %v", err)
	}
	loaded, err := ReadApplyResult(path)
	if err != nil {
		t.Fatalf("read apply result: %v", err)
	}
	if loaded.Outcome != "bound" || loaded.IntentSHA256 != "a" {
		t.Fatalf("loaded result = %+v", loaded)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("apply result mode = %o", info.Mode().Perm())
	}
	if _, err := ReadApplyResult(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("missing apply result was accepted")
	}
}
