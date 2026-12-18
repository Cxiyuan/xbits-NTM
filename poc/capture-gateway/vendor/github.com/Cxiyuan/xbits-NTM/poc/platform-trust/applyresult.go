package platformtrust

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// ApplyResultSchemaVersion identifies the root-written apply result.
const ApplyResultSchemaVersion = "xbits.platform_trust_apply_result.v1"

// ApplyResult is the root-only result of one intent. It is written after every
// apply attempt (including rejection) and is never used to roll back trust:
// trust.json remains authoritative, so a failed result write is reported as
// unknown rather than undoing a committed trust.
type ApplyResult struct {
	SchemaVersion string    `json:"schema_version"`
	Outcome       string    `json:"outcome"`
	Reason        string    `json:"reason,omitempty"`
	AppliedAt     time.Time `json:"applied_at"`
	IntentSHA256  string    `json:"intent_sha256"`
}

// EncodeApplyResult returns the canonical JSON.
func EncodeApplyResult(result ApplyResult) ([]byte, error) {
	if result.SchemaVersion == "" {
		result.SchemaVersion = ApplyResultSchemaVersion
	}
	if result.SchemaVersion != ApplyResultSchemaVersion {
		return nil, errors.New("unsupported platform trust apply result schema")
	}
	if result.Outcome == "" || result.IntentSHA256 == "" || result.AppliedAt.IsZero() {
		return nil, errors.New("apply result outcome, intent_sha256 and applied_at are required")
	}
	return json.MarshalIndent(result, "", "  ")
}

// ReadApplyResult strictly parses the root-written result.
func ReadApplyResult(path string) (ApplyResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ApplyResult{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var result ApplyResult
	if err := decoder.Decode(&result); err != nil {
		return ApplyResult{}, err
	}
	if decoder.More() {
		return ApplyResult{}, errors.New("apply result has trailing data")
	}
	if result.SchemaVersion != ApplyResultSchemaVersion || result.Outcome == "" || result.IntentSHA256 == "" || result.AppliedAt.IsZero() {
		return ApplyResult{}, errors.New("apply result is invalid")
	}
	return result, nil
}

// WriteApplyResultAtomic writes the result as root, mode 0640, to the trust
// directory. It is deliberately best-effort at the caller: a failure must not
// roll back a committed trust.
func WriteApplyResultAtomic(path string, result ApplyResult, gid int) error {
	data, err := EncodeApplyResult(result)
	if err != nil {
		return err
	}
	uid := 0
	if os.Geteuid() != 0 {
		// Unit tests run unprivileged; production always runs as root.
		uid = os.Getuid()
		gid = os.Getgid()
	}
	return writeAtomicBytes(path, data, WriteOptions{Mode: 0o640, UID: uid, GID: gid})
}

// IntentSHA256 hashes the exact intent bytes the root helper applied.
func IntentSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// LastApplyPath returns the fixed path (kept as a function so tests document the
// contract explicitly).
func LastApplyPath() string {
	return filepath.Clean(LastApplyFile)
}
