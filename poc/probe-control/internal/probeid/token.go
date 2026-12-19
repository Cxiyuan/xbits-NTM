package probeid

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	SchemaEnrollmentToken = "xbits.probe-control.enrollment-token.v1"
	EnrollmentTokenBytes  = 32
	EnrollmentTokenTTL    = 900 * time.Second
	TokenHashPrefix       = "sha256-v1$"
)

// EnrollmentTokenRecord is the root-only at-rest enrollment token. Only the
// hash is persisted; the 43-character plaintext is delivered once to the
// console and never logged or written to the audit ledger.
type EnrollmentTokenRecord struct {
	Schema       string `json:"schema"`
	SHA256       string `json:"sha256"`
	CreatedAt    string `json:"created_at"`
	ExpiresAt    string `json:"expires_at"`
	Used         bool   `json:"used"`
	BindingEpoch int64  `json:"binding_epoch"`
}

// GenerateEnrollmentToken returns 32 CSPRNG bytes encoded as unpadded base64url
// (43 characters) and the hash-only record with a 900s TTL.
func GenerateEnrollmentToken(now time.Time, bindingEpoch int64) (string, EnrollmentTokenRecord, error) {
	if bindingEpoch < 1 {
		return "", EnrollmentTokenRecord{}, fail(CodeTokenInvalid, "binding_epoch")
	}
	var raw [EnrollmentTokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", EnrollmentTokenRecord{}, failWrap(CodeTokenInvalid, "rand", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	if len(token) != 43 {
		return "", EnrollmentTokenRecord{}, fail(CodeTokenInvalid, "length")
	}
	rec, err := NewEnrollmentTokenRecord(token, now, bindingEpoch)
	if err != nil {
		return "", EnrollmentTokenRecord{}, err
	}
	return token, rec, nil
}

// NewEnrollmentTokenRecord builds a hash-only record. The plaintext is not
// retained after hashing.
func NewEnrollmentTokenRecord(token string, now time.Time, bindingEpoch int64) (EnrollmentTokenRecord, error) {
	hash, err := HashEnrollmentToken(token)
	if err != nil {
		return EnrollmentTokenRecord{}, err
	}
	if bindingEpoch < 1 {
		return EnrollmentTokenRecord{}, fail(CodeTokenInvalid, "binding_epoch")
	}
	return EnrollmentTokenRecord{
		Schema:       SchemaEnrollmentToken,
		SHA256:       TokenHashPrefix + hash,
		CreatedAt:    formatTimestamp(now),
		ExpiresAt:    formatTimestamp(now.Add(EnrollmentTokenTTL)),
		Used:         false,
		BindingEpoch: bindingEpoch,
	}, nil
}

// HashEnrollmentToken validates the 43-character shape and returns lowercase
// SHA-256 hex.
func HashEnrollmentToken(token string) (string, error) {
	if len(token) != 43 || strings.ContainsAny(token, "\r\n") {
		return "", fail(CodeTokenInvalid, "token")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != EnrollmentTokenBytes {
		return "", fail(CodeTokenInvalid, "token")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (r EnrollmentTokenRecord) Validate() error {
	if r.Schema != SchemaEnrollmentToken {
		return fail(CodeStateCorrupt, "token.schema")
	}
	if !strings.HasPrefix(r.SHA256, TokenHashPrefix) || len(r.SHA256) != len(TokenHashPrefix)+64 {
		return fail(CodeStateCorrupt, "token.sha256")
	}
	if r.BindingEpoch < 1 {
		return fail(CodeStateCorrupt, "token.binding_epoch")
	}
	created, err := parseTimestamp(r.CreatedAt)
	if err != nil {
		return fail(CodeStateCorrupt, "token.created_at")
	}
	expires, err := parseTimestamp(r.ExpiresAt)
	if err != nil {
		return fail(CodeStateCorrupt, "token.expires_at")
	}
	if expires.Sub(created) != EnrollmentTokenTTL {
		return fail(CodeStateCorrupt, "token.ttl")
	}
	return nil
}

func (r EnrollmentTokenRecord) expired(now time.Time) bool {
	expires, _ := parseTimestamp(r.ExpiresAt)
	return !now.UTC().Before(expires)
}

func (r EnrollmentTokenRecord) matches(token string) bool {
	got, err := HashEnrollmentToken(token)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(r.SHA256), []byte(TokenHashPrefix+got)) == 1
}

// SaveEnrollmentTokenRecord writes the hash-only record atomically with 0600.
// Re-issuing overwrites the previous record, which invalidates the old token.
func SaveEnrollmentTokenRecord(path string, r EnrollmentTokenRecord) error {
	if err := r.Validate(); err != nil {
		return err
	}
	raw, err := marshalCanonical(r)
	if err != nil {
		return failWrap(CodeStateCorrupt, "token.marshal", err)
	}
	return atomicWriteProtected(path, raw)
}

// LoadEnrollmentTokenRecord reads a root-only token record.
func LoadEnrollmentTokenRecord(path string) (EnrollmentTokenRecord, error) {
	raw, err := readProtectedFile(path)
	if err != nil {
		return EnrollmentTokenRecord{}, err
	}
	var rec EnrollmentTokenRecord
	if err := decodeStrictJSON(raw, 4096, &rec); err != nil {
		return EnrollmentTokenRecord{}, err
	}
	if err := rec.Validate(); err != nil {
		return EnrollmentTokenRecord{}, err
	}
	return rec, nil
}

// ConsumeEnrollmentToken performs the single-use, unexpired, epoch-bound
// consume. It marks used only after all checks pass and persists before
// returning success. On any failure the record is unchanged.
func ConsumeEnrollmentToken(path, token string, bindingEpoch int64, now time.Time) (EnrollmentTokenRecord, error) {
	return consumeEnrollmentToken(path, token, bindingEpoch, now, nil)
}

// ConsumeEnrollmentTokenAudited runs the same single-use/TTL checks and writes
// the enrollment.token_consumed event before marking the record used. An audit
// failure leaves the token unused, so enrollment cannot continue past a broken
// ledger. Both operations are serialized by the token file lock.
func ConsumeEnrollmentTokenAudited(path, token string, bindingEpoch int64, now time.Time, probeID, keyID string, audit *AuditLog) (EnrollmentTokenRecord, error) {
	if audit == nil {
		return EnrollmentTokenRecord{}, fail(CodeAuditFailed, "audit.nil")
	}
	return consumeEnrollmentToken(path, token, bindingEpoch, now, func() error {
		return audit.Record(AuditTokenConsumed, probeID, keyID, "approved", "", now)
	})
}

func consumeEnrollmentToken(path, token string, bindingEpoch int64, now time.Time, before func() error) (EnrollmentTokenRecord, error) {
	lock, err := acquireLock(path + ".lock")
	if err != nil {
		return EnrollmentTokenRecord{}, err
	}
	defer lock.release()
	rec, err := LoadEnrollmentTokenRecord(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return EnrollmentTokenRecord{}, fail(CodeTokenInvalid, "token")
		}
		return EnrollmentTokenRecord{}, err
	}
	if rec.BindingEpoch != bindingEpoch {
		return EnrollmentTokenRecord{}, fail(CodeBindingEpoch, "binding_epoch")
	}
	if !rec.matches(token) {
		return EnrollmentTokenRecord{}, fail(CodeTokenInvalid, "token")
	}
	if rec.Used {
		return EnrollmentTokenRecord{}, fail(CodeTokenUsed, "token")
	}
	if rec.expired(now) {
		return EnrollmentTokenRecord{}, fail(CodeTokenExpired, "token")
	}
	if before != nil {
		if err := before(); err != nil {
			return EnrollmentTokenRecord{}, err
		}
	}
	rec.Used = true
	if err := SaveEnrollmentTokenRecord(path, rec); err != nil {
		return EnrollmentTokenRecord{}, err
	}
	return rec, nil
}

// TokenSinks is the frozen delivery order: /dev/console, then /dev/tty1, then
// the root-only fallback file. ConsoleTTY/TTY1TTY must be true only when the
// writer is an active terminal; a redirected or non-tty device is skipped so
// it can never look like a successful delivery. Nil writers are skipped too.
type TokenSinks struct {
	Console      io.Writer
	ConsoleTTY   bool
	TTY1         io.Writer
	TTY1TTY      bool
	FallbackPath string
	Now          func() time.Time
}

// DeliverEnrollmentToken writes the plaintext token once to the first usable
// sink and returns the sink name, never the token. The fallback is 0600.
func DeliverEnrollmentToken(token string, sinks TokenSinks) (string, error) {
	if _, err := HashEnrollmentToken(token); err != nil {
		return "", err
	}
	line := []byte(token + "\n")
	for _, candidate := range []struct {
		name   string
		writer io.Writer
		tty    bool
	}{
		{"/dev/console", sinks.Console, sinks.ConsoleTTY},
		{"/dev/tty1", sinks.TTY1, sinks.TTY1TTY},
	} {
		if candidate.writer == nil || !candidate.tty {
			continue
		}
		if _, err := candidate.writer.Write(line); err == nil {
			return candidate.name, nil
		}
	}
	if sinks.FallbackPath == "" {
		return "", fail(CodeTokenInvalid, "delivery")
	}
	if err := ensureProtectedDir(filepath.Dir(sinks.FallbackPath)); err != nil {
		return "", err
	}
	// The fallback is written through the same atomic 0600 path as a key.
	if err := atomicWriteProtected(sinks.FallbackPath, line); err != nil {
		return "", err
	}
	return sinks.FallbackPath, nil
}

// RetryDeliveredTokenCleanup is the explicit retry entry for a fallback
// plaintext token whose post-enrollment delete failed. The path is the fixed
// TokenFallback path; this never touches the hash-only token record.
func RetryDeliveredTokenCleanup(path string) error {
	return RemoveDeliveredToken(path)
}

// RemoveDeliveredToken deletes the fallback after successful enrollment. It
// never deletes the hash-only record (that is marked used instead).
func RemoveDeliveredToken(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return failWrap(CodeTokenInvalid, "fallback.remove", err)
	}
	return nil
}
