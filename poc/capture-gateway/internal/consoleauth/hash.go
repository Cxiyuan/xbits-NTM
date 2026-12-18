package consoleauth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	hashAlgorithmPBKDF2SHA256 = "pbkdf2_sha256"
	defaultSaltBytes          = 16
	defaultKeyBytes           = 32
)

var (
	ErrPasswordRecordInvalid = errors.New("console password record is invalid")
	errPasswordMismatch      = errors.New("console password mismatch")
)

// PasswordRecord is the only password material stored on disk. It deliberately
// carries no plaintext and no reversible material.
type PasswordRecord struct {
	Algorithm  string `json:"algorithm"`
	SaltB64    string `json:"salt_b64"`
	HashB64    string `json:"hash_b64"`
	Iterations int    `json:"iterations"`
	KeyLen     int    `json:"key_len"`
	Revision   int64  `json:"revision"`
}

// NewPasswordRecord derives a fresh salt + PBKDF2-HMAC-SHA256 hash. The
// derivation follows the Go standard library crypto/pbkdf2 so no third-party
// module is introduced into the vendored build.
func NewPasswordRecord(password string, iterations, revision int64) (PasswordRecord, error) {
	if iterations <= 0 {
		iterations = DefaultPasswordIterations
	}
	salt := make([]byte, defaultSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return PasswordRecord{}, err
	}
	digest, err := pbkdf2.Key(sha256.New, password, salt, int(iterations), defaultKeyBytes)
	if err != nil {
		return PasswordRecord{}, err
	}
	defer zero(digest)
	record := PasswordRecord{
		Algorithm:  hashAlgorithmPBKDF2SHA256,
		SaltB64:    base64.StdEncoding.EncodeToString(salt),
		HashB64:    base64.StdEncoding.EncodeToString(digest),
		Iterations: int(iterations),
		KeyLen:     defaultKeyBytes,
		Revision:   revision,
	}
	return record, nil
}

// Verify reports whether password matches the stored record. It re-derives with
// the record's own parameters so a work-factor upgrade does not break login.
func (r PasswordRecord) Verify(password string) bool {
	if r.Algorithm != hashAlgorithmPBKDF2SHA256 || r.Iterations <= 0 || r.KeyLen <= 0 || r.KeyLen > 1024 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(r.SaltB64)
	if err != nil || len(salt) < 8 {
		return false
	}
	expected, err := base64.StdEncoding.DecodeString(r.HashB64)
	if err != nil || len(expected) != r.KeyLen {
		return false
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, r.Iterations, r.KeyLen)
	if err != nil {
		return false
	}
	defer zero(derived)
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

// Line renders the frozen admin.pbkdf2 line:
// pbkdf2_sha256$<iterations>$<salt_b64>$<key_b64>
func (r PasswordRecord) Line() (string, error) {
	if !r.Valid() {
		return "", ErrPasswordRecordInvalid
	}
	return fmt.Sprintf("%s$%d$%s$%s", hashAlgorithmPBKDF2SHA256, r.Iterations, r.SaltB64, r.HashB64), nil
}

// ParsePasswordLine parses the frozen admin.pbkdf2 line format.
func ParsePasswordLine(line string) (PasswordRecord, error) {
	fields := strings.Split(strings.TrimSpace(line), "$")
	if len(fields) != 4 {
		return PasswordRecord{}, ErrPasswordRecordInvalid
	}
	if fields[0] != hashAlgorithmPBKDF2SHA256 {
		return PasswordRecord{}, ErrPasswordRecordInvalid
	}
	iterations, err := strconv.Atoi(fields[1])
	if err != nil || iterations <= 0 {
		return PasswordRecord{}, ErrPasswordRecordInvalid
	}
	record := PasswordRecord{
		Algorithm:  hashAlgorithmPBKDF2SHA256,
		Iterations: iterations,
		SaltB64:    fields[2],
		HashB64:    fields[3],
		KeyLen:     defaultKeyBytes,
	}
	if !record.Valid() {
		return PasswordRecord{}, ErrPasswordRecordInvalid
	}
	return record, nil
}

// Valid reports whether the record is structurally usable.
func (r PasswordRecord) Valid() bool {
	if r.Algorithm != hashAlgorithmPBKDF2SHA256 || r.Iterations <= 0 || r.KeyLen <= 0 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(r.SaltB64)
	if err != nil || len(salt) < 8 {
		return false
	}
	hash, err := base64.StdEncoding.DecodeString(r.HashB64)
	return err == nil && len(hash) == r.KeyLen
}

// HashToken returns the versioned SHA-256 token hash (sha256-v1$<hex>).
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return bootstrapHashV1 + "$" + hex.EncodeToString(sum[:])
}

// DummyVerify burns approximately the same work as a real verification so an
// unknown/unavailable principal is not distinguishable by latency.
func DummyVerify(password string) {
	record := PasswordRecord{
		Algorithm:  hashAlgorithmPBKDF2SHA256,
		SaltB64:    "MDEyMzQ1Njc4OWFiY2RlZg==",
		HashB64:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Iterations: DefaultPasswordIterations,
		KeyLen:     32,
	}
	_ = record.Verify(password)
}

func zero(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
