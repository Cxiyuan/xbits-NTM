package probeid

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
)

// KeyPair is a probe-local Ed25519 identity. The private key never leaves the
// machine through this package: there is no String method, no JSON form and no
// logging helper for it.
type KeyPair struct {
	private ed25519.PrivateKey
}

// GenerateKeyPair creates a fresh Ed25519 key pair using crypto/rand.
func GenerateKeyPair() (KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, failWrap(CodeKeyGenerate, "rand", err)
	}
	if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize {
		return KeyPair{}, fail(CodeKeyGenerate, "length")
	}
	return KeyPair{private: append(ed25519.PrivateKey(nil), priv...)}, nil
}

// PrivateKey returns a copy for the signing call only. Callers must not log,
// serialise or pass it to another process.
func (k KeyPair) PrivateKey() ed25519.PrivateKey {
	out := make(ed25519.PrivateKey, len(k.private))
	copy(out, k.private)
	return out
}

// PublicKey returns the 32-byte Ed25519 public key.
func (k KeyPair) PublicKey() ed25519.PublicKey {
	if len(k.private) != ed25519.PrivateKeySize {
		return nil
	}
	pub := k.private.Public().(ed25519.PublicKey)
	return append(ed25519.PublicKey(nil), pub...)
}

// KeyID is the lowercase SHA-256 hex of the public key. It is also the
// enrollment key_id and is the only key identifier sent on the wire.
func (k KeyPair) KeyID() string { return KeyIDForPublicKey(k.PublicKey()) }

// PublicKeyBase64 is the base64 standard encoding of the raw 32-byte key.
func (k KeyPair) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(k.PublicKey())
}

// KeyIDForPublicKey derives the stable key id.
func KeyIDForPublicKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// PublicKeyFingerprintSHA256 is the same value as KeyID, named for enrollment
// responses and local binding records.
func PublicKeyFingerprintSHA256(pub ed25519.PublicKey) string {
	return KeyIDForPublicKey(pub)
}

// ParsePublicKey decodes a raw base64 standard Ed25519 public key.
func ParsePublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fail(CodeKeyMismatch, "public_key")
	}
	return ed25519.PublicKey(append([]byte(nil), raw...)), nil
}

// EncodePublicKey returns base64 standard for a raw public key.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// SavePrivateKey writes the raw 64-byte Ed25519 private key to path with mode
// 0600. The write is atomic and fsynced. It never writes the key anywhere else.
func SavePrivateKey(path string, k KeyPair) error {
	if len(k.private) != ed25519.PrivateKeySize {
		return fail(CodeKeyGenerate, "private_key")
	}
	if err := atomicWriteProtected(path, []byte(k.private)); err != nil {
		return failWrap(CodeKeyGenerate, "private_key.write", err)
	}
	return nil
}

// LoadPrivateKey reads a 0600 non-symlink raw Ed25519 private key.
func LoadPrivateKey(path string) (KeyPair, error) {
	data, err := readProtectedFile(path)
	if err != nil {
		return KeyPair{}, err
	}
	if len(data) != ed25519.PrivateKeySize {
		return KeyPair{}, failDetail(CodeKeyLoad, "private_key", "bad_length")
	}
	priv := ed25519.PrivateKey(append([]byte(nil), data...))
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return KeyPair{}, failDetail(CodeKeyLoad, "private_key", "bad_public_derivation")
	}
	return KeyPair{private: priv}, nil
}

// LoadOrCreatePrivateKey creates the key only when the file is absent. An
// existing unreadable/wrong-mode file fails closed; it is never overwritten.
func LoadOrCreatePrivateKey(path string) (KeyPair, bool, error) {
	if pathExists(path) {
		kp, err := LoadPrivateKey(path)
		return kp, false, err
	}
	kp, err := GenerateKeyPair()
	if err != nil {
		return KeyPair{}, false, err
	}
	if err := SavePrivateKey(path, kp); err != nil {
		return KeyPair{}, false, err
	}
	return kp, true, nil
}

// ErrPrivateKeyAbsent lets callers distinguish "not enrolled yet" from a bad
// key file without inspecting error strings.
var ErrPrivateKeyAbsent = errors.New("probe private key absent")

// IsPrivateKeyAbsent reports whether err is a missing key file.
func IsPrivateKeyAbsent(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrPrivateKeyAbsent)
}
