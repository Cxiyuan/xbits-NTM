package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func md5HexBytes(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// IntegrityKeySize is the frozen local integrity.key length (contract §6.1/A8):
// exactly 32 CSPRNG bytes. Every MAC generation, MAC verification, and key
// load entry point rejects any other length as an unavailable key.
const IntegrityKeySize = 32

func validateIntegrityKey(key []byte) *ValidationError {
	if len(key) != IntegrityKeySize {
		return fail(ERR_INTEGRITY_KEY_UNAVAILABLE, "integrity.key")
	}
	return nil
}

func hmacHexBytes(key, data []byte) string {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

func DomainSHA256Hex(domain string, v Value) (string, *ValidationError) {
	canon, err := Canonicalize(v)
	if err != nil {
		return "", err
	}
	return sha256HexBytes(append([]byte(domain), canon...)), nil
}

func DomainMD5Hex(domain string, v Value) (string, *ValidationError) {
	canon, err := Canonicalize(v)
	if err != nil {
		return "", err
	}
	return md5HexBytes(append([]byte(domain), canon...)), nil
}

func DomainHMACHex(key []byte, domain string, v Value) (string, *ValidationError) {
	if err := validateIntegrityKey(key); err != nil {
		return "", err
	}
	canon, err := Canonicalize(v)
	if err != nil {
		return "", err
	}
	return hmacHexBytes(key, append([]byte(domain), canon...)), nil
}

func decodeBase64Std(s string, length int) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != length {
		return nil, false
	}
	return b, true
}

func decodeBase64URLRaw(s string, length int) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(b) != length {
		return nil, false
	}
	return b, true
}

func verifyEd25519(publicKey, message, signature []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(publicKey), message, signature)
}

func signPreimage(domain string, withoutSignature Value) ([]byte, *ValidationError) {
	canon, err := Canonicalize(withoutSignature)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(domain)+len(canon))
	out = append(out, domain...)
	out = append(out, canon...)
	return out, nil
}

func constantHexEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return hmac.Equal([]byte(a), []byte(b))
}

func bytesEqual(a, b []byte) bool { return bytes.Equal(a, b) }
