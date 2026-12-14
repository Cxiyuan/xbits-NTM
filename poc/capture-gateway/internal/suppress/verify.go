package suppress

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	ErrUnknownKeyID   = errors.New("unknown or revoked key_id")
	ErrInvalidSigAlg  = errors.New("sig_alg must be ed25519")
	ErrBadSignature   = errors.New("invalid ed25519 signature")
	ErrBadPublicKey   = errors.New("invalid ed25519 public key")
	ErrUnsupportedVal = errors.New("unsupported JSON value in canonicalization")
)

// CanonicalJSON is the draft RFC 8785 (JCS) canonicalizer used for signature
// input. It is deterministic for the JSON shapes allowed by
// xbits.suppress.v1 (objects, arrays, strings, booleans, null and integers).
//
// TODO(r3): confirm the final RFC 8785 byte details (notably ECMAScript number
// serialization for any non-integer input and lone-surrogate policy) with the
// main developer before enabling production verification. In this draft the
// schema forbids non-integer numbers, and a non-integer number is serialized
// with a best-effort strconv fallback rather than silently rounded.
func CanonicalJSON(value any) ([]byte, error) {
	var builder strings.Builder
	if err := writeCanonical(&builder, value); err != nil {
		return nil, err
	}
	return []byte(builder.String()), nil
}

func writeCanonical(builder *strings.Builder, value any) error {
	switch typed := value.(type) {
	case nil:
		builder.WriteString("null")
	case bool:
		if typed {
			builder.WriteString("true")
		} else {
			builder.WriteString("false")
		}
	case string:
		if err := writeJSONString(builder, typed); err != nil {
			return err
		}
	case json.Number:
		text := typed.String()
		if integerNumberPattern.MatchString(text) {
			if text == "-0" {
				text = "0"
			}
			builder.WriteString(text)
			return nil
		}
		// TODO(r3): exact ECMAScript Number::toString formatting per RFC 8785.
		floatValue, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return fmt.Errorf("invalid JSON number %q: %w", text, err)
		}
		builder.WriteString(strconv.FormatFloat(floatValue, 'g', -1, 64))
	case int:
		builder.WriteString(strconv.Itoa(typed))
	case int64:
		builder.WriteString(strconv.FormatInt(typed, 10))
	case uint64:
		builder.WriteString(strconv.FormatUint(typed, 10))
	case []any:
		builder.WriteByte('[')
		for index, item := range typed {
			if index > 0 {
				builder.WriteByte(',')
			}
			if err := writeCanonical(builder, item); err != nil {
				return err
			}
		}
		builder.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			return lessUTF16(keys[i], keys[j])
		})
		builder.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				builder.WriteByte(',')
			}
			if err := writeJSONString(builder, key); err != nil {
				return err
			}
			builder.WriteByte(':')
			if err := writeCanonical(builder, typed[key]); err != nil {
				return err
			}
		}
		builder.WriteByte('}')
	default:
		return fmt.Errorf("%w: %T", ErrUnsupportedVal, value)
	}
	return nil
}

func lessUTF16(a, b string) bool {
	au := utf16.Encode([]rune(a))
	bu := utf16.Encode([]rune(b))
	limit := len(au)
	if len(bu) < limit {
		limit = len(bu)
	}
	for i := 0; i < limit; i++ {
		if au[i] != bu[i] {
			return au[i] < bu[i]
		}
	}
	return len(au) < len(bu)
}

func writeJSONString(builder *strings.Builder, value string) error {
	if !utf8.ValidString(value) {
		return errors.New("invalid UTF-8 string")
	}
	builder.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			builder.WriteString(`\"`)
		case '\\':
			builder.WriteString(`\\`)
		case '\b':
			builder.WriteString(`\b`)
		case '\t':
			builder.WriteString(`\t`)
		case '\n':
			builder.WriteString(`\n`)
		case '\f':
			builder.WriteString(`\f`)
		case '\r':
			builder.WriteString(`\r`)
		default:
			if r < 0x20 {
				builder.WriteString(fmt.Sprintf(`\u%04x`, r))
			} else {
				builder.WriteRune(r)
			}
		}
	}
	builder.WriteByte('"')
	return nil
}

// SignatureInput returns UTF-8 bytes of "xbits.suppress.v1\n" concatenated
// with the RFC 8785 JCS bytes of the command object without "sig".
func SignatureInput(cmd *Command) []byte {
	if cmd == nil {
		return nil
	}
	input := make([]byte, 0, len(SigPrefix)+len(cmd.CanonicalWithoutSig))
	input = append(input, SigPrefix...)
	input = append(input, cmd.CanonicalWithoutSig...)
	return input
}

// Verifier verifies signed xbits.suppress.v1 commands using an allowlist of
// Ed25519 public keys keyed by key_id.
type Verifier struct {
	keys map[string]ed25519.PublicKey
}

// NewVerifier creates an empty key allowlist verifier.
func NewVerifier() *Verifier {
	return &Verifier{keys: make(map[string]ed25519.PublicKey)}
}

// AddPublicKey adds a trusted key_id -> Ed25519 public key binding.
func (v *Verifier) AddPublicKey(keyID string, publicKey ed25519.PublicKey) error {
	if keyID == "" {
		return errors.New("key_id must be non-empty")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return ErrBadPublicKey
	}
	copied := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(copied, publicKey)
	v.keys[keyID] = copied
	return nil
}

// LoadPublicKeyPEM adds a SPKI/PKIX PEM Ed25519 public key for key_id.
func (v *Verifier) LoadPublicKeyPEM(keyID string, pemBytes []byte) error {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return errors.New("no PEM block found")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}
	publicKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return ErrBadPublicKey
	}
	return v.AddPublicKey(keyID, publicKey)
}

// RevokeKey removes a key_id from the allowlist so future commands fail closed
// as signature_invalid.
func (v *Verifier) RevokeKey(keyID string) {
	delete(v.keys, keyID)
}

// Verify checks sig_alg, key_id allowlist, base64 signature length and the
// Ed25519 signature over SignatureInput(cmd).
func (v *Verifier) Verify(cmd *Command) error {
	if cmd == nil {
		return ErrBadSignature
	}
	if cmd.SigAlg != "ed25519" {
		return ErrInvalidSigAlg
	}
	publicKey, ok := v.keys[cmd.KeyID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownKeyID, cmd.KeyID)
	}
	signature, err := base64.StdEncoding.DecodeString(cmd.Sig)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: got %d bytes", ErrBadSignature, len(signature))
	}
	if !ed25519.Verify(publicKey, SignatureInput(cmd), signature) {
		return ErrBadSignature
	}
	return nil
}

// VerifyWithPublicKey is a helper for fixed test vectors.
func VerifyWithPublicKey(cmd *Command, publicKey ed25519.PublicKey) error {
	if cmd == nil {
		return ErrBadSignature
	}
	if cmd.SigAlg != "ed25519" {
		return ErrInvalidSigAlg
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return ErrBadPublicKey
	}
	signature, err := base64.StdEncoding.DecodeString(cmd.Sig)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: got %d bytes", ErrBadSignature, len(signature))
	}
	if !ed25519.Verify(publicKey, SignatureInput(cmd), signature) {
		return ErrBadSignature
	}
	return nil
}
