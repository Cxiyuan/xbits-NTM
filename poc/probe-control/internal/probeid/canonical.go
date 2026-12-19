package probeid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

const (
	SignatureVersion = "v1"

	HeaderProbeID    = "X-Xbits-Probe-Id"
	HeaderKeyID      = "X-Xbits-Key-Id"
	HeaderTimestamp  = "X-Xbits-Timestamp"
	HeaderRequestSeq = "X-Xbits-Request-Seq"
	HeaderSignature  = "X-Xbits-Signature"
)

// RequestHeaders is the exact signed header set. No cookie, bearer token,
// client certificate or HMAC header is used.
type RequestHeaders struct {
	ProbeID    string
	KeyID      string
	Timestamp  string
	RequestSeq string
	Signature  string
}

// Set writes the five frozen headers to h, replacing prior values.
func (r RequestHeaders) Set(h http.Header) {
	h.Set(HeaderProbeID, r.ProbeID)
	h.Set(HeaderKeyID, r.KeyID)
	h.Set(HeaderTimestamp, r.Timestamp)
	h.Set(HeaderRequestSeq, r.RequestSeq)
	h.Set(HeaderSignature, r.Signature)
}

// FromHeader extracts the exact header set. Missing or duplicate values fail:
// net/http canonicalises names and Header.Get returns the first value, so a
// duplicate is rejected explicitly.
func FromHeader(h http.Header) (RequestHeaders, error) {
	values := func(name string) (string, error) {
		all := h.Values(name)
		if len(all) != 1 || all[0] == "" {
			return "", fail(CodeSignatureInvalid, strings.ToLower(name))
		}
		return all[0], nil
	}
	var out RequestHeaders
	var err error
	if out.ProbeID, err = values(HeaderProbeID); err != nil {
		return RequestHeaders{}, err
	}
	if out.KeyID, err = values(HeaderKeyID); err != nil {
		return RequestHeaders{}, err
	}
	if out.Timestamp, err = values(HeaderTimestamp); err != nil {
		return RequestHeaders{}, err
	}
	if out.RequestSeq, err = values(HeaderRequestSeq); err != nil {
		return RequestHeaders{}, err
	}
	if out.Signature, err = values(HeaderSignature); err != nil {
		return RequestHeaders{}, err
	}
	return out, nil
}

// CanonicalRequest returns the exact signed string:
//
//	v1\nMETHOD\npath?query\nprobe_id\nkey_id\ntimestamp\nrequest_seq\nsha256(body)
//
// timestamp is RFC3339 UTC at second precision (for example
// 2026-12-19T03:05:43Z). body_hash is lowercase SHA-256 hex of the exact body
// bytes, including the empty body.
func CanonicalRequest(method, pathAndQuery, probeID, keyID string, timestamp time.Time, requestSeq uint64, body []byte) (string, error) {
	if method != http.MethodGet && method != http.MethodPost {
		return "", fail(CodeConfig, "method")
	}
	if pathAndQuery == "" || !strings.HasPrefix(pathAndQuery, "/") || strings.ContainsAny(pathAndQuery, "\r\n") {
		return "", fail(CodeConfig, "path")
	}
	if probeID == "" || keyID == "" || strings.ContainsAny(probeID, "\r\n") || strings.ContainsAny(keyID, "\r\n") {
		return "", fail(CodeConfig, "identity")
	}
	if requestSeq == 0 {
		return "", fail(CodeConfig, "request_seq")
	}
	sum := sha256.Sum256(body)
	bodyHash := hex.EncodeToString(sum[:])
	return strings.Join([]string{
		SignatureVersion,
		method,
		pathAndQuery,
		probeID,
		keyID,
		formatTimestamp(timestamp),
		formatDecimal(requestSeq),
		bodyHash,
	}, "\n"), nil
}

// BodySHA256 returns lowercase SHA-256 hex for the exact body bytes.
func BodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// SignCanonical returns base64 standard Ed25519 signature for canonical bytes.
func SignCanonical(privateKey ed25519.PrivateKey, canonical string) string {
	sig := ed25519.Sign(privateKey, []byte(canonical))
	return base64.StdEncoding.EncodeToString(sig)
}

// VerifyCanonicalSignature verifies a base64 standard Ed25519 signature.
func VerifyCanonicalSignature(publicKey ed25519.PublicKey, canonical, signature string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(raw) != ed25519.SignatureSize || len(publicKey) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(publicKey, []byte(canonical), raw)
}

// SignRequest builds the complete signed header set for one request.
func SignRequest(privateKey ed25519.PrivateKey, probeID, keyID, method, pathAndQuery string, timestamp time.Time, requestSeq uint64, body []byte) (RequestHeaders, error) {
	canonical, err := CanonicalRequest(method, pathAndQuery, probeID, keyID, timestamp, requestSeq, body)
	if err != nil {
		return RequestHeaders{}, err
	}
	return RequestHeaders{
		ProbeID:    probeID,
		KeyID:      keyID,
		Timestamp:  formatTimestamp(timestamp),
		RequestSeq: formatDecimal(requestSeq),
		Signature:  SignCanonical(privateKey, canonical),
	}, nil
}

// VerifyRequestSignature parses headers, rebuilds the canonical string and
// verifies the Ed25519 signature. Body is the exact received body.
func VerifyRequestSignature(publicKey ed25519.PublicKey, method, pathAndQuery string, h http.Header, body []byte) (RequestHeaders, error) {
	headers, err := FromHeader(h)
	if err != nil {
		return RequestHeaders{}, err
	}
	ts, err := parseTimestamp(headers.Timestamp)
	if err != nil {
		return RequestHeaders{}, err
	}
	seq, err := parseDecimal(headers.RequestSeq)
	if err != nil {
		return RequestHeaders{}, fail(CodeSignatureInvalid, "request_seq")
	}
	canonical, err := CanonicalRequest(method, pathAndQuery, headers.ProbeID, headers.KeyID, ts, seq, body)
	if err != nil {
		return RequestHeaders{}, err
	}
	if !VerifyCanonicalSignature(publicKey, canonical, headers.Signature) {
		return RequestHeaders{}, fail(CodeSignatureInvalid, "signature")
	}
	return headers, nil
}
