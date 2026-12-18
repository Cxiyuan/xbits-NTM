package probeid

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/url"
	"strings"
)

// BaseControlPath is the frozen platform control prefix. Clients, mock
// verifiers, tests and documentation all use this exact path; no reverse proxy
// rewrite is part of the contract.
const BaseControlPath = "/v1/probe-control/v1"

// PinnedTLSConfig returns a TLS client configuration that requires normal
// certificate-chain verification and a SHA-256 SPKI pin. A missing or malformed
// pin is fatal; there is no insecure or plaintext fallback.
func PinnedTLSConfig(pinSHA256Hex string, roots *x509.CertPool) (*tls.Config, error) {
	pin := strings.ToLower(strings.TrimSpace(pinSHA256Hex))
	if len(pin) != 64 {
		return nil, fail(CodeTLSPinInvalid, "pin")
	}
	if _, err := hex.DecodeString(pin); err != nil {
		return nil, fail(CodeTLSPinInvalid, "pin")
	}
	if roots == nil {
		system, err := x509.SystemCertPool()
		if err != nil {
			return nil, failWrap(CodeTLSPinInvalid, "roots", err)
		}
		roots = system
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return fail(CodeTLSPinMismatch, "certificate")
			}
			got := SPKISHA256(state.PeerCertificates[0])
			if !constantTimeHexEqual(got, pin) {
				return fail(CodeTLSPinMismatch, "spki_sha256")
			}
			return nil
		},
	}
	return cfg, nil
}

// SPKISHA256 returns lowercase SHA-256 hex of the certificate's
// SubjectPublicKeyInfo. Pinning the SPKI survives certificate renewal with the
// same key material.
func SPKISHA256(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func constantTimeHexEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// ParseHTTPSBaseURL validates the platform base URL. Only https is accepted;
// userinfo, fragments and query strings are rejected. The path must be exactly
// BaseControlPath (or empty, which is normalised to BaseControlPath).
func ParseHTTPSBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Opaque != "" {
		return nil, fail(CodeTLSRequired, "base_url")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	if u.Path == "" {
		u.Path = BaseControlPath
	}
	if u.Path != BaseControlPath {
		return nil, failDetail(CodeConfig, "base_url.path", "must_be_"+BaseControlPath)
	}
	return u, nil
}

// JoinControlPath appends an endpoint below BaseControlPath and rejects
// traversal or absolute paths. The result is the exact path?query signed by the
// client.
func JoinControlPath(endpoint, rawQuery string) (string, error) {
	if endpoint == "" || !strings.HasPrefix(endpoint, "/") || strings.Contains(endpoint, "..") || strings.ContainsAny(endpoint, "\r\n") {
		return "", fail(CodeConfig, "endpoint")
	}
	if rawQuery != "" && strings.ContainsAny(rawQuery, "\r\n") {
		return "", fail(CodeConfig, "query")
	}
	path := BaseControlPath + endpoint
	if rawQuery != "" {
		path += "?" + rawQuery
	}
	return path, nil
}
