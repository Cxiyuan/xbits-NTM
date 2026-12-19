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
// certificate-chain verification and a SHA-256 pin over the leaf certificate's
// DER bytes (cert.Raw). A missing or malformed pin is fatal; there is no
// insecure or plaintext fallback, and SNI, hostname and SPKI are never
// substituted for the pin.
//
// Transition for #117/#116: #116 (poc/platform-trust) owns LeafSHA256 as the
// single authority. Until #116 merges, this package contains the only local
// implementation; after #116 merges, PinnedTLSConfig must import that package
// and delete LeafDERSHA256. There is deliberately no second SPKI path here.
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
			got, err := LeafDERSHA256(state.PeerCertificates[0])
			if err != nil {
				return err
			}
			if !constantTimeHexEqual(got, pin) {
				return failDetail(CodeTLSPinMismatch, "leaf_der_sha256", "leaf_der_sha256")
			}
			return nil
		},
	}
	return cfg, nil
}

// requirePinnedTLSConfig rejects nil, insecure, or verifier-less TLS configs at
// every client/enrollment constructor. Only PinnedTLSConfig (or an equivalent
// connection verifier) may be used; there is no unpinned HTTPS path.
func requirePinnedTLSConfig(cfg *tls.Config) error {
	if cfg == nil {
		return fail(CodeTLSRequired, "tls")
	}
	if cfg.InsecureSkipVerify {
		return failDetail(CodeTLSPinInvalid, "tls", "insecure_skip_verify")
	}
	if cfg.VerifyConnection == nil && cfg.VerifyPeerCertificate == nil {
		return failDetail(CodeTLSPinInvalid, "tls", "pin_verifier_required")
	}
	return nil
}

// LeafDERSHA256 returns lowercase SHA-256 hex of the complete leaf
// certificate DER bytes (cert.Raw), matching #116 platformtrust.LeafSHA256.
// It is the sole pin primitive in this package.
func LeafDERSHA256(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return "", failDetail(CodeTLSPinMismatch, "leaf_der_sha256", "no_der")
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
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
