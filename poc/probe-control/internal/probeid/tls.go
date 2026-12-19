package probeid

import (
	"crypto/tls"
	"net/url"
	"strings"

	platformtls "github.com/Cxiyuan/xbits-NTM/poc/platform-tls"
)

// BaseControlPath is the frozen platform control prefix. Clients, mock
// verifiers, tests and documentation all use this exact path; no reverse proxy
// rewrite is part of the contract.
const BaseControlPath = "/v1/probe-control/v1"

// PlatformTLSConfig returns the shared SAN-IP-only verifier configuration. The
// old leaf-DER/SPKI pin is deleted: there is exactly one platform TLS decision
// implementation in poc/platform-tls, used by Kafka, MinIO, the platform API and
// this probe-control transport.
func PlatformTLSConfig(platformIP string) (*tls.Config, error) {
	verifier, err := platformtls.NewVerifier(platformIP)
	if err != nil {
		return nil, failWrap(CodeTLSRequired, "platform_ip", err)
	}
	return verifier.TLSConfig(), nil
}

// requirePlatformTLSConfig rejects nil or verifier-less TLS configurations at
// every client/enrollment constructor. Shared verifier configs deliberately set
// InsecureSkipVerify (chain/fingerprint are not checked); the presence of
// VerifyConnection is the fail-closed marker.
func requirePlatformTLSConfig(cfg *tls.Config) error {
	if cfg == nil {
		return fail(CodeTLSRequired, "tls")
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		return failDetail(CodeTLSRequired, "tls", "min_tls_1_2")
	}
	if cfg.VerifyConnection == nil {
		return failDetail(CodeTLSVerifierInvalid, "tls", "platform_verifier_required")
	}
	return nil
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
