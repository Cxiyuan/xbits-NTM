// Package platformtrust is the single TLS verification boundary for every
// outbound platform connection (Kafka, MinIO and the platform API).
//
// The owner accepted the following risk explicitly: this package verifies only
// that the leaf certificate's IP SAN list contains the operator-configured IP
// literal. It does not verify the certificate chain, a fingerprint/SPKI, or the
// remote address. Any certificate that carries the configured IP SAN is
// accepted, including a self-signed one. Certificate validity dates are still
// enforced, and plaintext/non-TLS transports are refused.
package platformtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Stable error codes returned by the verifier. probe_tls_san_mismatch is the
// required, explicit code for a certificate whose SAN IP list does not contain
// the configured platform IP.
const (
	CodeProbeTLSSANMismatch     = "probe_tls_san_mismatch"
	CodeProbeTLSCertificate     = "probe_tls_certificate_missing"
	CodeProbeTLSExpired         = "probe_tls_cert_expired"
	CodeProbeTLSNotYetValid     = "probe_tls_cert_not_yet_valid"
	CodeProbeTLSRequired        = "probe_tls_required"
	CodeInvalidPlatformIP       = "invalid_platform_ip"
	CodePlatformIPNotConfigured = "platform_ip_not_configured"
	CodePlatformTLSConnection   = "platform_tls_connection_failed"
)

// Error is a verifier failure with a stable machine-readable code.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Code + ": " + e.Message
}

// Is matches sentinel errors by code so callers can use errors.Is while still
// receiving a detailed message.
func (e *Error) Is(target error) bool {
	other, ok := target.(*Error)
	return ok && other != nil && other.Code == e.Code
}

func newError(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Sentinel errors for errors.Is checks.
var (
	ErrSANMismatch      = &Error{Code: CodeProbeTLSSANMismatch, Message: "certificate SAN IP list does not contain the configured platform IP"}
	ErrExpired          = &Error{Code: CodeProbeTLSExpired, Message: "platform certificate is expired"}
	ErrNotYetValid      = &Error{Code: CodeProbeTLSNotYetValid, Message: "platform certificate is not yet valid"}
	ErrNoCertificate    = &Error{Code: CodeProbeTLSCertificate, Message: "platform TLS peer presented no certificate"}
	ErrTLSRequired      = &Error{Code: CodeProbeTLSRequired, Message: "platform egress requires TLS"}
	ErrInvalidIP        = &Error{Code: CodeInvalidPlatformIP, Message: "platform IP must be an IPv4 or IPv6 literal"}
	ErrPlatformIPNotSet = &Error{Code: CodePlatformIPNotConfigured, Message: "platform IP is not configured; platform egress is refused"}
	ErrTLSConnection    = &Error{Code: CodePlatformTLSConnection, Message: "platform TLS connection failed"}
)

// CodeOf returns the stable code of err, or "" when err is not a verifier error.
func CodeOf(err error) string {
	var verifierErr *Error
	if errors.As(err, &verifierErr) && verifierErr != nil {
		return verifierErr.Code
	}
	return ""
}

// Verifier is the only TLS client configuration allowed to reach the platform.
// It holds a normalized IP literal; there is no insecure or plaintext mode.
type Verifier struct {
	ip     netip.Addr
	source Source
	now    func() time.Time

	dial func(context.Context, string, string) (net.Conn, error)
}

// NewVerifier builds a verifier for one operator-configured IP literal. The IP
// is normalized with netip so IPv6 case/compression differences compare equal.
func NewVerifier(platformIP string) (*Verifier, error) {
	normalized, err := ParsePlatformIP(platformIP)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &Verifier{
		ip:   normalized,
		now:  func() time.Time { return time.Now().UTC() },
		dial: dialer.DialContext,
	}, nil
}

// ParsePlatformIP validates and canonicalizes an operator-supplied IP literal.
// Zone-scoped addresses are rejected: a platform target must be routable by its
// literal value alone.
func ParsePlatformIP(value string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return netip.Addr{}, ErrPlatformIPNotSet
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, ErrInvalidIP
	}
	addr = addr.Unmap()
	if err := ValidateAddressClass(addr); err != nil {
		return netip.Addr{}, err
	}
	return addr, nil
}

// NewVerifierWithSource builds a verifier that reads the current platform IP
// from source for every new TLS handshake. A nil source fails closed.
func NewVerifierWithSource(source Source) (*Verifier, error) {
	if source == nil {
		return nil, ErrPlatformIPNotSet
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &Verifier{
		source: source,
		now:    func() time.Time { return time.Now().UTC() },
		dial:   dialer.DialContext,
	}, nil
}

// NewStrictFileVerifier uses the connector's fail-closed file checks
// (regular/non-symlink/owner/group/mode).
func NewStrictFileVerifier(path string) (*Verifier, error) {
	return NewVerifierWithSource(&FileSource{
		Path:          path,
		RequireSecure: true,
		ExpectedUID:   uint32(os.Geteuid()),
		ExpectedGID:   uint32(os.Getegid()),
	})
}

// SetDialer overrides the TCP dial function (test seam and custom transports).
func (v *Verifier) SetDialer(dial func(context.Context, string, string) (net.Conn, error)) {
	if v != nil {
		v.dial = dial
	}
}

// PlatformIP returns the canonical current IP.
func (v *Verifier) PlatformIP() string {
	if v == nil {
		return ""
	}
	if v.source != nil {
		value, err := v.source.Current(context.Background())
		if err != nil {
			return ""
		}
		return value
	}
	return v.ip.String()
}

func (v *Verifier) currentIP(ctx context.Context) (netip.Addr, error) {
	if v == nil {
		return netip.Addr{}, ErrTLSConnection
	}
	if v.source != nil {
		value, err := v.source.Current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return ParsePlatformIP(value)
	}
	if !v.ip.IsValid() {
		return netip.Addr{}, ErrPlatformIPNotSet
	}
	return v.ip, nil
}

// TLSConfig returns the only TLS client configuration for platform egress.
//
// InsecureSkipVerify is deliberately enabled because chain and fingerprint
// verification are out of scope by owner decision. VerifyConnection still
// enforces the IP SAN and the certificate validity window on every handshake,
// including resumed sessions. The name is a Go TLS implementation detail and
// does not mean verification is skipped.
func (v *Verifier) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // SAN-only rule; see package documentation.
		// VerifyConnection, not VerifyPeerCertificate: Go calls it for resumed
		// sessions as well, so a certificate cannot bypass the SAN rule just by
		// resuming a TLS session after the configured IP changed.
		VerifyConnection: func(state tls.ConnectionState) error {
			return v.VerifyConnection(state)
		},
	}
}

// VerifyConnection enforces the single platform TLS rule on every handshake,
// including session resumption. Only x509.Certificate.IPAddresses is consulted:
// DNS SANs that look like an IP and the legacy CommonName never participate.
func (v *Verifier) VerifyConnection(state tls.ConnectionState) error {
	if v == nil {
		return ErrTLSConnection
	}
	if state.Version < tls.VersionTLS12 {
		return newError(ErrTLSRequired.Code, "platform egress requires TLS >= 1.2, got %#x", state.Version)
	}
	if len(state.PeerCertificates) == 0 {
		return ErrNoCertificate
	}
	return v.VerifyCertificate(state.PeerCertificates[0])
}

// VerifyCertificate enforces the rule against an already parsed leaf using the
// current source value. The chain is never built or validated.
func (v *Verifier) VerifyCertificate(cert *x509.Certificate) error {
	if v == nil {
		return ErrTLSConnection
	}
	if cert == nil {
		return ErrNoCertificate
	}
	ip, err := v.currentIP(context.Background())
	if err != nil {
		if CodeOf(err) != "" {
			return err
		}
		return newError(CodeProbeTLSCertificate, "platform IP source: %v", err)
	}
	now := time.Now().UTC()
	if v.now != nil {
		now = v.now().UTC()
	}
	if now.Before(cert.NotBefore.UTC()) {
		return newError(ErrNotYetValid.Code, "certificate NotBefore %s is after now %s", cert.NotBefore.UTC().Format(time.RFC3339), now.Format(time.RFC3339))
	}
	if now.After(cert.NotAfter.UTC()) {
		return newError(ErrExpired.Code, "certificate NotAfter %s is before now %s", cert.NotAfter.UTC().Format(time.RFC3339), now.Format(time.RFC3339))
	}
	var sans []string
	for _, rawIP := range cert.IPAddresses {
		addr, ok := netip.AddrFromSlice(rawIP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		sans = append(sans, addr.String())
		if addr == ip {
			return nil
		}
	}
	return newError(ErrSANMismatch.Code, "certificate SAN IPs %v do not include configured IP %s", sans, ip.String())
}

// DialTLSContext always performs a TLS handshake. A plaintext listener cannot
// satisfy it, so a non-TLS platform endpoint fails instead of silently carrying
// data.
func (v *Verifier) DialTLSContext(ctx context.Context, network, address string) (net.Conn, error) {
	if v == nil {
		return nil, ErrTLSConnection
	}
	dial := v.dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	raw, err := dial(ctx, network, address)
	if err != nil {
		return nil, newError(ErrTLSConnection.Code, "dial %s: %v", address, err)
	}
	tlsConn := tls.Client(raw, v.TLSConfig())
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		if code := CodeOf(err); code != "" {
			return nil, err
		}
		return nil, newError(ErrTLSConnection.Code, "TLS handshake with %s failed: %v", address, err)
	}
	return tlsConn, nil
}

// HTTPClient returns an HTTP client whose only transport is the verifier.
// Redirects are refused so a platform response cannot move egress to another
// host outside the inspected TLS connection.
func (v *Verifier) HTTPClient() *http.Client {
	base := &http.Transport{
		Proxy:               nil,
		DialTLSContext:      v.DialTLSContext,
		TLSClientConfig:     v.TLSConfig(),
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        16,
		IdleConnTimeout:     90 * time.Second,
	}
	return &http.Client{
		Transport: schemeTransport{base: base},
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("platform HTTP redirects are refused")
		},
	}
}

type schemeTransport struct{ base http.RoundTripper }

func (t schemeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || request.URL.Scheme != "https" {
		return nil, ErrTLSRequired
	}
	if request.URL.User != nil {
		return nil, errors.New("platform URL must not carry credentials")
	}
	return t.base.RoundTrip(request)
}
