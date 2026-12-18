package platformtrust

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Verifier owns the only TLS configuration allowed to reach the platform. It is
// constructed from a bound Trust record; there is no zero-value or
// skip-verification mode.
type Verifier struct {
	trust Trust
	leaf  *x509.Certificate
	roots *x509.CertPool
	// now is injectable for tests; production always uses time.Now.
	now func() time.Time
	// dial is injectable for tests; production uses net.Dialer.
	dial func(context.Context, string, string) (net.Conn, error)
	// lookup resolves a broker hostname so a DNS answer that is not the pinned
	// platform IP can never be dialed.
	lookup func(context.Context, string) ([]netip.Addr, error)
}

// NewVerifier validates the trust record and prepares the pinned leaf as the
// only trusted root.
func NewVerifier(trust Trust) (*Verifier, error) {
	leaf, err := trust.Certificate()
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &Verifier{
		trust: trust,
		leaf:  leaf,
		roots: roots,
		now:   time.Now,
		dial:  dialer.DialContext,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}, nil
}

// Trust returns a copy of the bound record.
func (v *Verifier) Trust() Trust {
	if v == nil {
		return Trust{}
	}
	copied := v.trust
	copied.SANs = append([]string(nil), v.trust.SANs...)
	return copied
}

// TLSConfig returns the TLS client configuration for the platform. The pinned
// leaf is the only root, ServerName is the literal platform IP (so standard
// hostname verification checks the IP SAN), and VerifyConnection re-checks the
// pin, the chain, the SAN and the recorded validity window. InsecureSkipVerify
// is never set.
func (v *Verifier) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: v.trust.PlatformIP,
		RootCAs:    v.roots,
		// No client certificate: the platform egress trust is server
		// authentication only. mTLS ingress is a separate workstream.
		VerifyConnection: func(state tls.ConnectionState) error {
			return v.VerifyPeer(state, nil)
		},
	}
}

// VerifyPeer enforces the complete platform egress constraint set. remote may
// be nil when the caller cannot supply the transport address (the dial path
// always supplies it). Every failure is fail-closed and names the violated
// constraint.
func (v *Verifier) VerifyPeer(state tls.ConnectionState, remote net.Addr) error {
	if v == nil {
		return ErrNoTrust
	}
	if state.Version < tls.VersionTLS12 {
		return fmt.Errorf("platform egress requires TLS >= 1.2, got %#x", state.Version)
	}
	if remote != nil {
		remoteIP, err := addrIP(remote)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrRemoteIPMismatch, err)
		}
		if remoteIP != v.trust.PlatformIP {
			return fmt.Errorf("%w: remote %s, bound %s", ErrRemoteIPMismatch, remoteIP, v.trust.PlatformIP)
		}
	}
	if len(state.PeerCertificates) == 0 {
		return errors.New("platform TLS peer presented no certificate")
	}
	leaf := state.PeerCertificates[0]
	presented, err := LeafSHA256(leaf)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(presented), []byte(v.trust.LeafSHA256)) != 1 {
		return fmt.Errorf("%w: presented %s, pinned %s", ErrPinMismatch, presented, v.trust.LeafSHA256)
	}
	now := v.now().UTC()
	if !v.trust.ValidNow(now) {
		return fmt.Errorf("%w: %s outside [%s, %s]", ErrTrustExpired, now.Format(time.RFC3339), v.trust.NotBefore.Format(time.RFC3339), v.trust.NotAfter.Format(time.RFC3339))
	}
	// Standard chain and IP SAN verification against the pinned leaf as the
	// only root. This is deliberately not skipped: the pin selects the root,
	// it does not replace hostname and validity checks.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       v.roots,
		CurrentTime: now,
		DNSName:     v.trust.PlatformIP,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrSANMismatch, err)
	}
	if err := leaf.VerifyHostname(v.trust.PlatformIP); err != nil {
		return fmt.Errorf("%w: %v", ErrSANMismatch, err)
	}
	if !containsString(v.trust.SANs, "IP:"+v.trust.PlatformIP) {
		return fmt.Errorf("%w: IP:%s", ErrSANMismatch, v.trust.PlatformIP)
	}
	return nil
}

// ReloadingVerifier follows the root-owned trust record across rebinds. Every
// new egress connection re-reads the record, so a revoke makes all platform
// egress fail closed immediately and a new binding takes effect without a
// process restart. A missing or malformed record is never cached as trusted.
type ReloadingVerifier struct {
	path string
	mu   sync.RWMutex
	// current is nil while no valid trust record is bound.
	current *Verifier
}

// NewReloadingVerifier requires a valid record at startup; afterwards each new
// connection reloads the record.
func NewReloadingVerifier(path string) (*ReloadingVerifier, error) {
	reloading := &ReloadingVerifier{path: path}
	if err := reloading.refresh(); err != nil {
		return nil, err
	}
	return reloading, nil
}

func (r *ReloadingVerifier) refresh() error {
	trust, err := Load(r.path)
	if err != nil {
		r.mu.Lock()
		r.current = nil
		r.mu.Unlock()
		return err
	}
	r.mu.RLock()
	existing := r.current
	stale := existing == nil || !existing.Trust().SamePeer(trust)
	r.mu.RUnlock()
	if !stale {
		return nil
	}
	verifier, err := NewVerifier(trust)
	if err != nil {
		r.mu.Lock()
		r.current = nil
		r.mu.Unlock()
		return err
	}
	r.mu.Lock()
	r.current = verifier
	r.mu.Unlock()
	return nil
}

// Current returns the active verifier, or ErrNoTrust when the record is absent.
func (r *ReloadingVerifier) Current() (*Verifier, error) {
	if err := r.refresh(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.current == nil {
		return nil, ErrNoTrust
	}
	return r.current, nil
}

// CheckEndpoint validates the endpoint against the current record.
func (r *ReloadingVerifier) CheckEndpoint(ctx context.Context, addr string) error {
	verifier, err := r.Current()
	if err != nil {
		return err
	}
	return verifier.CheckEndpoint(ctx, addr)
}

// DialContext reloads the record, then dials with the current pin.
func (r *ReloadingVerifier) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	verifier, err := r.Current()
	if err != nil {
		return nil, err
	}
	return verifier.DialContext(ctx, network, addr)
}

// TLSConfig returns the current configuration. The dial path always reloads, so
// this is only a snapshot for callers that need a tls.Config value.
func (r *ReloadingVerifier) TLSConfig() *tls.Config {
	verifier, err := r.Current()
	if err != nil {
		return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: r.trustIP()}
	}
	return verifier.TLSConfig()
}

func (r *ReloadingVerifier) trustIP() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.current == nil {
		return ""
	}
	return r.current.Trust().PlatformIP
}

// CheckEndpoint validates that host:port is the bound platform endpoint without
// opening a connection. It is used at configuration time so a wrong broker
// address fails before any data exists.
func (v *Verifier) CheckEndpoint(ctx context.Context, addr string) error {
	_, err := v.resolveTarget(ctx, "tcp", addr)
	return err
}

// DialContext resolves the requested endpoint under the fixed-IP rule, then
// dials and completes a verified TLS handshake. The returned connection is
// always TLS; callers cannot obtain a plaintext platform connection from this
// package.
func (v *Verifier) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if v == nil {
		return nil, ErrNoTrust
	}
	target, err := v.resolveTarget(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	raw, err := v.dial(ctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("dial platform %s: %w", target, err)
	}
	config := v.tlsConfigFor(raw.RemoteAddr())
	tlsConn := tls.Client(raw, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("platform TLS handshake with %s failed: %w", target, err)
	}
	return tlsConn, nil
}

// DialTLSContext is an alias used by net/http transports; the trust decision is
// identical because there is only one dial path.
func (v *Verifier) DialTLSContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return v.DialContext(ctx, network, addr)
}

// resolveTarget enforces the fixed-IP rule. The returned dial target is always
// the literal platform IP and port, so a DNS answer or a hostname in the broker
// list can never redirect the connection: a hostname is accepted only when
// every address it resolves to is the bound platform IP, and the literal IP is
// what is dialed.
func (v *Verifier) resolveTarget(ctx context.Context, network, addr string) (string, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return "", fmt.Errorf("platform egress only supports tcp, got %q", network)
	}
	if v == nil {
		return "", ErrNoTrust
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("platform endpoint must be host:port: %w", err)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", errors.New("platform endpoint port must be 1..65535")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errors.New("platform endpoint host is required")
	}
	if parsed, err := netip.ParseAddr(host); err == nil {
		parsed = parsed.Unmap()
		if parsed.String() != v.trust.PlatformIP {
			return "", fmt.Errorf("%w: endpoint host %s, bound %s", ErrRemoteIPMismatch, parsed, v.trust.PlatformIP)
		}
		return net.JoinHostPort(v.trust.PlatformIP, port), nil
	}
	addresses, err := v.lookup(ctx, host)
	if err != nil {
		return "", fmt.Errorf("resolve platform endpoint %q: %w", host, err)
	}
	if len(addresses) == 0 {
		return "", fmt.Errorf("platform endpoint %q resolved to no addresses", host)
	}
	for _, resolved := range addresses {
		if resolved.Unmap().String() != v.trust.PlatformIP {
			return "", fmt.Errorf("%w: %q resolved to %s, bound %s", ErrRemoteIPMismatch, host, resolved, v.trust.PlatformIP)
		}
	}
	return net.JoinHostPort(v.trust.PlatformIP, port), nil
}

func (v *Verifier) tlsConfigFor(remote net.Addr) *tls.Config {
	config := v.TLSConfig()
	config.VerifyConnection = func(state tls.ConnectionState) error {
		return v.VerifyPeer(state, remote)
	}
	return config
}

// addrIP extracts the numeric IP from a net.Addr without ever trusting the
// hostname form.
func addrIP(remote net.Addr) (string, error) {
	switch value := remote.(type) {
	case *net.TCPAddr:
		if value.IP == nil {
			return "", errors.New("remote address has no IP")
		}
		if addr, ok := netip.AddrFromSlice(value.IP); ok {
			return addr.Unmap().String(), nil
		}
		return "", errors.New("remote address is not an IP")
	case *net.UDPAddr:
		if value.IP == nil {
			return "", errors.New("remote address has no IP")
		}
		if addr, ok := netip.AddrFromSlice(value.IP); ok {
			return addr.Unmap().String(), nil
		}
		return "", errors.New("remote address is not an IP")
	default:
		host, _, err := net.SplitHostPort(remote.String())
		if err != nil {
			return "", err
		}
		addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			return "", err
		}
		return addr.Unmap().String(), nil
	}
}
