package platformtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func testCertificate(t *testing.T, ips []net.IP, dns []string, commonName string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if notBefore.IsZero() {
		notBefore = time.Now().Add(-time.Hour)
	}
	if notAfter.IsZero() {
		notAfter = time.Now().Add(time.Hour)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           ips,
		DNSNames:              dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func handshake(t *testing.T, verifier *Verifier, certificate tls.Certificate) error {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer func() { _ = connection.Close() }()
		serverDone <- connection.(*tls.Conn).Handshake()
	}()
	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(raw, verifier.TLSConfig())
	defer func() { _ = client.Close() }()
	clientErr := client.Handshake()
	_ = client.Close()
	_ = <-serverDone
	return clientErr
}

func TestSANContainsConfiguredIPHandshakeSucceeds(t *testing.T) {
	verifier, err := NewVerifier("172.16.196.77")
	if err != nil {
		t.Fatal(err)
	}
	certificate := testCertificate(t, []net.IP{net.ParseIP("172.16.196.77")}, nil, "platform", time.Time{}, time.Time{})
	if err := handshake(t, verifier, certificate); err != nil {
		t.Fatalf("SAN containing configured IP must succeed: %v", err)
	}
}

func TestSANMismatchFailsWithStableCode(t *testing.T) {
	verifier, err := NewVerifier("172.16.196.77")
	if err != nil {
		t.Fatal(err)
	}
	certificate := testCertificate(t, []net.IP{net.ParseIP("172.16.196.78")}, nil, "platform", time.Time{}, time.Time{})
	err = handshake(t, verifier, certificate)
	if err == nil {
		t.Fatal("SAN with a different IP must fail")
	}
	if !errors.Is(err, ErrSANMismatch) || CodeOf(err) != CodeProbeTLSSANMismatch {
		t.Fatalf("error = %v, want code %s", err, CodeProbeTLSSANMismatch)
	}
}

func TestCommonNameWithoutSANFails(t *testing.T) {
	verifier, err := NewVerifier("172.16.196.77")
	if err != nil {
		t.Fatal(err)
	}
	certificate := testCertificate(t, nil, nil, "172.16.196.77", time.Time{}, time.Time{})
	err = handshake(t, verifier, certificate)
	if err == nil {
		t.Fatal("CN-only certificate without SAN must fail")
	}
	if !errors.Is(err, ErrSANMismatch) {
		t.Fatalf("error = %v, want SAN mismatch", err)
	}
}

func TestConfiguredIPDifferentFromSANFails(t *testing.T) {
	verifier, err := NewVerifier("10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	certificate := testCertificate(t, []net.IP{net.ParseIP("172.16.196.77")}, nil, "platform", time.Time{}, time.Time{})
	err = handshake(t, verifier, certificate)
	if err == nil || CodeOf(err) != CodeProbeTLSSANMismatch {
		t.Fatalf("error = %v, want %s", err, CodeProbeTLSSANMismatch)
	}
}

func TestSelfSignedCertificateAllowed(t *testing.T) {
	// The helper creates a self-signed CA certificate. It is not in the system
	// trust store, proving the chain is intentionally not verified.
	verifier, err := NewVerifier("172.16.196.77")
	if err != nil {
		t.Fatal(err)
	}
	certificate := testCertificate(t, []net.IP{net.ParseIP("172.16.196.77")}, nil, "self-signed", time.Time{}, time.Time{})
	if err := handshake(t, verifier, certificate); err != nil {
		t.Fatalf("self-signed certificate with matching SAN must be allowed: %v", err)
	}
}

func TestExpiredCertificateStillRejected(t *testing.T) {
	verifier, err := NewVerifier("172.16.196.77")
	if err != nil {
		t.Fatal(err)
	}
	certificate := testCertificate(t, []net.IP{net.ParseIP("172.16.196.77")}, nil, "platform",
		time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	err = handshake(t, verifier, certificate)
	if err == nil {
		t.Fatal("expired certificate must fail even with matching SAN")
	}
	if !errors.Is(err, ErrExpired) || CodeOf(err) != CodeProbeTLSExpired {
		t.Fatalf("error = %v, want expired code", err)
	}
}

func TestPlaintextEndpointRejected(t *testing.T) {
	verifier, err := NewVerifier("203.0.113.5")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		_, _ = connection.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		_ = connection.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	verifier.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}
	if _, err := verifier.DialTLSContext(ctx, "tcp", "203.0.113.5:443"); err == nil {
		t.Fatal("plaintext/non-TLS endpoint must fail")
	}
}

func TestIPv6NormalizationMatches(t *testing.T) {
	verifier, err := NewVerifier("2001:DB8::1")
	if err != nil {
		t.Fatal(err)
	}
	certificate := testCertificate(t, []net.IP{net.ParseIP("2001:db8::1")}, nil, "platform", time.Time{}, time.Time{})
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyCertificate(parsed); err != nil {
		t.Fatalf("IPv6 case/compression normalization must match: %v", err)
	}
	if verifier.PlatformIP() != "2001:db8::1" {
		t.Fatalf("canonical IP = %q", verifier.PlatformIP())
	}
}

func TestIPv4MappedSANMatchesIPv4Configured(t *testing.T) {
	verifier, err := NewVerifier("10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	certificate := testCertificate(t, []net.IP{net.ParseIP("::ffff:10.0.0.5")}, nil, "platform", time.Time{}, time.Time{})
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyCertificate(parsed); err != nil {
		t.Fatalf("IPv4-mapped SAN must match IPv4 configured IP: %v", err)
	}
}

func TestUnconfiguredPlatformIPIsRefused(t *testing.T) {
	_, err := NewVerifier("")
	if !errors.Is(err, ErrPlatformIPNotSet) || CodeOf(err) != CodePlatformIPNotConfigured {
		t.Fatalf("unconfigured IP error = %v, want code %s", err, CodePlatformIPNotConfigured)
	}
	if _, err := NewMinIOClient("127.0.0.1:9000", nil); err == nil {
		t.Fatal("MinIO client accepted a nil/unconfigured verifier")
	}
	if _, err := NewPlatformAPIClient("https://127.0.0.1:8443", nil); err == nil {
		t.Fatal("platform API client accepted a nil/unconfigured verifier")
	}
	if _, err := KafkaTLSConfig(nil); err == nil {
		t.Fatal("Kafka TLS config accepted a nil/unconfigured verifier")
	}
}

type serverHandshakeResult struct {
	err       error
	clientErr error
	resumed   bool
	appBytes  int
}

func startTLSHandshakeAcceptor(t *testing.T, certificate tls.Certificate, connections int) (net.Listener, <-chan serverHandshakeResult) {
	return startTLSHandshakeAcceptorVersion(t, certificate, connections, tls.VersionTLS12)
}

func startTLSHandshakeAcceptorVersion(t *testing.T, certificate tls.Certificate, connections int, maxVersion uint16) (net.Listener, <-chan serverHandshakeResult) {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   maxVersion,
		Certificates: []tls.Certificate{certificate},
	})
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan serverHandshakeResult, connections)
	go func() {
		for index := 0; index < connections; index++ {
			connection, err := listener.Accept()
			if err != nil {
				results <- serverHandshakeResult{err: err}
				return
			}
			go func(connection net.Conn) {
				defer func() { _ = connection.Close() }()
				tlsConn := connection.(*tls.Conn)
				handshakeErr := tlsConn.Handshake()
				_ = tlsConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				buffer := make([]byte, 64)
				count, _ := tlsConn.Read(buffer)
				results <- serverHandshakeResult{err: handshakeErr, resumed: tlsConn.ConnectionState().DidResume, appBytes: count}
			}(connection)
		}
	}()
	return listener, results
}

func TestSessionResumptionAfterPlatformIPChangeFails(t *testing.T) {
	certificate := testCertificate(t, []net.IP{net.ParseIP("10.0.0.5")}, nil, "platform", time.Time{}, time.Time{})
	listener, results := startTLSHandshakeAcceptor(t, certificate, 2)
	defer func() { _ = listener.Close() }()
	cache := tls.NewLRUClientSessionCache(4)
	dial := func(verifier *Verifier) (*tls.Conn, error) {
		config := verifier.TLSConfig()
		config.ClientSessionCache = cache
		config.MaxVersion = tls.VersionTLS12
		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			return nil, err
		}
		client := tls.Client(raw, config)
		if err := client.Handshake(); err != nil {
			_ = client.Close()
			return nil, err
		}
		return client, nil
	}
	firstVerifier, _ := NewVerifier("10.0.0.5")
	first, err := dial(firstVerifier)
	if err != nil {
		t.Fatalf("first handshake failed: %v", err)
	}
	if _, err := first.Write([]byte("first")); err != nil {
		t.Fatalf("first application write failed: %v", err)
	}
	firstResult := <-results
	_ = first.Close()
	if firstResult.err != nil || firstResult.resumed {
		t.Fatalf("first server result = %+v", firstResult)
	}
	secondVerifier, _ := NewVerifier("10.0.0.9")
	_, err = dial(secondVerifier)
	if err == nil || !errors.Is(err, ErrSANMismatch) {
		t.Fatalf("resumed session after IP change must fail with SAN mismatch, got %v", err)
	}
	secondResult := <-results
	if !secondResult.resumed {
		t.Fatalf("second connection was not a resumed TLS session: %+v", secondResult)
	}
	if secondResult.appBytes != 0 {
		t.Fatalf("failed resumed session sent %d application bytes", secondResult.appBytes)
	}
}

func TestTLS13SessionResumptionPositive(t *testing.T) {
	certificate := testCertificate(t, []net.IP{net.ParseIP("10.0.0.5")}, nil, "platform", time.Time{}, time.Time{})
	listener, results := startTLSHandshakeAcceptorVersion(t, certificate, 2, tls.VersionTLS13)
	defer func() { _ = listener.Close() }()
	cache := tls.NewLRUClientSessionCache(4)
	verifier, _ := NewVerifier("10.0.0.5")
	dial := func() (*tls.Conn, error) {
		config := verifier.TLSConfig()
		config.ClientSessionCache = cache
		config.MinVersion = tls.VersionTLS13
		config.MaxVersion = tls.VersionTLS13
		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			return nil, err
		}
		client := tls.Client(raw, config)
		if err := client.Handshake(); err != nil {
			_ = client.Close()
			return nil, err
		}
		return client, nil
	}
	first, err := dial()
	if err != nil {
		t.Fatalf("first TLS1.3 handshake: %v", err)
	}
	if _, err := first.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1)
	_ = first.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, _ = first.Read(buffer)
	firstResult := <-results
	if firstResult.err != nil {
		t.Fatalf("first server handshake: %v", firstResult.err)
	}
	_ = first.Close()
	second, err := dial()
	if err != nil {
		t.Fatalf("second TLS1.3 handshake: %v", err)
	}
	_ = second.Close()
	secondResult := <-results
	if secondResult.err != nil || !secondResult.resumed {
		t.Fatalf("TLS1.3 session was not resumed: %+v", secondResult)
	}
}

func TestSANMismatchEstablishesNoApplicationBytes(t *testing.T) {
	certificate := testCertificate(t, []net.IP{net.ParseIP("172.16.196.78")}, nil, "platform", time.Time{}, time.Time{})
	listener, results := startTLSHandshakeAcceptor(t, certificate, 1)
	defer func() { _ = listener.Close() }()
	verifier, _ := NewVerifier("172.16.196.77")
	config := verifier.TLSConfig()
	config.MaxVersion = tls.VersionTLS12
	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(raw, config)
	if err := client.Handshake(); err == nil {
		_, _ = client.Write([]byte("must-not-be-sent"))
	}
	_ = client.Close()
	result := <-results
	if result.appBytes != 0 {
		t.Fatalf("SAN mismatch connection sent %d application bytes", result.appBytes)
	}
}

func TestInvalidIPLiteralRejected(t *testing.T) {
	for _, value := range []string{"", "platform.example", "2001:db8::1%eth0", "172.16.196.77:9092"} {
		if _, err := NewVerifier(value); err == nil {
			t.Fatalf("invalid platform IP %q accepted", value)
		}
	}
}
