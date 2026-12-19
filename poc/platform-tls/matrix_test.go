package platformtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func parseTestCertificate(t *testing.T, certificate tls.Certificate) *x509.Certificate {
	t.Helper()
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// A: nine invalid configuration values must be refused before any dial.
func TestMatrixAInvalidConfigurationValues(t *testing.T) {
	cases := []string{
		"", " ", "platform.example", "https://172.16.196.77", "172.16.196.77:9092",
		"172.16.196.77/24", "2001:db8::1%eth0", "999.1.1.1", "not-an-ip",
	}
	if len(cases) != 9 {
		t.Fatalf("A matrix count = %d", len(cases))
	}
	for index, value := range cases {
		if _, err := NewVerifier(value); err == nil {
			t.Fatalf("A%d invalid configuration %q accepted", index+1, value)
		}
	}
}

// B: eight cases that must complete without a verifier failure. B8 is the
// resumed-connection state path after the configured IP changes: it must fail,
// while the other seven succeed.
func TestMatrixBExpectedPassCases(t *testing.T) {
	type passCase struct {
		name      string
		configure string
		sans      []net.IP
		dns       []string
	}
	cases := []passCase{
		{"ipv4", "172.16.196.77", []net.IP{net.ParseIP("172.16.196.77")}, nil},
		{"ipv4-mapped", "10.0.0.5", []net.IP{net.ParseIP("::ffff:10.0.0.5")}, nil},
		{"ipv6", "2001:db8::1", []net.IP{net.ParseIP("2001:db8::1")}, nil},
		{"ipv6-uppercase", "2001:DB8::1", []net.IP{net.ParseIP("2001:db8::1")}, nil},
		{"self-signed", "172.16.196.77", []net.IP{net.ParseIP("172.16.196.77")}, nil},
		{"multiple-sans", "10.0.0.5", []net.IP{net.ParseIP("10.0.0.4"), net.ParseIP("10.0.0.5")}, nil},
		{"dns-plus-ip-san", "10.0.0.5", []net.IP{net.ParseIP("10.0.0.5")}, []string{"platform.example"}},
	}
	if len(cases) != 7 {
		t.Fatalf("B success count = %d", len(cases))
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			verifier, err := NewVerifier(test.configure)
			if err != nil {
				t.Fatal(err)
			}
			certificate := testCertificate(t, test.sans, test.dns, "platform", time.Time{}, time.Time{})
			if err := verifier.VerifyCertificate(parseTestCertificate(t, certificate)); err != nil {
				t.Fatalf("B success case rejected: %v", err)
			}
		})
	}
	t.Run("resumed-state-after-ip-change", func(t *testing.T) {
		certificate := testCertificate(t, []net.IP{net.ParseIP("10.0.0.5")}, nil, "platform", time.Time{}, time.Time{})
		verifier, _ := NewVerifier("10.0.0.9")
		err := verifier.VerifyConnection(tls.ConnectionState{
			Version:          tls.VersionTLS12,
			PeerCertificates: []*x509.Certificate{parseTestCertificate(t, certificate)},
		})
		if !errors.Is(err, ErrSANMismatch) {
			t.Fatalf("B8 resumed-state check = %v", err)
		}
	})
}

// C: sixteen certificate/transport cases that must fail.
func TestMatrixCExpectedFailureCases(t *testing.T) {
	private := func(configure string, san string) error {
		verifier, err := NewVerifier(configure)
		if err != nil {
			return err
		}
		var ips []net.IP
		if san != "" {
			ips = []net.IP{net.ParseIP(san)}
		}
		certificate := testCertificate(t, ips, nil, san, time.Time{}, time.Time{})
		return verifier.VerifyCertificate(parseTestCertificate(t, certificate))
	}
	cases := []struct {
		name string
		run  func(t *testing.T) error
	}{
		{"other-ipv4", func(t *testing.T) error { return private("172.16.196.77", "172.16.196.78") }},
		{"other-ipv6", func(t *testing.T) error { return private("2001:db8::1", "2001:db8::2") }},
		{"cn-only", func(t *testing.T) error {
			verifier, _ := NewVerifier("172.16.196.77")
			certificate := testCertificate(t, nil, nil, "172.16.196.77", time.Time{}, time.Time{})
			return verifier.VerifyCertificate(parseTestCertificate(t, certificate))
		}},
		{"dns-ip-literal-only", func(t *testing.T) error {
			verifier, _ := NewVerifier("172.16.196.77")
			certificate := testCertificate(t, nil, []string{"172.16.196.77"}, "platform", time.Time{}, time.Time{})
			return verifier.VerifyCertificate(parseTestCertificate(t, certificate))
		}},
		{"expired", func(t *testing.T) error {
			verifier, _ := NewVerifier("172.16.196.77")
			certificate := testCertificate(t, []net.IP{net.ParseIP("172.16.196.77")}, nil, "platform", time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
			return verifier.VerifyCertificate(parseTestCertificate(t, certificate))
		}},
		{"not-yet-valid", func(t *testing.T) error {
			verifier, _ := NewVerifier("172.16.196.77")
			certificate := testCertificate(t, []net.IP{net.ParseIP("172.16.196.77")}, nil, "platform", time.Now().Add(time.Hour), time.Now().Add(2*time.Hour))
			return verifier.VerifyCertificate(parseTestCertificate(t, certificate))
		}},
		{"empty-peer-certificate", func(t *testing.T) error {
			verifier, _ := NewVerifier("172.16.196.77")
			return verifier.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS12})
		}},
		{"nil-cert", func(t *testing.T) error {
			verifier, _ := NewVerifier("172.16.196.77")
			return verifier.VerifyCertificate(nil)
		}},
		{"malformed-cert", func(t *testing.T) error {
			verifier, _ := NewVerifier("172.16.196.77")
			return verifier.VerifyCertificate(&x509.Certificate{})
		}},
		{"plaintext", func(t *testing.T) error {
			verifier, err := NewVerifier("203.0.113.5")
			if err != nil {
				return err
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return err
			}
			defer func() { _ = listener.Close() }()
			verifier.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
			}
			go func() { connection, _ := listener.Accept(); _ = connection.Close() }()
			_, err = verifier.DialTLSContext(t.Context(), "tcp", "203.0.113.5:443")
			return err
		}},
		{"ipv4-vs-ipv6", func(t *testing.T) error { return private("172.16.196.77", "2001:db8::1") }},
		{"ipv4-mapped-different", func(t *testing.T) error { return private("10.0.0.5", "::ffff:10.0.0.6") }},
		{"empty-san-list", func(t *testing.T) error { return private("172.16.196.77", "") }},
		{"tls-below-1-2", func(t *testing.T) error {
			verifier, _ := NewVerifier("172.16.196.77")
			certificate := testCertificate(t, []net.IP{net.ParseIP("172.16.196.77")}, nil, "platform", time.Time{}, time.Time{})
			return verifier.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS11, PeerCertificates: []*x509.Certificate{parseTestCertificate(t, certificate)}})
		}},
		{"no-peer-certificate", func(t *testing.T) error {
			verifier, _ := NewVerifier("172.16.196.77")
			return verifier.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS12})
		}},
		{"loopback-vs-public", func(t *testing.T) error { return private("172.16.196.77", "127.0.0.1") }},
	}
	if len(cases) != 16 {
		t.Fatalf("C matrix count = %d", len(cases))
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(t); err == nil {
				t.Fatal("C expectation failure did not fail")
			}
		})
	}
}

// D: seven consistency/deletion checks for the single implementation.
func TestMatrixDConsistencyAndDeletion(t *testing.T) {
	root := filepath.Join("..", "..", "poc")
	if _, err := os.Stat(root); err != nil {
		t.Skip("repository tree is not available in this isolated module copy")
	}
	read := func(relative string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, relative))
		if err != nil {
			t.Fatalf("read %s: %v", relative, err)
		}
		return string(raw)
	}
	if _, err := os.Stat(filepath.Join(root, "capture-gateway", "internal", "platformtrust")); !os.IsNotExist(err) {
		t.Fatal("D1 duplicate capture-gateway internal/platformtrust exists")
	}
	producer := read("xbits-kafka-connector-gateway/internal/producer/producer.go")
	for _, forbidden := range []string{"CAFile", "CertFile", "KeyFile", "type TLSConfig struct"} {
		if strings.Contains(producer, forbidden) {
			t.Fatalf("D2 per-service Kafka TLS field %q remains", forbidden)
		}
	}
	kafka := read("capture-gateway/internal/settings/kafka.go")
	if !strings.Contains(kafka, "platformtls.NewVerifier") || strings.Contains(kafka, "net.Dialer") {
		t.Fatal("D3 Kafka connectivity probe does not use only the shared TLS verifier")
	}
	for _, forbidden := range []string{"TrustFile", "LastApplyFile", "SPKISHA256", "intent.json"} {
		for _, relative := range []string{
			"platform-tls/verifier.go", "platform-tls/client.go",
			"capture-gateway/internal/settings/service.go", "capture-gateway/internal/settings/store.go",
		} {
			if strings.Contains(read(relative), forbidden) {
				t.Fatalf("D4 old trust artifact %q remains in %s", forbidden, relative)
			}
		}
	}
	settingsPage := read("capture-gateway/ui/src/pages/SettingsPage.tsx")
	if strings.Contains(settingsPage, "绑定面板") || strings.Contains(settingsPage, "leaf_sha256") {
		t.Fatal("D5 UI binding panel/badge remains")
	}
	if !strings.Contains(settingsPage, "platform-ip") || !strings.Contains(settingsPage, "platform-ip-updated-at") {
		t.Fatal("D6 Settings does not expose platform IP plus update time")
	}
	client := read("platform-tls/client.go")
	if !strings.Contains(client, "MinIOClient") || !strings.Contains(client, "PlatformAPIClient") || !strings.Contains(client, "KafkaTLSConfig") {
		t.Fatal("D7 the three egress constructors are not in the single module")
	}
}

func TestMatrixC4C5C6C7C13(t *testing.T) {
	// C4: target IP only in an intermediate certificate is not accepted.
	t.Run("C4-intermediate-san-only", func(t *testing.T) {
		verifier, _ := NewVerifier("10.0.0.5")
		leaf := testCertificate(t, nil, nil, "leaf", time.Time{}, time.Time{})
		intermediate := testCertificate(t, []net.IP{net.ParseIP("10.0.0.5")}, nil, "intermediate", time.Time{}, time.Time{})
		err := verifier.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS12, PeerCertificates: []*x509.Certificate{
			parseTestCertificate(t, leaf), parseTestCertificate(t, intermediate),
		}})
		if err == nil {
			t.Fatal("C4 intermediate SAN target accepted")
		}
	})
	// C5-C7, C13: non-IP SAN spoofing forms never match.
	for _, test := range []struct {
		name string
		cert *x509.Certificate
	}{
		{"C5-email-othername", func() *x509.Certificate {
			c := testCertificate(t, nil, nil, "platform", time.Time{}, time.Time{})
			parsed := parseTestCertificate(t, c)
			parsed.EmailAddresses = []string{"10.0.0.5"}
			return parsed
		}()},
		{"C6-uri-othername", func() *x509.Certificate {
			c := testCertificate(t, nil, nil, "platform", time.Time{}, time.Time{})
			parsed := parseTestCertificate(t, c)
			parsed.URIs = []*url.URL{mustURL(t, "spiffe://10.0.0.5/platform")}
			return parsed
		}()},
		{"C7-dns-san-only", func() *x509.Certificate {
			c := testCertificate(t, nil, []string{"10.0.0.5"}, "platform", time.Time{}, time.Time{})
			return parseTestCertificate(t, c)
		}()},
		{"C13-zero-validity-with-target", func() *x509.Certificate {
			c := testCertificate(t, []net.IP{net.ParseIP("10.0.0.5")}, nil, "platform", time.Unix(0, 0), time.Unix(0, 0))
			return parseTestCertificate(t, c)
		}()},
	} {
		t.Run(test.name, func(t *testing.T) {
			verifier, _ := NewVerifier("10.0.0.5")
			if err := verifier.VerifyCertificate(test.cert); err == nil {
				t.Fatal("non-IP / invalid-validity SAN spoof accepted")
			}
		})
	}
}
