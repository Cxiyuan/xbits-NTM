package platformtrust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// testPlatformIP is a routable-looking platform address used by the fixtures.
// Tests never dial it: the dial path is injected, so no real platform endpoint
// is contacted.
const testPlatformIP = "172.16.196.77"

type certOptions struct {
	commonName string
	ips        []string
	dnsNames   []string
	notBefore  time.Time
	notAfter   time.Time
	isCA       bool
}

func mustCert(t *testing.T, options certOptions) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	if options.commonName == "" {
		options.commonName = testPlatformIP
	}
	if len(options.ips) == 0 && len(options.dnsNames) == 0 {
		options.ips = []string{testPlatformIP}
	}
	if options.notBefore.IsZero() {
		options.notBefore = time.Now().Add(-time.Hour)
	}
	if options.notAfter.IsZero() {
		options.notAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: options.commonName},
		NotBefore:             options.notBefore,
		NotAfter:              options.notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		IsCA:                  options.isCA,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              options.dnsNames,
	}
	for _, raw := range options.ips {
		address := net.ParseIP(raw)
		if address == nil {
			t.Fatalf("fixture IP %q is not an IP", raw)
		}
		template.IPAddresses = append(template.IPAddresses, address)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, parsed
}

func mustTrust(t *testing.T, cert *x509.Certificate) Trust {
	t.Helper()
	trust, err := New(testPlatformIP, cert, time.Now().UTC(), "test-operator")
	if err != nil {
		t.Fatalf("build trust: %v", err)
	}
	return trust
}
