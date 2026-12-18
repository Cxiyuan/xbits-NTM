package probeid

// This fixture helper is copied from #116 poc/platform-trust/fixtures_test.go
// (commit 142047f) so the #117 leaf-DER pin is exercised with the same
// certificate shape and the same positive/negative pin vectors as the future
// shared authority. When #116 merges, this file is deleted with the local
// LeafDERSHA256 implementation and PinnedTLSConfig imports #116.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"testing"
	"time"
)

const platformTrustTestIP = "172.16.196.77"

type platformTrustCertOptions struct {
	commonName string
	ips        []string
	dnsNames   []string
	notBefore  time.Time
	notAfter   time.Time
	isCA       bool
}

func mustPlatformTrustCert(t *testing.T, options platformTrustCertOptions) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	if options.commonName == "" {
		options.commonName = platformTrustTestIP
	}
	if len(options.ips) == 0 && len(options.dnsNames) == 0 {
		options.ips = []string{platformTrustTestIP}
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

func TestLeafDERPinMatchesPlatformTrustGoldenVectors(t *testing.T) {
	_, cert := mustPlatformTrustCert(t, platformTrustCertOptions{})
	sum := sha256.Sum256(cert.Raw)
	wantLeaf := hex.EncodeToString(sum[:])
	gotLeaf, err := LeafDERSHA256(cert)
	if err != nil {
		t.Fatal(err)
	}
	if gotLeaf != wantLeaf {
		t.Fatalf("leaf DER pin = %s, want %s", gotLeaf, wantLeaf)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg, err := PinnedTLSConfig(wantLeaf, roots)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); err != nil {
		t.Fatalf("correct leaf DER pin rejected: %v", err)
	}

	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	spkiPin := hex.EncodeToString(spki[:])
	if spkiPin == wantLeaf {
		t.Fatal("fixture unexpectedly has equal SPKI and leaf DER hashes")
	}
	spkiCfg, err := PinnedTLSConfig(spkiPin, roots)
	if err != nil {
		t.Fatal(err)
	}
	err = spkiCfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}})
	if CodeOf(err) != CodeTLSPinMismatch {
		t.Fatalf("SPKI pin code = %q, want %q (err=%v)", CodeOf(err), CodeTLSPinMismatch, err)
	}

	_, other := mustPlatformTrustCert(t, platformTrustCertOptions{commonName: "other"})
	otherSum := sha256.Sum256(other.Raw)
	otherCfg, err := PinnedTLSConfig(hex.EncodeToString(otherSum[:]), roots)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherCfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); CodeOf(err) != CodeTLSPinMismatch {
		t.Fatalf("different-cert pin code = %q", CodeOf(err))
	}
}
