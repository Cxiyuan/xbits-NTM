package probeid

// Fixed golden fixture shared byte-for-byte with the platform-tls fixture.
// After the SAN-only rewrite it proves the fixture's IP SAN matches through the
// one shared platform-tls verifier; there is no DER/SPKI pin in probe-control.

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

const (
	goldenFileSHA256 = "9f76993cf859d514d0ec1aa8c0d60e5b09c11a2b44ddd6866c25851efdfb5e61"
	goldenIP         = "172.16.196.77"
)

func loadGoldenCert(t *testing.T) (*x509.Certificate, []byte) {
	t.Helper()
	path := filepath.Join("testdata", "platform-leaf.pem")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("golden fixture is not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert, raw
}

func TestGoldenFixtureUsesSharedSANVerifier(t *testing.T) {
	cert, raw := loadGoldenCert(t)
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != goldenFileSHA256 {
		t.Fatalf("file sha256 = %s", hex.EncodeToString(sum[:]))
	}
	other, err := os.ReadFile(filepath.Join("..", "..", "..", "platform-tls", "testdata", "platform-leaf.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(other) != string(raw) {
		t.Fatal("#116 platform-tls fixture bytes differ")
	}
	cfg, err := PlatformTLSConfig(goldenIP)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS12, PeerCertificates: []*x509.Certificate{cert}}); err != nil {
		t.Fatalf("shared SAN verifier rejected the golden IP SAN: %v", err)
	}
	wrong, err := PlatformTLSConfig("172.16.196.78")
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS12, PeerCertificates: []*x509.Certificate{cert}}); err == nil {
		t.Fatal("wrong platform IP unexpectedly matched")
	}
}
