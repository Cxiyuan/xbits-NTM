package probeid

// Fixed golden fixture shared byte-for-byte with #116 poc/platform-trust.
// The certificate is a self-signed CA:TRUE leaf issued for IP 172.16.196.77
// with a ~99 year validity. CA:TRUE/99y is an owner-accepted risk (PT-01/PT-02);
// this fixture proves pinning/metadata equivalence, not that such a certificate
// is safe.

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
	goldenLeafSHA256 = "a951f6e25d49ee52b5cccbf35077ce172afb906abd64f578da2d438af3a28991"
	goldenSPKISHA256 = "ac73feb0f1dfc34891547dba3b1dd9ebe29ea5a24cd0a0792e10d30387100058"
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

func TestLeafDERPinMatchesFixedPlatformTrustGolden(t *testing.T) {
	cert, raw := loadGoldenCert(t)
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != goldenFileSHA256 {
		t.Fatalf("file sha256 = %s", hex.EncodeToString(sum[:]))
	}
	leafSum := sha256.Sum256(cert.Raw)
	if hex.EncodeToString(leafSum[:]) != goldenLeafSHA256 {
		t.Fatalf("leaf DER sha256 = %s", hex.EncodeToString(leafSum[:]))
	}
	spkiSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if hex.EncodeToString(spkiSum[:]) != goldenSPKISHA256 {
		t.Fatalf("SPKI sha256 = %s", hex.EncodeToString(spkiSum[:]))
	}
	if !cert.IsCA {
		t.Fatal("golden fixture must record the accepted CA:TRUE profile")
	}
	if cert.NotAfter.Sub(cert.NotBefore) < 98*365*24*60*60*1e9 {
		t.Fatal("golden fixture must record the accepted ~99 year validity")
	}
	foundIP := false
	for _, ip := range cert.IPAddresses {
		if ip.String() == goldenIP {
			foundIP = true
		}
	}
	if !foundIP {
		t.Fatal("golden fixture SAN IP missing")
	}
	other, err := os.ReadFile(filepath.Join("..", "..", "..", "platform-trust", "testdata", "platform-leaf.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(other) != string(raw) {
		t.Fatal("#116 platform-trust fixture bytes differ")
	}
	otherSum := sha256.Sum256(other)
	if hex.EncodeToString(otherSum[:]) != goldenFileSHA256 {
		t.Fatal("#116 platform-trust fixture sha256 differs")
	}

	got, err := LeafDERSHA256(cert)
	if err != nil || got != goldenLeafSHA256 {
		t.Fatalf("LeafDERSHA256 = %s, %v", got, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg, err := PinnedTLSConfig(goldenLeafSHA256, roots)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); err != nil {
		t.Fatalf("correct leaf DER pin rejected: %v", err)
	}
	spkiCfg, err := PinnedTLSConfig(goldenSPKISHA256, roots)
	if err != nil {
		t.Fatal(err)
	}
	if err := spkiCfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); CodeOf(err) != CodeTLSPinMismatch {
		t.Fatalf("SPKI pin code = %q", CodeOf(err))
	}
}
