package probeid

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	platformtls "github.com/Cxiyuan/xbits-NTM/poc/platform-tls"
)

const testPlatformIP = "203.0.113.5"

func newPlatformTLSTestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "platform-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP(testPlatformIP)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func platformTLSConfigForTest(t *testing.T) *tls.Config {
	t.Helper()
	cfg, err := PlatformTLSConfig(testPlatformIP)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func testPlatformVerifier(t *testing.T) *platformtls.Verifier {
	t.Helper()
	verifier, err := platformtls.NewVerifier(testPlatformIP)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

var testNow = time.Date(2026, 12, 19, 3, 5, 43, 0, time.UTC)

func testKeyAndBinding(t *testing.T) (KeyPair, Binding) {
	t.Helper()
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	b, err := NewBinding("probe-1", kp, 1, testNow)
	if err != nil {
		t.Fatalf("NewBinding: %v", err)
	}
	b.Status = BindingApproved
	b.ApprovedAt = formatTimestamp(testNow)
	b.ExpiresAt = formatTimestamp(testNow.Add(365 * 24 * time.Hour))
	if err := b.Validate(); err != nil {
		t.Fatalf("binding validate: %v", err)
	}
	return kp, b
}

func testSeqStore(t *testing.T) *SeqStore {
	t.Helper()
	s, err := OpenSeqStore(filepath.Join(t.TempDir(), "request-seq.json"), "probe-1")
	if err != nil {
		t.Fatalf("OpenSeqStore: %v", err)
	}
	return s
}

func testAuditLog(t *testing.T) *AuditLog {
	t.Helper()
	l, err := OpenAuditLog(filepath.Join(t.TempDir(), "probe-identity-audit.jsonl"))
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	return l
}

func signedHeader(t *testing.T, kp KeyPair, b Binding, method, path string, ts time.Time, seq uint64, body []byte) http.Header {
	t.Helper()
	h, err := SignRequest(kp.PrivateKey(), b.ProbeID, b.KeyID, method, path, ts, seq, body)
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	header := http.Header{}
	h.Set(header)
	return header
}

func (f fixture) requestAt(t *testing.T, method, path string, ts time.Time, seq uint64, body []byte) Request {
	t.Helper()
	h := signedHeader(t, f.kp, f.binding, method, path, ts, seq, body)
	return Request{Method: method, PathAndQuery: path, Header: h, Body: body, TLS: true, RemoteIP: "10.0.0.1"}
}

func testVerifier(t *testing.T, b Binding, seq SeqHighWater, now time.Time) *Verifier {
	t.Helper()
	pub, _ := b.PublicKeyRaw()
	return &Verifier{
		ProbeID:   b.ProbeID,
		KeyID:     b.KeyID,
		PublicKey: ed25519.PublicKey(pub),
		State:     CredentialActive,
		Now:       func() time.Time { return now },
		HighWater: seq,
		Audit:     testAuditLog(t),
		Limiter:   NewRateLimiter(100, time.Minute),
		EndpointAllowed: func(path string) bool {
			return path == BaseControlPath+"/control"
		},
	}
}

func platformTLSConfigForServer(t *testing.T, _ *httptest.Server) *tls.Config {
	t.Helper()
	return platformTLSConfigForTest(t)
}
