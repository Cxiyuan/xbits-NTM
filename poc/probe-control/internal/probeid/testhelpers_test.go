package probeid

import (
	"crypto/ed25519"
	"crypto/x509"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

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

func leafDERPin(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	pin, err := LeafDERSHA256(cert)
	if err != nil {
		t.Fatalf("LeafDERSHA256: %v", err)
	}
	return pin
}
