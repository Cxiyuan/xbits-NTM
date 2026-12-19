package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/probeid"
)

func TestEnrollCommandAuditAppendFailureLeavesStateUnchanged(t *testing.T) {
	server := newEnrollTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req probeid.EnrollmentRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(probeid.EnrollmentResponse{
			ProbeID: "probe-1", KeyID: req.KeyID, Status: probeid.BindingApproved,
			ApprovedAt: formatTestTime(time.Now()), ExpiresAt: formatTestTime(time.Now().Add(time.Hour)),
		})
	}))
	defer server.Close()

	dir := t.TempDir()
	paths := probeid.DefaultPaths(dir)
	key, _, err := probeid.LoadOrCreatePrivateKey(paths.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := probeid.NewBinding("probe-1", key, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	binding.Status = probeid.BindingApproved
	binding.ApprovedAt = formatTestTime(time.Now())
	if err := probeid.SaveBinding(paths.Binding, binding); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(paths.Binding)

	token, rec, err := probeid.GenerateEnrollmentToken(time.Now(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := probeid.SaveEnrollmentTokenRecord(paths.Enrollment, rec); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token-plain.txt")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--dir", dir,
		"--url", server.URL,
		"--probe-id", "probe-1",
		"--probe-version", "test",
		"--platform-ip", "203.0.113.5",
		"--token-file", tokenFile,
		"--binding-epoch", "1",
	}
	hook := func() error {
		return os.WriteFile(paths.Audit, []byte("broken-ledger\n"), 0o600)
	}
	if err := enrollCommand(args, hook); probeid.CodeOf(err) != probeid.CodeAuditFailed {
		t.Fatalf("token-consumed audit failure must fail closed: %v", err)
	}
	loaded, err := probeid.LoadEnrollmentTokenRecord(paths.Enrollment)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Used {
		t.Fatal("audit failure consumed the token")
	}
	after, _ := os.ReadFile(paths.Binding)
	if string(before) != string(after) {
		t.Fatal("audit failure changed the binding")
	}
}

func newEnrollTestServer(t *testing.T, handler http.Handler) *httptest.Server {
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
		IPAddresses:           []net.IP{net.ParseIP("203.0.113.5")},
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

func formatTestTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}
