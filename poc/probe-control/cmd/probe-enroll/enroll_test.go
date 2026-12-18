package main

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/probeid"
)

func TestEnrollCommandAuditAppendFailureLeavesStateUnchanged(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	caFile := filepath.Join(dir, "platform-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pin, err := probeid.LeafDERSHA256(server.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--dir", dir,
		"--url", server.URL,
		"--probe-id", "probe-1",
		"--probe-version", "test",
		"--pin-sha256", pin,
		"--ca-file", caFile,
		"--token-file", tokenFile,
		"--binding-epoch", "1",
	}
	hook := func() error {
		return os.WriteFile(paths.Audit, []byte("broken-ledger\n"), 0o600)
	}
	if err := enrollCommand(args, hook); probeid.CodeOf(err) != probeid.CodeAuditFailed {
		t.Fatalf("enroll error = %v, code=%q", err, probeid.CodeOf(err))
	}
	loaded, err := probeid.LoadEnrollmentTokenRecord(paths.Enrollment)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Used {
		t.Fatal("audit failure still consumed the token")
	}
	after, _ := os.ReadFile(paths.Binding)
	if string(before) != string(after) {
		t.Fatal("audit failure changed the binding")
	}
}

func formatTestTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}
