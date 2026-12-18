package probeid

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func newEnrollmentClientFor(t *testing.T, server *httptest.Server, handler http.Handler) *EnrollmentClient {
	t.Helper()
	server.Config.Handler = handler
	cert := server.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	tlsCfg, err := PinnedTLSConfig(SPKISHA256(cert), roots)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewEnrollmentClient(server.URL, tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func enrollmentRequestFor(t *testing.T, kp KeyPair, b Binding) EnrollmentRequest {
	t.Helper()
	token, _, err := GenerateEnrollmentToken(testNow, b.BindingEpoch)
	if err != nil {
		t.Fatal(err)
	}
	return EnrollmentRequest{
		Token: token, ProbeID: b.ProbeID, KeyID: b.KeyID, PublicKey: b.PublicKey,
		ProbeVersion: "1.0.0", BindingEpoch: b.BindingEpoch,
	}
}

func TestEnrollmentApprovedPersistsBinding(t *testing.T) {
	kp, b := testKeyAndBinding(t)
	b.Status = BindingPending
	b.ApprovedAt = ""
	b.ExpiresAt = ""
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	req := enrollmentRequestFor(t, kp, b)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != BaseControlPath+"/enroll" {
			t.Errorf("path = %s", r.URL.Path)
		}
		var got EnrollmentRequest
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("body: %v", err)
		}
		if got.Token != req.Token {
			t.Errorf("token mismatch")
		}
		_ = json.NewEncoder(w).Encode(EnrollmentResponse{
			ProbeID: b.ProbeID, KeyID: b.KeyID, Status: BindingApproved,
			ApprovedAt: formatTimestamp(testNow), ExpiresAt: formatTimestamp(testNow.Add(24 * 365 * 60 * 60 * 1e9)),
		})
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c := newEnrollmentClientFor(t, server, handler)
	dir := t.TempDir()
	bindingPath := filepath.Join(dir, "probe-binding.json")
	fallback := filepath.Join(dir, "enroll.txt")
	if err := os.WriteFile(fallback, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	audit := testAuditLog(t)
	next, err := c.EnrollAndBind(context.Background(), req, b, bindingPath, fallback, audit)
	if err != nil {
		t.Fatal(err)
	}
	if !next.Approved() {
		t.Fatalf("binding = %+v", next)
	}
	if _, err := os.Stat(fallback); !os.IsNotExist(err) {
		t.Fatal("fallback token was not removed")
	}
	loaded, err := LoadBinding(bindingPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.KeyID != b.KeyID {
		t.Fatal("saved binding mismatch")
	}
}

func TestEnrollmentPendingAndRejectedDoNotApprove(t *testing.T) {
	for _, status := range []string{BindingPending, BindingRejected} {
		t.Run(status, func(t *testing.T) {
			_, b := testKeyAndBinding(t)
			b.Status = BindingPending
			b.ApprovedAt = ""
			b.ExpiresAt = ""
			if err := b.Validate(); err != nil {
				t.Fatal(err)
			}
			req := enrollmentRequestFor(t, KeyPair{}, b)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(EnrollmentResponse{ProbeID: b.ProbeID, KeyID: b.KeyID, Status: status})
			})
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			c := newEnrollmentClientFor(t, server, handler)
			resp, err := c.Enroll(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != status {
				t.Fatalf("status = %s", resp.Status)
			}
		})
	}
}

func TestEnrollmentTokenErrorMapping(t *testing.T) {
	_, b := testKeyAndBinding(t)
	req := enrollmentRequestFor(t, KeyPair{}, b)
	cases := []struct {
		status int
		body   string
		code   Code
	}{
		{http.StatusUnauthorized, `{"error":"enrollment_token_expired"}`, CodeTokenExpired},
		{http.StatusUnauthorized, `{"error":"enrollment_token_used"}`, CodeTokenUsed},
		{http.StatusUnauthorized, `{"error":"enrollment_token_invalid"}`, CodeTokenInvalid},
		{http.StatusConflict, `{"error":"probe_already_enrolled"}`, CodeEnrollRejected},
		{http.StatusForbidden, `{"error":"approval_pending"}`, CodeEnrollRejected},
	}
	for _, tc := range cases {
		t.Run(tc.body, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			c := newEnrollmentClientFor(t, server, handler)
			if _, err := c.Enroll(context.Background(), req); CodeOf(err) != tc.code {
				t.Fatalf("code = %q, want %q", CodeOf(err), tc.code)
			}
		})
	}
}
