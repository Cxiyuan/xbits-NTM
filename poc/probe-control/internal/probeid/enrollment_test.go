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
	"time"
)

func newEnrollmentClientFor(t *testing.T, server *httptest.Server, handler http.Handler) *EnrollmentClient {
	t.Helper()
	server.Config.Handler = handler
	cert := server.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	tlsCfg, err := PinnedTLSConfig(leafDERPin(t, cert), roots)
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

func TestEnrollmentApprovedConsumesTokenWithoutChangingBinding(t *testing.T) {
	kp, b := testKeyAndBinding(t)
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
			ApprovedAt: formatTimestamp(testNow), ExpiresAt: formatTimestamp(testNow.Add(24 * 365 * time.Hour)),
		})
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c := newEnrollmentClientFor(t, server, handler)
	dir := t.TempDir()
	bindingPath := filepath.Join(dir, "probe-binding.json")
	if err := SaveBinding(bindingPath, b); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(bindingPath)
	fallback := filepath.Join(dir, "enroll.txt")
	if err := os.WriteFile(fallback, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	audit := testAuditLog(t)
	tokenPath := filepath.Join(dir, "enrollment-token.json")
	tokenRec, _ := NewEnrollmentTokenRecord(req.Token, testNow, b.BindingEpoch)
	if err := SaveEnrollmentTokenRecord(tokenPath, tokenRec); err != nil {
		t.Fatal(err)
	}
	c.Clock = func() time.Time { return testNow }
	next, err := c.EnrollAndBind(context.Background(), req, b, bindingPath, tokenPath, fallback, audit)
	if err != nil {
		t.Fatal(err)
	}
	if next.Status != BindingApproved {
		t.Fatalf("binding = %+v", next)
	}
	after, _ := os.ReadFile(bindingPath)
	if string(before) != string(after) {
		t.Fatal("unsigned 200 enrollment changed the binding")
	}
	if _, err := os.Stat(fallback); !os.IsNotExist(err) {
		t.Fatal("fallback token was not removed")
	}
	rec, err := LoadEnrollmentTokenRecord(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Used {
		t.Fatal("successful enrollment did not consume the local token")
	}
	events, _, err := audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Type] = true
	}
	if !seen[AuditTokenConsumed] || !seen[AuditEnrolled] {
		t.Fatalf("missing audit events: %+v", events)
	}
}

func TestEnrollmentApprovedCurrentPendingRejectedKeepsLastValid(t *testing.T) {
	for _, status := range []string{BindingPending, BindingRejected} {
		t.Run(status, func(t *testing.T) {
			kp, b := testKeyAndBinding(t)
			req := enrollmentRequestFor(t, kp, b)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(EnrollmentResponse{ProbeID: b.ProbeID, KeyID: b.KeyID, Status: status})
			})
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			c := newEnrollmentClientFor(t, server, handler)
			dir := t.TempDir()
			bindingPath := filepath.Join(dir, "probe-binding.json")
			if err := SaveBinding(bindingPath, b); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(bindingPath)
			tokenPath := filepath.Join(dir, "enrollment-token.json")
			tokenRec, _ := NewEnrollmentTokenRecord(req.Token, testNow, b.BindingEpoch)
			if err := SaveEnrollmentTokenRecord(tokenPath, tokenRec); err != nil {
				t.Fatal(err)
			}
			audit := testAuditLog(t)
			c.Clock = func() time.Time { return testNow }
			next, err := c.EnrollAndBind(context.Background(), req, b, bindingPath, tokenPath, "", audit)
			if err != nil {
				t.Fatalf("pending/rejected response should keep last valid without an error: %v", err)
			}
			if next.Status != BindingApproved {
				t.Fatalf("returned binding downgraded: %+v", next)
			}
			after, _ := os.ReadFile(bindingPath)
			if string(before) != string(after) {
				t.Fatal("pending/rejected response downgraded the persisted binding")
			}
			rec, err := LoadEnrollmentTokenRecord(tokenPath)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Used {
				t.Fatal("pending/rejected response consumed the token")
			}
		})
	}
}

func TestEnrollmentExpiredLocalTokenFailsClosed(t *testing.T) {
	kp, b := testKeyAndBinding(t)
	req := enrollmentRequestFor(t, kp, b)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(EnrollmentResponse{
			ProbeID: b.ProbeID, KeyID: b.KeyID, Status: BindingApproved,
			ApprovedAt: formatTimestamp(testNow), ExpiresAt: formatTimestamp(testNow.Add(time.Hour)),
		})
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c := newEnrollmentClientFor(t, server, handler)
	dir := t.TempDir()
	bindingPath := filepath.Join(dir, "probe-binding.json")
	if err := SaveBinding(bindingPath, b); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "enrollment-token.json")
	tokenRec, _ := NewEnrollmentTokenRecord(req.Token, testNow, b.BindingEpoch)
	if err := SaveEnrollmentTokenRecord(tokenPath, tokenRec); err != nil {
		t.Fatal(err)
	}
	c.Clock = func() time.Time { return testNow.Add(901 * time.Second) }
	if _, err := c.EnrollAndBind(context.Background(), req, b, bindingPath, tokenPath, "", testAuditLog(t)); CodeOf(err) != CodeTokenExpired {
		t.Fatalf("code = %q, want %q", CodeOf(err), CodeTokenExpired)
	}
	rec, err := LoadEnrollmentTokenRecord(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Used {
		t.Fatal("expired token was marked used")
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
		{http.StatusForbidden, `{"error":"approval_pending"}`, CodeAuthSignal},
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

func TestEnrollmentAuditFailureDoesNotConsumeToken(t *testing.T) {
	kp, b := testKeyAndBinding(t)
	req := enrollmentRequestFor(t, kp, b)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(EnrollmentResponse{
			ProbeID: b.ProbeID, KeyID: b.KeyID, Status: BindingApproved,
			ApprovedAt: formatTimestamp(testNow), ExpiresAt: formatTimestamp(testNow.Add(time.Hour)),
		})
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c := newEnrollmentClientFor(t, server, handler)
	dir := t.TempDir()
	bindingPath := filepath.Join(dir, "probe-binding.json")
	if err := SaveBinding(bindingPath, b); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "enrollment-token.json")
	tokenRec, _ := NewEnrollmentTokenRecord(req.Token, testNow, b.BindingEpoch)
	if err := SaveEnrollmentTokenRecord(tokenPath, tokenRec); err != nil {
		t.Fatal(err)
	}
	audit := testAuditLog(t)
	if err := audit.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: b.ProbeID, KeyID: b.KeyID}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(audit.path)
	if err := os.WriteFile(audit.path, append(raw, []byte("broken\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	c.Clock = func() time.Time { return testNow }
	if _, err := c.EnrollAndBind(context.Background(), req, b, bindingPath, tokenPath, "", audit); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("token-consumed audit failure code = %q", CodeOf(err))
	}
	rec, err := LoadEnrollmentTokenRecord(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Used {
		t.Fatal("audit failure consumed the token")
	}
}

func TestEnrollmentRequiresAudit(t *testing.T) {
	c := &EnrollmentClient{}
	if _, err := c.EnrollAndBind(context.Background(), EnrollmentRequest{}, Binding{}, "", "", "", nil); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("nil audit code = %q", CodeOf(err))
	}
}

func TestFallbackCleanupRetryEntry(t *testing.T) {
	dir := t.TempDir()
	fallback := filepath.Join(dir, "fallback")
	if err := os.Mkdir(fallback, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fallback, "blocker"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDeliveredToken(fallback); err == nil {
		t.Fatal("non-empty fallback directory should fail removal")
	}
	if err := os.Remove(filepath.Join(fallback, "blocker")); err != nil {
		t.Fatal(err)
	}
	if err := RetryDeliveredTokenCleanup(fallback); err != nil {
		t.Fatalf("retry cleanup: %v", err)
	}
	if _, err := os.Stat(fallback); !os.IsNotExist(err) {
		t.Fatal("fallback still exists after retry cleanup")
	}
}

func TestEnrollmentPlatformTrustRemoval403KeepsBinding(t *testing.T) {
	kp, b := testKeyAndBinding(t)
	req := enrollmentRequestFor(t, kp, b)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"probe_trust_removed"}`))
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c := newEnrollmentClientFor(t, server, handler)
	dir := t.TempDir()
	bindingPath := filepath.Join(dir, "probe-binding.json")
	if err := SaveBinding(bindingPath, b); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(bindingPath)
	tokenPath := filepath.Join(dir, "enrollment-token.json")
	tokenRec, _ := NewEnrollmentTokenRecord(req.Token, testNow, b.BindingEpoch)
	if err := SaveEnrollmentTokenRecord(tokenPath, tokenRec); err != nil {
		t.Fatal(err)
	}
	audit := testAuditLog(t)
	c.Clock = func() time.Time { return testNow }
	if _, err := c.EnrollAndBind(context.Background(), req, b, bindingPath, tokenPath, "", audit); CodeOf(err) != CodeAuthSignal {
		t.Fatalf("platform trust removal code = %q", CodeOf(err))
	}
	after, _ := os.ReadFile(bindingPath)
	if string(before) != string(after) {
		t.Fatal("403 changed the binding")
	}
	rec, err := LoadEnrollmentTokenRecord(tokenPath)
	if err != nil || rec.Used {
		t.Fatalf("403 token state = %+v, %v", rec, err)
	}
	events, _, err := audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.Type == AuditAuthFailed {
			found = true
		}
	}
	if !found {
		t.Fatal("403 did not record an auth failure event")
	}
}

func TestEnrollmentApprovedCurrentTransportErrorsAreNotSwallowed(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		handler http.HandlerFunc
	}{
		{name: "403", status: http.StatusForbidden, handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }},
		{name: "409", status: http.StatusConflict, handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusConflict) }},
		{name: "transport", handler: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp, b := testKeyAndBinding(t)
			req := enrollmentRequestFor(t, kp, b)
			var server *httptest.Server
			var c *EnrollmentClient
			if tc.handler != nil {
				server = httptest.NewTLSServer(tc.handler)
				c = newEnrollmentClientFor(t, server, tc.handler)
			} else {
				server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
				c = newEnrollmentClientFor(t, server, server.Config.Handler)
				server.Close()
			}
			if tc.handler != nil {
				defer server.Close()
			}
			dir := t.TempDir()
			bindingPath := filepath.Join(dir, "probe-binding.json")
			if err := SaveBinding(bindingPath, b); err != nil {
				t.Fatal(err)
			}
			tokenPath := filepath.Join(dir, "enrollment-token.json")
			tokenRec, _ := NewEnrollmentTokenRecord(req.Token, testNow, b.BindingEpoch)
			if err := SaveEnrollmentTokenRecord(tokenPath, tokenRec); err != nil {
				t.Fatal(err)
			}
			c.Clock = func() time.Time { return testNow }
			if _, err := c.EnrollAndBind(context.Background(), req, b, bindingPath, tokenPath, "", testAuditLog(t)); err == nil {
				t.Fatal("approved-current error was swallowed as success")
			}
			after, err := LoadBinding(bindingPath)
			if err != nil {
				t.Fatal(err)
			}
			if after.Status != BindingApproved || after.KeyID != b.KeyID {
				t.Fatalf("binding changed on error: %+v", after)
			}
		})
	}
}

func TestConsumeEnrollmentTokenAuditedRequiresAudit(t *testing.T) {
	token, rec, err := GenerateEnrollmentToken(testNow, 1)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	if err := SaveEnrollmentTokenRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	if _, err := ConsumeEnrollmentTokenAudited(path, token, 1, testNow, "probe-1", "key-1", nil); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("nil audit code = %q", CodeOf(err))
	}
	loaded, err := LoadEnrollmentTokenRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Used {
		t.Fatal("nil audit consumed the token")
	}
}

func TestEnrollmentApprovedUnsignedDoesNotSaveBinding(t *testing.T) {
	kp, b := testKeyAndBinding(t)
	b.Status = BindingPending
	b.ApprovedAt = ""
	b.ExpiresAt = ""
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	req := enrollmentRequestFor(t, kp, b)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(EnrollmentResponse{
			ProbeID: b.ProbeID, KeyID: b.KeyID, Status: BindingApproved,
			ApprovedAt: formatTimestamp(testNow), ExpiresAt: formatTimestamp(testNow.Add(time.Hour)),
		})
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c := newEnrollmentClientFor(t, server, handler)
	dir := t.TempDir()
	bindingPath := filepath.Join(dir, "probe-binding.json")
	tokenPath := filepath.Join(dir, "enrollment-token.json")
	tokenRec, _ := NewEnrollmentTokenRecord(req.Token, testNow, b.BindingEpoch)
	if err := SaveEnrollmentTokenRecord(tokenPath, tokenRec); err != nil {
		t.Fatal(err)
	}
	c.Clock = func() time.Time { return testNow }
	next, err := c.EnrollAndBind(context.Background(), req, b, bindingPath, tokenPath, "", testAuditLog(t))
	if err != nil {
		t.Fatal(err)
	}
	if next.Status != BindingPending {
		t.Fatalf("unsigned approved response changed local status: %+v", next)
	}
	if _, err := os.Stat(bindingPath); !os.IsNotExist(err) {
		t.Fatal("unsigned approved response wrote a binding")
	}
	rec, err := LoadEnrollmentTokenRecord(tokenPath)
	if err != nil || !rec.Used {
		t.Fatalf("token not consumed: %v %+v", err, rec)
	}
}
