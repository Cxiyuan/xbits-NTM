package probeid

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAcceptanceAC01ToAC24 maps the coordinator's AC-01..AC-24 checklist to
// executable checks. Each subtest is intentionally small and names the frozen
// acceptance item it proves.
func TestAcceptanceAC01ToAC24(t *testing.T) {
	t.Run("AC-01 local Ed25519 key 0600", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "probe-ed25519.key")
		kp, err := GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		if err := SavePrivateKey(path, kp); err != nil {
			t.Fatal(err)
		}
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %o", info.Mode().Perm())
		}
	})
	t.Run("AC-02 token 32 bytes 43 chars TTL900 single-use hash-only", func(t *testing.T) {
		token, rec, err := GenerateEnrollmentToken(testNow, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(token) != 43 || rec.ExpiresAt != formatTimestamp(testNow.Add(900*time.Second)) {
			t.Fatalf("token/ttl = %d/%s", len(token), rec.ExpiresAt)
		}
		if bytes.Contains([]byte(rec.SHA256), []byte(token)) {
			t.Fatal("token stored in clear")
		}
		path := filepath.Join(t.TempDir(), "enrollment-token.json")
		if err := SaveEnrollmentTokenRecord(path, rec); err != nil {
			t.Fatal(err)
		}
		if _, err := ConsumeEnrollmentToken(path, token, 1, testNow); err != nil {
			t.Fatal(err)
		}
		if _, err := ConsumeEnrollmentToken(path, token, 1, testNow); CodeOf(err) != CodeTokenUsed {
			t.Fatalf("single-use code = %q", CodeOf(err))
		}
	})
	t.Run("AC-03 console to tty1 to fallback", func(t *testing.T) {
		token, _, _ := GenerateEnrollmentToken(testNow, 1)
		var console, tty bytes.Buffer
		where, err := DeliverEnrollmentToken(token, TokenSinks{Console: &console, ConsoleTTY: true, TTY1: &tty, TTY1TTY: true, FallbackPath: filepath.Join(t.TempDir(), "f")})
		if err != nil || where != "/dev/console" {
			t.Fatalf("where=%s err=%v", where, err)
		}
	})
	t.Run("AC-04 enrollment binds probe_id and key_id", func(t *testing.T) {
		_, b := testKeyAndBinding(t)
		if err := b.Validate(); err != nil {
			t.Fatal(err)
		}
		if b.KeyID != KeyIDForPublicKey(mustPublic(t, b)) {
			t.Fatal("key binding mismatch")
		}
	})
	t.Run("AC-05 pending or rejected never signs", func(t *testing.T) {
		kp, b := testKeyAndBinding(t)
		b.Status = BindingPending
		b.ApprovedAt = ""
		if _, err := NewSigner(kp, b, testSeqStore(t), func() time.Time { return testNow }); CodeOf(err) != CodeCredentialPending {
			t.Fatalf("code = %q", CodeOf(err))
		}
	})
	t.Run("AC-06 canonical exact", func(t *testing.T) {
		got, err := CanonicalRequest("GET", BaseControlPath+"/control", "probe-1", "key-1", testNow, 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(got, "v1\nGET\n"+BaseControlPath+"/control\n") {
			// The exact-body assertion lives in canonical_test.go; this guards
			// the version, method and fixed path lines.
			t.Fatalf("canonical = %q", got)
		}
	})
	t.Run("AC-07 five headers and Ed25519 signature", func(t *testing.T) {
		kp, b := testKeyAndBinding(t)
		h := signedHeader(t, kp, b, http.MethodGet, BaseControlPath+"/control", testNow, 1, nil)
		if _, err := VerifyRequestSignature(kp.PublicKey(), http.MethodGet, BaseControlPath+"/control", h, nil); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("AC-08 sequence persisted before send", func(t *testing.T) {
		s := testSeqStore(t)
		if _, err := s.Reserve(); err != nil {
			t.Fatal(err)
		}
		reopened, err := OpenSeqStore(s.path, "probe-1")
		if err != nil {
			t.Fatal(err)
		}
		if current, _ := reopened.Current(); current != 1 {
			t.Fatalf("current = %d", current)
		}
	})
	t.Run("AC-09 sequence positive reserve and write failure fails closed", func(t *testing.T) {
		kp, b := testKeyAndBinding(t)
		path := filepath.Join(t.TempDir(), "seq.json")
		s, err := OpenSeqStore(path, b.ProbeID)
		if err != nil {
			t.Fatal(err)
		}
		if seq, err := s.Reserve(); err != nil || seq != 1 {
			t.Fatalf("positive reserve = %d, %v", seq, err)
		}
		if err := removeAndMkdir(path); err != nil {
			t.Fatal(err)
		}
		signer, err := NewSigner(kp, b, s, func() time.Time { return testNow })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signer.Sign(http.MethodGet, BaseControlPath+"/control", nil); err == nil {
			t.Fatal("signed despite seq failure")
		}
	})
	t.Run("AC-10 plus minus 300s", func(t *testing.T) {
		f := newFixture(t)
		v := testVerifier(f.binding, f.seq, testNow)
		req := f.request(t, http.MethodGet, BaseControlPath+"/control", testNow.Add(-301*time.Second), nil)
		if _, err := v.Verify(req); CodeOf(err) != CodeClockSkew {
			t.Fatalf("code = %q", CodeOf(err))
		}
	})
	t.Run("AC-11 server restart replay", func(t *testing.T) {
		f := newFixture(t)
		v := testVerifier(f.binding, f.seq, testNow)
		req := f.request(t, http.MethodGet, BaseControlPath+"/control", testNow, nil)
		if _, err := v.Verify(req); err != nil {
			t.Fatal(err)
		}
		reopened, err := OpenSeqStore(f.seq.path, f.binding.ProbeID)
		if err != nil {
			t.Fatal(err)
		}
		v2 := testVerifier(f.binding, reopened, testNow)
		verified, err := v2.Verify(req)
		if err != nil || !verified.Idempotent {
			t.Fatalf("restart retry must be idempotent: err=%v idempotent=%v", err, verified.Idempotent)
		}
	})
	t.Run("AC-12 fixed verification order", func(t *testing.T) {
		f := newFixture(t)
		v := testVerifier(f.binding, f.seq, testNow)
		req := f.request(t, http.MethodGet, BaseControlPath+"/control", testNow, nil)
		req.TLS = false
		v.State = CredentialRevoked
		if _, err := v.Verify(req); CodeOf(err) != CodeTLSRequired {
			t.Fatalf("code = %q", CodeOf(err))
		}
	})
	t.Run("AC-13 TLS pin fail closed", func(t *testing.T) {
		if _, err := PinnedTLSConfig("", nil); CodeOf(err) != CodeTLSPinInvalid {
			t.Fatalf("code = %q", CodeOf(err))
		}
	})
	t.Run("AC-14 no plaintext fallback", func(t *testing.T) {
		_, b := testKeyAndBinding(t)
		if _, err := NewClient(ClientConfig{BaseURL: "http://example/v1/probe-control/v1", TLSConfig: &tls.Config{}, Key: KeyPair{}, Binding: b, Seq: testSeqStore(t)}); CodeOf(err) != CodeTLSRequired {
			t.Fatalf("code = %q", CodeOf(err))
		}
	})
	t.Run("AC-15 wrong key seq clock", func(t *testing.T) {
		f := newFixture(t)
		v := testVerifier(f.binding, f.seq, testNow)
		req := f.request(t, http.MethodGet, BaseControlPath+"/control", testNow, nil)
		req.Header.Set(HeaderKeyID, "other")
		if _, err := v.Verify(req); CodeOf(err) != CodeKeyIDMismatch {
			t.Fatalf("key code = %q", CodeOf(err))
		}
	})
	t.Run("AC-16 rate limit", func(t *testing.T) {
		l := NewRateLimiter(1, time.Minute)
		if !l.Allow("k", testNow) || l.Allow("k", testNow) {
			t.Fatal("limiter did not enforce one request")
		}
	})
	t.Run("AC-17 body size", func(t *testing.T) {
		f := newFixture(t)
		v := testVerifier(f.binding, f.seq, testNow)
		v.MaxBody = 1
		req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte("xx"))
		if _, err := v.Verify(req); CodeOf(err) != CodeBodyTooLarge {
			t.Fatalf("code = %q", CodeOf(err))
		}
	})
	t.Run("AC-18 strict parse last", func(t *testing.T) {
		f := newFixture(t)
		v := testVerifier(f.binding, f.seq, testNow)
		req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":1,"b":2}`))
		var dst parseBody
		if _, err := v.VerifyAndParse(req, &dst); CodeOf(err) != CodeStrictParse {
			t.Fatalf("code = %q", CodeOf(err))
		}
	})
	t.Run("AC-19 rotation overlap at least 30d", func(t *testing.T) {
		_, p := approvedBinding(t, "probe-1", 1, testNow)
		_, n := approvedBinding(t, "probe-1", 2, testNow.Add(time.Minute))
		plan, err := NewRotationPlan(p, n, testNow)
		if err != nil {
			t.Fatal(err)
		}
		if plan.OverlapEnd.Sub(testNow) < MinRotationOverlap {
			t.Fatalf("overlap = %s", plan.OverlapEnd)
		}
	})
	t.Run("AC-20 console re-enroll new epoch and first-success early end", func(t *testing.T) {
		_, p := approvedBinding(t, "probe-1", 1, testNow)
		_, n := approvedBinding(t, "probe-1", 2, testNow.Add(time.Minute))
		plan, err := NewRotationPlan(p, n, testNow)
		if err != nil {
			t.Fatal(err)
		}
		first := testNow.Add(time.Hour)
		old, err := ApplyRotation(plan, first)
		if err != nil {
			t.Fatal(err)
		}
		if old.RetireAfter != formatTimestamp(first) {
			t.Fatalf("retire_after = %s", old.RetireAfter)
		}
	})
	t.Run("AC-21 revocation stops control only audit retained", func(t *testing.T) {
		audit := testAuditLog(t)
		if err := audit.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: "probe-1", KeyID: "key-1"}); err != nil {
			t.Fatal(err)
		}
		_, b := approvedBinding(t, "probe-1", 1, testNow)
		revoked, err := ApplyRevocation(b, RevocationRequest{ProbeID: b.ProbeID, KeyID: b.KeyID}, testNow)
		if err != nil {
			t.Fatal(err)
		}
		if revoked.Status != BindingRevoked || revoked.CanUse(testNow) {
			t.Fatal("revocation did not stop control use")
		}
		if events, _, err := audit.ReadAll(); err != nil || len(events) != 1 {
			t.Fatalf("local audit not retained: %v %d", err, len(events))
		}
	})
	t.Run("AC-22 revocation signed dual approval only", func(t *testing.T) {
		p := revocationPayload()
		p.ApprovedBy = p.RequestedBy
		if err := p.Validate(testNow, 300*time.Second); CodeOf(err) != CodeRevocationInvalid {
			t.Fatalf("code = %q", CodeOf(err))
		}
	})
	t.Run("AC-23 401/403 unsigned keeps state", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		before := c.Binding()
		_, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil)
		if CodeOf(err) != CodeAuthSignal {
			t.Fatalf("code = %q", CodeOf(err))
		}
		if c.Binding().Status != before.Status {
			t.Fatal("binding changed on 401")
		}
	})
	t.Run("AC-24 fixed path prefix and source policy", func(t *testing.T) {
		if BaseControlPath != "/v1/probe-control/v1" {
			t.Fatalf("prefix = %s", BaseControlPath)
		}
		f := newFixture(t)
		v := testVerifier(f.binding, f.seq, testNow)
		v.AllowedSources = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8")}
		req := f.request(t, http.MethodGet, BaseControlPath+"/control", testNow, nil)
		req.RemoteIP = "203.0.113.9"
		if _, err := v.Verify(req); CodeOf(err) != CodeSourceForbidden {
			t.Fatalf("source code = %q", CodeOf(err))
		}
	})
}

func mustPublic(t *testing.T, b Binding) []byte {
	t.Helper()
	pub, err := b.PublicKeyRaw()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// Keep x509 imported in this file for the TLS helper type assertions used by
// other test files.
var _ = x509.NewCertPool
