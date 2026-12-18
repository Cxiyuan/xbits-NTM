package probeid

import (
	"net/http"
	"testing"
	"time"
)

type fixture struct {
	kp      KeyPair
	binding Binding
	seq     *SeqStore
	audit   *AuditLog
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	kp, b := testKeyAndBinding(t)
	return fixture{kp: kp, binding: b, seq: testSeqStore(t), audit: testAuditLog(t)}
}

func (f fixture) request(t *testing.T, method, path string, ts time.Time, body []byte) Request {
	t.Helper()
	current, err := f.seq.Current()
	if err != nil {
		t.Fatalf("current: %v", err)
	}
	h := signedHeader(t, f.kp, f.binding, method, path, ts, current+1, body)
	return Request{Method: method, PathAndQuery: path, Header: h, Body: body, TLS: true, RemoteIP: "10.0.0.1"}
}

func TestVerifierAcceptsAndRejectsReplay(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(f.binding, f.seq, testNow)
	v.Audit = f.audit
	path := BaseControlPath + "/control"
	req := f.request(t, http.MethodPost, path, testNow, []byte(`{"a":1}`))
	verified, err := v.Verify(req)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Seq != 1 || verified.BodySHA256 != BodySHA256([]byte(`{"a":1}`)) {
		t.Fatalf("verified = %+v", verified)
	}
	if _, err := v.Verify(req); CodeOf(err) != CodeSeqReplay {
		t.Fatalf("replay code = %q", CodeOf(err))
	}
}

func TestVerifierFixedOrderAndNegatives(t *testing.T) {
	path := BaseControlPath + "/control"
	cases := []struct {
		name string
		mut  func(t *testing.T, f fixture, req *Request, v *Verifier)
		want Code
	}{
		{"TLS missing", func(t *testing.T, f fixture, req *Request, v *Verifier) { req.TLS = false }, CodeTLSRequired},
		{"body too large", func(t *testing.T, f fixture, req *Request, v *Verifier) { v.MaxBody = 1 }, CodeBodyTooLarge},
		{"pending", func(t *testing.T, f fixture, req *Request, v *Verifier) { v.State = CredentialPending }, CodeCredentialPending},
		{"revoked", func(t *testing.T, f fixture, req *Request, v *Verifier) { v.State = CredentialRevoked }, CodeCredentialRevoked},
		{"wrong probe", func(t *testing.T, f fixture, req *Request, v *Verifier) {
			req.Header.Set(HeaderProbeID, "probe-2")
			req.Header.Set(HeaderSignature, "AAAA")
		}, CodeProbeMismatch},
		{"wrong key", func(t *testing.T, f fixture, req *Request, v *Verifier) {
			req.Header.Set(HeaderKeyID, "key-2")
		}, CodeKeyIDMismatch},
		{"old timestamp", func(t *testing.T, f fixture, req *Request, v *Verifier) {
			fresh := f.request(t, http.MethodPost, path, testNow.Add(-301*time.Second), []byte(`{}`))
			*req = fresh
		}, CodeClockSkew},
		{"future timestamp", func(t *testing.T, f fixture, req *Request, v *Verifier) {
			fresh := f.request(t, http.MethodPost, path, testNow.Add(301*time.Second), []byte(`{}`))
			*req = fresh
		}, CodeClockSkew},
		{"bad signature", func(t *testing.T, f fixture, req *Request, v *Verifier) { req.Body = []byte(`{"a":2}`) }, CodeSignatureInvalid},
		{"endpoint forbidden", func(t *testing.T, f fixture, req *Request, v *Verifier) {
			fresh := f.request(t, http.MethodPost, BaseControlPath+"/admin", testNow, []byte(`{}`))
			*req = fresh
		}, CodeEndpointForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			v := testVerifier(f.binding, f.seq, testNow)
			req := f.request(t, http.MethodPost, path, testNow, []byte(`{}`))
			tc.mut(t, f, &req, v)
			if _, err := v.Verify(req); CodeOf(err) != tc.want {
				t.Fatalf("code = %q, want %q (err=%v)", CodeOf(err), tc.want, err)
			}
		})
	}
}

func TestVerifierOrderStopsAtFirstFailure(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(f.binding, f.seq, testNow)
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow.Add(-time.Hour), []byte(`{}`))
	req.TLS = false
	v.State = CredentialRevoked
	v.MaxBody = 1
	if _, err := v.Verify(req); CodeOf(err) != CodeTLSRequired {
		t.Fatalf("first code = %q, want TLS", CodeOf(err))
	}
	req.TLS = true
	if _, err := v.Verify(req); CodeOf(err) != CodeBodyTooLarge {
		t.Fatalf("second code = %q, want size", CodeOf(err))
	}
	req.Body = []byte(`{}`)
	v.MaxBody = 1024
	if _, err := v.Verify(req); CodeOf(err) != CodeCredentialRevoked {
		t.Fatalf("third code = %q, want credential", CodeOf(err))
	}
}

func TestVerifierBadSignatureDoesNotAdvanceSeq(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(f.binding, f.seq, testNow)
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{}`))
	req.Body = []byte(`{"tampered":true}`)
	if _, err := v.Verify(req); CodeOf(err) != CodeSignatureInvalid {
		t.Fatalf("code = %q", CodeOf(err))
	}
	current, err := f.seq.Current()
	if err != nil || current != 0 {
		t.Fatalf("high-water advanced on bad signature: %d, %v", current, err)
	}
}

func TestVerifierRateLimit(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(f.binding, f.seq, testNow)
	v.Limiter = NewRateLimiter(1, time.Minute)
	if _, err := v.Verify(f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{}`))); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{}`))); CodeOf(err) != CodeRateLimited {
		t.Fatalf("code = %q", CodeOf(err))
	}
	if current, _ := f.seq.Current(); current != 1 {
		t.Fatalf("rate-limited request advanced seq to %d", current)
	}
}

type parseBody struct {
	A int `json:"a"`
}

func TestVerifierStrictParseIsLast(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(f.binding, f.seq, testNow)
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`not-json`))
	var dst parseBody
	if _, err := v.VerifyAndParse(req, &dst); CodeOf(err) != CodeStrictParse {
		t.Fatalf("code = %q", CodeOf(err))
	}
	if current, _ := f.seq.Current(); current != 1 {
		t.Fatalf("seq = %d, want committed 1", current)
	}
	req2 := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":1,"extra":2}`))
	if _, err := v.VerifyAndParse(req2, &dst); CodeOf(err) != CodeStrictParse {
		t.Fatalf("unknown field code = %q", CodeOf(err))
	}
}

func TestVerifierAuditRecordsAuthAndReplay(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(f.binding, f.seq, testNow)
	v.Audit = f.audit
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{}`))
	if _, err := v.Verify(req); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(req); CodeOf(err) != CodeSeqReplay {
		t.Fatalf("replay code = %q", CodeOf(err))
	}
	events, _, err := f.audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Type != AuditAuthOK || events[1].Type != AuditReplay {
		t.Fatalf("events = %+v", events)
	}
}

func TestHTTPStatusMapping(t *testing.T) {
	cases := []struct {
		code Code
		want int
	}{
		{CodeTLSRequired, http.StatusUnauthorized},
		{CodeSignatureInvalid, http.StatusUnauthorized},
		{CodeCredentialPending, http.StatusForbidden},
		{CodeCredentialRevoked, http.StatusForbidden},
		{CodeRateLimited, http.StatusTooManyRequests},
		{CodeBodyTooLarge, http.StatusRequestEntityTooLarge},
		{CodeSeqReplay, http.StatusConflict},
		{CodeStrictParse, http.StatusBadRequest},
	}
	for _, tc := range cases {
		if got := HTTPStatus(&Error{Code: tc.code}); got != tc.want {
			t.Fatalf("%s: %d, want %d", tc.code, got, tc.want)
		}
	}
}
