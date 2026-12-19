package probeid

import (
	"bytes"
	"errors"
	"net/http"
	"os"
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
	v := testVerifier(t, f.binding, f.seq, testNow)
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
	retry, err := v.Verify(req)
	if err != nil || !retry.Idempotent {
		t.Fatalf("same seq/digest retry must be idempotent: err=%v idempotent=%v", err, retry.Idempotent)
	}
	next := f.request(t, http.MethodPost, path, testNow, []byte(`{"a":2}`))
	if _, err := v.Verify(next); err != nil {
		t.Fatal(err)
	}
	old, err := v.Verify(req)
	if err != nil || !old.Idempotent {
		t.Fatalf("old applied receipt must be idempotent: %+v %v", old, err)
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
			v := testVerifier(t, f.binding, f.seq, testNow)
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
	v := testVerifier(t, f.binding, f.seq, testNow)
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
	v := testVerifier(t, f.binding, f.seq, testNow)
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
	v := testVerifier(t, f.binding, f.seq, testNow)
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
	v := testVerifier(t, f.binding, f.seq, testNow)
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
	v := testVerifier(t, f.binding, f.seq, testNow)
	v.Audit = f.audit
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{}`))
	if _, err := v.Verify(req); err != nil {
		t.Fatal(err)
	}
	next := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":2}`))
	if _, err := v.Verify(next); err != nil {
		t.Fatal(err)
	}
	old, err := v.Verify(req)
	if err != nil || !old.Idempotent {
		t.Fatalf("old applied receipt must be idempotent: %+v %v", old, err)
	}
	events, _, err := f.audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || events[0].Type != AuditAuthOK || events[1].Type != AuditAuthOK || events[2].Type != AuditAuthOK {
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
		{CodeSeqConflict, http.StatusConflict},
		{CodeCloneConflict, http.StatusConflict},
		{CodeInProgress, http.StatusServiceUnavailable},
		{CodeResultUnknown, http.StatusServiceUnavailable},
		{CodeStrictParse, http.StatusBadRequest},
	}
	for _, tc := range cases {
		if got := HTTPStatus(&Error{Code: tc.code}); got != tc.want {
			t.Fatalf("%s: %d, want %d", tc.code, got, tc.want)
		}
	}
}

func TestBusyUnknownAndConflictCodesAreDistinct(t *testing.T) {
	busy := &InProgressError{KeyID: "key", Seq: 1, RetryAfter: 7 * time.Second}
	unknown := &ResultUnknownError{KeyID: "key", Seq: 1, Digest: "d"}
	conflict := &SeqConflictError{NextRequestSeq: 2}
	if CodeOf(busy) == CodeOf(unknown) || CodeOf(busy) == CodeOf(conflict) || CodeOf(unknown) == CodeOf(conflict) {
		t.Fatalf("codes collide: %q %q %q", CodeOf(busy), CodeOf(unknown), CodeOf(conflict))
	}
	if HTTPRetryAfter(busy) != 7*time.Second || HTTPRetryAfter(unknown) != 0 {
		t.Fatalf("retry-after = %v/%v", HTTPRetryAfter(busy), HTTPRetryAfter(unknown))
	}
	if HTTPStatus(busy) != http.StatusServiceUnavailable || HTTPStatus(unknown) != http.StatusServiceUnavailable || HTTPStatus(conflict) != http.StatusConflict {
		t.Fatalf("statuses = %d/%d/%d", HTTPStatus(busy), HTTPStatus(unknown), HTTPStatus(conflict))
	}
}

func TestSeqIdempotentRetryAndConflict(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(t, f.binding, f.seq, testNow)
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":1}`))
	first, err := v.Verify(req)
	if err != nil || first.Idempotent {
		t.Fatalf("first: %+v %v", first, err)
	}
	retry, err := v.Verify(req)
	if err != nil || !retry.Idempotent {
		t.Fatalf("retry: %+v %v", retry, err)
	}
	if current, _ := f.seq.Current(); current != 1 {
		t.Fatalf("idempotent retry advanced high-water: %d", current)
	}
	conflict := f.requestAt(t, http.MethodPost, BaseControlPath+"/control", testNow, 1, []byte(`{"a":2}`))
	_, err = v.Verify(conflict)
	if CodeOf(err) != CodeCloneConflict {
		t.Fatalf("conflict code = %q", CodeOf(err))
	}
	var cloneErr *CloneConflictError
	if !errors.As(err, &cloneErr) || cloneErr.Seq != 1 {
		t.Fatalf("clone conflict missing: %#v", err)
	}
	if HTTPStatus(err) != http.StatusConflict {
		t.Fatalf("status = %d", HTTPStatus(err))
	}
	next := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":3}`))
	if _, err := v.Verify(next); err != nil {
		t.Fatal(err)
	}
	old, err := v.Verify(req)
	if err != nil || !old.Idempotent {
		t.Fatalf("old applied receipt must be idempotent: %+v %v", old, err)
	}
}

func TestVerifierRequiresAudit(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(t, f.binding, f.seq, testNow)
	v.Audit = nil
	req := f.request(t, http.MethodGet, BaseControlPath+"/control", testNow, nil)
	if _, err := v.Verify(req); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("nil audit code = %q", CodeOf(err))
	}
}

func TestVerifierAuthorizesBeforeExecution(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(t, f.binding, f.seq, testNow)
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":1}`))
	first, err := v.Begin(req)
	if err != nil || first.Reservation == nil {
		t.Fatalf("Begin = %+v, %v", first, err)
	}
	events, _, err := v.Audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != AuditAuthOK || events[0].Reason != "authorized" {
		t.Fatalf("authorization audit before execution = %+v", events)
	}
	if _, err := v.Complete(first, http.StatusOK, []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	events, _, err = v.Audit.ReadAll()
	if err != nil || len(events) != 1 {
		t.Fatalf("post-commit audit events = %d, %v", len(events), err)
	}
}

func TestVerifierFailsClosedWhenAuditBroken(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(t, f.binding, f.seq, testNow)
	v.Audit = f.audit
	if err := f.audit.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK, ProbeID: f.binding.ProbeID, KeyID: f.binding.KeyID}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(f.audit.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.audit.path, append(raw, []byte("broken\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":1}`))
	if _, err := v.Verify(req); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("verify accepted a broken ledger: %q %v", CodeOf(err), err)
	}
	if err := f.audit.Record(AuditAuthOK, f.binding.ProbeID, f.binding.KeyID, "x", "", testNow); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("Record error = %q", CodeOf(err))
	}
}

func TestVerifierBeginSerializesAndExecutesOnce(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(t, f.binding, f.seq, testNow)
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":1}`))
	first, err := v.Begin(req)
	if err != nil || first.Reservation == nil {
		t.Fatalf("first Begin = %+v, %v", first, err)
	}
	if _, err := v.Begin(req); CodeOf(err) != CodeInProgress {
		t.Fatalf("same request busy code = %q", CodeOf(err))
	}
	next := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":2}`))
	if _, err := v.Begin(next); CodeOf(err) != CodeInProgress {
		t.Fatalf("next seq busy code = %q", CodeOf(err))
	}
	if _, err := v.Complete(first, http.StatusOK, []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	retry, err := v.Begin(req)
	if err != nil || !retry.Idempotent || !bytes.Equal(retry.Receipt, ControlReceipt(http.StatusOK, []byte(`{"ok":true}`))) {
		t.Fatalf("resolved retry = %+v, %v", retry, err)
	}
}

func TestSeqReservedPendingAndReceiptEviction(t *testing.T) {
	s := testSeqStore(t)
	if _, err := s.Reserve(); err != nil {
		t.Fatal(err)
	}
	_, err := s.Commit("key", 1, "digest", []byte("r"), testNow)
	var seqErr *SeqConflictError
	if !errors.As(err, &seqErr) || seqErr.NextRequestSeq != 2 {
		t.Fatalf("reserved pending: %#v", err)
	}
	if HTTPStatus(err) != http.StatusConflict {
		t.Fatalf("reserved pending status = %d", HTTPStatus(err))
	}
	s2 := testSeqStore(t)
	if _, err := s2.Commit("key", 1, "digest", []byte("r"), testNow); err != nil {
		t.Fatal(err)
	}
	_, err = s2.Commit("key", 1, "digest", nil, testNow.Add(25*time.Hour))
	var unknown *ResultUnknownError
	if !errors.As(err, &unknown) || unknown.Seq != 1 {
		t.Fatalf("evicted receipt unknown = %#v", err)
	}
	if CodeOf(err) != CodeResultUnknown || HTTPStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("evicted receipt code/status = %q/%d", CodeOf(err), HTTPStatus(err))
	}
}

func TestVerifierIdempotentRetryReturnsExactReceipt(t *testing.T) {
	f := newFixture(t)
	v := testVerifier(t, f.binding, f.seq, testNow)
	req := f.request(t, http.MethodPost, BaseControlPath+"/control", testNow, []byte(`{"a":1}`))
	want := ControlReceipt(http.StatusCreated, []byte(`{"ok":true}`))
	first, err := v.VerifyWithReceipt(req, http.StatusCreated, []byte(`{"ok":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if first.Idempotent || !bytes.Equal(first.Receipt, want) {
		t.Fatalf("first receipt = %q, idempotent=%v", first.Receipt, first.Idempotent)
	}
	// The retry deliberately offers different response bytes; the platform
	// must return the stored bytes, not recompute them.
	retry, err := v.VerifyWithReceipt(req, http.StatusOK, []byte(`{"different":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !retry.Idempotent || !bytes.Equal(retry.Receipt, want) {
		t.Fatalf("retry receipt = %q, idempotent=%v", retry.Receipt, retry.Idempotent)
	}
	// A caller that executes only non-idempotent verifications runs the side
	// effect exactly once across the original and the byte-identical retry.
	executions := 0
	for _, result := range []VerifiedRequest{first, retry} {
		if !result.Idempotent {
			executions++
		}
	}
	if executions != 1 {
		t.Fatalf("side effects = %d, want 1", executions)
	}
	if current, _ := f.seq.Current(); current != 1 {
		t.Fatalf("retry advanced high-water to %d", current)
	}
}
