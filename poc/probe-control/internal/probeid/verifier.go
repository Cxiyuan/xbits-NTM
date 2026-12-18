package probeid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// CredentialState is the platform's view of the probe binding.
type CredentialState string

const (
	CredentialPending  CredentialState = "pending"
	CredentialActive   CredentialState = "approved"
	CredentialRejected CredentialState = "rejected"
	CredentialRevoked  CredentialState = "revoked"
)

// Request is the exact received control request.
type Request struct {
	Method       string
	PathAndQuery string
	Header       http.Header
	Body         []byte
	TLS          bool
	RemoteIP     string
}

// Verifier is the reference server-side check used by the probe-control tests
// and by a mock platform. The fixed order is:
//
//	TLS -> size -> credential state -> time/seq -> body hash -> signature ->
//	rate limit -> endpoint authorization -> strict parse
//
// The sequence high-water is advanced only after the signature and endpoint
// checks pass, so an unauthenticated request cannot consume a sequence.
type Verifier struct {
	ProbeID         string
	KeyID           string
	PublicKey       ed25519.PublicKey
	State           CredentialState
	BindingEpoch    int64
	Now             func() time.Time
	Skew            time.Duration
	MaxBody         int64
	HighWater       SeqHighWater
	Limiter         *RateLimiter
	EndpointAllowed func(path string) bool
	// AllowedSources restricts the direct transport source (E-3). It is the
	// loopback/internal firewall source policy until platform ACLs land.
	AllowedSources []netip.Prefix
	Audit          *AuditLog
}

// VerifiedRequest is the authenticated request material.
type VerifiedRequest struct {
	Headers    RequestHeaders
	Timestamp  time.Time
	Seq        uint64
	BodySHA256 string
	RemoteIP   string
	Receipt    []byte
	Idempotent bool
}

// DefaultEndpointAllowed allows the frozen control endpoint only.
func DefaultEndpointAllowed(path string) bool {
	return path == BaseControlPath+"/control"
}

func (v *Verifier) clock() time.Time {
	if v.Now == nil {
		return time.Now().UTC()
	}
	return v.Now().UTC()
}

func (v *Verifier) skew() time.Duration {
	if v.Skew <= 0 {
		return 300 * time.Second
	}
	return v.Skew
}

func (v *Verifier) maxBody() int64 {
	if v.MaxBody <= 0 {
		return 1 << 20
	}
	return v.MaxBody
}

// Verify performs the fixed-order validation and returns the first failure.
func (v *Verifier) Verify(req Request) (VerifiedRequest, error) {
	return v.VerifyWithReceipt(req, http.StatusOK, nil)
}

// VerifyWithReceipt stores the exact platform response bytes (status + body)
// with the applied watermark and request receipt in one atomic sequence write.
func (v *Verifier) VerifyWithReceipt(req Request, status int, responseBody []byte) (VerifiedRequest, error) {
	now := v.clock()
	// 1. TLS
	if !req.TLS {
		return v.reject(CodeTLSRequired, req, "tls")
	}
	// 2. size
	if int64(len(req.Body)) > v.maxBody() {
		return v.reject(CodeBodyTooLarge, req, "body")
	}
	// 3. credential state and header presence
	if v.State == CredentialRevoked {
		return v.reject(CodeCredentialRevoked, req, "credential")
	}
	if v.State == CredentialRejected {
		return v.reject(CodeCredentialRejected, req, "credential")
	}
	if v.State == CredentialPending {
		return v.reject(CodeCredentialPending, req, "credential")
	}
	if v.State != CredentialActive || len(v.PublicKey) != ed25519.PublicKeySize {
		return v.reject(CodeCredentialPending, req, "credential")
	}
	headers, err := FromHeader(req.Header)
	if err != nil {
		return v.reject(CodeOf(err), req, "headers")
	}
	if headers.ProbeID != v.ProbeID {
		return v.reject(CodeProbeMismatch, req, "probe_id")
	}
	if headers.KeyID != v.KeyID {
		return v.reject(CodeKeyIDMismatch, req, "key_id")
	}
	// 4. time and sequence
	ts, err := parseTimestamp(headers.Timestamp)
	if err != nil {
		return v.reject(CodeTimestampInvalid, req, "timestamp")
	}
	if ts.After(now.Add(v.skew())) || ts.Before(now.Add(-v.skew())) {
		return v.reject(CodeClockSkew, req, "timestamp")
	}
	seq, err := parseDecimal(headers.RequestSeq)
	if err != nil {
		return v.reject(CodeSeqReplay, req, "request_seq")
	}
	if v.HighWater == nil {
		return v.reject(CodeSeqPersist, req, "high_water")
	}
	// 5. body hash is computed from the exact bytes; the canonical string binds
	// it before signature verification.
	bodyHash := BodySHA256(req.Body)
	// 6. signature
	canonical, err := CanonicalRequest(req.Method, req.PathAndQuery, headers.ProbeID, headers.KeyID, ts, seq, req.Body)
	if err != nil {
		return v.reject(CodeSignatureInvalid, req, "canonical")
	}
	if !VerifyCanonicalSignature(v.PublicKey, canonical, headers.Signature) {
		return v.reject(CodeSignatureInvalid, req, "signature")
	}
	// 7. rate limit only after authentication.
	if v.Limiter != nil && !v.Limiter.Allow(v.KeyID, now) {
		return v.reject(CodeRateLimited, req, "rate")
	}
	// 8. endpoint authorization and direct-source policy
	if len(v.AllowedSources) > 0 {
		addr, err := netip.ParseAddr(req.RemoteIP)
		if err != nil {
			return v.reject(CodeSourceForbidden, req, "remote_ip")
		}
		allowedSource := false
		for _, prefix := range v.AllowedSources {
			if prefix.Contains(addr) {
				allowedSource = true
				break
			}
		}
		if !allowedSource {
			return v.reject(CodeSourceForbidden, req, "remote_ip")
		}
	}
	allowed := DefaultEndpointAllowed
	if v.EndpointAllowed != nil {
		allowed = v.EndpointAllowed
	}
	if !allowed(req.PathAndQuery) {
		return v.reject(CodeEndpointForbidden, req, "endpoint")
	}
	// 9. durable replay commit is the last state change before strict parsing.
	//    Same seq + same request digest is an idempotent retry (N16); same seq
	//    with a different digest is 409 with next_request_seq.
	digest := requestDigest(canonical)
	receipt := ControlReceipt(status, responseBody)
	result, err := v.HighWater.Commit(headers.KeyID, seq, digest, receipt, now)
	if err != nil {
		if auditErr := v.recordReject(err, req); auditErr != nil {
			return VerifiedRequest{}, auditErr
		}
		return VerifiedRequest{}, err
	}
	idempotent := result.Idempotent
	reason := "control"
	if idempotent {
		reason = "idempotent"
	}
	if v.Audit != nil {
		if auditErr := v.Audit.Record(AuditAuthOK, v.ProbeID, v.KeyID, reason, req.RemoteIP, now); auditErr != nil {
			return VerifiedRequest{}, auditErr
		}
	}
	return VerifiedRequest{
		Headers:    headers,
		Timestamp:  ts,
		Seq:        seq,
		BodySHA256: bodyHash,
		RemoteIP:   req.RemoteIP,
		Receipt:    result.Receipt,
		Idempotent: idempotent,
	}, nil
}

// VerifyAndParse runs Verify and then the strict JSON parse mandated as the
// final step.
func (v *Verifier) VerifyAndParse(req Request, dst any) (VerifiedRequest, error) {
	verified, err := v.Verify(req)
	if err != nil {
		return VerifiedRequest{}, err
	}
	if err := decodeStrictJSON(req.Body, int(v.maxBody()), dst); err != nil {
		_, rejectErr := v.reject(CodeStrictParse, req, "body")
		return VerifiedRequest{}, rejectErr
	}
	return verified, nil
}

func (v *Verifier) reject(code Code, req Request, detail string) (VerifiedRequest, error) {
	err := failDetail(code, detail, detail)
	if v.Audit != nil {
		event := AuditAuthFailed
		if code == CodeSeqReplay || code == CodeSeqConflict {
			event = AuditReplay
		}
		if auditErr := v.Audit.Record(event, v.ProbeID, v.KeyID, string(code), req.RemoteIP, v.clock()); auditErr != nil {
			return VerifiedRequest{}, auditErr
		}
	}
	return VerifiedRequest{}, err
}

func (v *Verifier) recordReject(reason error, req Request) error {
	if v.Audit == nil {
		return nil
	}
	event := AuditAuthFailed
	code := CodeOf(reason)
	if code == CodeSeqReplay || code == CodeSeqConflict {
		event = AuditReplay
	}
	return v.Audit.Record(event, v.ProbeID, v.KeyID, string(code), req.RemoteIP, v.clock())
}

// ControlReceipt is the exact result bytes stored for idempotent replay.
func ControlReceipt(status int, body []byte) []byte {
	return append([]byte(strconv.Itoa(status)+"\n"), body...)
}

func requestDigest(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// RateLimiter is a small fixed-window limiter keyed by key id.
type RateLimiter struct {
	Limit  int
	Window time.Duration
	mu     sync.Mutex
	seen   map[string]*rateWindow
}

type rateWindow struct {
	start time.Time
	count int
}

// NewRateLimiter returns a limiter with the given per-window limit.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	if limit <= 0 {
		limit = 120
	}
	if window <= 0 {
		window = time.Minute
	}
	return &RateLimiter{Limit: limit, Window: window, seen: make(map[string]*rateWindow)}
}

// Allow reports whether key may perform one more request in the current
// window. A nil limiter is allowed (used only by callers that explicitly
// disable rate limiting).
func (l *RateLimiter) Allow(key string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = make(map[string]*rateWindow)
	}
	w, ok := l.seen[key]
	if !ok || now.Sub(w.start) >= l.Window {
		l.seen[key] = &rateWindow{start: now, count: 1}
		return true
	}
	if w.count >= l.Limit {
		return false
	}
	w.count++
	return true
}

// HTTPStatus maps a probe identity error onto the frozen transport status.
func HTTPStatus(err error) int {
	switch CodeOf(err) {
	case CodeTLSRequired, CodeTLSPinMismatch, CodeTLSPinInvalid, CodeSignatureInvalid, CodeUnknownKey, CodeProbeMismatch, CodeKeyIDMismatch, CodeClockSkew, CodeTimestampInvalid:
		return http.StatusUnauthorized
	case CodeCredentialPending, CodeCredentialRejected, CodeCredentialRevoked, CodeEndpointForbidden, CodeSourceForbidden:
		return http.StatusForbidden
	case CodeRateLimited:
		return http.StatusTooManyRequests
	case CodeResultUnknown, CodeInProgress:
		return http.StatusServiceUnavailable
	case CodeBodyTooLarge:
		return http.StatusRequestEntityTooLarge
	case CodeSeqReplay, CodeSeqConflict, CodeCloneConflict:
		return http.StatusConflict
	case CodeStrictParse:
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}
