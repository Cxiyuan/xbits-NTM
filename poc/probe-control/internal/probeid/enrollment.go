package probeid

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"
)

const maxEnrollmentResponse = 64 * 1024

// EnrollmentRequest is the exact POST body. The enrollment token is the only
// bearer material; there is no client certificate and no shared HMAC secret.
type EnrollmentRequest struct {
	Token        string `json:"token"`
	ProbeID      string `json:"probe_id"`
	KeyID        string `json:"key_id"`
	PublicKey    string `json:"public_key"`
	ProbeVersion string `json:"probe_version"`
	BindingEpoch int64  `json:"binding_epoch"`
}

// Validate checks the request against the local binding without persisting it.
func (r EnrollmentRequest) Validate(binding Binding) error {
	if r.ProbeID != binding.ProbeID || r.KeyID != binding.KeyID || r.BindingEpoch != binding.BindingEpoch {
		return fail(CodeProbeMismatch, "enrollment")
	}
	if r.PublicKey != binding.PublicKey {
		return fail(CodeKeyIDMismatch, "public_key")
	}
	if r.ProbeVersion == "" || len(r.ProbeVersion) > 128 {
		return fail(CodeConfig, "probe_version")
	}
	if _, err := HashEnrollmentToken(r.Token); err != nil {
		return err
	}
	return nil
}

// EnrollmentResponse is the platform's approval decision. pending and
// rejected are explicit states; the probe never treats them as approval.
type EnrollmentResponse struct {
	ProbeID    string `json:"probe_id"`
	KeyID      string `json:"key_id"`
	Status     string `json:"status"`
	ApprovedAt string `json:"approved_at,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
}

func (r EnrollmentResponse) Validate() error {
	if r.ProbeID == "" || r.KeyID == "" {
		return fail(CodeEnrollRejected, "enrollment.identity")
	}
	switch r.Status {
	case BindingApproved:
		if r.ApprovedAt == "" {
			return fail(CodeEnrollRejected, "enrollment.approved_at")
		}
		if _, err := parseTimestamp(r.ApprovedAt); err != nil {
			return fail(CodeEnrollRejected, "enrollment.approved_at")
		}
		if r.ExpiresAt != "" {
			if _, err := parseTimestamp(r.ExpiresAt); err != nil {
				return fail(CodeEnrollRejected, "enrollment.expires_at")
			}
		}
	case BindingPending, BindingRejected:
	default:
		return fail(CodeEnrollRejected, "enrollment.status")
	}
	return nil
}

type platformError struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

// EnrollmentClient posts the token-bound public key. Redirects are disabled so
// the token can never be forwarded to another origin.
type EnrollmentClient struct {
	BaseURL *url.URL
	HTTP    *http.Client
	MaxBody int64
	Clock   func() time.Time
}

// NewEnrollmentClient builds an HTTPS-only client. tlsConfig must come from
// PinnedTLSConfig; a nil config is refused so there is no plaintext fallback.
func NewEnrollmentClient(rawURL string, tlsConfig *tls.Config) (*EnrollmentClient, error) {
	if tlsConfig == nil {
		return nil, fail(CodeTLSRequired, "tls")
	}
	base, err := ParseHTTPSBaseURL(rawURL)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     tlsConfig,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &EnrollmentClient{BaseURL: base, HTTP: client, MaxBody: maxEnrollmentResponse}, nil
}

func (c *EnrollmentClient) now() time.Time {
	if c.Clock == nil {
		return time.Now().UTC()
	}
	return c.Clock().UTC()
}

func (c *EnrollmentClient) post(ctx context.Context, endpoint string, body []byte) ([]byte, int, error) {
	if c == nil || c.HTTP == nil || c.BaseURL == nil {
		return nil, 0, fail(CodeConfig, "enrollment.client")
	}
	path, err := JoinControlPath(endpoint, "")
	if err != nil {
		return nil, 0, err
	}
	u := *c.BaseURL
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, 0, failWrap(CodeConfig, "enrollment.request", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, failWrap(CodeEnrollRejected, "enrollment.transport", err)
	}
	defer resp.Body.Close()
	limit := c.MaxBody
	if limit <= 0 {
		limit = maxEnrollmentResponse
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp.StatusCode, failWrap(CodeEnrollRejected, "enrollment.read", err)
	}
	if int64(len(data)) > limit {
		return nil, resp.StatusCode, fail(CodeBodyTooLarge, "enrollment.response")
	}
	return data, resp.StatusCode, nil
}

// Enroll sends the enrollment request and returns the platform's decision. It
// never logs or echoes the token.
func (c *EnrollmentClient) Enroll(ctx context.Context, request EnrollmentRequest) (EnrollmentResponse, error) {
	raw, err := marshalCanonical(request)
	if err != nil {
		return EnrollmentResponse{}, failWrap(CodeConfig, "enrollment.marshal", err)
	}
	data, status, err := c.post(ctx, "/enroll", raw)
	if err != nil {
		return EnrollmentResponse{}, err
	}
	switch status {
	case http.StatusOK:
		var resp EnrollmentResponse
		if err := decodeStrictJSON(data, maxEnrollmentResponse, &resp); err != nil {
			return EnrollmentResponse{}, err
		}
		if err := resp.Validate(); err != nil {
			return EnrollmentResponse{}, err
		}
		return resp, nil
	case http.StatusConflict:
		return EnrollmentResponse{}, failDetail(CodeEnrollRejected, "enrollment", "probe_already_enrolled")
	case http.StatusUnauthorized:
		var pe platformError
		_ = json.Unmarshal(data, &pe)
		switch pe.Error {
		case "enrollment_token_expired":
			return EnrollmentResponse{}, fail(CodeTokenExpired, "token")
		case "enrollment_token_used":
			return EnrollmentResponse{}, fail(CodeTokenUsed, "token")
		default:
			return EnrollmentResponse{}, fail(CodeTokenInvalid, "token")
		}
	case http.StatusForbidden:
		return EnrollmentResponse{}, fail(CodeEnrollRejected, "enrollment")
	default:
		return EnrollmentResponse{}, failDetail(CodeEnrollRejected, "enrollment", "http_status")
	}
}

// EnrollAndBind submits the request, consumes the local single-use token on an
// approved platform response, and emits the required audit events. The 200
// enrollment response is unsigned, so it never changes the local binding: only
// a signed control object may do that. An approved binding is therefore never
// downgraded by a pending/rejected response and last-valid is preserved.
func (c *EnrollmentClient) EnrollAndBind(ctx context.Context, request EnrollmentRequest, current Binding, bindingPath, tokenPath, fallbackTokenPath string, audit *AuditLog) (Binding, error) {
	if audit == nil {
		return Binding{}, fail(CodeAuditFailed, "audit.nil")
	}
	if err := request.Validate(current); err != nil {
		return Binding{}, err
	}
	if tokenPath == "" {
		return Binding{}, fail(CodeConfig, "token_path")
	}
	if current.Status == BindingRevoked {
		return Binding{}, fail(CodeCredentialRevoked, "binding")
	}
	// An already-approved binding is retry-safe: if its token was already
	// consumed, the platform approval is done and this is not a token_used
	// failure.
	if current.Approved() {
		if rec, tokenErr := LoadEnrollmentTokenRecord(tokenPath); tokenErr == nil && rec.Used {
			return current, nil
		}
	}
	resp, err := c.Enroll(ctx, request)
	if err != nil {
		if current.Approved() && CodeOf(err) == CodeEnrollRejected {
			return current, nil
		}
		if audit != nil {
			_ = audit.Record(AuditAuthFailed, current.ProbeID, current.KeyID, string(CodeOf(err)), "", c.now())
		}
		return Binding{}, err
	}
	if resp.ProbeID != current.ProbeID || resp.KeyID != current.KeyID {
		return Binding{}, fail(CodeProbeMismatch, "enrollment.response")
	}
	switch resp.Status {
	case BindingApproved:
		// Same successful-enrollment transaction: first verify the local token
		// is unused and unexpired, then durably mark it used. A failure here
		// leaves the last-valid binding and token untouched.
		if _, err := ConsumeEnrollmentTokenAudited(tokenPath, request.Token, request.BindingEpoch, c.now(), current.ProbeID, current.KeyID, audit); err != nil {
			if CodeOf(err) != CodeAuditFailed {
				return Binding{}, err
			}
			// The platform already approved. A ledger append failure during the
			// cleanup half must not strand a valid enrollment: consume without
			// the audit event and degrade the missing event to a warning.
			if _, fallbackErr := ConsumeEnrollmentToken(tokenPath, request.Token, request.BindingEpoch, c.now()); fallbackErr != nil {
				return Binding{}, fallbackErr
			}
			recordEnrollmentWarning(audit, current, "token_consumed_audit_failed", c.now())
		}
		if err := RemoveDeliveredToken(fallbackTokenPath); err != nil {
			recordEnrollmentWarning(audit, current, "fallback_remove_failed", c.now())
		}
		if audit != nil {
			if err := audit.Record(AuditEnrolled, current.ProbeID, current.KeyID, "approved", "", c.now()); err != nil {
				recordEnrollmentWarning(audit, current, "enrolled_audit_failed", c.now())
			}
		}
		// bindingPath is intentionally not written for an unsigned 200; it is
		// reserved for the signed control-wiring item.
		_ = bindingPath
		return current, nil
	case BindingPending, BindingRejected:
		if audit != nil {
			if auditErr := audit.Record(AuditRejected, current.ProbeID, current.KeyID, resp.Status, "", c.now()); auditErr != nil {
				return Binding{}, auditErr
			}
		}
		// Unsigned pending/rejected responses do not touch the binding and are
		// not an enrollment failure at the transport layer; the unchanged
		// binding status is the answer.
		return current, nil
	default:
		return Binding{}, fail(CodeEnrollRejected, "enrollment.status")
	}
}

func recordEnrollmentWarning(audit *AuditLog, current Binding, reason string, now time.Time) {
	if audit == nil {
		return
	}
	_ = audit.Record(AuditEnrollCleanupFailed, current.ProbeID, current.KeyID, reason, "", now)
}
