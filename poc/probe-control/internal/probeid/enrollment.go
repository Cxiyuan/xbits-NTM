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

// EnrollAndBind submits the request, transitions the local binding only on an
// approved response, persists it, and removes the plaintext fallback token
// after success. Pending/rejected responses leave the previous binding intact.
func (c *EnrollmentClient) EnrollAndBind(ctx context.Context, request EnrollmentRequest, current Binding, bindingPath, fallbackTokenPath string, audit *AuditLog) (Binding, error) {
	if err := request.Validate(current); err != nil {
		return Binding{}, err
	}
	resp, err := c.Enroll(ctx, request)
	if err != nil {
		if audit != nil {
			audit.Record(AuditAuthFailed, current.ProbeID, current.KeyID, string(CodeOf(err)), "", time.Now())
		}
		return Binding{}, err
	}
	if resp.ProbeID != current.ProbeID || resp.KeyID != current.KeyID {
		return Binding{}, fail(CodeProbeMismatch, "enrollment.response")
	}
	next, err := TransitionBinding(current, resp)
	if err != nil {
		return Binding{}, err
	}
	if err := SaveBinding(bindingPath, next); err != nil {
		return Binding{}, err
	}
	if next.Approved() {
		_ = RemoveDeliveredToken(fallbackTokenPath)
		if audit != nil {
			audit.Record(AuditEnrolled, next.ProbeID, next.KeyID, "approved", "", time.Now())
		}
	} else if audit != nil {
		audit.Record(AuditRejected, next.ProbeID, next.KeyID, next.Status, "", time.Now())
	}
	return next, nil
}
