package probeid

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ControlEndpoint = "/control"
	EnrollEndpoint  = "/enroll"
)

// ClientConfig builds an outbound-only control client. TLSConfig is mandatory
// and must be produced by PlatformTLSConfig.
type ClientConfig struct {
	BaseURL   string
	TLSConfig *tls.Config
	Key       KeyPair
	Binding   Binding
	Seq       SeqStoreAPI
	Audit     *AuditLog
	MaxBody   int64
	Clock     func() time.Time
	Timeout   time.Duration
}

// Client sends signed GET/POST requests to the fixed control prefix. It never
// opens a listener and never falls back to HTTP or a shared secret.
type Client struct {
	baseURL      *url.URL
	http         *http.Client
	key          KeyPair
	seq          SeqStoreAPI
	audit        *AuditLog
	maxBody      int64
	clock        func() time.Time
	mu           sync.Mutex
	binding      Binding
	auditWarning error
}

// NewClient validates the configuration and builds the pinned HTTPS client.
func NewClient(cfg ClientConfig) (*Client, error) {
	if err := requirePlatformTLSConfig(cfg.TLSConfig); err != nil {
		return nil, err
	}
	base, err := ParseHTTPSBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Seq == nil {
		return nil, fail(CodeConfig, "seq")
	}
	if cfg.Audit == nil {
		return nil, fail(CodeAuditFailed, "audit.nil")
	}
	if !cfg.Binding.Approved() {
		return nil, fail(CodeCredentialPending, "binding")
	}
	if cfg.Key.KeyID() != cfg.Binding.KeyID {
		return nil, fail(CodeKeyIDMismatch, "key_id")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	maxBody := cfg.MaxBody
	if maxBody <= 0 {
		maxBody = MaxControlBodyBytes
	}
	transport := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     cfg.TLSConfig,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	hc := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Client{
		baseURL: base,
		http:    hc,
		key:     cfg.Key,
		seq:     cfg.Seq,
		audit:   cfg.Audit,
		maxBody: maxBody,
		clock:   clock,
		binding: cfg.Binding,
	}, nil
}

// AuditWarning returns the last outcome-audit failure that was degraded to a
// warning after the platform result was already known.
func (c *Client) AuditWarning() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.auditWarning
}

func (c *Client) noteAuditWarning(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.auditWarning == nil {
		c.auditWarning = err
	}
}

// Binding returns a copy of the current, last-known binding. A failed
// unsigned 401/403 never changes it.
func (c *Client) Binding() Binding {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.binding
}

// HTTPError is a non-2xx response. For 401/403 it is an unsigned signal: it
// fails this request only, increments backoff/alerting externally and never
// clears pending state or infers revocation.
type HTTPError struct {
	Status     int
	Code       Code
	Detail     string
	RetryAfter time.Duration
	Body       string
	// NextRequestSeq is set on a 409 seq conflict so the client can
	// resynchronise the durable high-water and retry exactly once.
	NextRequestSeq uint64
}

func (e *HTTPError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return string(e.Code) + ": " + e.Detail
	}
	return string(e.Code)
}

// Unwrap lets CodeOf see the typed code.
func (e *HTTPError) Unwrap() error {
	if e == nil {
		return nil
	}
	return &Error{Code: e.Code, Field: "http", Detail: e.Detail}
}

// Do signs and sends one request. It reserves the durable sequence before
// signing; if that fails nothing is sent. A 409 with next_request_seq is
// retried exactly once after the local high-water is durably advanced.
func (c *Client) Do(ctx context.Context, method, endpoint, rawQuery string, body []byte) ([]byte, error) {
	data, err := c.doOnce(ctx, method, endpoint, rawQuery, body, nil)
	if he, ok := err.(*HTTPError); ok && he.Status == http.StatusConflict && he.NextRequestSeq > 0 {
		if err := c.seq.EnsureAtLeast(he.NextRequestSeq); err != nil {
			return nil, err
		}
		next := he.NextRequestSeq
		return c.doOnce(ctx, method, endpoint, rawQuery, body, &next)
	}
	return data, err
}

func (c *Client) doOnce(ctx context.Context, method, endpoint, rawQuery string, body []byte, forcedSeq *uint64) ([]byte, error) {
	if c == nil || c.http == nil || c.baseURL == nil {
		return nil, fail(CodeConfig, "client")
	}
	if int64(len(body)) > c.maxBody {
		return nil, fail(CodeBodyTooLarge, "body")
	}
	path, err := JoinControlPath(endpoint, rawQuery)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	binding := c.binding
	c.mu.Unlock()
	signer, err := NewSigner(c.key, binding, c.seq, c.clock)
	if err != nil {
		return nil, c.recordError(err, binding, string(CodeOf(err)))
	}
	var headers RequestHeaders
	if forcedSeq != nil {
		headers, err = signer.SignWithSeq(*forcedSeq, method, path, body)
	} else {
		headers, err = signer.Sign(method, path, body)
	}
	if err != nil {
		return nil, c.recordError(err, binding, string(CodeOf(err)))
	}
	seq, _ := parseDecimal(headers.RequestSeq)
	digest := BodySHA256(body)
	if err := c.record(AuditRequestIntent, binding, "seq="+headers.RequestSeq+" path="+path+" body="+digest); err != nil {
		return nil, err
	}
	full := c.baseURL.String()
	u, err := url.Parse(full)
	if err != nil {
		return nil, failWrap(CodeConfig, "base_url", err)
	}
	u.Path = path
	if i := strings.IndexByte(path, '?'); i >= 0 {
		u.Path = path[:i]
		u.RawQuery = path[i+1:]
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, failWrap(CodeConfig, "request", err)
	}
	headers.Set(req.Header)
	req.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// Once the request may have left the process, the outcome is unknowable.
		c.recordOutcome(binding, "transport_error seq="+headers.RequestSeq+" body="+digest)
		return nil, &ResultUnknownError{KeyID: binding.KeyID, Seq: seq, Digest: digest}
	}
	defer resp.Body.Close()
	retryAfter := time.Duration(0)
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			retryAfter = time.Duration(secs) * time.Second
		}
	}
	status := resp.StatusCode
	// Status classes that define the outcome decide before body parsing. A bad,
	// oversized or absent body must not downgrade these contract codes.
	if status >= 500 && status <= 599 {
		c.recordOutcome(binding, "status="+strconv.Itoa(status)+" seq="+headers.RequestSeq+" body="+digest+" detail=http_5xx_outcome_unknown")
		return nil, &HTTPError{Status: status, Code: CodeResultUnknown, Detail: "http_5xx_outcome_unknown", RetryAfter: retryAfter}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		if auditErr := c.record(AuditAuthFailed, binding, string(CodeAuthSignal)); auditErr != nil {
			c.noteAuditWarning(auditErr)
		}
		detail := "http_401_unsigned"
		if status == http.StatusForbidden {
			detail = "http_403_unsigned"
		}
		c.recordOutcome(binding, "status="+strconv.Itoa(status)+" seq="+headers.RequestSeq+" body="+digest+" detail="+detail)
		return nil, &HTTPError{Status: status, Code: CodeAuthSignal, Detail: detail, RetryAfter: retryAfter}
	}
	if status == http.StatusConflict {
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
		var next uint64
		if readErr == nil && int64(len(data)) <= c.maxBody {
			var conflict struct {
				NextRequestSeq uint64 `json:"next_request_seq"`
			}
			if json.Unmarshal(data, &conflict) == nil {
				next = conflict.NextRequestSeq
			}
		}
		c.recordOutcome(binding, "status="+strconv.Itoa(status)+" seq="+headers.RequestSeq+" body="+digest+" detail=http_409_seq_conflict")
		return nil, &HTTPError{Status: status, Code: CodeSeqConflict, Detail: "http_409_seq_conflict", RetryAfter: retryAfter, NextRequestSeq: next}
	}
	okStatus := status >= 200 && status < 300
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if readErr != nil {
		c.recordOutcome(binding, "read_error seq="+headers.RequestSeq+" body="+digest)
		if okStatus {
			return nil, &ResultUnknownError{KeyID: binding.KeyID, Seq: seq, Digest: digest}
		}
		return nil, failWrap(CodePlatformError, "read", readErr)
	}
	if int64(len(data)) > c.maxBody {
		c.recordOutcome(binding, "response_too_large seq="+headers.RequestSeq+" body="+digest)
		if okStatus {
			return nil, &ResultUnknownError{KeyID: binding.KeyID, Seq: seq, Digest: digest}
		}
		return nil, fail(CodeBodyTooLarge, "response")
	}
	if okStatus {
		c.recordOutcome(binding, "status="+strconv.Itoa(status)+" seq="+headers.RequestSeq+" body="+digest)
		return data, nil
	}
	httpErr := &HTTPError{Status: status, Body: string(data), RetryAfter: retryAfter}
	switch status {
	case http.StatusTooManyRequests:
		httpErr.Code = CodeRateLimited
		httpErr.Detail = "http_429"
	case http.StatusRequestEntityTooLarge:
		httpErr.Code = CodeBodyTooLarge
		httpErr.Detail = "http_413"
	default:
		httpErr.Code = CodePlatformError
		httpErr.Detail = "http_status"
	}
	c.recordOutcome(binding, "status="+strconv.Itoa(status)+" seq="+headers.RequestSeq+" body="+digest+" detail="+httpErr.Detail)
	return nil, httpErr
}

// DoJSON sends a request and strictly parses a successful JSON response.
func (c *Client) DoJSON(ctx context.Context, method, endpoint, rawQuery string, body []byte, dst any) error {
	data, err := c.Do(ctx, method, endpoint, rawQuery, body)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fail(CodeStrictParse, "body")
	}
	return decodeStrictJSON(data, int(c.maxBody), dst)
}

// recordOutcome is post-commit bookkeeping: the platform result is already
// known, so a ledger failure is degraded to a warning and one backfill retry.
func (c *Client) recordOutcome(binding Binding, reason string) {
	if err := c.record(AuditRequestOutcome, binding, reason); err != nil {
		if retryErr := c.record(AuditRequestOutcome, binding, reason); retryErr != nil {
			c.noteAuditWarning(retryErr)
		}
	}
}

func (c *Client) record(eventType string, binding Binding, reason string) error {
	if c.audit == nil {
		return nil
	}
	return c.audit.Record(eventType, binding.ProbeID, binding.KeyID, reason, "", c.clock().UTC())
}

// recordError records a failed attempt and returns the audit error when the
// ledger cannot be written, so the original outcome is never silently accepted.
func (c *Client) recordError(original error, binding Binding, reason string) error {
	if err := c.record(AuditAuthFailed, binding, reason); err != nil {
		return err
	}
	return original
}
