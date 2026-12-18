package platformtrust

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrUploadDeferred marks object upload as intentionally unimplemented in this
// change: the MinIO client exists only as an interface and a tested
// constructor, so no upload can silently bypass the platform trust boundary.
var ErrUploadDeferred = errors.New("platform object upload is deferred until the upload contract is approved")

// NewHTTPTransport returns the only HTTP transport allowed to reach the
// platform. Its TLS dial path is the verifier: fixed IP, TLS >= 1.2, pinned
// leaf, IP SAN and remote-IP equality.
func NewHTTPTransport(verifier *Verifier) *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialTLSContext:        verifier.DialTLSContext,
		TLSClientConfig:       verifier.TLSConfig(),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          16,
	}
}

// NewHTTPClient returns a bounded HTTP client whose only egress path is the
// platform verifier.
func NewHTTPClient(verifier *Verifier) *http.Client {
	return &http.Client{
		Transport: NewHTTPTransport(verifier),
		Timeout:   60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// A platform redirect must not move the connection to another host.
			return errors.New("platform HTTP redirects are refused")
		},
	}
}

// PlatformAPIClient is the shared client for the platform management API. It
// uses the same verifier as Kafka and object storage; there is no second trust
// path.
type PlatformAPIClient struct {
	baseURL string
	client  *http.Client
}

// NewPlatformAPIClient validates that the base URL is HTTPS and returns a
// client pinned to the bound platform certificate. A plaintext base URL is
// refused, never downgraded.
func NewPlatformAPIClient(baseURL string, verifier *Verifier) (*PlatformAPIClient, error) {
	if verifier == nil {
		return nil, ErrNoTrust
	}
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return nil, fmt.Errorf("platform API base URL: %w", err)
	}
	if parsed.Scheme != "https" {
		return nil, fmt.Errorf("%w: platform API base URL must use https", ErrPlaintext)
	}
	if parsed.User != nil {
		return nil, errors.New("platform API base URL must not carry credentials")
	}
	if parsed.Host == "" {
		return nil, errors.New("platform API base URL must include a host")
	}
	return &PlatformAPIClient{baseURL: strings.TrimRight(parsed.String(), "/"), client: NewHTTPClient(verifier)}, nil
}

// BaseURL returns the validated platform API base URL.
func (c *PlatformAPIClient) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.baseURL
}

// Client returns the pinned HTTP client. Callers must use it for every
// platform request.
func (c *PlatformAPIClient) Client() *http.Client {
	if c == nil {
		return nil
	}
	return c.client
}

// ObjectInfo describes one stored object.
type ObjectInfo struct {
	Bucket      string `json:"bucket"`
	Key         string `json:"key"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type,omitempty"`
	ETag        string `json:"etag,omitempty"`
}

// ObjectStore is the upload interface the recording chain will use once the
// upload contract is approved. It is defined now so no caller can introduce a
// second MinIO client with its own TLS settings.
type ObjectStore interface {
	PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string) (ObjectInfo, error)
	Health(ctx context.Context) error
}

// MinIOClient is the only MinIO endpoint type in the gateway. Upload remains
// deferred: PutObject returns ErrUploadDeferred after validating its arguments
// and the endpoint binding.
type MinIOClient struct {
	endpoint string
	client   *http.Client
}

// NewMinIOClient validates a MinIO endpoint (host:port, no scheme, no
// credentials, no path) and binds it to the platform verifier. An endpoint on
// a different host is rejected at construction, not at upload time.
func NewMinIOClient(endpoint string, verifier *Verifier) (*MinIOClient, error) {
	if verifier == nil {
		return nil, ErrNoTrust
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil, errors.New("MinIO endpoint is required")
	}
	if strings.Contains(endpoint, "://") {
		return nil, errors.New("MinIO endpoint must be host:port without a scheme")
	}
	if strings.ContainsAny(endpoint, "/?#@") {
		return nil, errors.New("MinIO endpoint must not carry a path, query, or credentials")
	}
	if _, err := verifier.resolveTarget(context.Background(), "tcp", endpoint); err != nil {
		return nil, fmt.Errorf("MinIO endpoint is not the bound platform: %w", err)
	}
	return &MinIOClient{endpoint: endpoint, client: NewHTTPClient(verifier)}, nil
}

// PathStyle reports that the future MinIO implementation must use path-style
// addressing (bucket in the path) so the endpoint and the TLS SNI stay the
// literal platform address instead of a per-bucket virtual host.
func (c *MinIOClient) PathStyle() bool { return true }

// Endpoint returns the validated endpoint.
func (c *MinIOClient) Endpoint() string {
	if c == nil {
		return ""
	}
	return c.endpoint
}

// PutObject validates the request shape and refuses to upload. The signature is
// final so the future implementation cannot change the trust path.
func (c *MinIOClient) PutObject(_ context.Context, bucket, key string, body io.Reader, size int64, contentType string) (ObjectInfo, error) {
	if c == nil {
		return ObjectInfo{}, ErrNoTrust
	}
	if strings.TrimSpace(bucket) == "" || strings.TrimSpace(key) == "" {
		return ObjectInfo{}, errors.New("MinIO bucket and key are required")
	}
	if body == nil || size < 0 {
		return ObjectInfo{}, errors.New("MinIO object body and non-negative size are required")
	}
	if size > 5<<30 {
		return ObjectInfo{}, errors.New("MinIO object exceeds the 5 GiB single-put limit")
	}
	if strings.TrimSpace(contentType) == "" {
		return ObjectInfo{}, errors.New("MinIO object content type is required")
	}
	return ObjectInfo{}, ErrUploadDeferred
}

// Health refuses to probe until upload is implemented, so no unapproved network
// path exists.
func (c *MinIOClient) Health(context.Context) error {
	if c == nil {
		return ErrNoTrust
	}
	return ErrUploadDeferred
}

var _ ObjectStore = (*MinIOClient)(nil)
