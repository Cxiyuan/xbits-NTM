package platformtrust

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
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

// NewHTTPTransportForReloading is the generation-aware transport. Its dial path
// always uses the current pin, and every live connection is tracked by the
// reloading verifier so a revoke or rebind closes it.
func NewHTTPTransportForReloading(reloading *ReloadingVerifier) *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialTLSContext:        reloading.DialContext,
		TLSClientConfig:       reloading.TLSConfig(),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          16,
	}
}

// GenerationHTTPClient is an HTTP client that follows the trust generation. On
// a revoke or rebind the tracked live connections are closed (cancelling
// in-flight requests) and idle pool connections are dropped; the next request
// is rebuilt with the current pin.
type GenerationHTTPClient struct {
	reloading *ReloadingVerifier

	mu        sync.Mutex
	client    *http.Client
	cancelSub func()
	closed    bool
}

// NewGenerationHTTPClient returns a client bound to the reloading verifier.
func NewGenerationHTTPClient(reloading *ReloadingVerifier) *GenerationHTTPClient {
	client := &GenerationHTTPClient{reloading: reloading}
	client.cancelSub = reloading.Subscribe(func(uint64) { client.invalidate() })
	return client
}

func (c *GenerationHTTPClient) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client != nil {
		if transport, ok := c.client.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
		// The old *http.Client pointer may still be in flight; its tracked
		// connections have already been closed by the verifier. The next
		// Client() call uses a transport built for the new generation.
		c.client = nil
	}
}

// Client returns the current pinned client, rebuilding the transport after a
// generation change.
func (c *GenerationHTTPClient) Client() *http.Client {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	if c.client == nil {
		c.client = &http.Client{
			Transport: NewHTTPTransportForReloading(c.reloading),
			Timeout:   60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("platform HTTP redirects are refused")
			},
		}
	}
	return c.client
}

// Close unsubscribes and drops idle connections.
func (c *GenerationHTTPClient) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.closed = true
	if c.client != nil {
		if transport, ok := c.client.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}
	c.client = nil
	cancel := c.cancelSub
	c.cancelSub = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.reloading.Close()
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
	baseURL    string
	client     *http.Client
	generation *GenerationHTTPClient
}

// NewPlatformAPIClient validates that the base URL is HTTPS and returns a
// client pinned to the bound platform certificate. A plaintext base URL is
// refused, never downgraded.
func NewPlatformAPIClient(baseURL string, verifier *Verifier) (*PlatformAPIClient, error) {
	if verifier == nil {
		return nil, ErrNoTrust
	}
	parsed, err := validatePlatformBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	return &PlatformAPIClient{baseURL: strings.TrimRight(parsed.String(), "/"), client: NewHTTPClient(verifier)}, nil
}

// NewReloadingPlatformAPIClient is the generation-aware platform API client.
// The base URL validation is identical; the transport follows rebinds and
// closes in-flight connections on revoke.
func NewReloadingPlatformAPIClient(baseURL string, reloading *ReloadingVerifier) (*PlatformAPIClient, error) {
	if reloading == nil {
		return nil, ErrNoTrust
	}
	parsed, err := validatePlatformBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if _, err := reloading.Current(); err != nil {
		return nil, err
	}
	return &PlatformAPIClient{
		baseURL:    strings.TrimRight(parsed.String(), "/"),
		generation: NewGenerationHTTPClient(reloading),
	}, nil
}

func validatePlatformBaseURL(baseURL string) (*url.URL, error) {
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
	return parsed, nil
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
	if c.generation != nil {
		return c.generation.Client()
	}
	return c.client
}

// Close releases the generation subscription for a reloading client.
func (c *PlatformAPIClient) Close() {
	if c == nil || c.generation == nil {
		return
	}
	c.generation.Close()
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
	endpoint   string
	client     *http.Client
	generation *GenerationHTTPClient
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

// NewReloadingMinIOClient is the generation-aware MinIO client. A revoke or
// rebind closes its pool and in-flight requests; the next use rebuilds it with
// the current pin.
func NewReloadingMinIOClient(endpoint string, reloading *ReloadingVerifier) (*MinIOClient, error) {
	if reloading == nil {
		return nil, ErrNoTrust
	}
	if err := validateMinIOEndpoint(endpoint); err != nil {
		return nil, err
	}
	if err := reloading.CheckEndpoint(context.Background(), endpoint); err != nil {
		return nil, fmt.Errorf("MinIO endpoint is not the bound platform: %w", err)
	}
	return &MinIOClient{endpoint: endpoint, generation: NewGenerationHTTPClient(reloading)}, nil
}

func validateMinIOEndpoint(endpoint string) error {
	if strings.Contains(endpoint, "://") {
		return errors.New("MinIO endpoint must be host:port without a scheme")
	}
	if strings.ContainsAny(endpoint, "/?#@") {
		return errors.New("MinIO endpoint must not carry a path, query, or credentials")
	}
	return nil
}

// Close releases the generation subscription.
func (c *MinIOClient) Close() {
	if c == nil || c.generation == nil {
		return
	}
	c.generation.Close()
}

// HTTPClient returns the current pinned HTTP client (generation-aware when the
// reloading constructor was used).
func (c *MinIOClient) HTTPClient() *http.Client {
	if c == nil {
		return nil
	}
	if c.generation != nil {
		return c.generation.Client()
	}
	return c.client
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
