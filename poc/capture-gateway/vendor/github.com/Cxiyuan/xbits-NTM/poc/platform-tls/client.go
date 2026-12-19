package platformtls

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// MinIOClient is the only object-storage client allowed to upload to the
// platform. It shares the platform Verifier with Kafka and the platform API.
type MinIOClient struct {
	endpoint string
	client   *http.Client
}

// NewMinIOClient validates a host:port endpoint (no scheme, path, query or
// credentials) and binds the shared verifier.
func NewMinIOClient(endpoint string, verifier *Verifier) (*MinIOClient, error) {
	if verifier == nil {
		return nil, ErrPlatformIPNotSet
	}
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" {
		return nil, errors.New("MinIO endpoint is required")
	}
	if strings.Contains(trimmed, "://") {
		return nil, errors.New("MinIO endpoint must be host:port without a scheme")
	}
	if strings.ContainsAny(trimmed, "/?#@") {
		return nil, errors.New("MinIO endpoint must not carry a path, query or credentials")
	}
	if _, _, err := net.SplitHostPort(trimmed); err != nil {
		return nil, fmt.Errorf("MinIO endpoint: %w", err)
	}
	return &MinIOClient{endpoint: trimmed, client: verifier.HTTPClient()}, nil
}

// Client returns the verifier-bound HTTP client.
func (c *MinIOClient) Client() *http.Client {
	if c == nil {
		return nil
	}
	return c.client
}

// Endpoint returns the configured host:port.
func (c *MinIOClient) Endpoint() string {
	if c == nil {
		return ""
	}
	return c.endpoint
}

// NewRequest creates an HTTPS request against the MinIO endpoint.
func (c *MinIOClient) NewRequest(method, path string, body io.Reader) (*http.Request, error) {
	if c == nil {
		return nil, errors.New("MinIO client is not configured")
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return http.NewRequest(method, "https://"+c.endpoint+path, body)
}

// PlatformAPIClient is the shared client for the platform management API. It
// uses the same verifier as Kafka and MinIO; plaintext base URLs are refused.
type PlatformAPIClient struct {
	baseURL string
	client  *http.Client
}

// NewPlatformAPIClient validates an HTTPS base URL and binds the verifier.
func NewPlatformAPIClient(baseURL string, verifier *Verifier) (*PlatformAPIClient, error) {
	if verifier == nil {
		return nil, ErrPlatformIPNotSet
	}
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return nil, fmt.Errorf("platform API base URL: %w", err)
	}
	if parsed.Scheme != "https" {
		return nil, fmt.Errorf("%w: platform API base URL must use https", ErrTLSRequired)
	}
	if parsed.User != nil {
		return nil, errors.New("platform API base URL must not carry credentials")
	}
	if parsed.Host == "" {
		return nil, errors.New("platform API base URL must include a host")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("platform API base URL must not carry a query or fragment")
	}
	return &PlatformAPIClient{
		baseURL: strings.TrimRight(parsed.String(), "/"),
		client:  verifier.HTTPClient(),
	}, nil
}

// BaseURL returns the validated base URL.
func (c *PlatformAPIClient) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.baseURL
}

// Client returns the verifier-bound HTTP client.
func (c *PlatformAPIClient) Client() *http.Client {
	if c == nil {
		return nil
	}
	return c.client
}

// NewRequest creates an HTTPS request below the configured base URL.
func (c *PlatformAPIClient) NewRequest(method, path string, body io.Reader) (*http.Request, error) {
	if c == nil {
		return nil, errors.New("platform API client is not configured")
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return http.NewRequest(method, c.baseURL+path, body)
}

// KafkaTLSConfig returns the TLS configuration Kafka clients must use. It is a
// named helper so every Kafka integration consumes the same verifier.
func KafkaTLSConfig(verifier *Verifier) (*tls.Config, error) {
	if verifier == nil {
		return nil, ErrPlatformIPNotSet
	}
	return verifier.TLSConfig(), nil
}
