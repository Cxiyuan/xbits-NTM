package platformtls

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func testServerVerifier(t *testing.T, platformIP, target string) *Verifier {
	t.Helper()
	verifier, err := NewVerifier(platformIP)
	if err != nil {
		t.Fatal(err)
	}
	verifier.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	return verifier
}

func testTLSServer(t *testing.T, platformIP string) *httptest.Server {
	t.Helper()
	certificate := testCertificate(t, []net.IP{net.ParseIP(platformIP)}, nil, "platform", time.Time{}, time.Time{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "ok")
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	return server
}

func TestMinIOClientUsesVerifierAndRejectsPlaintext(t *testing.T) {
	server := testTLSServer(t, "203.0.113.5")
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	verifier := testServerVerifier(t, "203.0.113.5", parsed.Host)
	client, err := NewMinIOClient("203.0.113.5:9000", verifier)
	if err != nil {
		t.Fatal(err)
	}
	request, err := client.NewRequest(http.MethodGet, "/bucket/object", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Client().Do(request)
	if err != nil {
		t.Fatalf("MinIO HTTPS request through verifier failed: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	for _, endpoint := range []string{"https://127.0.0.1:9000", "127.0.0.1:9000/path", "user@127.0.0.1:9000"} {
		if _, err := NewMinIOClient(endpoint, verifier); err == nil {
			t.Fatalf("invalid MinIO endpoint %q accepted", endpoint)
		}
	}
}

func TestPlatformAPIClientUsesVerifierAndRejectsHTTP(t *testing.T) {
	server := testTLSServer(t, "203.0.113.5")
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	verifier := testServerVerifier(t, "203.0.113.5", parsed.Host)
	client, err := NewPlatformAPIClient("https://203.0.113.5:8443", verifier)
	if err != nil {
		t.Fatal(err)
	}
	request, err := client.NewRequest(http.MethodGet, "/v1/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Client().Do(request)
	if err != nil {
		t.Fatalf("platform API HTTPS request through verifier failed: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if _, err := NewPlatformAPIClient("http://127.0.0.1:8443", verifier); err == nil {
		t.Fatal("plaintext platform API base URL accepted")
	}
}

func TestKafkaTLSConfigIsTheVerifierConfig(t *testing.T) {
	verifier, err := NewVerifier("203.0.113.5")
	if err != nil {
		t.Fatal(err)
	}
	config, err := KafkaTLSConfig(verifier)
	if err != nil {
		t.Fatal(err)
	}
	if config == nil || !config.InsecureSkipVerify || config.VerifyConnection == nil || config.VerifyPeerCertificate != nil {
		t.Fatalf("Kafka TLS config is not the shared verifier config: %+v", config)
	}
	if _, err := KafkaTLSConfig(nil); err == nil {
		t.Fatal("nil verifier must fail closed")
	}
}
