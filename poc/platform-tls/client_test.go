package platformtls

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestMinIOClientUsesVerifierAndRejectsPlaintext(t *testing.T) {
	verifier, err := NewVerifier("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "ok")
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewMinIOClient(parsed.Host, verifier)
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
	verifier, err := NewVerifier("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client, err := NewPlatformAPIClient(server.URL, verifier)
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
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if _, err := NewPlatformAPIClient("http://127.0.0.1:8443", verifier); err == nil {
		t.Fatal("plaintext platform API base URL accepted")
	}
}

func TestKafkaTLSConfigIsTheVerifierConfig(t *testing.T) {
	verifier, err := NewVerifier("127.0.0.1")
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
