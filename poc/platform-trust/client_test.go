package platformtrust

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestHTTPClientsUseTheVerifierOnly(t *testing.T) {
	_, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	transport := NewHTTPTransport(verifier)
	if transport.DialTLSContext == nil {
		t.Fatal("HTTP transport must dial through the verifier")
	}
	if transport.Proxy != nil {
		t.Fatal("platform egress must not use an environment proxy")
	}
	client := NewHTTPClient(verifier)
	if concrete, ok := client.Transport.(*http.Transport); !ok || concrete.DialTLSContext == nil {
		t.Fatal("HTTP client must use a verifier transport")
	}
	request, _ := http.NewRequest(http.MethodGet, "https://platform.example/v1", nil)
	via := []*http.Request{{URL: &url.URL{Scheme: "https", Host: testPlatformIP}}}
	if err := client.CheckRedirect(request, via); err == nil {
		t.Fatal("platform HTTP redirect was followed")
	}
}

func TestPlatformAPIClientRefusesPlaintextAndCredentials(t *testing.T) {
	_, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	client, err := NewPlatformAPIClient("https://172.16.196.77:8443", verifier)
	if err != nil {
		t.Fatalf("https base URL rejected: %v", err)
	}
	if client.BaseURL() != "https://172.16.196.77:8443" {
		t.Fatalf("base URL = %q", client.BaseURL())
	}
	if client.Client() == nil {
		t.Fatal("platform client has no HTTP client")
	}
	for _, base := range []string{
		"http://172.16.196.77:8443",
		"https://user:secret@172.16.196.77:8443",
		"https://",
	} {
		if _, err := NewPlatformAPIClient(base, verifier); err == nil {
			t.Fatalf("base URL %q was accepted", base)
		}
	}
	if _, err := NewPlatformAPIClient("https://172.16.196.77", nil); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("missing verifier error = %v", err)
	}
}

func TestMinIOClientIsBoundAndUploadDeferred(t *testing.T) {
	_, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	client, err := NewMinIOClient(testPlatformIP+":9000", verifier)
	if err != nil {
		t.Fatalf("MinIO client: %v", err)
	}
	if client.Endpoint() != testPlatformIP+":9000" {
		t.Fatalf("endpoint = %q", client.Endpoint())
	}
	if !client.PathStyle() {
		t.Fatal("MinIO must use path-style addressing")
	}
	for _, endpoint := range []string{
		"10.0.0.1:9000",
		"https://172.16.196.77:9000",
		"172.16.196.77:9000/bucket",
		"user:pass@172.16.196.77:9000",
	} {
		if _, err := NewMinIOClient(endpoint, verifier); err == nil {
			t.Fatalf("endpoint %q was accepted", endpoint)
		}
	}
	_, err = client.PutObject(context.Background(), "bucket", "key", strings.NewReader("data"), 4, "application/octet-stream")
	if !errors.Is(err, ErrUploadDeferred) {
		t.Fatalf("PutObject error = %v, want ErrUploadDeferred", err)
	}
	if err := client.Health(context.Background()); !errors.Is(err, ErrUploadDeferred) {
		t.Fatalf("Health error = %v, want ErrUploadDeferred", err)
	}
	var store ObjectStore = client
	if _, err := store.PutObject(context.Background(), "", "key", strings.NewReader("x"), 1, "text/plain"); err == nil {
		t.Fatal("empty bucket was accepted")
	}
}
