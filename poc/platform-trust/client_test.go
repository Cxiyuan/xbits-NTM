package platformtrust

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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

func TestGenerationHTTPClientRebuildsAfterTrustChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")
	_, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	if err := WriteAtomic(path, trust, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	reloading, err := NewReloadingVerifier(path)
	if err != nil {
		t.Fatalf("reloading: %v", err)
	}
	defer reloading.Close()
	client := NewGenerationHTTPClient(reloading)
	defer client.Close()
	before := client.Client()
	if before == nil {
		t.Fatal("generation client is nil")
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove trust: %v", err)
	}
	_ = reloading.Generation()
	after := client.Client()
	if after == nil || after == before {
		t.Fatal("generation client was not rebuilt after revoke")
	}

	minio, err := NewReloadingMinIOClient(testPlatformIP+":9000", reloading)
	if err == nil {
		t.Fatal("reloading MinIO client accepted an unbound trust")
	}
	if err := WriteAtomic(path, trust, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("rewrite trust: %v", err)
	}
	_ = reloading.Generation()
	minio, err = NewReloadingMinIOClient(testPlatformIP+":9000", reloading)
	if err != nil {
		t.Fatalf("reloading MinIO client: %v", err)
	}
	defer minio.Close()
	minioBefore := minio.HTTPClient()
	if minioBefore == nil {
		t.Fatal("MinIO generation client is nil")
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove trust: %v", err)
	}
	_ = reloading.Generation()
	if minioAfter := minio.HTTPClient(); minioAfter == minioBefore {
		t.Fatal("MinIO client was not rebuilt after revoke")
	}

	if err := WriteAtomic(path, trust, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("rewrite trust: %v", err)
	}
	_ = reloading.Generation()
	api, err := NewReloadingPlatformAPIClient("https://"+testPlatformIP+":8443", reloading)
	if err != nil {
		t.Fatalf("reloading platform API client: %v", err)
	}
	defer api.Close()
	apiBefore := api.Client()
	if apiBefore == nil {
		t.Fatal("platform API generation client is nil")
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove trust: %v", err)
	}
	_ = reloading.Generation()
	if apiAfter := api.Client(); apiAfter == apiBefore {
		t.Fatal("platform API client was not rebuilt after revoke")
	}
}
