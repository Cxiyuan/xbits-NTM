package platformtls

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestMatrixA7AddressClassRejections(t *testing.T) {
	cases := []string{
		"0.0.0.0", "::", "224.0.0.1", "255.255.255.255",
		"127.0.0.1", "::1", "fe80::1", "169.254.1.1",
	}
	if len(cases) != 8 {
		t.Fatalf("A7 count=%d", len(cases))
	}
	for _, value := range cases {
		if _, err := NewVerifier(value); err == nil {
			t.Fatalf("A7 forbidden address class %q accepted", value)
		}
	}
}

func TestWriteAtomicChangesInodeAndClears(t *testing.T) {
	path := filepath.Join(t.TempDir(), "platform-tls", "platform-ip")
	if _, err := WriteAtomic(path, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	firstInode := first.Sys().(*syscall.Stat_t).Ino
	if _, err := WriteAtomic(path, "10.0.0.6"); err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if firstInode == second.Sys().(*syscall.Stat_t).Ino {
		t.Fatal("WriteAtomic must replace via temp+rename, not in-place")
	}
	if _, err := WriteAtomic(path, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFile(path); !errors.Is(err, ErrPlatformIPNotSet) {
		t.Fatalf("cleared file = %v", err)
	}
}

func TestFileSourceReloadsOnChangeAndStrictChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "platform-ip")
	if _, err := WriteAtomic(path, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	source := &FileSource{Path: path}
	value, err := source.Current(context.Background())
	if err != nil || value != "10.0.0.5" {
		t.Fatalf("initial = %q, %v", value, err)
	}
	if _, err := WriteAtomic(path, "10.0.0.6"); err != nil {
		t.Fatal(err)
	}
	value, err = source.Current(context.Background())
	if err != nil || value != "10.0.0.6" {
		t.Fatalf("changed = %q, %v", value, err)
	}
	if _, err := WriteAtomic(path, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Current(context.Background()); !errors.Is(err, ErrPlatformIPNotSet) {
		t.Fatalf("cleared = %v", err)
	}

	if _, err := WriteAtomic(path, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	strict := &FileSource{Path: path, RequireSecure: true, ExpectedUID: uint32(os.Geteuid()), ExpectedGID: uint32(os.Getegid())}
	if _, err := strict.Current(context.Background()); err == nil {
		t.Fatal("strict source accepted a group/world writable file")
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "platform-ip-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	strictLink := &FileSource{Path: link, RequireSecure: true, ExpectedUID: uint32(os.Geteuid()), ExpectedGID: uint32(os.Getegid())}
	if _, err := strictLink.Current(context.Background()); err == nil {
		t.Fatal("strict source accepted a symlink")
	}
}

func TestHTTPClientRejectsPlaintextURL(t *testing.T) {
	verifier, err := NewVerifier("203.0.113.5")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.HTTPClient().Get("http://203.0.113.5/"); !errors.Is(err, ErrTLSRequired) {
		t.Fatalf("http:// error = %v", err)
	}
	if _, err := verifier.HTTPClient().Do(&http.Request{URL: mustURL(t, "http://203.0.113.5/")}); !errors.Is(err, ErrTLSRequired) {
		t.Fatalf("http:// Request error = %v", err)
	}
}

func TestNotYetValidStableCode(t *testing.T) {
	verifier, err := NewVerifier("10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	certificate := testCertificate(t, []net.IP{net.ParseIP("10.0.0.5")}, nil, "platform", time.Now().Add(time.Hour), time.Now().Add(2*time.Hour))
	if err := verifier.VerifyCertificate(parseTestCertificate(t, certificate)); CodeOf(err) != "probe_tls_cert_not_yet_valid" {
		t.Fatalf("not-yet-valid code = %q", CodeOf(err))
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
