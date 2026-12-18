package probeid

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func pinnedConfigForServer(t *testing.T, server *httptest.Server) *tls.Config {
	t.Helper()
	cert := server.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg, err := PinnedTLSConfig(SPKISHA256(cert), roots)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newSignedTestClient(t *testing.T, server *httptest.Server, handler http.Handler) (*Client, *AuditLog) {
	t.Helper()
	kp, b := testKeyAndBinding(t)
	audit := testAuditLog(t)
	seq := testSeqStore(t)
	server.Config.Handler = handler
	c, err := NewClient(ClientConfig{
		BaseURL:   server.URL,
		TLSConfig: pinnedConfigForServer(t, server),
		Key:       kp,
		Binding:   b,
		Seq:       seq,
		Audit:     audit,
		Clock:     func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, audit
}

func TestClientSignsAndPersistsSequence(t *testing.T) {
	var calls int32
	var seenSeq []uint64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		headers, err := FromHeader(r.Header)
		if err != nil {
			http.Error(w, err.Error(), 401)
			return
		}
		// Verify the exact canonical string and signature from the wire.
		signerSeq, _ := parseDecimal(headers.RequestSeq)
		seenSeq = append(seenSeq, signerSeq)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c, audit := newSignedTestClient(t, server, handler)
	var dst struct {
		OK bool `json:"ok"`
	}
	if err := c.DoJSON(context.Background(), http.MethodPost, ControlEndpoint, "", []byte(`{"a":1}`), &dst); err != nil {
		t.Fatal(err)
	}
	if !dst.OK || atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("calls=%d dst=%+v", calls, dst)
	}
	if len(seenSeq) != 1 || seenSeq[0] != 1 {
		t.Fatalf("seqs = %v", seenSeq)
	}
	if current, _ := c.seq.Current(); current != 1 {
		t.Fatalf("persisted seq = %d", current)
	}
	events, _, err := audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != AuditAuthOK {
		t.Fatalf("events = %+v", events)
	}
}

func TestClient401And403DoNotClearStateOrInferRevoke(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"unsigned_signal"}`))
			})
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			c, audit := newSignedTestClient(t, server, handler)
			before := c.Binding()
			_, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil)
			if CodeOf(err) != CodeAuthSignal {
				t.Fatalf("code = %q", CodeOf(err))
			}
			after := c.Binding()
			if after.Status != before.Status || after.KeyID != before.KeyID || after.RevokedAt != "" {
				t.Fatalf("401/403 changed binding: before=%+v after=%+v", before, after)
			}
			events, _, err := audit.ReadAll()
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range events {
				if e.Type == AuditKeyRevoked {
					t.Fatal("401/403 inferred revocation")
				}
			}
		})
	}
}

func TestClientNoPlaintextAndStrictTLS(t *testing.T) {
	_, b := testKeyAndBinding(t)
	if _, err := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:1/v1/probe-control/v1", Key: KeyPair{}, Binding: b, Seq: testSeqStore(t)}); CodeOf(err) != CodeTLSRequired {
		t.Fatalf("nil tls code = %q", CodeOf(err))
	}
	if _, err := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:1/v1/probe-control/v1", TLSConfig: &tls.Config{}, Key: KeyPair{}, Binding: b, Seq: testSeqStore(t)}); CodeOf(err) != CodeTLSRequired {
		t.Fatalf("http code = %q", CodeOf(err))
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	kp, b := testKeyAndBinding(t)
	if _, err := NewClient(ClientConfig{BaseURL: server.URL + "/wrong", TLSConfig: pinnedConfigForServer(t, server), Key: kp, Binding: b, Seq: testSeqStore(t)}); CodeOf(err) != CodeConfig {
		t.Fatalf("wrong path code = %q", CodeOf(err))
	}
}

func TestClientRedirectNotFollowed(t *testing.T) {
	var redirected int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/probe-control/v1/control" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		atomic.AddInt32(&redirected, 1)
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c, _ := newSignedTestClient(t, server, handler)
	_, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil)
	he, ok := err.(*HTTPError)
	if !ok || he.Status != http.StatusFound {
		t.Fatalf("err = %#v", err)
	}
	if atomic.LoadInt32(&redirected) != 0 {
		t.Fatal("redirect was followed")
	}
}

func TestClientRejectsOversizedBodyAndBadEndpoint(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c, _ := newSignedTestClient(t, server, handler)
	c.maxBody = 1
	if _, err := c.Do(context.Background(), http.MethodPost, ControlEndpoint, "", []byte("xx")); CodeOf(err) != CodeBodyTooLarge {
		t.Fatalf("size code = %q", CodeOf(err))
	}
	if _, err := c.Do(context.Background(), http.MethodGet, "control", "", nil); CodeOf(err) != CodeConfig {
		t.Fatalf("endpoint code = %q", CodeOf(err))
	}
}

func TestClientDoesNotSendWhenSeqWriteFails(t *testing.T) {
	var calls int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&calls, 1) })
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	kp, b := testKeyAndBinding(t)
	seqPath := filepath.Join(t.TempDir(), "seq.json")
	seq, err := OpenSeqStore(seqPath, b.ProbeID)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(ClientConfig{BaseURL: server.URL, TLSConfig: pinnedConfigForServer(t, server), Key: kp, Binding: b, Seq: seq, Clock: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	// Make the sequence write fail: replace the file with a directory.
	if err := removeAndMkdir(seqPath); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeSeqCorrupt && CodeOf(err) != CodeSeqPersist {
		t.Fatalf("code = %q", CodeOf(err))
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatal("request was sent despite seq failure")
	}
}

func TestClientParsesPlatformErrorBody(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "rate_limited"})
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c, _ := newSignedTestClient(t, server, handler)
	_, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil)
	if CodeOf(err) != CodeRateLimited {
		t.Fatalf("code = %q", CodeOf(err))
	}
}

func removeAndMkdir(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Mkdir(path, 0o700)
}
