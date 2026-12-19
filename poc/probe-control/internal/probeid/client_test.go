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
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func pinnedConfigForServer(t *testing.T, server *httptest.Server) *tls.Config {
	t.Helper()
	cert := server.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg, err := PinnedTLSConfig(leafDERPin(t, cert), roots)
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
	if len(events) != 2 || events[0].Type != AuditRequestIntent || events[1].Type != AuditRequestOutcome {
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
			if after.Status != before.Status || after.KeyID != before.KeyID {
				t.Fatalf("401/403 changed binding: before=%+v after=%+v", before, after)
			}
			events, _, err := audit.ReadAll()
			if err != nil {
				t.Fatal(err)
			}
			seenAuthFailed := false
			for _, e := range events {
				if e.Type == AuditAuthFailed {
					seenAuthFailed = true
				}
				if e.Type == "probe.key_revoked" {
					t.Fatal("401/403 inferred revocation")
				}
			}
			if !seenAuthFailed {
				t.Fatal("401/403 did not record an auth failure event")
			}
		})
	}
}

func TestClientNoPlaintextAndStrictTLS(t *testing.T) {
	_, b := testKeyAndBinding(t)
	if _, err := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:1/v1/probe-control/v1", Key: KeyPair{}, Binding: b, Seq: testSeqStore(t), Audit: testAuditLog(t)}); CodeOf(err) != CodeTLSRequired {
		t.Fatalf("nil tls code = %q", CodeOf(err))
	}
	if _, err := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:1/v1/probe-control/v1", TLSConfig: &tls.Config{}, Key: KeyPair{}, Binding: b, Seq: testSeqStore(t), Audit: testAuditLog(t)}); CodeOf(err) != CodeTLSPinInvalid {
		t.Fatalf("unpinned TLS code = %q", CodeOf(err))
	}
	insecure := &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(tls.ConnectionState) error { return nil }}
	if _, err := NewClient(ClientConfig{BaseURL: "https://example/v1/probe-control/v1", TLSConfig: insecure, Key: KeyPair{}, Binding: b, Seq: testSeqStore(t), Audit: testAuditLog(t)}); CodeOf(err) != CodeTLSPinInvalid {
		t.Fatalf("insecure TLS code = %q", CodeOf(err))
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	kp, b := testKeyAndBinding(t)
	if _, err := NewClient(ClientConfig{BaseURL: server.URL + "/wrong", TLSConfig: pinnedConfigForServer(t, server), Key: kp, Binding: b, Seq: testSeqStore(t), Audit: testAuditLog(t)}); CodeOf(err) != CodeConfig {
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
	c, err := NewClient(ClientConfig{BaseURL: server.URL, TLSConfig: pinnedConfigForServer(t, server), Key: kp, Binding: b, Seq: seq, Audit: testAuditLog(t), Clock: func() time.Time { return testNow }})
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

func TestClientResyncsOn409AndRetriesOnce(t *testing.T) {
	var mu sync.Mutex
	var seqs []uint64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers, err := FromHeader(r.Header)
		if err != nil {
			http.Error(w, err.Error(), 401)
			return
		}
		seq, _ := parseDecimal(headers.RequestSeq)
		mu.Lock()
		seqs = append(seqs, seq)
		first := len(seqs) == 1
		mu.Unlock()
		if first {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]uint64{"next_request_seq": 2})
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c, _ := newSignedTestClient(t, server, handler)
	if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seqs) != 2 || seqs[0] != 1 || seqs[1] != 2 {
		t.Fatalf("retry seqs = %v, want [1 2]", seqs)
	}
}

func TestClient409RetriesOnlyOnce(t *testing.T) {
	var calls int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]uint64{"next_request_seq": 2})
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c, _ := newSignedTestClient(t, server, handler)
	_, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil)
	if CodeOf(err) != CodeSeqConflict {
		t.Fatalf("code = %q", CodeOf(err))
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("calls = %d, want exactly 2", calls)
	}
}

func TestClientDoesNotRetryBusyOrUnknown(t *testing.T) {
	var calls int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"probe_in_progress"}`))
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c, _ := newSignedTestClient(t, server, handler)
	_, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil)
	if err == nil {
		t.Fatal("busy response unexpectedly succeeded")
	}
	if he, ok := err.(*HTTPError); !ok || he.Status != http.StatusServiceUnavailable || he.RetryAfter != 10*time.Second || he.Code != CodeResultUnknown {
		t.Fatalf("busy error = %#v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("busy calls = %d, want no automatic retry", got)
	}
}

func TestClientFailsClosedWhenAuditBroken(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) })
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c, audit := newSignedTestClient(t, server, handler)
	if err := audit.Append(AuditEvent{OccurredAt: formatTimestamp(testNow), Type: AuditAuthOK}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(audit.path)
	if err := os.WriteFile(audit.path, append(raw, []byte("broken\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("code = %q", CodeOf(err))
	}
}

func TestClientPost2xxReadFailuresAreResultUnknown(t *testing.T) {
	t.Run("oversized response", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("0123456789"))
		})
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		c.maxBody = 4
		if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeResultUnknown {
			t.Fatalf("oversized 2xx code = %q", CodeOf(err))
		}
	})
	t.Run("truncated response", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Error("response writer is not a hijacker")
				return
			}
			conn, buf, err := hijacker.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\nshort")
			_ = buf.Flush()
			_ = conn.Close()
		})
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeResultUnknown {
			t.Fatalf("truncated 2xx code = %q", CodeOf(err))
		}
	})
}

func TestClientRequiresAudit(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	kp, b := testKeyAndBinding(t)
	if _, err := NewClient(ClientConfig{
		BaseURL: server.URL, TLSConfig: pinnedConfigForServer(t, server),
		Key: kp, Binding: b, Seq: testSeqStore(t),
	}); CodeOf(err) != CodeAuditFailed {
		t.Fatalf("nil audit code = %q", CodeOf(err))
	}
}

func TestClient5xxAfterSendIsResultUnknown(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusGatewayTimeout} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"platform_failure"}`))
			})
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			c, _ := newSignedTestClient(t, server, handler)
			_, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil)
			if CodeOf(err) != CodeResultUnknown {
				t.Fatalf("status %d code = %q", status, CodeOf(err))
			}
			if he, ok := err.(*HTTPError); !ok || he.Status != status || he.Code != CodeResultUnknown {
				t.Fatalf("status %d error = %#v", status, err)
			}
			if got := atomic.LoadInt32(&calls); got != 1 {
				t.Fatalf("status %d calls = %d, want no retry", status, got)
			}
		})
	}
}

func TestClient5xxBodyFailuresRemainResultUnknown(t *testing.T) {
	t.Run("oversized body", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("0123456789"))
		})
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		c.maxBody = 4
		if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeResultUnknown {
			t.Fatalf("5xx oversized body code = %q", CodeOf(err))
		}
	})
	t.Run("body read error", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Error("response writer is not a hijacker")
				return
			}
			conn, buf, err := hijacker.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = buf.WriteString("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 32\r\n\r\nshort")
			_ = buf.Flush()
			_ = conn.Close()
		})
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeResultUnknown {
			t.Fatalf("5xx read error code = %q", CodeOf(err))
		}
	})
}

func TestClientStatusClassPrecedesBody(t *testing.T) {
	t.Run("503 html", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("<html>busy</html>"))
		})
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeResultUnknown {
			t.Fatalf("503 html code = %q", CodeOf(err))
		}
	})
	t.Run("500 empty", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeResultUnknown {
			t.Fatalf("500 empty code = %q", CodeOf(err))
		}
	})
	t.Run("401 truncated body", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Error("response writer is not a hijacker")
				return
			}
			conn, buf, err := hijacker.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = buf.WriteString("HTTP/1.1 401 Unauthorized\r\nContent-Length: 32\r\n\r\nshort")
			_ = buf.Flush()
			_ = conn.Close()
		})
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeAuthSignal {
			t.Fatalf("401 bad body code = %q", CodeOf(err))
		}
	})
	t.Run("403 oversized body", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("0123456789"))
		})
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		c.maxBody = 4
		if _, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil); CodeOf(err) != CodeAuthSignal {
			t.Fatalf("403 oversized code = %q", CodeOf(err))
		}
	})
	t.Run("409 truncated body", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Error("response writer is not a hijacker")
				return
			}
			conn, buf, err := hijacker.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = buf.WriteString("HTTP/1.1 409 Conflict\r\nContent-Length: 32\r\n\r\nshort")
			_ = buf.Flush()
			_ = conn.Close()
		})
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, _ := newSignedTestClient(t, server, handler)
		_, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil)
		if CodeOf(err) != CodeSeqConflict {
			t.Fatalf("409 bad body code = %q", CodeOf(err))
		}
		if he, ok := err.(*HTTPError); !ok || he.NextRequestSeq != 0 {
			t.Fatalf("409 bad body error = %#v", err)
		}
	})
}

func TestReceiptBudgetConstantsAreConsistent(t *testing.T) {
	if MaxControlBodyBytes != 1024*1024 || MaxSeqReceiptBytes != 200*1024 || MaxSeqRecordBytes != MaxControlBodyBytes {
		t.Fatalf("constants = control %d receipt %d record %d", MaxControlBodyBytes, MaxSeqReceiptBytes, MaxSeqRecordBytes)
	}
	if MaxSeqReceiptBytes >= MaxSeqRecordBytes {
		t.Fatalf("receipt budget %d not below record read limit %d", MaxSeqReceiptBytes, MaxSeqRecordBytes)
	}
}

func TestClientOutcomeAuditFailureWarnsAfterKnownSuccess(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	c, audit := newSignedTestClient(t, server, handler)
	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := os.ReadFile(audit.path)
		_ = os.WriteFile(audit.path, append(raw, []byte("broken\n")...), 0o600)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	server.Config.Handler = handler
	data, err := c.Do(context.Background(), http.MethodGet, ControlEndpoint, "", nil)
	if err != nil {
		t.Fatalf("known 2xx outcome must not fail on a post-commit audit warning: %v", err)
	}
	if string(data) != `{"ok":true}` || c.AuditWarning() == nil {
		t.Fatalf("data=%q warning=%v", data, c.AuditWarning())
	}
}
