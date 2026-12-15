package suppress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testTLSMaterial struct {
	caPool       *x509.CertPool
	serverCert   string
	serverKey    string
	clientCAFile string
	clientA      tls.Certificate
	clientB      tls.Certificate
	clientAPrint string
}

func newTestTLSMaterial(t *testing.T) testTLSMaterial {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "suppress-test-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	issue := func(serial int64, commonName string, isServer bool) (tls.Certificate, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		}
		if isServer {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			template.DNSNames = []string{"localhost"}
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create cert: %v", err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		parsed, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("key pair: %v", err)
		}
		return parsed, string(certPEM) + string(keyPEM)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	serverKeyDER, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	serverCertPath := filepath.Join(dir, "server.pem")
	serverKeyPath := filepath.Join(dir, "server-key.pem")
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(serverCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}), 0o600); err != nil {
		t.Fatalf("write server cert: %v", err)
	}
	if err := os.WriteFile(serverKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: serverKeyDER}), 0o600); err != nil {
		t.Fatalf("write server key: %v", err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	_, clientA := issue(4, "suppress-controller", false)
	_, clientB := issue(5, "wrong-controller", false)
	// issue returns combined PEM; split cert/key for tls.X509KeyPair.
	split := func(combined string) tls.Certificate {
		parts := strings.SplitAfter(combined, "-----END CERTIFICATE-----\n")
		if len(parts) != 2 {
			t.Fatalf("unexpected PEM bundle")
		}
		pair, err := tls.X509KeyPair([]byte(parts[0]), []byte(parts[1]))
		if err != nil {
			t.Fatalf("client key pair: %v", err)
		}
		return pair
	}
	clientACert := split(clientA)
	clientBCert := split(clientB)
	sum := sha256.Sum256(clientACert.Certificate[0])
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return testTLSMaterial{
		caPool: pool, serverCert: serverCertPath, serverKey: serverKeyPath,
		clientCAFile: caPath, clientA: clientACert, clientB: clientBCert,
		clientAPrint: hex.EncodeToString(sum[:]),
	}
}

func newServerTable(t *testing.T, signer *testSigner) *Table {
	t.Helper()
	ruleset := &Ruleset{
		Schema: "xbits.ruleset-snapshot.v1", RulesetVersion: "et-open-review-2026-12-14",
		RulesetSHA256: "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e",
		Rules:         []RuleDef{{SID: 2100101, Rev: 1}, {SID: 2100102, Rev: 4}},
	}
	table := NewTable(Options{
		Scope:        Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"},
		MaxEntries:   4096,
		Ruleset:      ruleset,
		Verifier:     signer.verifier(),
		CurrentEpoch: 7,
		ClockSkew:    5 * time.Second,
	})
	table.ReplayGuard().LoadAppliedState(7, 100, nil)
	return table
}

func startTestServer(t *testing.T, table *Table, material testTLSMaterial, queue *MemoryAuditQueue, now func() time.Time, mono func() int64, overridePath string) (*Server, string, func()) {
	t.Helper()
	server, err := NewServer(ServerOptions{
		Table: table, Listen: "127.0.0.1:0",
		CertFile: material.serverCert, KeyFile: material.serverKey, ClientCAFile: material.clientCAFile,
		KeyBindings: []KeyBinding{{KeyID: "ephemeral-test-key", ClientCertSHA256: material.clientAPrint}},
		AuditSink:   queue, Now: now, MonoNow: mono,
		ExpireInterval: time.Hour, OverridePollInterval: time.Hour,
		LocalOverrideFile: overridePath,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	addr, err := server.Start(ctx)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	cleanup := func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
		cancel()
	}
	return server, "https://" + addr.String(), cleanup
}

func mtlsHTTPClient(t *testing.T, material testTLSMaterial, clientCert tls.Certificate) *http.Client {
	t.Helper()
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: material.caPool, Certificates: []tls.Certificate{clientCert}, ServerName: "localhost",
	}}}
}

func postSuppress(t *testing.T, client *http.Client, url string, raw []byte) (int, Ack, []byte) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, url+"/v1/suppressions", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	var ack Ack
	if err := json.Unmarshal(body, &ack); err != nil {
		t.Fatalf("decode ack %q: %v", string(body), err)
	}
	return response.StatusCode, ack, body
}

func getSuppressStatus(t *testing.T, client *http.Client, url string) map[string]any {
	t.Helper()
	response, err := client.Get(url + "/v1/suppressions/status")
	if err != nil {
		t.Fatalf("GET status: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", response.StatusCode, body)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	return decoded
}

func findAudit(events []AuditEvent, name string) bool {
	for _, event := range events {
		if event.Action == name || event.Event == name {
			return true
		}
	}
	return false
}

func TestSuppressionMTLSServerApplyDuplicateSecurityFailOpenAndAudit(t *testing.T) {
	signer := newTestSigner(t)
	table := newServerTable(t, signer)
	material := newTestTLSMaterial(t)
	queue := NewMemoryAuditQueue(128)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	var mono int64
	_, url, cleanup := startTestServer(t, table, material, queue, func() time.Time { return now }, func() int64 { return mono }, "")
	defer cleanup()

	clientA := mtlsHTTPClient(t, material, material.clientA)
	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	status, ack, _ := postSuppress(t, clientA, url, raw)
	if status != http.StatusOK || ack.Disposition != "applied" || ack.OutcomeCode != "S1_APPLIED" || ack.ActiveEntries != 1 {
		t.Fatalf("first POST status=%d ack=%+v", status, ack)
	}
	auditEvents := queue.Drain()
	if !findAudit(auditEvents, "applied") {
		t.Fatalf("expected applied audit event, got %+v", auditEvents)
	}
	statusBody := getSuppressStatus(t, clientA, url)
	if statusBody["current_epoch"].(float64) != 7 || statusBody["last_applied_seq"].(float64) != 101 ||
		statusBody["active_entries"].(float64) != 1 || statusBody["capture_all_override"].(bool) {
		t.Fatalf("status = %+v", statusBody)
	}
	auditHealth, ok := statusBody["audit_health"].(map[string]any)
	if !ok || auditHealth["sink_capacity"] == nil {
		t.Fatalf("status missing audit health: %+v", statusBody)
	}

	status, duplicate, _ := postSuppress(t, clientA, url, raw)
	if status != http.StatusOK || duplicate.Disposition != "duplicate" || duplicate.OutcomeCode != "SUP_DUPLICATE_ACK" || duplicate.ActiveEntries != 1 {
		t.Fatalf("duplicate POST status=%d ack=%+v", status, duplicate)
	}

	// Wrong mTLS client certificate for an active key -> identity mismatch
	// security failure: clear entries + applied_requests, preserve epoch/seq.
	clientB := mtlsHTTPClient(t, material, material.clientB)
	rawNext := syntheticSuppressTuple(t, signer, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 7, 102,
		"33333333-3333-4333-8333-333333333333", 2100102, 4, 54321, 443)
	status, mismatch, _ := postSuppress(t, clientB, url, rawNext)
	if status != http.StatusForbidden || mismatch.Disposition != "rejected" ||
		mismatch.OutcomeCode != "SUP_IDENTITY_MISMATCH" || !mismatch.FailOpenCleared || mismatch.ClearedEntries != 1 {
		t.Fatalf("identity mismatch status=%d ack=%+v", status, mismatch)
	}
	if mismatch.Epoch != 7 || mismatch.Seq != 102 || mismatch.ActiveEntries != 0 {
		t.Fatalf("fail-open must preserve epoch/seq and clear entries: %+v", mismatch)
	}
	afterFailOpen := getSuppressStatus(t, clientA, url)
	if afterFailOpen["last_applied_seq"].(float64) != 101 || afterFailOpen["active_entries"].(float64) != 0 {
		t.Fatalf("status after fail-open = %+v", afterFailOpen)
	}
	if !findAudit(queue.Drain(), "fail_open_cleared") {
		t.Fatal("fail-open audit event missing")
	}

	// Schema/malformed frame over mTLS also fails open with SUP_MALFORMED_FRAME.
	status, malformed, _ := postSuppress(t, clientA, url, []byte("{"))
	if status != http.StatusBadRequest || malformed.OutcomeCode != "SUP_MALFORMED_FRAME" || !malformed.FailOpenCleared {
		t.Fatalf("malformed status=%d ack=%+v", status, malformed)
	}
}

func TestSuppressionServerLocalOverrideAndTTLExpiry(t *testing.T) {
	signer := newTestSigner(t)
	table := newServerTable(t, signer)
	material := newTestTLSMaterial(t)
	queue := NewMemoryAuditQueue(128)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	var mono int64
	overridePath := filepath.Join(t.TempDir(), "capture-all.override")
	server, url, cleanup := startTestServer(t, table, material, queue, func() time.Time { return now }, func() int64 { return mono }, overridePath)
	defer cleanup()
	clientA := mtlsHTTPClient(t, material, material.clientA)

	raw := syntheticSuppressTuple(t, signer, "cccccccc-cccc-4ccc-8ccc-cccccccccccc", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	if status, ack, _ := postSuppress(t, clientA, url, raw); status != http.StatusOK || ack.Disposition != "applied" {
		t.Fatalf("apply status=%d ack=%+v", status, ack)
	}

	// TTL uses monotonic clock: at 3600s the entry expires even though wall
	// clock is unchanged.
	mono = int64(3600) * int64(time.Second)
	server.SyncOnce()
	statusBody := getSuppressStatus(t, clientA, url)
	if statusBody["active_entries"].(float64) != 0 {
		t.Fatalf("TTL did not expire entry monotonically: %+v", statusBody)
	}
	if !findAudit(queue.Drain(), "expired") {
		t.Fatal("expired audit event missing")
	}

	// Re-issue next seq so an active entry exists, then local override clears it.
	raw2 := syntheticSuppressTuple(t, signer, "dddddddd-dddd-4ddd-8ddd-dddddddddddd", 7, 102,
		"33333333-3333-4333-8333-333333333333", 2100102, 4, 54321, 443)
	if status, ack, _ := postSuppress(t, clientA, url, raw2); status != http.StatusOK || ack.Disposition != "applied" || ack.ActiveEntries != 1 {
		t.Fatalf("reissue status=%d ack=%+v", status, ack)
	}
	if err := os.WriteFile(overridePath, []byte("override\n"), 0o600); err != nil {
		t.Fatalf("write override: %v", err)
	}
	server.SyncOnce()
	statusBody = getSuppressStatus(t, clientA, url)
	if !statusBody["capture_all_override"].(bool) || statusBody["active_entries"].(float64) != 0 {
		t.Fatalf("override did not clear/flag capture all: %+v", statusBody)
	}
	if !findAudit(queue.Drain(), "capture_all_override_on") {
		t.Fatal("capture_all_override_on audit missing")
	}
	if err := os.Remove(overridePath); err != nil {
		t.Fatalf("remove override: %v", err)
	}
	server.SyncOnce()
	statusBody = getSuppressStatus(t, clientA, url)
	if statusBody["capture_all_override"].(bool) {
		t.Fatalf("override remained active: %+v", statusBody)
	}
	if !findAudit(queue.Drain(), "capture_all_override_off") {
		t.Fatal("capture_all_override_off audit missing")
	}
	// Unsafe group-writable override file must be ignored (fail safe to no override).
	if err := os.WriteFile(overridePath, []byte("override\n"), 0o620); err != nil {
		t.Fatalf("write unsafe override: %v", err)
	}
	if err := os.Chmod(overridePath, 0o620); err != nil {
		t.Fatalf("chmod unsafe override: %v", err)
	}
	server.SyncOnce()
	if statusBody = getSuppressStatus(t, clientA, url); statusBody["capture_all_override"].(bool) {
		t.Fatalf("group-writable override file must not activate override: %+v", statusBody)
	}
}

func TestSuppressionHandlerRejectsMissingClientTLSAndFailsOpen(t *testing.T) {
	signer := newTestSigner(t)
	table := newServerTable(t, signer)
	if err := table.SeedActive([]Entry{{
		SuppressionID: "22222222-2222-4222-8222-222222222222", Unit: UnitRuleTuple,
		SID: 2100101, Rev: 1, State: "active", ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER",
		Tuple: Tuple{SrcIP: "10.0.0.10", SrcPort: NullablePort{Set: true, Value: 54321},
			DstIP: "10.0.0.20", DstPort: NullablePort{Set: true, Value: 443}, Protocol: ProtoTCP},
	}}); err != nil {
		t.Fatalf("seed active: %v", err)
	}
	material := newTestTLSMaterial(t)
	queue := NewMemoryAuditQueue(32)
	server, err := NewServer(ServerOptions{
		Table: table, Listen: "127.0.0.1:0",
		CertFile: material.serverCert, KeyFile: material.serverKey, ClientCAFile: material.clientCAFile,
		KeyBindings: []KeyBinding{{KeyID: "ephemeral-test-key", ClientCertSHA256: material.clientAPrint}},
		AuditSink:   queue, ExpireInterval: time.Hour, OverridePollInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/suppressions", strings.NewReader("{}"))
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("HTTP %d body=%s", recorder.Code, recorder.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || body["code"] != "SUP_AUTH_INVALID" {
		t.Fatalf("body = %v err=%v", body, err)
	}
	if table.StatusSnapshot().ActiveEntries != 0 {
		t.Fatal("missing mTLS auth must clear active entries fail-open")
	}
	if !findAudit(queue.Drain(), "fail_open_cleared") {
		t.Fatal("auth fail-open audit event missing")
	}
}

func TestSuppressionServerFailedMTLSHandshakeClearsTableFailOpenAndRecovers(t *testing.T) {
	signer := newTestSigner(t)
	table := newServerTable(t, signer)
	material := newTestTLSMaterial(t)
	queue := NewMemoryAuditQueue(128)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	_, url, cleanup := startTestServer(t, table, material, queue, func() time.Time { return now }, func() int64 { return 0 }, "")
	defer cleanup()
	clientA := mtlsHTTPClient(t, material, material.clientA)
	raw101 := syntheticSuppressTuple(t, signer, "11111111-1111-4111-8111-111111111111", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	if status, ack, _ := postSuppress(t, clientA, url, raw101); status != http.StatusOK || ack.Disposition != "applied" {
		t.Fatalf("apply status=%d ack=%+v", status, ack)
	}
	// A client without a certificate fails the mTLS handshake. The control
	// plane must fail open (clear entries/applied requests, preserve epoch/seq)
	// even though no HTTP ACK can be delivered on this failed connection.
	dialClient := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: material.caPool, ServerName: "localhost",
	}}}
	_, err := dialClient.Get(url + "/v1/suppressions/status")
	if err == nil {
		t.Fatal("connection without client certificate unexpectedly succeeded")
	}
	deadline := time.Now().Add(2 * time.Second)
	for table.StatusSnapshot().ActiveEntries != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("failed mTLS handshake did not fail open: %+v", table.StatusSnapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
	statusBody := getSuppressStatus(t, clientA, url)
	if statusBody["last_applied_seq"].(float64) != 101 || statusBody["active_entries"].(float64) != 0 {
		t.Fatalf("status after handshake fail-open = %+v", statusBody)
	}
	events := queue.Drain()
	foundFailOpen := false
	for _, event := range events {
		if event.Action == "fail_open_cleared" || event.Event == "fail_open_cleared" {
			foundFailOpen = true
		}
	}
	if !foundFailOpen {
		t.Fatalf("handshake fail-open audit missing: %+v", events)
	}
	// Next sequence re-suppresses successfully: table stayed usable while
	// epoch/last_applied_seq were preserved.
	raw102 := syntheticSuppressTuple(t, signer, "22222222-2222-4222-8222-222222222222", 7, 102,
		"33333333-3333-4333-8333-333333333333", 2100102, 4, 54321, 443)
	if status, ack, _ := postSuppress(t, clientA, url, raw102); status != http.StatusOK || ack.Disposition != "applied" || ack.ActiveEntries != 1 {
		t.Fatalf("reissue after fail-open status=%d ack=%+v", status, ack)
	}
}

func TestStatusEndpointJSONWithEvidenceBreakdownIsComplete(t *testing.T) {
	signer := newTestSigner(t)
	table := newServerTable(t, signer)
	material := newTestTLSMaterial(t)
	queue := NewMemoryAuditQueue(128)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	evidence := map[string]any{
		"counts":          map[string]any{"evidence_offered": 2, "evidence_captured": 1, "evidence_suppressed": 1},
		"conservation_ok": true,
		"breakdown": []map[string]any{{
			"sid": 2100102, "rev": 4,
			"tuple":            map[string]any{"src_ip": "10.0.0.10", "src_port": 54321, "dst_ip": "10.0.0.20", "dst_port": 443, "protocol": "tcp", "src_port_set": true, "dst_port_set": true},
			"evidence_offered": 1, "evidence_captured": 1, "evidence_suppressed": 0, "evidence_failed": 0,
			"alerts_offered": 1, "alerts_emitted": 1, "alerts_failed": 0,
		}},
	}
	server, err := NewServer(ServerOptions{
		Table: table, Listen: "127.0.0.1:0",
		CertFile: material.serverCert, KeyFile: material.serverKey, ClientCAFile: material.clientCAFile,
		KeyBindings: []KeyBinding{{KeyID: "ephemeral-test-key", ClientCertSHA256: material.clientAPrint}},
		AuditSink:   queue, Now: func() time.Time { return now }, MonoNow: func() int64 { return 0 },
		ExpireInterval: time.Hour, OverridePollInterval: time.Hour,
		EvidenceMetrics: func() map[string]any { return evidence },
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	addr, err := server.Start(ctx)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
		cancel()
	}()

	client := mtlsHTTPClient(t, material, material.clientA)
	statusBody := getSuppressStatus(t, client, "https://"+addr.String())
	ev, ok := statusBody["evidence"].(map[string]any)
	if !ok {
		t.Fatalf("status missing evidence object: %v", statusBody)
	}
	breakdown, ok := ev["breakdown"].([]any)
	if !ok || len(breakdown) != 1 {
		t.Fatalf("status evidence.breakdown must be a complete 1-row array: %T %v", ev["breakdown"], ev["breakdown"])
	}
	row := breakdown[0].(map[string]any)
	if row["sid"].(float64) != 2100102 || row["evidence_captured"].(float64) != 1 {
		t.Fatalf("status evidence breakdown row incomplete: %v", row)
	}
}

func TestWriteJSONMarshalFailureWritesComplete500NotPartialBody(t *testing.T) {
	recorder := httptest.NewRecorder()
	writeJSON(recorder, http.StatusOK, map[string]any{"bad": func() {}})
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("marshal failure status=%d want 500", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), `"bad"`) {
		t.Fatalf("marshal failure must not write a partial 200/truncated body: %q", recorder.Body.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("marshal failure body must be complete JSON error, got %q: %v", recorder.Body.String(), err)
	}
	if decoded["error"] != "response_marshal_failed" {
		t.Fatalf("unexpected error body: %v", decoded)
	}
}

func TestStatusEndpointMarshalFailureReturnsCompleteJSON500(t *testing.T) {
	signer := newTestSigner(t)
	table := newServerTable(t, signer)
	material := newTestTLSMaterial(t)
	queue := NewMemoryAuditQueue(128)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	server, err := NewServer(ServerOptions{
		Table: table, Listen: "127.0.0.1:0",
		CertFile: material.serverCert, KeyFile: material.serverKey, ClientCAFile: material.clientCAFile,
		KeyBindings: []KeyBinding{{KeyID: "ephemeral-test-key", ClientCertSHA256: material.clientAPrint}},
		AuditSink:   queue, Now: func() time.Time { return now }, MonoNow: func() int64 { return 0 },
		ExpireInterval: time.Hour, OverridePollInterval: time.Hour,
		EvidenceMetrics: func() map[string]any { return map[string]any{"bad": func() {}} },
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	addr, err := server.Start(ctx)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
		cancel()
	}()
	client := mtlsHTTPClient(t, material, material.clientA)
	response, err := client.Get("https://" + addr.String() + "/v1/suppressions/status")
	if err != nil {
		t.Fatalf("GET status: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("marshal failure status=%d body=%s want 500", response.StatusCode, body)
	}
	if strings.Contains(string(body), `"evidence"`) {
		t.Fatalf("marshal failure wrote partial status body: %s", body)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("marshal failure response must be complete JSON: %q: %v", body, err)
	}
	if decoded["error"] != "response_marshal_failed" {
		t.Fatalf("unexpected error body: %v", decoded)
	}
}
