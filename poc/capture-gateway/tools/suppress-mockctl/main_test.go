package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

type tlsFiles struct {
	caPath, certPath, keyPath string
	clientFingerprint         string
}

func makeTLSFiles(t *testing.T, dir string) tlsFiles {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mockctl-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CA cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	makeLeaf := func(serial int64, cn string, server bool) ([]byte, []byte, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("leaf key: %v", err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		}
		if server {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			template.DNSNames = []string{"localhost"}
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("leaf cert: %v", err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatalf("leaf key DER: %v", err)
		}
		return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}
	serverDER, serverCert, serverKey := makeLeaf(2, "localhost", true)
	clientDER, clientCert, clientKey := makeLeaf(3, "suppress-controller", false)
	caPath := filepath.Join(dir, "ca.pem")
	serverCertPath := filepath.Join(dir, "server.pem")
	serverKeyPath := filepath.Join(dir, "server-key.pem")
	clientCertPath := filepath.Join(dir, "client.pem")
	clientKeyPath := filepath.Join(dir, "client-key.pem")
	_ = serverDER
	for path, data := range map[string][]byte{
		caPath:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		serverCertPath: serverCert, serverKeyPath: serverKey,
		clientCertPath: clientCert, clientKeyPath: clientKey,
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	_ = clientDER
	_ = clientCertPath
	return tlsFiles{caPath: caPath, certPath: clientCertPath, keyPath: clientKeyPath,
		clientFingerprint: fingerprintDER(clientDER)}
}

func fingerprintDER(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func TestMockctlGeneratedKeysAndMTLSSuppressReleaseResumeFlow(t *testing.T) {
	dir := t.TempDir()
	tlsMaterial := makeTLSFiles(t, dir)
	privPath := filepath.Join(dir, "signing-key.pem")
	pubPath := filepath.Join(dir, "signing-pub.pem")
	var out, errOut bytes.Buffer
	if err := run([]string{"gen-key", "-out", privPath, "-pub", pubPath, "-key-id", "mockctl-test-key"}, &out, &errOut); err != nil {
		t.Fatalf("gen-key: %v", err)
	}
	if _, err := os.Stat(privPath); err != nil {
		t.Fatalf("private key missing: %v", err)
	}
	pubPEM, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	verifier := suppress.NewVerifier()
	if err := verifier.LoadPublicKeyPEM("mockctl-test-key", pubPEM); err != nil {
		t.Fatalf("load public key: %v", err)
	}
	ruleset := &suppress.Ruleset{
		Schema: "xbits.review-ruleset-snapshot/v1", RulesetVersion: defaultRulesetVersion,
		RulesetSHA256: defaultRulesetSHA,
		Rules:         []suppress.RuleDef{{SID: 2100101, Rev: 1}, {SID: 2100102, Rev: 4}},
		RuleGroups: []suppress.RuleGroup{{
			RuleGroupID: defaultGroupID, RuleGroupSHA256: defaultGroupSHA,
			Members: []suppress.RuleDef{{SID: 2100101, Rev: 1}, {SID: 2100102, Rev: 4}},
		}},
	}
	table := suppress.NewTable(suppress.Options{
		Scope:      suppress.Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"},
		MaxEntries: 4096, Ruleset: ruleset, Verifier: verifier, CurrentEpoch: 7, ClockSkew: 5 * time.Second,
	})
	table.ReplayGuard().LoadAppliedState(7, 100, nil)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	queue := suppress.NewMemoryAuditQueue(128)
	server, err := suppress.NewServer(suppress.ServerOptions{
		Table: table, Listen: "127.0.0.1:0",
		CertFile: filepath.Join(dir, "server.pem"), KeyFile: filepath.Join(dir, "server-key.pem"),
		ClientCAFile: tlsMaterial.caPath,
		KeyBindings:  []suppress.KeyBinding{{KeyID: "mockctl-test-key", ClientCertSHA256: tlsMaterial.clientFingerprint}},
		AuditSink:    queue, Now: func() time.Time { return now }, MonoNow: func() int64 { return 0 },
		ExpireInterval: time.Hour, OverridePollInterval: time.Hour,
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
	baseURL := "https://" + addr.String()
	common := []string{
		"-url", baseURL, "-ca", tlsMaterial.caPath,
		"-cert", tlsMaterial.certPath, "-client-key", tlsMaterial.keyPath,
		"-sign-key", privPath, "-key-id", "mockctl-test-key",
		"-issued-at", "2026-12-14T10:00:00Z", "-not-before", "2026-12-14T10:00:00Z",
		"-expires-at", "2026-12-14T11:00:00Z", "-ttl-seconds", "3600",
	}
	runOK := func(args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if err := run(args, &stdout, &stderr); err != nil {
			t.Fatalf("run %v failed: %v\nstdout=%s\nstderr=%s", args, err, stdout.String(), stderr.String())
		}
		return stdout.String()
	}

	tupleOutput := runOK(append(append([]string{"suppress-rule-tuple"}, common...),
		"-epoch", "7", "-seq", "101", "-suppression-id", "22222222-2222-4222-8222-222222222222",
		"-sid", "2100101", "-rev", "1", "-read-audit")...)
	if !strings.Contains(tupleOutput, `"disposition": "applied"`) || !strings.Contains(tupleOutput, `"outcome_code": "S1_APPLIED"`) {
		t.Fatalf("tuple ACK missing: %s", tupleOutput)
	}
	if !strings.Contains(tupleOutput, `"audit_health"`) || !strings.Contains(tupleOutput, `"active_entries": 1`) {
		t.Fatalf("tuple status/audit missing: %s", tupleOutput)
	}

	groupOutput := runOK(append(append([]string{"suppress-rule-group"}, common...),
		"-epoch", "7", "-seq", "102", "-suppression-id", "33333333-3333-4333-8333-333333333333",
		"-src-port", "54322")...)
	if !strings.Contains(groupOutput, `"disposition": "applied"`) || !strings.Contains(groupOutput, `"active_entries": 3`) {
		t.Fatalf("group ACK/entries missing: %s", groupOutput)
	}

	releaseOutput := runOK(append(append([]string{"release"}, common...),
		"-epoch", "7", "-seq", "103", "-suppression-ids",
		"22222222-2222-4222-8222-222222222222,33333333-3333-4333-8333-333333333333")...)
	if !strings.Contains(releaseOutput, `"disposition": "released"`) || !strings.Contains(releaseOutput, `"active_entries": 0`) {
		t.Fatalf("release ACK missing: %s", releaseOutput)
	}

	runOK(append(append([]string{"suppress-rule-tuple"}, common...),
		"-epoch", "7", "-seq", "104", "-suppression-id", "44444444-4444-4444-8444-444444444444",
		"-sid", "2100102", "-rev", "4")...)
	resumeOutput := runOK(append(append([]string{"resume-all"}, common...), "-epoch", "7", "-seq", "105")...)
	if !strings.Contains(resumeOutput, `"disposition": "resumed"`) || !strings.Contains(resumeOutput, `"active_entries": 0`) {
		t.Fatalf("resume-all ACK missing: %s", resumeOutput)
	}

	statusOut := runOK("status", "-url", baseURL, "-ca", tlsMaterial.caPath,
		"-cert", tlsMaterial.certPath, "-client-key", tlsMaterial.keyPath)
	if !strings.Contains(statusOut, `"last_applied_seq": 105`) || !strings.Contains(statusOut, `"audit_health"`) {
		t.Fatalf("status output missing fields: %s", statusOut)
	}
	if queue.Len() == 0 {
		// queue may have been drained? server never drains; must contain audit events.
		t.Fatal("audit queue unexpectedly empty")
	}
}
