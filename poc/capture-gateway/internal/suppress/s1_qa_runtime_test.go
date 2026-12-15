package suppress

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

func writeQAPublicKey(t *testing.T, signer *testSigner, path string) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(signer.pub)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeQARuleset(t *testing.T, path string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"schema":          "xbits.ruleset-snapshot.v1",
		"ruleset_version": "et-open-review-2026-12-14",
		"ruleset_sha256":  "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e",
		"rules":           []map[string]any{{"sid": 2100101, "rev": 1}, {"sid": 2100102, "rev": 4}},
		"protected_rules": []map[string]any{{"sid": 2000001, "rev": 1}},
	})
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

func qaRuntimeConfig(t *testing.T, dir string) (config.SuppressionConfig, *testSigner) {
	t.Helper()
	signer := newTestSigner(t)
	rulesetPath := filepath.Join(dir, "ruleset.json")
	writeQARuleset(t, rulesetPath)
	pubPath := filepath.Join(dir, "pub.pem")
	writeQAPublicKey(t, signer, pubPath)
	return config.SuppressionConfig{
		Enabled:              true,
		Listen:               "127.0.0.1:0",
		CertFile:             filepath.Join(dir, "server.pem"),
		KeyFile:              filepath.Join(dir, "server-key.pem"),
		ClientCAFile:         filepath.Join(dir, "ca.pem"),
		ProbeID:              "probe-review-01",
		Iface:                "eth0",
		RulesetSnapshotFile:  rulesetPath,
		MaxEntries:           4096,
		ClockSkewSeconds:     5,
		InitialEpoch:         7,
		AuditQueueCapacity:   128,
		AuditLogFile:         filepath.Join(dir, "audit", "suppress-audit.jsonl"),
		CommandRatePerSecond: 20,
		CommandRateBurst:     100,
		Keys: []config.SuppressionKeyConfig{{
			KeyID: "ephemeral-test-key", Status: "active", PublicKeyFile: pubPath,
			ClientSubject: "suppress-controller",
		}},
	}, signer
}

func TestB1RuntimeFromConfigWiresPersistentFileAuditLedger(t *testing.T) {
	dir := t.TempDir()
	cfg, signer := qaRuntimeConfig(t, dir)
	table, bindings, err := RuntimeFromConfig(cfg)
	if err != nil {
		t.Fatalf("runtime from config: %v", err)
	}
	if len(bindings) != 1 || table == nil {
		t.Fatalf("bindings=%+v table=%v", bindings, table)
	}
	table.ReplayGuard().LoadAppliedState(7, 100, nil)
	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000101", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "applied" || ack.AuditReceipt == "" {
		t.Fatalf("ack=%+v", ack)
	}
	data, err := os.ReadFile(cfg.AuditLogFile)
	if err != nil {
		t.Fatalf("production ledger file was not written: %v", err)
	}
	if !strings.Contains(string(data), ack.AuditReceipt) || !strings.Contains(string(data), `"action":"applied"`) {
		t.Fatalf("ledger file missing applied receipt %s: %s", ack.AuditReceipt, data)
	}
	info, _ := os.Stat(cfg.AuditLogFile)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger mode=%o want 0600", info.Mode().Perm())
	}
}

func TestB4LedgerVerificationFailureClearsAndCountsLedgerUnavailable(t *testing.T) {
	dir := t.TempDir()
	cfg, signer := qaRuntimeConfig(t, dir)
	if err := os.MkdirAll(filepath.Dir(cfg.AuditLogFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.AuditLogFile, []byte("{corrupt ledger line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	table, _, err := RuntimeFromConfig(cfg)
	if err != nil {
		t.Fatalf("corrupt ledger must not crash startup; fail-open instead: %v", err)
	}
	if table.Counter("ledger_unavailable_fail_open") == 0 || table.Counter("fail_open_cleared") == 0 {
		t.Fatalf("startup ledger failure counters=%v", table.Counters())
	}
	raw := syntheticSuppressTuple(t, signer, "aaaaaaaa-aaaa-4aaa-8aaa-000000000101", 7, 101,
		"22222222-2222-4222-8222-222222222222", 2100101, 1, 54321, 443)
	ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
	if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_LEDGER_UNAVAILABLE" || !ack.FailOpenCleared {
		t.Fatalf("ledger unavailable ack=%+v", ack)
	}
	if table.ActiveCount() != 0 || table.ReplayGuard().LastAppliedSeq() != 0 {
		t.Fatalf("ledger unavailable must keep table empty/seq unchanged: active=%d seq=%d", table.ActiveCount(), table.ReplayGuard().LastAppliedSeq())
	}
	t.Logf("ledger unavailable fail-open: counters=%v alerts=%d", table.Counters(), table.AlertCount())
	_ = time.Second
}
