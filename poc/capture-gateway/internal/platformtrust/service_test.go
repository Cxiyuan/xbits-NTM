package platformtrust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	platform "github.com/Cxiyuan/xbits-NTM/poc/platform-trust"
)

const testPlatformIP = "172.16.196.77"

func testCert(t *testing.T, ip string, isCA bool, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: ip},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           []net.IP{net.ParseIP(ip)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert, key
}

type auditCapture struct{ events []AuditEvent }

func (a *auditCapture) record(event AuditEvent) error {
	a.events = append(a.events, event)
	return nil
}

func newTestService(t *testing.T, cert *x509.Certificate) (*Service, *auditCapture) {
	t.Helper()
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "settings")
	if err := os.Mkdir(settingsDir, 0o750); err != nil {
		t.Fatalf("settings dir: %v", err)
	}
	auditor := &auditCapture{}
	service, err := NewService(Options{
		TrustPath:      filepath.Join(dir, "trust.json"),
		IntentPath:     filepath.Join(dir, "apply.json"),
		SettingsIPPath: filepath.Join(settingsDir, "platform-ip"),
		StatePath:      filepath.Join(settingsDir, "platform-ip.state"),
		LastApplyPath:  filepath.Join(dir, "last-apply.json"),
		Probe: func(context.Context, string, int) (*x509.Certificate, error) {
			return cert, nil
		},
		Auditor: auditor.record,
		Now:     func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	return service, auditor
}

func readIntent(t *testing.T, service *Service) platform.Intent {
	t.Helper()
	data, err := os.ReadFile(service.intentPath)
	if err != nil {
		t.Fatalf("read intent: %v", err)
	}
	intent, err := platform.DecodeIntent(data)
	if err != nil {
		t.Fatalf("decode intent: %v", err)
	}
	return intent
}

func TestProbeAndBindWritesIntentNotTrust(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, auditor := newTestService(t, cert)
	if status := service.Status(); status.Bound {
		t.Fatal("fresh service reports bound")
	}
	probe, err := service.Probe(context.Background(), " 172.16.196.77 ", 9094, "operator", "req-1")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if probe.PlatformIP != testPlatformIP || probe.Port != 9094 || !strings.HasPrefix(probe.ProbeID, "probe-") {
		t.Fatalf("probe view = %+v", probe)
	}
	if probe.LeafSHA256 == "" || probe.SPKISHA256 == "" || probe.SerialNumber == "" {
		t.Fatalf("probe is missing pins: %+v", probe)
	}
	if len(probe.SANs) != 1 || probe.SANs[0] != "IP:"+testPlatformIP {
		t.Fatalf("probe sans = %v", probe.SANs)
	}
	if probe.ChainVerified {
		t.Fatal("probe must not claim a verified chain")
	}

	status, err := service.Bind(context.Background(), probe.ProbeID, testPlatformIP, testPlatformIP, "operator", "req-2")
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if status.Bound {
		t.Fatal("bind must not claim the root apply already happened")
	}
	intent := readIntent(t, service)
	if intent.Action != platform.ActionBind || intent.Trust == nil || intent.Trust.LeafSHA256 != probe.LeafSHA256 {
		t.Fatalf("intent = %+v", intent)
	}
	if _, err := os.Stat(service.trustPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("gateway wrote the active trust record: %v", err)
	}
	if len(auditor.events) < 2 || auditor.events[0].Action != "platform_trust_probe" || auditor.events[len(auditor.events)-1].Action != "bind_requested" {
		t.Fatalf("audit events = %+v", auditor.events)
	}
}

func TestBindRejectsUnknownAndMismatchedProbe(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, auditor := newTestService(t, cert)
	if _, err := service.Bind(context.Background(), "probe-unknown", testPlatformIP, testPlatformIP, "operator", "req-1"); !errors.Is(err, ErrProbeNotFound) {
		t.Fatalf("unknown probe error = %v", err)
	}
	probe, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator", "req-2")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if _, err := service.Bind(context.Background(), probe.ProbeID, "172.16.196.78", "172.16.196.78", "operator", "req-3"); !errors.Is(err, ErrProbeMismatch) {
		t.Fatalf("mismatch error = %v", err)
	}
	rejected := 0
	for _, event := range auditor.events {
		if event.Outcome == "rejected" {
			rejected++
		}
	}
	if rejected < 2 {
		t.Fatalf("rejected audit events = %+v", auditor.events)
	}
}

func TestBindRejectsExpiredProbe(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	clock := now
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "settings")
	if err := os.Mkdir(settingsDir, 0o750); err != nil {
		t.Fatalf("settings dir: %v", err)
	}
	service, err := NewService(Options{
		TrustPath:      filepath.Join(dir, "trust.json"),
		IntentPath:     filepath.Join(dir, "apply.json"),
		SettingsIPPath: filepath.Join(settingsDir, "platform-ip"),
		StatePath:      filepath.Join(settingsDir, "platform-ip.state"),
		LastApplyPath:  filepath.Join(dir, "last-apply.json"),
		Probe:          func(context.Context, string, int) (*x509.Certificate, error) { return cert, nil },
		Now:            func() time.Time { return clock },
	})
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	probe, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator", "req-1")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	clock = now.Add(ProbeTTL + time.Minute)
	if _, err := service.Bind(context.Background(), probe.ProbeID, testPlatformIP, testPlatformIP, "operator", "req-2"); !errors.Is(err, ErrProbeNotFound) {
		t.Fatalf("expired probe error = %v", err)
	}
}

func TestRevokeWritesRevokeIntent(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	if err := service.Revoke(context.Background(), "operator", "req-1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	intent := readIntent(t, service)
	if intent.Action != platform.ActionRevoke || intent.Trust != nil {
		t.Fatalf("intent = %+v", intent)
	}
}

func TestProbeAcceptsOwnerApprovedCALongLivedCertificate(t *testing.T) {
	cert, _ := testCert(t, testPlatformIP, true,
		time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
		time.Date(2125, 11, 24, 0, 0, 0, 0, time.UTC))
	service, _ := newTestService(t, cert)
	probe, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator", "req-1")
	if err != nil {
		t.Fatalf("probe with owner-approved CA:TRUE/99y certificate: %v", err)
	}
	if !probe.IsCA || !strings.Contains(probe.AcceptedRisk, "owner accepted") {
		t.Fatalf("probe risk disclosure = %+v", probe)
	}
}

func TestProbeRejectsInvalidPlatformIP(t *testing.T) {
	cert, _ := testCert(t, testPlatformIP, false, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	service, _ := newTestService(t, cert)
	if _, err := service.Probe(context.Background(), "platform.example", 9094, "operator", "req-1"); err == nil {
		t.Fatal("hostname probe target was accepted")
	}
}

func TestProbeCapturesCertificateOverTLS(t *testing.T) {
	now := time.Now().UTC()
	cert, key := testCert(t, "127.0.0.1", false, now.Add(-time.Hour), now.Add(time.Hour))
	pair := tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		server := tls.Server(connection, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}})
		_ = server.Handshake()
		_ = server.Close()
	}()
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port := 0
	if _, err := fmtSscanf(portText, &port); err != nil {
		t.Fatalf("port: %v", err)
	}
	captured, err := ProbeCertificate(context.Background(), "127.0.0.1", port)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if string(captured.Raw) != string(cert.Raw) {
		t.Fatal("probe captured a different certificate")
	}
}

func TestInsecureSkipVerifyOnlyInProbe(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "probe.go" {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if strings.Contains(string(data), "InsecureSkipVerify") {
			t.Fatalf("%s must not disable certificate verification; only probe.go may", name)
		}
	}
}

func TestProbeViewIsSerializableWithoutSecrets(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	probe, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator", "req-1")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	data, err := json.Marshal(probe)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"private", "key", "secret", "password"} {
		if strings.Contains(strings.ToLower(string(data)), forbidden) {
			t.Fatalf("probe response contains %q: %s", forbidden, data)
		}
	}
}

func fmtSscanf(value string, port *int) (int, error) {
	return fmt.Sscanf(value, "%d", port)
}

func TestProbeRateLimit(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	if _, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator", "req-1"); err != nil {
		t.Fatalf("first probe: %v", err)
	}
	if _, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator", "req-2"); !errors.Is(err, ErrProbeRateLimited) {
		t.Fatalf("second probe error = %v, want ErrProbeRateLimited", err)
	}
}

func TestPublishSettingsIPCreatesAndWritesProjection(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	if err := service.PublishSettingsIP(testPlatformIP); err != nil {
		t.Fatalf("publish settings IP: %v", err)
	}
	info, err := os.Stat(service.settingsIPPath)
	if err != nil {
		t.Fatalf("settings projection was not written: %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("settings projection mode = %o", info.Mode().Perm())
	}
	published, err := platform.ReadSettingsPlatformIP(service.settingsIPPath)
	if err != nil || published != testPlatformIP {
		t.Fatalf("published IP = %q err=%v", published, err)
	}
	if err := service.PublishSettingsIP(""); err != nil {
		t.Fatalf("clear settings IP: %v", err)
	}
	if _, err := os.Stat(service.settingsIPPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cleared settings projection still exists: %v", err)
	}
}

func TestProductionDefaultSettingsIPDirIsCreated(t *testing.T) {
	if os.Getenv("XBITS_TEST_PRODUCTION_SETTINGS_DIR") != "1" {
		t.Skip("set XBITS_TEST_PRODUCTION_SETTINGS_DIR=1 (run as root in CI) to test the production default path")
	}
	parent := filepath.Dir(platform.SettingsIPDir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatalf("create production parent: %v", err)
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatalf("chmod production parent: %v", err)
	}
	_ = os.RemoveAll(platform.SettingsIPDir)
	// RED: without the packaged tmpfiles entry the default constructor must
	// fail closed instead of silently creating /var/lib from the gateway uid.
	degraded, err := NewService(Options{
		TrustPath:  filepath.Join(t.TempDir(), "trust.json"),
		IntentPath: filepath.Join(t.TempDir(), "apply.json"),
	})
	if err != nil {
		t.Fatalf("degraded service construction: %v", err)
	}
	if degraded.settingsDirErr == nil {
		t.Fatal("missing production settings dir was not detected")
	}
	if err := degraded.PublishSettingsIP(testPlatformIP); err == nil {
		t.Fatal("publish succeeded with a missing production settings dir")
	}
	if _, err := os.Stat(platform.SettingsIPDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("gateway created /var/lib/xbits-ntm itself")
	}
	// GREEN: simulate the packaged tmpfiles --create step.
	if err := os.Mkdir(platform.SettingsIPDir, 0o750); err != nil {
		t.Fatalf("tmpfiles simulation: %v", err)
	}
	service, err := NewService(Options{
		TrustPath:  filepath.Join(t.TempDir(), "trust.json"),
		IntentPath: filepath.Join(t.TempDir(), "apply.json"),
	})
	if err != nil {
		t.Fatalf("default service after tmpfiles: %v", err)
	}
	if err := service.PublishSettingsIP(testPlatformIP); err != nil {
		t.Fatalf("publish to production default path: %v", err)
	}
	if _, err := platform.ReadSettingsPlatformIP(platform.SettingsIPFile); err != nil {
		t.Fatalf("read production projection: %v", err)
	}
	_ = os.RemoveAll(platform.SettingsIPDir)
}

func TestAuditFailureActionsPerOperation(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, auditor := newTestService(t, cert)
	// Force intent writes to fail by pointing the intent at a missing directory.
	service.intentPath = filepath.Join(t.TempDir(), "missing", "apply.json")
	probe, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator", "req-1")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if _, err := service.Bind(context.Background(), probe.ProbeID, testPlatformIP, testPlatformIP, "operator", "req-2"); err == nil {
		t.Fatal("bind with an unwritable intent succeeded")
	}
	if err := service.Revoke(context.Background(), "operator", "req-3"); err == nil {
		t.Fatal("revoke with an unwritable intent succeeded")
	}
	var bindFailed, revokeFailed bool
	for _, event := range auditor.events {
		if event.Action == "bind_rejected" && event.Outcome == "failed" && event.ReasonCode == "intent_write_failed" {
			bindFailed = true
		}
		if event.Action == "revoke_rejected" && event.Outcome == "failed" && event.ReasonCode == "revoke_intent_failed" {
			revokeFailed = true
		}
	}
	if !bindFailed || !revokeFailed {
		t.Fatalf("failure audit actions = %+v", auditor.events)
	}
}

func TestStatusPreservesLastApplyFieldsWhenTrustBound(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, auditor := newTestService(t, cert)
	trust, err := platform.New(testPlatformIP, cert, now, "operator")
	if err != nil {
		t.Fatalf("trust: %v", err)
	}
	if err := platform.WriteAtomic(service.trustPath, trust, platform.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	result := platform.ApplyResult{
		SchemaVersion: platform.ApplyResultSchemaVersion,
		Outcome:       "bound",
		AppliedAt:     now,
		IntentSHA256:  "abcdef",
	}
	if err := platform.WriteApplyResultAtomic(service.lastApplyPath, result, os.Getgid()); err != nil {
		t.Fatalf("write apply result: %v", err)
	}
	status := service.Status()
	if !status.Bound || status.ApplyOutcome != "bound" || status.ApplyIntentSHA256 != "abcdef" || !status.ApplyAt.Equal(now) {
		t.Fatalf("status lost apply result or trust: %+v", status)
	}
	found := false
	for _, event := range auditor.events {
		if event.Action == "platform_trust_apply_result" && event.Outcome == "bound" {
			found = true
		}
	}
	if !found {
		t.Fatalf("apply-result audit missing: %+v", auditor.events)
	}
}

func TestProbeRateLimitChecksBeforeNetwork(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	networkCalls := 0
	service.probe = func(context.Context, string, int) (*x509.Certificate, error) {
		networkCalls++
		return cert, nil
	}
	if _, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator-a", "req-1"); err != nil {
		t.Fatalf("first probe: %v", err)
	}
	if _, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator-a", "req-2"); !errors.Is(err, ErrProbeRateLimited) {
		t.Fatalf("per-session rate error = %v", err)
	}
	if _, err := service.Probe(context.Background(), testPlatformIP, 9094, "operator-b", "req-3"); !errors.Is(err, ErrProbeRateLimited) {
		t.Fatalf("global rate error = %v", err)
	}
	if networkCalls != 1 {
		t.Fatalf("rate-limited probes reached the network %d times, want 1", networkCalls)
	}
}

func TestStatusBoundReportsSettingsDirError(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	dir := t.TempDir()
	missingSettings := filepath.Join(dir, "missing", "platform-ip")
	service, err := NewService(Options{
		TrustPath:      filepath.Join(dir, "trust.json"),
		IntentPath:     filepath.Join(dir, "apply.json"),
		SettingsIPPath: missingSettings,
		StatePath:      filepath.Join(dir, "state"),
		LastApplyPath:  filepath.Join(dir, "last-apply.json"),
		Probe:          func(context.Context, string, int) (*x509.Certificate, error) { return cert, nil },
	})
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	trust, err := platform.New(testPlatformIP, cert, now, "operator")
	if err != nil {
		t.Fatalf("trust: %v", err)
	}
	if err := platform.WriteAtomic(service.trustPath, trust, platform.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	status := service.Status()
	if !status.Bound {
		t.Fatal("trust was not bound")
	}
	if status.LastError == "" {
		t.Fatal("bound status lost the settings directory error")
	}
}

func TestSaveSettingsIPStoresSeparateStateAndProjection(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, auditor := newTestService(t, cert)
	if err := service.SaveSettingsIP(context.Background(), "operator", "2001:DB8::1"); err != nil {
		t.Fatalf("save settings IP: %v", err)
	}
	document, err := service.readStateDocument()
	if err != nil || document.State != PlatformIPSet || document.IP != "2001:db8::1" || document.UpdatedBy != "operator" || document.UpdatedAt.IsZero() {
		t.Fatalf("state document = %+v err=%v", document, err)
	}
	projected, err := platform.ReadSettingsPlatformIP(service.settingsIPPath)
	if err != nil || projected != "2001:db8::1" {
		t.Fatalf("projection = %q err=%v", projected, err)
	}
	status := service.Status()
	if status.SettingsPlatformIP != "2001:db8::1" || status.SettingsPlatformIPUpdatedBy != "operator" {
		t.Fatalf("status saved fields = %+v", status)
	}
	found := false
	for _, event := range auditor.events {
		if event.Action == "platform_trust_ip_saved" && event.Outcome == "succeeded" && event.Actor == "operator" {
			found = true
		}
	}
	if !found {
		t.Fatalf("save audit missing: %+v", auditor.events)
	}
}

func TestSyncSettingsIPRepairsStaleOrMissingProjection(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	if err := service.SaveSettingsIP(context.Background(), "operator", testPlatformIP); err != nil {
		t.Fatalf("save settings IP: %v", err)
	}
	// Stale projection (different IP) must be rewritten from storage.
	if err := platform.WriteSettingsPlatformIPAtomic(service.settingsIPPath, "172.16.196.78", platform.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write stale projection: %v", err)
	}
	if err := service.SyncSettingsIP("ignored"); err != nil {
		t.Fatalf("sync stale projection: %v", err)
	}
	projected, err := platform.ReadSettingsPlatformIP(service.settingsIPPath)
	if err != nil || projected != testPlatformIP {
		t.Fatalf("stale projection not repaired: %q err=%v", projected, err)
	}
	// Missing projection must be recreated.
	if err := os.Remove(service.settingsIPPath); err != nil {
		t.Fatalf("remove projection: %v", err)
	}
	if err := service.SyncSettingsIP("ignored"); err != nil {
		t.Fatalf("sync missing projection: %v", err)
	}
	if projected, err := platform.ReadSettingsPlatformIP(service.settingsIPPath); err != nil || projected != testPlatformIP {
		t.Fatalf("missing projection not recreated: %q err=%v", projected, err)
	}
	// Explicit clear stays cleared across restart sync.
	if err := service.SaveSettingsIP(context.Background(), "operator", ""); err != nil {
		t.Fatalf("clear settings IP: %v", err)
	}
	if err := service.SyncSettingsIP("ignored"); err != nil {
		t.Fatalf("sync cleared: %v", err)
	}
	if _, err := os.Stat(service.settingsIPPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cleared projection was revived by sync")
	}
}

func TestSaveSettingsIPRejectsInvalidLiteral(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	for _, invalid := range []string{"platform.example", "127.0.0.1", "169.254.1.1", "0.0.0.0"} {
		if err := service.SaveSettingsIP(context.Background(), "operator", invalid); err == nil {
			t.Fatalf("invalid platform_ip %q was saved", invalid)
		}
	}
	if _, err := os.Stat(service.settingsIPPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid save left a projection")
	}
}

func TestStatusKeepsSavedTriStateWhenBound(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	trust, err := platform.New(testPlatformIP, cert, now, "operator")
	if err != nil {
		t.Fatalf("trust: %v", err)
	}
	if err := platform.WriteAtomic(service.trustPath, trust, platform.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	if err := service.SaveSettingsIP(context.Background(), "operator", testPlatformIP); err != nil {
		t.Fatalf("save set: %v", err)
	}
	status := service.Status()
	if !status.Bound || status.SettingsPlatformIP != testPlatformIP || status.SettingsPlatformIPState != string(PlatformIPSet) {
		t.Fatalf("bound/set status = %+v", status)
	}
	if err := service.SaveSettingsIP(context.Background(), "operator", ""); err != nil {
		t.Fatalf("save cleared: %v", err)
	}
	status = service.Status()
	if !status.Bound || status.SettingsPlatformIPState != string(PlatformIPCleared) || status.SettingsPlatformIP != "" {
		t.Fatalf("bound/cleared status = %+v", status)
	}
	// Unset with a bound trust keeps the saved fields empty but state unset.
	unsetDir := t.TempDir()
	unsetSettings := filepath.Join(unsetDir, "settings")
	if err := os.Mkdir(unsetSettings, 0o750); err != nil {
		t.Fatalf("settings dir: %v", err)
	}
	unsetService, err := NewService(Options{
		TrustPath:      filepath.Join(unsetDir, "trust.json"),
		IntentPath:     filepath.Join(unsetDir, "apply.json"),
		SettingsIPPath: filepath.Join(unsetSettings, "platform-ip"),
		StatePath:      filepath.Join(unsetSettings, "state"),
		LastApplyPath:  filepath.Join(unsetDir, "last-apply.json"),
	})
	if err != nil {
		t.Fatalf("unset service: %v", err)
	}
	if err := platform.WriteAtomic(unsetService.trustPath, trust, platform.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write unset trust: %v", err)
	}
	status = unsetService.Status()
	if !status.Bound || status.SettingsPlatformIPState != string(PlatformIPUnset) || status.SettingsPlatformIP != "" {
		t.Fatalf("bound/unset status = %+v", status)
	}
}

func TestSaveSettingsIPFailureSentinelsAndAudit(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, auditor := newTestService(t, cert)
	if err := service.SaveSettingsIP(context.Background(), "operator", "not-an-ip"); !errors.Is(err, ErrInvalidPlatformIP) {
		t.Fatalf("invalid error = %v", err)
	}
	foundRejected := false
	for _, event := range auditor.events {
		if event.Action == "platform_trust_ip_saved" && event.Outcome == "rejected" && event.ReasonCode == "invalid_platform_ip" {
			foundRejected = true
		}
	}
	if !foundRejected {
		t.Fatalf("invalid save audit missing: %+v", auditor.events)
	}
	// State read failure (state path is a directory).
	service.statePath = t.TempDir()
	if err := service.SaveSettingsIP(context.Background(), "operator", testPlatformIP); !errors.Is(err, ErrSettingsIPStorage) {
		t.Fatalf("state read failure error = %v", err)
	}
	// Projection write failure (projection path is a directory).
	service.statePath = filepath.Join(filepath.Dir(service.settingsIPPath), "state")
	service.settingsIPPath = filepath.Join(t.TempDir(), "missing", "platform-ip")
	if err := service.SaveSettingsIP(context.Background(), "operator", testPlatformIP); !errors.Is(err, ErrSettingsIPProjection) {
		t.Fatalf("projection failure error = %v", err)
	}
	// Audit failure rolls back the state/projection to the previous value, and
	// a fresh service/restart still sees the old value.
	failAudit := false
	rollbackService, _ := NewService(Options{
		TrustPath:      filepath.Join(dirFor(t), "trust.json"),
		IntentPath:     filepath.Join(dirFor(t), "apply.json"),
		SettingsIPPath: filepath.Join(mkSettingsDir(t), "platform-ip"),
		StatePath:      filepath.Join(mkSettingsDir(t), "state"),
		LastApplyPath:  filepath.Join(dirFor(t), "last-apply.json"),
		Auditor: func(AuditEvent) error {
			if failAudit {
				return errors.New("ledger down")
			}
			return nil
		},
	})
	if err := rollbackService.SaveSettingsIP(context.Background(), "operator", testPlatformIP); err != nil {
		t.Fatalf("initial save: %v", err)
	}
	failAudit = true
	if err := rollbackService.SaveSettingsIP(context.Background(), "operator", "172.16.196.78"); !errors.Is(err, ErrSettingsIPAudit) {
		t.Fatalf("audit failure error = %v", err)
	}
	failAudit = false
	document, err := rollbackService.readStateDocument()
	if err != nil || document.IP != testPlatformIP {
		t.Fatalf("audit failure did not restore state: %+v err=%v", document, err)
	}
	projected, err := platform.ReadSettingsPlatformIP(rollbackService.settingsIPPath)
	if err != nil || projected != testPlatformIP {
		t.Fatalf("audit failure did not restore projection: %q err=%v", projected, err)
	}
}

func mkSettingsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings")
	if err := os.Mkdir(settings, 0o750); err != nil {
		t.Fatalf("settings dir: %v", err)
	}
	return settings
}

func dirFor(t *testing.T) string { return t.TempDir() }
