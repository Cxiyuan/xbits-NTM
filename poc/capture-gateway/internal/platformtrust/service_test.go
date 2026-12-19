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

func mkSettingsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings")
	if err := os.Mkdir(settings, 0o750); err != nil {
		t.Fatalf("settings dir: %v", err)
	}
	return settings
}

func TestSaveSettingsIPWritesSingleDocument(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	if err := service.SaveSettingsIP(context.Background(), "operator", "2001:DB8::1"); err != nil {
		t.Fatalf("save set: %v", err)
	}
	document, err := platform.ReadSettingsIPDocument(service.settingsIPPath)
	if err != nil || document.State != "set" || document.IP != "2001:db8::1" || document.UpdatedBy != "operator" || document.PendingResultAudit != nil {
		t.Fatalf("document = %+v err=%v", document, err)
	}
	if projected, err := platform.ReadSettingsPlatformIP(service.settingsIPPath); err != nil || projected != "2001:db8::1" {
		t.Fatalf("verifier read = %q err=%v", projected, err)
	}
	if err := service.SaveSettingsIP(context.Background(), "operator", ""); err != nil {
		t.Fatalf("clear: %v", err)
	}
	document, err = platform.ReadSettingsIPDocument(service.settingsIPPath)
	if err != nil || document.State != "cleared" || document.IP != "" {
		t.Fatalf("cleared document = %+v err=%v", document, err)
	}
	if err := service.SyncSettingsIP("ignored"); err != nil {
		t.Fatalf("sync cleared: %v", err)
	}
	if document, err := platform.ReadSettingsIPDocument(service.settingsIPPath); err != nil || document.State != "cleared" {
		t.Fatalf("sync revived cleared: %+v err=%v", document, err)
	}
}

func TestSaveSettingsIPFailureLeavesDocumentUntouched(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	if err := service.SaveSettingsIP(context.Background(), "operator", testPlatformIP); err != nil {
		t.Fatalf("initial save: %v", err)
	}
	before, err := os.ReadFile(service.settingsIPPath)
	if err != nil {
		t.Fatalf("read before: %v", err)
	}
	// Intent audit failure: no document change.
	service.auditor = func(event AuditEvent) error {
		if event.Outcome == "intent" {
			return errors.New("ledger down")
		}
		return nil
	}
	if err := service.SaveSettingsIP(context.Background(), "operator", "172.16.196.78"); !errors.Is(err, ErrSettingsIPAudit) {
		t.Fatalf("intent audit error = %v", err)
	}
	after, _ := os.ReadFile(service.settingsIPPath)
	if string(after) != string(before) {
		t.Fatal("intent audit failure changed the document")
	}
	// Write failure: no document change.
	service.auditor = nil
	service.settingsIPPath = filepath.Join(t.TempDir(), "missing", "platform-ip")
	if err := service.SaveSettingsIP(context.Background(), "operator", "172.16.196.78"); !errors.Is(err, ErrSettingsIPStorage) {
		t.Fatalf("write failure error = %v", err)
	}
}

func TestResultAuditPendingIsPersistedAndRetried(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	failResult := true
	var events []AuditEvent
	service, _ := NewService(Options{
		TrustPath:      filepath.Join(t.TempDir(), "trust.json"),
		IntentPath:     filepath.Join(t.TempDir(), "apply.json"),
		SettingsIPPath: filepath.Join(mkSettingsDir(t), "platform-ip"),
		LastApplyPath:  filepath.Join(t.TempDir(), "last-apply.json"),
		Probe:          func(context.Context, string, int) (*x509.Certificate, error) { return cert, nil },
		Auditor: func(event AuditEvent) error {
			if event.Outcome == "succeeded" && failResult {
				return errors.New("ledger down")
			}
			events = append(events, event)
			return nil
		},
	})
	if err := service.SaveSettingsIP(context.Background(), "operator", testPlatformIP); !errors.Is(err, ErrSettingsIPAuditPending) {
		t.Fatalf("result audit pending error = %v", err)
	}
	document, err := platform.ReadSettingsIPDocument(service.settingsIPPath)
	if err != nil || document.PendingResultAudit == nil || document.PendingResultAudit.NewIP != testPlatformIP {
		t.Fatalf("pending document = %+v err=%v", document, err)
	}
	failResult = false
	if err := service.SaveSettingsIP(context.Background(), "operator", testPlatformIP); err != nil {
		t.Fatalf("retry save: %v", err)
	}
	document, err = platform.ReadSettingsIPDocument(service.settingsIPPath)
	if err != nil || document.PendingResultAudit != nil {
		t.Fatalf("pending not cleared: %+v err=%v", document, err)
	}
	retried := false
	for _, event := range events {
		if event.Details["retry"] == true {
			retried = true
		}
	}
	if !retried {
		t.Fatalf("pending audit was not retried: %+v", events)
	}
}

func TestClearedDocumentSurvivesStartupAndIsNotBackfilled(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	if err := service.SaveSettingsIP(context.Background(), "operator", ""); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if err := service.SyncSettingsIP("ignored"); err != nil {
		t.Fatalf("sync cleared: %v", err)
	}
	document, err := platform.ReadSettingsIPDocument(service.settingsIPPath)
	if err != nil || document.State != "cleared" {
		t.Fatalf("cleared document after sync = %+v err=%v", document, err)
	}
	if _, backfill := service.BackfillNeeded(""); backfill {
		t.Fatal("cleared document must never be backfilled")
	}
}

func TestCorruptDocumentKeptAndFailsClosed(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	if err := os.WriteFile(service.settingsIPPath, []byte("not-json"), 0o640); err != nil {
		t.Fatalf("write corrupt: %v", err)
	}
	if err := service.SyncSettingsIP("ignored"); err == nil {
		t.Fatal("corrupt document synced successfully")
	}
	if _, err := os.Stat(service.settingsIPPath); err != nil {
		t.Fatalf("corrupt document was removed: %v", err)
	}
	status := service.Status()
	if status.LastError == "" {
		t.Fatal("corrupt document did not surface LastError")
	}
}

func TestNewSaveDoesNotOverwriteUnclearedPendingAudit(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	failResult := true
	service, _ := NewService(Options{
		TrustPath:      filepath.Join(t.TempDir(), "trust.json"),
		IntentPath:     filepath.Join(t.TempDir(), "apply.json"),
		SettingsIPPath: filepath.Join(mkSettingsDir(t), "platform-ip"),
		LastApplyPath:  filepath.Join(t.TempDir(), "last-apply.json"),
		Probe:          func(context.Context, string, int) (*x509.Certificate, error) { return cert, nil },
		Auditor: func(event AuditEvent) error {
			if event.Outcome == "succeeded" && failResult {
				return errors.New("ledger down")
			}
			return nil
		},
	})
	if err := service.SaveSettingsIP(context.Background(), "operator", testPlatformIP); !errors.Is(err, ErrSettingsIPAuditPending) {
		t.Fatalf("first save error = %v", err)
	}
	before, _ := os.ReadFile(service.settingsIPPath)
	if err := service.SaveSettingsIP(context.Background(), "operator", "172.16.196.78"); err == nil {
		t.Fatal("second save overwrote an uncleared pending audit")
	}
	after, _ := os.ReadFile(service.settingsIPPath)
	if string(after) != string(before) {
		t.Fatal("failed retry still changed the document")
	}
}

func TestPendingAuditWithAuditedAtIsNotAppendedTwice(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	var events []AuditEvent
	service, _ := NewService(Options{
		TrustPath:      filepath.Join(t.TempDir(), "trust.json"),
		IntentPath:     filepath.Join(t.TempDir(), "apply.json"),
		SettingsIPPath: filepath.Join(mkSettingsDir(t), "platform-ip"),
		LastApplyPath:  filepath.Join(t.TempDir(), "last-apply.json"),
		Probe:          func(context.Context, string, int) (*x509.Certificate, error) { return cert, nil },
		Auditor:        func(event AuditEvent) error { events = append(events, event); return nil },
	})
	auditedAt := now
	document := platform.SettingsIPDocument{
		State: "set", IP: testPlatformIP, UpdatedAt: now, UpdatedBy: "operator",
		PendingResultAudit: &platform.PendingResultAudit{Seq: "seq-1", OldIP: "", NewIP: testPlatformIP, Actor: "operator", Requested: now, AuditedAt: &auditedAt},
	}
	if err := service.writeDocument(document); err != nil {
		t.Fatalf("write document: %v", err)
	}
	if err := service.retryPendingResultAudit(); err != nil {
		t.Fatalf("retry pending: %v", err)
	}
	for _, event := range events {
		if event.Details["seq"] == "seq-1" {
			t.Fatalf("already-audited pending seq was appended again: %+v", events)
		}
	}
}

func TestLegacyKeyAuditRetriesUntilRecorded(t *testing.T) {
	fail := true
	audits := 0
	service, _ := NewService(Options{
		TrustPath:      filepath.Join(t.TempDir(), "trust.json"),
		IntentPath:     filepath.Join(t.TempDir(), "apply.json"),
		SettingsIPPath: filepath.Join(mkSettingsDir(t), "platform-ip"),
		LastApplyPath:  filepath.Join(t.TempDir(), "last-apply.json"),
		Auditor: func(AuditEvent) error {
			if fail {
				return errors.New("ledger down")
			}
			audits++
			return nil
		},
	})
	service.RecordLegacyKeyIgnored(context.Background())
	service.RecordLegacyKeyIgnored(context.Background())
	if audits != 0 {
		t.Fatalf("failed legacy audit counted as recorded")
	}
	fail = false
	service.RecordLegacyKeyIgnored(context.Background())
	service.RecordLegacyKeyIgnored(context.Background())
	if audits != 1 {
		t.Fatalf("legacy audit calls = %d, want 1", audits)
	}
}

func TestRetryLedgerIdempotenceSkipsAlreadyAuditedSeq(t *testing.T) {
	now := time.Now().UTC()
	var events []AuditEvent
	service, _ := NewService(Options{
		TrustPath:      filepath.Join(t.TempDir(), "trust.json"),
		IntentPath:     filepath.Join(t.TempDir(), "apply.json"),
		SettingsIPPath: filepath.Join(mkSettingsDir(t), "platform-ip"),
		LastApplyPath:  filepath.Join(t.TempDir(), "last-apply.json"),
		Auditor:        func(event AuditEvent) error { events = append(events, event); return nil },
		AuditContains:  func(seq string) (bool, error) { return seq == "seq-1", nil },
	})
	document := platform.SettingsIPDocument{
		State: "set", IP: testPlatformIP, UpdatedAt: now, UpdatedBy: "operator",
		PendingResultAudit: &platform.PendingResultAudit{Seq: "seq-1", OldIP: "", NewIP: testPlatformIP, Actor: "operator", Requested: now},
	}
	if err := service.writeDocument(document); err != nil {
		t.Fatalf("write document: %v", err)
	}
	if err := service.retryPendingResultAudit(); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("already-audited seq appended again: %+v", events)
	}
	document, err := platform.ReadSettingsIPDocument(service.settingsIPPath)
	if err != nil || document.PendingResultAudit != nil {
		t.Fatalf("pending not cleared: %+v err=%v", document, err)
	}
}

func TestBoundStatusKeepsCorruptDocumentError(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := testCert(t, testPlatformIP, false, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	service, _ := newTestService(t, cert)
	trust, _ := platform.New(testPlatformIP, cert, now, "operator")
	if err := platform.WriteAtomic(service.trustPath, trust, platform.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	if err := os.WriteFile(service.settingsIPPath, []byte("not-json"), 0o640); err != nil {
		t.Fatalf("corrupt document: %v", err)
	}
	status := service.Status()
	if !status.Bound || status.LastError == "" {
		t.Fatalf("bound/corrupt status = %+v", status)
	}
}
