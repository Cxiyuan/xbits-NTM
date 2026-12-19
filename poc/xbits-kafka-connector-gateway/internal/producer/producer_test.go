package producer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	platformtrust "github.com/Cxiyuan/xbits-NTM/poc/platform-trust"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

const testPlatformIP = "172.16.196.77"

// testTrustFile writes a synthetic, self-signed platform certificate to a
// temporary trust record. No real platform key or certificate is committed.
func testTrustFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: testPlatformIP},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP(testPlatformIP)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	trust, err := platformtrust.New(testPlatformIP, cert, now, "test-operator")
	if err != nil {
		t.Fatalf("trust: %v", err)
	}
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := platformtrust.WriteAtomic(path, trust, platformtrust.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	if err := platformtrust.WriteSettingsPlatformIPAtomic(filepath.Join(filepath.Dir(path), "platform-ip"), testPlatformIP, platformtrust.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write settings platform_ip: %v", err)
	}
	return path
}

func TestConfigValidationAndDefaults(t *testing.T) {
	cfg := Config{Brokers: []string{"127.0.0.1:9092"}}.Normalize()
	if cfg.MaxAttempts != DefaultMaxAttempts || cfg.DeliveryTimeoutMS != DefaultDeliveryTimeoutMS ||
		cfg.MaxBufferedRecords != DefaultMaxBufferedRecords || cfg.ClientID != DefaultClientID {
		t.Fatalf("defaults mismatch: %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default producer config invalid: %v", err)
	}
	cases := []Config{
		{},
		{Brokers: []string{""}},
		{Brokers: []string{"127.0.0.1:9092"}, MaxAttempts: 101},
		{Brokers: []string{"127.0.0.1:9092"}, DeliveryTimeoutMS: 300001},
		{Brokers: []string{"127.0.0.1:9092"}, LegacyTLS: &LegacyTLSConfig{Enabled: true, CertFile: "/tmp/cert.pem"}},
		{Brokers: []string{"127.0.0.1:9092"}, SASL: SASLConfig{Mechanism: "kerberos"}},
	}
	for _, bad := range cases {
		if err := bad.Validate(); err == nil {
			t.Fatalf("invalid config accepted: %+v", bad)
		}
	}
	if _, err := NewKafkaProducer(Config{}); err == nil {
		t.Fatal("missing brokers must fail producer construction")
	}
	uninitialised := &KafkaProducer{}
	if stats := uninitialised.Stats(); stats.State != "unknown" {
		t.Fatalf("KafkaProducer must not preset ok before probe: %+v", stats)
	}
	if err := uninitialised.Probe(context.Background()); err == nil {
		t.Fatal("Probe without client must fail")
	}
	kp, err := NewKafkaProducerWithTrustAndSettings(Config{Brokers: []string{testPlatformIP + ":1"}}, testTrustFile(t), filepath.Join(filepath.Dir(testTrustFile(t)), "platform-ip"))
	if err != nil {
		t.Fatalf("construct producer: %v", err)
	}
	defer func() { _ = kp.Close() }()
	if stats := kp.Stats(); stats.State == "ok" || stats.State != "unknown" {
		t.Fatalf("KafkaProducer must not preset ok before probe: %+v", stats)
	}
	probeCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := kp.Probe(probeCtx); err == nil {
		t.Fatal("probe against unreachable broker must fail")
	}
	if stats := kp.Stats(); stats.State == "ok" {
		t.Fatalf("failed probe must not set ok: %+v", stats)
	}
	// Real produce failure increments failed/unavailable and retry attempts are
	// observable through the franz-go broker hook.
	produceCtx, produceCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer produceCancel()
	if err := kp.Produce(produceCtx, Record{Topic: "xbits.control", Key: []byte("k"), Value: []byte("{}")}); err == nil {
		t.Fatal("produce against unreachable broker must fail")
	}
	stats := kp.Stats()
	if stats.Failed == 0 || stats.State != "unavailable" {
		t.Fatalf("failed produce stats=%+v", stats)
	}
	kp.recordRetry()
	if after := kp.Stats(); after.Retries != 1 {
		t.Fatalf("retries counter did not increment: %+v", after)
	}
}

func TestProducerEnforcesAllowlistAndRecordBounds(t *testing.T) {
	producer := &KafkaProducer{
		allowedTopics:  routing.DefaultTopicAllowlist(),
		produceTimeout: 10,
	}
	if err := producer.Produce(context.Background(), Record{Topic: "xbits.zeek.weird", Value: []byte("{}")}); err == nil ||
		!strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("non-allowlisted topic must fail, got %v", err)
	}
	oversized := make([]byte, routing.MaxKafkaRecordBytes+1)
	if err := producer.Produce(context.Background(), Record{Topic: "xbits.zeek.meta", Value: oversized}); err == nil {
		t.Fatal("oversized record must fail")
	}
}

func TestSASLCredentialsComeOnlyFromEnvironment(t *testing.T) {
	cfg := SASLConfig{Mechanism: "plain", UsernameEnv: "TEST_XBITS_KAFKA_USER_MISSING", PasswordEnv: "TEST_XBITS_KAFKA_PASS_MISSING"}
	if _, err := buildSASL(cfg); err == nil {
		t.Fatal("missing SASL env credentials must fail")
	}
	t.Setenv("TEST_XBITS_KAFKA_USER", "review-user")
	t.Setenv("TEST_XBITS_KAFKA_PASS", "review-secret-not-logged")
	cfg.UsernameEnv = "TEST_XBITS_KAFKA_USER"
	cfg.PasswordEnv = "TEST_XBITS_KAFKA_PASS"
	for _, mechanism := range []string{"plain", "scram-sha-256", "scram-sha-512"} {
		cfg.Mechanism = mechanism
		built, err := buildSASL(cfg)
		if err != nil || built == nil || built.Name() == "" {
			t.Fatalf("mechanism %s failed: %v %v", mechanism, built, err)
		}
	}
}

func TestPartitionKeyFixedTuple(t *testing.T) {
	key := PartitionKey("probe-review-01", "eth0", "suricata", "alert")
	if string(key) != "probe-review-01\x00eth0\x00suricata\x00alert" {
		t.Fatalf("partition key=%q", key)
	}
	if string(PartitionKey("p", "e", "suricata", "alert")) == string(PartitionKey("p", "e", "suricata", "eve")) {
		t.Fatal("stream must participate in partition key")
	}
}

func TestNullProducerStatsState(t *testing.T) {
	null := NewNullProducer()
	if err := null.Produce(context.Background(), Record{Topic: "xbits.zeek.meta", Value: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if stats := null.Stats(); stats.State != "unconfigured" || stats.Produced != 1 {
		t.Fatalf("null producer stats=%+v", stats)
	}
}

func TestPlatformTrustIsMandatoryForKafka(t *testing.T) {
	cfg := Config{Brokers: []string{testPlatformIP + ":9092"}}
	if _, err := NewKafkaProducerWithTrustFile(cfg, filepath.Join(t.TempDir(), "missing.json")); !errors.Is(err, platformtrust.ErrNoTrust) {
		t.Fatalf("missing trust error = %v, want ErrNoTrust", err)
	}
	trustPath := testTrustFile(t)
	if _, err := NewKafkaProducerWithTrustAndSettings(cfg, trustPath, filepath.Join(filepath.Dir(trustPath), "platform-ip")); err != nil {
		t.Fatalf("bound platform broker rejected: %v", err)
	}
	for _, broker := range []string{"10.0.0.1:9092", "127.0.0.1:9092", "172.16.196.78:9092"} {
		if _, err := NewKafkaProducerWithTrustFile(Config{Brokers: []string{broker}}, trustPath); err == nil {
			t.Fatalf("non-platform broker %q was accepted", broker)
		}
	}
	// Per-service TLS is removed outright; a legacy block fails closed rather
	// than downgrading to plaintext.
	legacy := Config{Brokers: []string{testPlatformIP + ":9092"}, LegacyTLS: &LegacyTLSConfig{Enabled: false}}
	if err := legacy.Validate(); err == nil || !strings.Contains(err.Error(), "kafka.tls is removed") {
		t.Fatalf("legacy tls error = %v", err)
	}
	if _, err := NewKafkaProducerWithTrustFile(Config{Brokers: []string{""}}, trustPath); err == nil {
		t.Fatal("empty broker was accepted")
	}
}

func writeRotatedTrust(t *testing.T, path string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano() + 1),
		Subject:               pkix.Name{CommonName: testPlatformIP},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP(testPlatformIP)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create rotated certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse rotated certificate: %v", err)
	}
	trust, err := platformtrust.New(testPlatformIP, cert, now, "test-operator")
	if err != nil {
		t.Fatalf("rotated trust: %v", err)
	}
	if err := platformtrust.WriteAtomic(path, trust, platformtrust.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write rotated trust: %v", err)
	}
}

func TestProducerRebuildsClientOnTrustGeneration(t *testing.T) {
	path := testTrustFile(t)
	verifier, err := platformtrust.NewReloadingVerifier(path)
	if err != nil {
		t.Fatalf("reloading verifier: %v", err)
	}
	defer verifier.Close()
	cfg := Config{Brokers: []string{testPlatformIP + ":9092"}}
	p, err := NewKafkaProducerWithVerifier(cfg, verifier)
	if err != nil {
		t.Fatalf("producer: %v", err)
	}
	defer func() { _ = p.Close() }()

	writeRotatedTrust(t, path)
	_ = verifier.Generation()
	p.clientMu.Lock()
	nilClient := p.client == nil
	stale := p.stale
	p.clientMu.Unlock()
	if !nilClient || !stale {
		t.Fatalf("client was not closed on rebind: nil=%v stale=%v", nilClient, stale)
	}
	if _, err := p.ensureClient(context.Background()); err != nil {
		t.Fatalf("rebuild after rebind: %v", err)
	}
	p.clientMu.Lock()
	rebuilds := p.rebuilds
	p.clientMu.Unlock()
	if rebuilds != 1 {
		t.Fatalf("client rebuilds = %d, want 1", rebuilds)
	}

	if err := os.Remove(path); err != nil {
		t.Fatalf("remove trust: %v", err)
	}
	_ = verifier.Generation()
	if _, err := p.ensureClient(context.Background()); !errors.Is(err, platformtrust.ErrNoTrust) {
		t.Fatalf("rebuild after revoke error = %v, want ErrNoTrust", err)
	}
}

type racingVerifier struct {
	rv           *platformtrust.ReloadingVerifier
	settingsPath string
	armed        bool
	triggered    bool
}

func (r *racingVerifier) CheckEndpoint(context.Context, string) error {
	if r.armed && !r.triggered {
		r.triggered = true
		_ = platformtrust.WriteSettingsPlatformIPAtomic(r.settingsPath, "172.16.196.78", platformtrust.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()})
		// This refresh invokes the invalidation callback. If ensureClient held
		// clientMu here, the callback would deadlock.
		_ = r.rv.Generation()
	}
	return nil
}

func (r *racingVerifier) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return r.rv.DialContext(ctx, network, address)
}

func (r *racingVerifier) Generation() uint64 { return r.rv.Generation() }

// Subscribe forwards to the real verifier so the producer invalidation
// callback path is exercised by the generation test.
func (r *racingVerifier) Subscribe(callback func(uint64)) func() {
	return r.rv.Subscribe(callback)
}

func TestEnsureClientGenerationChangeDoesNotDeadlock(t *testing.T) {
	trustPath := testTrustFile(t)
	settingsPath := filepath.Join(filepath.Dir(trustPath), "platform-ip")
	reloading, err := platformtrust.NewReloadingVerifierWithSettings(trustPath, settingsPath)
	if err != nil {
		t.Fatalf("reloading verifier: %v", err)
	}
	defer reloading.Close()
	racing := &racingVerifier{rv: reloading, settingsPath: settingsPath}
	producer, err := NewKafkaProducerWithVerifier(Config{Brokers: []string{testPlatformIP + ":9092"}}, racing)
	if err != nil {
		t.Fatalf("producer: %v", err)
	}
	defer func() { _ = producer.Close() }()
	racing.armed = true
	done := make(chan error, 1)
	go func() { _, err := producer.ensureClient(context.Background()); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ensureClient error after generation change: %v", err)
		}
		if !racing.triggered {
			t.Fatal("generation change was not triggered inside ensureClient")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ensureClient deadlocked on the generation callback")
	}
}

func TestEnsureClientObservesSettingsChangeWithoutWatcher(t *testing.T) {
	trustPath := testTrustFile(t)
	settingsPath := filepath.Join(filepath.Dir(trustPath), "platform-ip")
	producer, err := NewKafkaProducerWithTrustAndSettings(Config{Brokers: []string{testPlatformIP + ":9092"}}, trustPath, settingsPath)
	if err != nil {
		t.Fatalf("producer: %v", err)
	}
	defer func() { _ = producer.Close() }()
	// Only change the settings projection; do not call Generation from the test.
	if err := platformtrust.WriteSettingsPlatformIPAtomic(settingsPath, "172.16.196.78", platformtrust.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write settings IP: %v", err)
	}
	_, err = producer.ensureClient(context.Background())
	if !errors.Is(err, platformtrust.ErrNoTrust) {
		t.Fatalf("ensureClient after settings change error = %v, want ErrNoTrust", err)
	}
	producer.clientMu.Lock()
	client := producer.client
	producer.clientMu.Unlock()
	if client != nil {
		t.Fatal("stale Kafka client was not closed before the next use")
	}
}
