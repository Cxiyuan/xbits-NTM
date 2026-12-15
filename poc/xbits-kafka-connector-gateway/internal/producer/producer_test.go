package producer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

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
		{Brokers: []string{"127.0.0.1:9092"}, TLS: TLSConfig{Enabled: true, CertFile: "/tmp/cert.pem"}},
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
	kp, err := NewKafkaProducer(Config{Brokers: []string{"127.0.0.1:1"}})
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
