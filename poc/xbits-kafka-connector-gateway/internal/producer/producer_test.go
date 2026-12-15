package producer

import (
	"context"
	"strings"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/twmb/franz-go/pkg/kgo"
)

func TestConfigValidationAndDefaults(t *testing.T) {
	cfg := Config{}.Normalize()
	if cfg.MaxAttempts != DefaultMaxAttempts || cfg.DeliveryTimeoutMS != DefaultDeliveryTimeoutMS ||
		cfg.MaxBufferedRecords != DefaultMaxBufferedRecords || cfg.ClientID != DefaultClientID {
		t.Fatalf("defaults mismatch: %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default producer config invalid: %v", err)
	}
	cases := []Config{
		{MaxAttempts: 101},
		{DeliveryTimeoutMS: 300001},
		{TLS: TLSConfig{Enabled: true, CertFile: "/tmp/cert.pem"}},
		{SASL: SASLConfig{Mechanism: "kerberos"}},
	}
	for _, bad := range cases {
		if err := bad.Validate(); err == nil {
			t.Fatalf("invalid config accepted: %+v", bad)
		}
	}
	if _, err := NewKafkaProducer(Config{}); err == nil {
		t.Fatal("missing brokers must fail producer construction")
	}
}

func TestKafkaClientOptionsAreIdempotentCompatible(t *testing.T) {
	cfg := Config{Brokers: []string{"127.0.0.1:9092"}}.Normalize()
	opts, err := buildClientOptions(cfg)
	if err != nil {
		t.Fatalf("build client options: %v", err)
	}
	client, err := kgo.NewClient(opts...)
	if err != nil {
		t.Fatalf("kafka client must accept options with idempotency enabled: %v", err)
	}
	defer client.Close()
	if got := client.OptValue(kgo.MaxProduceRequestsInflightPerBroker); got != 1 {
		t.Fatalf("MaxProduceRequestsInflightPerBroker = %v, want 1 with idempotency enabled", got)
	}
	if got := client.OptValue(kgo.DisableIdempotentWrite); got != false {
		t.Fatalf("DisableIdempotentWrite = %v, want false", got)
	}
	if got := client.OptValue(kgo.RequiredAcks); got != kgo.AllISRAcks() {
		t.Fatalf("RequiredAcks = %v, want AllISRAcks", got)
	}
	producer, err := NewKafkaProducer(cfg)
	if err != nil {
		t.Fatalf("NewKafkaProducer with unreachable broker must not fail client construction: %v", err)
	}
	if err := producer.Close(); err != nil {
		t.Fatalf("close producer: %v", err)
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
