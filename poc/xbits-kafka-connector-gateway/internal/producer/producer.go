// Package producer implements the gateway's least-privilege Kafka producer
// boundary. Credentials live only in the gateway process (protected config +
// environment variable indirection); the producer is configured for acks=all,
// idempotent writes, bounded retries and no topic auto-creation. Records are
// opaque envelope bytes; the producer never inspects payloads.
package producer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	platformtls "github.com/Cxiyuan/xbits-NTM/poc/platform-tls"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"
)

// SASLConfig configures SASL authentication. Secret values are never stored in
// config JSON: UsernameEnv/PasswordEnv name the environment variables that
// hold them (defaults: XBITS_KAFKA_SASL_USERNAME/PASSWORD).
type SASLConfig struct {
	Mechanism   string `json:"mechanism,omitempty"` // plain | scram-sha-256 | scram-sha-512
	UsernameEnv string `json:"username_env,omitempty"`
	PasswordEnv string `json:"password_env,omitempty"`
}

// Config is the protected gateway Kafka producer configuration.
type Config struct {
	Brokers  []string `json:"brokers"`
	ClientID string   `json:"client_id,omitempty"`
	// PlatformIP is the operator-configured platform IP literal. Broker TLS is
	// not configured per service: the shared platform verifier pins every
	// broker connection to this IP's certificate SAN.
	PlatformIP         string     `json:"platform_ip"`
	SASL               SASLConfig `json:"sasl,omitempty"`
	MaxAttempts        int        `json:"max_attempts,omitempty"`
	DeliveryTimeoutMS  int        `json:"delivery_timeout_ms,omitempty"`
	MaxBufferedRecords int        `json:"max_buffered_records,omitempty"`
	MaxBufferedBytes   int64      `json:"max_buffered_bytes,omitempty"`
	ProduceTimeoutMS   int        `json:"produce_timeout_ms,omitempty"`
}

const (
	DefaultClientID           = "xbits-kafka-connector-gateway"
	DefaultMaxAttempts        = 3
	DefaultDeliveryTimeoutMS  = 5000
	DefaultMaxBufferedRecords = 4096
	DefaultMaxBufferedBytes   = 64 << 20
	DefaultProduceTimeoutMS   = 3000
)

// Normalize applies bounded, non-zero defaults.
func (c Config) Normalize() Config {
	if c.ClientID == "" {
		c.ClientID = DefaultClientID
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = DefaultMaxAttempts
	}
	if c.DeliveryTimeoutMS <= 0 {
		c.DeliveryTimeoutMS = DefaultDeliveryTimeoutMS
	}
	if c.MaxBufferedRecords <= 0 {
		c.MaxBufferedRecords = DefaultMaxBufferedRecords
	}
	if c.MaxBufferedBytes <= 0 {
		c.MaxBufferedBytes = DefaultMaxBufferedBytes
	}
	if c.ProduceTimeoutMS <= 0 {
		c.ProduceTimeoutMS = DefaultProduceTimeoutMS
	}
	return c
}

// Validate checks producer configuration invariants. Secret environment
// variable values are checked only at construction time.
func (c Config) Validate() error {
	normalized := c.Normalize()
	if len(normalized.Brokers) == 0 {
		return errors.New("kafka broker list is required")
	}
	for _, broker := range normalized.Brokers {
		if strings.TrimSpace(broker) == "" {
			return errors.New("kafka broker entries must be non-empty")
		}
	}
	if normalized.MaxAttempts > 100 {
		return errors.New("kafka max_attempts must be <= 100")
	}
	if normalized.DeliveryTimeoutMS > 300000 {
		return errors.New("kafka delivery_timeout_ms must be <= 300000")
	}
	if normalized.MaxBufferedRecords > 1_000_000 {
		return errors.New("kafka max_buffered_records too large")
	}
	if normalized.MaxBufferedBytes > 2<<30 {
		return errors.New("kafka max_buffered_bytes too large")
	}
	if normalized.ProduceTimeoutMS > 60000 {
		return errors.New("kafka produce_timeout_ms must be <= 60000")
	}
	if _, err := platformtls.ParsePlatformIP(normalized.PlatformIP); err != nil {
		return fmt.Errorf("kafka platform_ip: %w", err)
	}
	if c.SASL.Mechanism != "" {
		switch strings.ToLower(c.SASL.Mechanism) {
		case "plain", "scram-sha-256", "scram-sha-512":
		default:
			return fmt.Errorf("unsupported kafka sasl mechanism %q", c.SASL.Mechanism)
		}
	}
	return nil
}

// IdempotencyHeader carries the deterministic outbox idempotency key so the
// platform/Kafka consumer can deduplicate retries across restarts.
const IdempotencyHeader = "xbits_idempotency_key"

// Record is one opaque Kafka record. Key carries the r3 partition key
// (probe_id, iface, engine, stream); Value is the exact encoded envelope.
type Record struct {
	Topic          string
	Key            []byte
	Value          []byte
	IdempotencyKey string
}

// Stats is a read-only delivery health snapshot.
type Stats struct {
	Produced uint64 `json:"produced"`
	Failed   uint64 `json:"failed"`
	Retries  uint64 `json:"retries"`
	State    string `json:"state"`
}

// Producer is the gateway outbound Kafka boundary.
type Producer interface {
	Produce(ctx context.Context, records ...Record) error
	Stats() Stats
	Close() error
}

// HealthProbe is implemented by producers that support a real broker
// connectivity probe before reporting state=ok.
type HealthProbe interface {
	Probe(ctx context.Context) error
}

// KafkaProducer is the real franz-go backed producer.
type KafkaProducer struct {
	cfg            Config
	verifier       *platformtls.Verifier
	clientMu       sync.RWMutex
	client         *kgo.Client
	produceTimeout time.Duration
	maxAttempts    int
	allowedTopics  map[string]struct{}
	mu             sync.Mutex
	produced       uint64
	failed         uint64
	retries        uint64
	state          string
}

type producerHook struct{ producer *KafkaProducer }

// OnBrokerE2E counts real produce-request retry/failure responses observed by
// the franz-go client. API key 0 is Produce.
func (h *producerHook) OnBrokerE2E(_ kgo.BrokerMetadata, key int16, e2e kgo.BrokerE2E) {
	if key == 0 && e2e.Err() != nil && h.producer != nil {
		h.producer.recordRetry()
	}
}

// NewKafkaProducer constructs the real producer. It requires at least one
// broker and keeps idempotence enabled (franz-go default) with acks=all.
func NewKafkaProducer(cfg Config) (*KafkaProducer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.Brokers) == 0 {
		return nil, errors.New("kafka broker list is required")
	}
	cfg = cfg.Normalize()
	verifier, err := platformtls.NewVerifier(cfg.PlatformIP)
	if err != nil {
		return nil, fmt.Errorf("kafka platform verifier: %w", err)
	}
	opts, err := buildClientOptions(cfg, verifier)
	if err != nil {
		return nil, err
	}
	allowed := routing.DefaultTopicAllowlist()
	kafkaProducer := &KafkaProducer{
		produceTimeout: time.Duration(cfg.ProduceTimeoutMS) * time.Millisecond,
		maxAttempts:    cfg.MaxAttempts,
		allowedTopics:  allowed,
		state:          "unknown",
	}
	opts = append(opts, kgo.WithHooks(&producerHook{producer: kafkaProducer}))
	client, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("create kafka client: %w", err)
	}
	kafkaProducer.client = client
	kafkaProducer.cfg = cfg
	kafkaProducer.verifier = verifier
	return kafkaProducer, nil
}

// buildClientOptions assembles the franz-go options for the protected producer.
// Idempotent writes remain enabled, which requires acks=all and exactly one
// in-flight produce request per broker.
func buildClientOptions(cfg Config, verifier *platformtls.Verifier) ([]kgo.Opt, error) {
	if verifier == nil {
		return nil, platformtls.ErrTLSConnection
	}
	cfg = cfg.Normalize()
	opts := []kgo.Opt{
		kgo.SeedBrokers(cfg.Brokers...),
		kgo.ClientID(cfg.ClientID),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.MaxProduceRequestsInflightPerBroker(1),
		kgo.RecordRetries(cfg.MaxAttempts),
		kgo.RecordDeliveryTimeout(time.Duration(cfg.DeliveryTimeoutMS) * time.Millisecond),
		kgo.ProducerBatchMaxBytes(routing.MaxKafkaRecordBytes),
		kgo.BrokerMaxWriteBytes(routing.MaxKafkaRecordBytes + 8<<20),
		kgo.ProduceRequestTimeout(time.Duration(cfg.ProduceTimeoutMS) * time.Millisecond),
		kgo.MaxBufferedRecords(cfg.MaxBufferedRecords),
		kgo.MaxBufferedBytes(int(cfg.MaxBufferedBytes)),
	}
	opts = append(opts, kgo.DialTLSConfig(verifier.TLSConfig()))
	if cfg.SASL.Mechanism != "" {
		mechanism, err := buildSASL(cfg.SASL)
		if err != nil {
			return nil, err
		}
		opts = append(opts, kgo.SASL(mechanism))
	}
	return opts, nil
}

func buildSASL(cfg SASLConfig) (sasl.Mechanism, error) {
	usernameEnv := cfg.UsernameEnv
	if usernameEnv == "" {
		usernameEnv = "XBITS_KAFKA_SASL_USERNAME"
	}
	passwordEnv := cfg.PasswordEnv
	if passwordEnv == "" {
		passwordEnv = "XBITS_KAFKA_SASL_PASSWORD"
	}
	username, usernameOK := os.LookupEnv(usernameEnv)
	password, passwordOK := os.LookupEnv(passwordEnv)
	if !usernameOK || !passwordOK || username == "" || password == "" {
		return nil, fmt.Errorf("kafka SASL credentials missing from env %s/%s", usernameEnv, passwordEnv)
	}
	switch strings.ToLower(cfg.Mechanism) {
	case "plain":
		return plain.Auth{User: username, Pass: password}.AsMechanism(), nil
	case "scram-sha-256":
		return scram.Auth{User: username, Pass: password}.AsSha256Mechanism(), nil
	case "scram-sha-512":
		return scram.Auth{User: username, Pass: password}.AsSha512Mechanism(), nil
	default:
		return nil, fmt.Errorf("unsupported kafka sasl mechanism %q", cfg.Mechanism)
	}
}

func (p *KafkaProducer) currentClient() *kgo.Client {
	p.clientMu.RLock()
	defer p.clientMu.RUnlock()
	return p.client
}

// PlatformIP returns the verifier's canonical platform IP.
func (p *KafkaProducer) PlatformIP() string {
	p.clientMu.RLock()
	defer p.clientMu.RUnlock()
	if p.verifier == nil {
		return ""
	}
	return p.verifier.PlatformIP()
}

// SetPlatformIP atomically rebuilds the Kafka writer for a newly saved
// settings.platform_ip. The old client is closed after the new one is ready, so
// no connection keeps using a stale IP. An invalid IP leaves the old writer
// untouched.
func (p *KafkaProducer) SetPlatformIP(platformIP string) error {
	verifier, err := platformtls.NewVerifier(platformIP)
	if err != nil {
		return err
	}
	p.clientMu.Lock()
	defer p.clientMu.Unlock()
	cfg := p.cfg.Normalize()
	cfg.PlatformIP = platformIP
	opts, err := buildClientOptions(cfg, verifier)
	if err != nil {
		return err
	}
	opts = append(opts, kgo.WithHooks(&producerHook{producer: p}))
	client, err := kgo.NewClient(opts...)
	if err != nil {
		return fmt.Errorf("create kafka client: %w", err)
	}
	old := p.client
	p.client = client
	p.cfg = cfg
	p.verifier = verifier
	if old != nil {
		old.Close()
	}
	return nil
}

// Produce writes records synchronously with bounded retries. Every topic is
// checked against the gateway produce allowlist before any write attempt.
func (p *KafkaProducer) Produce(ctx context.Context, records ...Record) error {
	if p == nil {
		return errors.New("kafka producer is not configured")
	}
	if len(records) == 0 {
		return nil
	}
	kgRecords := make([]*kgo.Record, 0, len(records))
	for _, record := range records {
		if _, ok := p.allowedTopics[record.Topic]; !ok {
			p.recordFailure()
			return fmt.Errorf("topic %q is not on the gateway produce allowlist", record.Topic)
		}
		if int64(len(record.Value)) > routing.MaxKafkaRecordBytes {
			p.recordFailure()
			return fmt.Errorf("record %d bytes exceeds max_kafka_record_bytes", len(record.Value))
		}
		kgRecord := &kgo.Record{
			Topic: record.Topic,
			Key:   append([]byte(nil), record.Key...),
			Value: append([]byte(nil), record.Value...),
		}
		if record.IdempotencyKey != "" {
			kgRecord.Headers = append(kgRecord.Headers, kgo.RecordHeader{
				Key: IdempotencyHeader, Value: []byte(record.IdempotencyKey),
			})
		}
		kgRecords = append(kgRecords, kgRecord)
	}
	client := p.currentClient()
	if client == nil {
		return errors.New("kafka producer is not configured")
	}
	timeout := p.produceTimeout
	if timeout <= 0 {
		timeout = time.Duration(DefaultProduceTimeoutMS) * time.Millisecond
	}
	produceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	results := client.ProduceSync(produceCtx, kgRecords...)
	if err := results.FirstErr(); err != nil {
		p.recordFailure()
		return err
	}
	p.mu.Lock()
	p.produced += uint64(len(kgRecords))
	p.state = "ok"
	p.mu.Unlock()
	return nil
}

func (p *KafkaProducer) recordFailure() {
	p.mu.Lock()
	p.failed++
	p.state = "unavailable"
	p.mu.Unlock()
}

func (p *KafkaProducer) recordRetry() {
	p.mu.Lock()
	p.retries++
	p.mu.Unlock()
}

// Probe performs a real broker connectivity check. Only a successful probe
// (or a successful produce) moves state to ok; construction never presets ok.
func (p *KafkaProducer) Probe(ctx context.Context) error {
	if p == nil {
		return errors.New("kafka producer is not configured")
	}
	client := p.currentClient()
	if client == nil {
		return errors.New("kafka producer is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := client.Ping(ctx); err != nil {
		p.recordFailure()
		return err
	}
	p.mu.Lock()
	p.state = "ok"
	p.mu.Unlock()
	return nil
}

// Stats returns delivery counters and health state.
func (p *KafkaProducer) Stats() Stats {
	if p == nil {
		return Stats{State: "unconfigured"}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	state := p.state
	if state == "" {
		state = "unknown"
	}
	return Stats{Produced: p.produced, Failed: p.failed, Retries: p.retries, State: state}
}

// Close flushes and closes the Kafka client.
func (p *KafkaProducer) Close() error {
	if p == nil {
		return nil
	}
	p.clientMu.Lock()
	client := p.client
	p.client = nil
	p.clientMu.Unlock()
	if client != nil {
		client.Close()
	}
	return nil
}

// NullProducer is a non-network test-injection producer only. Production
// startup rejects missing brokers; NullProducer must never be wired by
// newGateway/main.
type NullProducer struct {
	mu       sync.Mutex
	produced uint64
	failed   uint64
}

// NewNullProducer creates the unconfigured producer placeholder.
func NewNullProducer() *NullProducer { return &NullProducer{} }

// Produce accepts and counts records without network delivery.
func (n *NullProducer) Produce(_ context.Context, records ...Record) error {
	n.mu.Lock()
	n.produced += uint64(len(records))
	n.mu.Unlock()
	return nil
}

// Stats reports the unconfigured state.
func (n *NullProducer) Stats() Stats {
	n.mu.Lock()
	defer n.mu.Unlock()
	return Stats{Produced: n.produced, Failed: n.failed, State: "unconfigured"}
}

// Close is a no-op.
func (n *NullProducer) Close() error { return nil }

// PartitionKey builds the r3 fixed partition key (probe_id, iface, engine,
// stream). A length-prefixed encoding avoids delimiter collisions.
func PartitionKey(probeID, iface, engine, stream string) []byte {
	parts := []string{probeID, iface, engine, stream}
	total := 0
	for _, part := range parts {
		total += len(part) + 1
	}
	key := make([]byte, 0, total)
	for _, part := range parts {
		key = append(key, part...)
		key = append(key, 0)
	}
	return key[:len(key)-1]
}
