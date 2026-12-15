package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/envelope"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ingress"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/producer"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/queue"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ready"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/scope"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	cfg := DefaultConfig()
	cfg.ProbeID = "probe-review-01"
	cfg.Iface = "eth0"
	cfg.SocketDir = filepath.Join(root, "sockets")
	cfg.ReadyRoot = root
	cfg.CheckpointRoot = root
	cfg.RequireTmpfs = false
	cfg.SidebandSocket = filepath.Join(root, "sideband", "capture-attest.sock")
	cfg.SidebandUID = 2001
	cfg.Kafka.Brokers = []string{"127.0.0.1:9092"}
	cfg.InitialEpoch = 7
	cfg.Bindings = []routing.SourceBinding{{
		SourceID:             "suri-alert-src",
		ProbeID:              "probe-review-01",
		Iface:                "eth0",
		Engine:               "suricata",
		Stream:               "alert",
		PayloadSchemaVersion: "suricata.eve.v8",
		InstanceID:           "suri-01",
		CapturePointID:       "cp-review-01",
		RunID:                "run-review-20261214",
		Framing:              routing.FramingNewline,
		SocketPath:           filepath.Join(root, "sockets", "suricata-suri-01-alert.sock"),
		PeerUID:              1001,
	}}
	return cfg
}

func TestConfigValidation(t *testing.T) {
	cfg := testConfig(t)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if _, err := newGateway(cfg); err != nil {
		t.Fatalf("newGateway valid config: %v", err)
	}

	badWindow := testConfig(t)
	badWindow.SidebandWindowMS = 5
	if err := badWindow.Validate(); err == nil {
		t.Fatal("bad sideband window must fail")
	}
	badLimits := testConfig(t)
	badLimits.QueueLimits = map[string]queue.Limits{queue.LaneSuricata: {MaxBytes: 0, MaxItems: 10}}
	if err := badLimits.Validate(); err == nil {
		t.Fatal("zero queue limit must fail")
	}
	noBindings := testConfig(t)
	noBindings.Bindings = nil
	if err := noBindings.Validate(); err == nil {
		t.Fatal("empty bindings must fail for service startup")
	}
	outsideSocket := testConfig(t)
	outsideSocket.Bindings[0].SocketPath = filepath.Join(t.TempDir(), "outside.sock")
	if err := outsideSocket.Validate(); err == nil {
		t.Fatal("socket path outside socket_dir must fail")
	}
	wrongProbe := testConfig(t)
	wrongProbe.Bindings[0].ProbeID = "other-probe"
	if err := wrongProbe.Validate(); err == nil {
		t.Fatal("binding probe_id mismatch must fail")
	}
	badStream := testConfig(t)
	badStream.Bindings[0].Stream = "weird"
	if err := badStream.Validate(); err == nil {
		t.Fatal("stream not allowed for engine must fail")
	}
	duplicateScope := testConfig(t)
	second := duplicateScope.Bindings[0]
	second.SourceID = "suri-alert-src-2"
	second.SocketPath = filepath.Join(t.TempDir(), "another.sock")
	// Keep socket path under socket_dir.
	second.SocketPath = filepath.Join(duplicateScope.SocketDir, "dup-scope.sock")
	duplicateScope.Bindings = append(duplicateScope.Bindings, second)
	if err := duplicateScope.Validate(); err == nil {
		t.Fatal("duplicate scope must fail")
	}
}

func TestLoadConfigRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t)
	cfg.SocketDir = "/run/xbits/sockets"
	cfg.Bindings[0].SocketPath = "/run/xbits/sockets/suricata-suri-01-alert.sock"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(validPath)
	if err != nil {
		t.Fatalf("load valid config: %v", err)
	}
	if loaded.ProbeID != "probe-review-01" || len(loaded.Bindings) != 1 || loaded.Bindings[0].PeerUID != 1001 {
		t.Fatalf("loaded config mismatch: %+v", loaded)
	}
	invalidPath := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(invalidPath, []byte(`{"schema_version":1,"unknown_field":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(invalidPath); err == nil {
		t.Fatal("unknown config field must be rejected")
	}
}

func TestDeploymentBaselineConfigValidates(t *testing.T) {
	dir := t.TempDir()
	type bindingSpec struct {
		engine, stream, schema, framing, encoding, instanceID string
	}
	specs := []bindingSpec{
		{"suricata", "alert", "suricata.eve.v8", "newline", "json", "01"},
		{"suricata", "eve", "suricata.eve.v8", "newline", "json", "01"},
		{"zeek", "meta", "zeek.json.v9", "length_prefix_u32be", "json", "01"},
		{"zeek", "weird", "zeek.json.v9", "length_prefix_u32be", "json", "01"},
		{"zeek", "raw", "zeek.raw.v9", "length_prefix_u32be", "raw_base64", "01"},
		{"ndpi", "hint", "ndpi.json.v6", "length_prefix_u32be", "json", "01"},
		{"recorder", "suppress_audit", "xbits.suppress_audit.v1", "length_prefix_u32be", "json", "rec-01"},
	}
	cfg := Config{
		SchemaVersion:           1,
		ProbeID:                 "probe-nss-01",
		Iface:                   "poc1",
		SocketDir:               filepath.Join(dir, "sockets"),
		ReadyRoot:               dir,
		CheckpointRoot:          dir,
		SidebandSocket:          filepath.Join(dir, "sideband", "capture-attest.sock"),
		SidebandUID:             2000,
		SidebandWindowMS:        50,
		InitialEpoch:            1,
		Kafka:                   producer.Config{Brokers: []string{"127.0.0.1:9092"}},
		ControlMetricIntervalMS: 5000,
	}
	for index, spec := range specs {
		cfg.Bindings = append(cfg.Bindings, routing.SourceBinding{
			SourceID:             spec.engine + "-" + spec.stream,
			ProbeID:              cfg.ProbeID,
			Iface:                cfg.Iface,
			Engine:               spec.engine,
			Stream:               spec.stream,
			PayloadSchemaVersion: spec.schema,
			InstanceID:           spec.instanceID,
			CapturePointID:       "cp-nss-01",
			Framing:              routing.Framing(spec.framing),
			SocketPath:           filepath.Join(cfg.SocketDir, spec.engine+"-"+spec.instanceID+"-"+spec.stream+".sock"),
			PeerUID:              uint32(1000 + index),
			PayloadEncoding:      spec.encoding,
		})
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gateway-config.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(path)
	if err != nil {
		t.Fatalf("load deployment baseline config: %v", err)
	}
	if err := loaded.Validate(); err != nil {
		t.Fatalf("deployment baseline config must validate: %v", err)
	}
	gw, err := newGateway(loaded)
	if err != nil {
		t.Fatalf("deployment baseline config must build gateway without a broker: %v", err)
	}
	gw.stop()

	unknownKafka := strings.Replace(string(data), `"brokers":["127.0.0.1:9092"]`, `"brokers":["127.0.0.1:9092"],"compression":"snappy"`, 1)
	if unknownKafka == string(data) {
		t.Fatal("failed to inject unknown kafka field")
	}
	if err := os.WriteFile(path, []byte(unknownKafka), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("unknown kafka field must be rejected")
	}
}

func TestPathWithin(t *testing.T) {
	if !pathWithin("/run/xbits/sockets", "/run/xbits/sockets/a.sock") {
		t.Fatal("direct child should be within")
	}
	if pathWithin("/run/xbits/sockets", "/run/xbits/other/a.sock") {
		t.Fatal("sibling path must be outside")
	}
	if pathWithin("/run/xbits/sockets", "/run/xbits/sockets") {
		t.Fatal("identical path is not a socket child")
	}
}

func prepareAdmission(t *testing.T, gw *gateway, binding routing.SourceBinding, connectionID string) {
	t.Helper()
	key := scopeKeyForBinding(binding)
	if _, err := gw.scopes.OpenScope(key, 7, time.Now().UTC()); err != nil {
		t.Fatalf("open scope: %v", err)
	}
	if err := gw.scopes.Acquire(key, connectionID); err != nil {
		t.Fatalf("acquire scope: %v", err)
	}
}

func TestRecorderSuppressAuditBindingAndEnvelope(t *testing.T) {
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 10
	cfg.ControlMetricIntervalMS = 0
	cfg.Bindings = []routing.SourceBinding{{
		SourceID:             "recorder-suppress-audit",
		ProbeID:              cfg.ProbeID,
		Iface:                cfg.Iface,
		Engine:               "recorder",
		Stream:               "suppress_audit",
		PayloadSchemaVersion: "xbits.suppress_audit.v1",
		InstanceID:           "rec-01",
		CapturePointID:       "cp-review-01",
		Framing:              routing.FramingLengthPrefixU32BE,
		SocketPath:           filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"),
		PeerUID:              1001,
	}}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("newGateway: %v", err)
	}
	defer gw.stop()
	prepareAdmission(t, gw, cfg.Bindings[0], "recorder-conn")
	auditPayload := []byte(`{"schema":"xbits.suppress_audit.v1","audit_id":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeee01","event":"applied","suppression_id":"22222222-2222-4222-8222-222222222222","epoch":7,"seq":101,"outcome":"applied"}`)
	if err := gw.admitFrame(context.Background(), &cfg.Bindings[0], &ingress.Frame{Payload: auditPayload}, "recorder-conn"); err != nil {
		t.Fatalf("admit suppress_audit: %v", err)
	}
	item, ok := gw.queues.Dequeue(queue.LaneControl)
	if !ok {
		t.Fatal("suppress_audit was not enqueued into control lane")
	}
	if item.Topic != "xbits.control" || item.Priority != routing.PriorityHigh || item.Seq != 1 {
		t.Fatalf("control item=%+v", item)
	}
	event, err := envelope.ParseEvent(item.Payload)
	if err != nil {
		t.Fatalf("parse generated envelope: %v", err)
	}
	if event.Engine != "recorder" || event.Stream != "suppress_audit" ||
		event.PayloadSchemaVersion != "xbits.suppress_audit.v1" ||
		event.PayloadEncoding != "json" || event.Priority != routing.PriorityHigh ||
		event.Payload != string(auditPayload) {
		t.Fatalf("suppress_audit envelope mismatch: %+v", event)
	}
	if string(item.Key) != string(producer.PartitionKey(cfg.ProbeID, cfg.Iface, "recorder", "suppress_audit")) {
		t.Fatalf("partition key mismatch: %q", item.Key)
	}

	// Negative schema major/prefix/config cases.
	badMajor := cfg
	badMajor.Bindings = append([]routing.SourceBinding(nil), cfg.Bindings...)
	badMajor.Bindings[0].PayloadSchemaVersion = "xbits.suppress_audit.v2"
	if err := badMajor.Validate(); err == nil {
		t.Fatal("suppress_audit unknown major must be rejected at config validation")
	}
	badPrefix := cfg
	badPrefix.Bindings = append([]routing.SourceBinding(nil), cfg.Bindings...)
	badPrefix.Bindings[0].PayloadSchemaVersion = "xbits.other.v1"
	if err := badPrefix.Validate(); err == nil {
		t.Fatal("suppress_audit prefix mismatch must be rejected at config validation")
	}
}

func TestAdmitFrameRawBase64AndAlertWithoutCapture(t *testing.T) {
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 10
	cfg.ControlMetricIntervalMS = 0
	cfg.Bindings = []routing.SourceBinding{
		{
			SourceID: "zeek-raw", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
			Engine: "zeek", Stream: "raw", PayloadSchemaVersion: "zeek.raw.v9",
			InstanceID: "zeek-01", CapturePointID: "cp-review-01",
			Framing:    routing.FramingLengthPrefixU32BE,
			SocketPath: filepath.Join(cfg.SocketDir, "zeek-zeek-01-raw.sock"), PeerUID: 1001,
		},
		{
			SourceID: "suri-alert", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
			Engine: "suricata", Stream: "alert", PayloadSchemaVersion: "suricata.eve.v8",
			InstanceID: "suri-01", CapturePointID: "cp-review-01", RunID: "run-review-20261214",
			Framing:    routing.FramingNewline,
			SocketPath: filepath.Join(cfg.SocketDir, "suricata-suri-01-alert.sock"), PeerUID: 1002,
		},
	}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()

	raw := []byte{0x00, 0xff, 0x0a, 0x0d, 'r', 'a', 'w'}
	prepareAdmission(t, gw, cfg.Bindings[0], "zeek-conn")
	if err := gw.admitFrame(context.Background(), &cfg.Bindings[0], &ingress.Frame{Payload: raw}, "zeek-conn"); err != nil {
		t.Fatal(err)
	}
	item, ok := gw.queues.Dequeue(queue.LaneZeek)
	if !ok || item.Topic != "xbits.raw.zeek" {
		t.Fatalf("raw item=%+v ok=%v", item, ok)
	}
	event, err := envelope.ParseEvent(item.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if event.PayloadEncoding != "raw_base64" || event.PayloadBytes != len(raw) ||
		event.PayloadSchemaVersion != "zeek.raw.v9" || event.Engine != "zeek" || event.Stream != "raw" {
		t.Fatalf("raw envelope mismatch: %+v", event)
	}

	alertPayload := []byte(`{"event_type":"alert","note":"bytes unchanged"}`)
	prepareAdmission(t, gw, cfg.Bindings[1], "suri-conn")
	started := time.Now()
	if err := gw.admitFrame(context.Background(), &cfg.Bindings[1], &ingress.Frame{Payload: alertPayload}, "suri-conn"); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed < 10*time.Millisecond {
		t.Fatalf("alert should wait pairing window before forwarding, elapsed=%v", elapsed)
	}
	alertItem, ok := gw.queues.Dequeue(queue.LaneSuricata)
	if !ok || alertItem.Topic != "xbits.suri.alert" || alertItem.Priority != routing.PriorityHigh {
		t.Fatalf("alert item=%+v ok=%v", alertItem, ok)
	}
	alertEvent, err := envelope.ParseEvent(alertItem.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if alertEvent.Capture != nil {
		t.Fatalf("timed-out alert must not carry capture: %+v", alertEvent.Capture)
	}
	if alertEvent.Payload != string(alertPayload) {
		t.Fatal("alert payload bytes changed")
	}
	counters := gw.pairer.Snapshot().Counters
	if counters["capture_attest_timeout_total"] != 1 {
		t.Fatalf("expected timeout contract counter=1, got %v", counters)
	}
}

func TestEmitControlMetricAndQueueDoesNotBlock(t *testing.T) {
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 10
	cfg.ControlMetricIntervalMS = 1000
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	if err := gw.openControlScope(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := gw.emitControlMetric(time.Now().UTC()); err != nil {
		t.Fatalf("emit control metric: %v", err)
	}
	item, ok := gw.queues.Dequeue(queue.LaneControl)
	if !ok || item.Topic != "xbits.control" || item.Priority != routing.PriorityNormal {
		t.Fatalf("control metric item=%+v ok=%v", item, ok)
	}
	event, err := envelope.ParseEvent(item.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if event.Engine != "gateway" || event.Stream != "control_metric" ||
		event.PayloadSchemaVersion != "xbits.control_metric.v1" {
		t.Fatalf("control metric envelope mismatch: %+v", event)
	}
}

type fakeProducer struct {
	mu       sync.Mutex
	records  chan producer.Record
	closed   bool
	failNext bool
}

func newFakeProducer() *fakeProducer {
	return &fakeProducer{records: make(chan producer.Record, 32)}
}

func (f *fakeProducer) Produce(_ context.Context, records ...producer.Record) error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return errors.New("closed")
	}
	fail := f.failNext
	f.mu.Unlock()
	if fail {
		return errors.New("injected kafka failure")
	}
	for _, record := range records {
		f.records <- record
	}
	return nil
}

func (f *fakeProducer) Stats() producer.Stats { return producer.Stats{State: "ok"} }

func (f *fakeProducer) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func TestGatewayStartServesReadyIngressBusyAndProducesEnvelope(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("SO_PEERCRED exact non-zero UID integration test requires non-root UID")
	}
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 10
	cfg.ControlMetricIntervalMS = 0
	cfg.Bindings = []routing.SourceBinding{{
		SourceID: "zeek-meta-src", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "zeek", Stream: "meta", PayloadSchemaVersion: "zeek.json.v9",
		InstanceID: "zeek-01", CapturePointID: "cp-review-01",
		Framing:    routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "zeek-zeek-01-meta.sock"), PeerUID: uint32(os.Getuid()),
	}}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("newGateway: %v", err)
	}
	fake := newFakeProducer()
	gw.producer = fake
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := gw.start(ctx); err != nil {
		t.Fatalf("gateway start: %v", err)
	}
	defer gw.stop()

	readyPath, err := ready.ReadyPath(cfg.ReadyRoot, "zeek", "zeek-01", "meta")
	if err != nil {
		t.Fatal(err)
	}
	if err := ready.Healthcheck(cfg.ReadyRoot, readyPath, pidAlive, statSocketInode); err != nil {
		t.Fatalf("ready healthcheck: %v", err)
	}
	readyInfo, err := ready.Read(readyPath)
	if err != nil {
		t.Fatalf("ready.Read: %v", err)
	}
	if readyInfo.GatewayPID != os.Getpid() {
		t.Fatalf("ready gateway_pid=%d", readyInfo.GatewayPID)
	}

	conn, err := net.Dial("unix", cfg.Bindings[0].SocketPath)
	if err != nil {
		t.Fatalf("dial ingress: %v", err)
	}
	defer func() { _ = conn.Close() }()

	payload := []byte("{\"ts\": 1797242402.0, \"uid\": \"CReviewConn0001\"}")
	encodeFrame := func(data []byte) []byte {
		return append([]byte{byte(len(data) >> 24), byte(len(data) >> 16), byte(len(data) >> 8), byte(len(data))}, data...)
	}
	if _, err := conn.Write(encodeFrame(payload)); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	select {
	case record := <-fake.records:
		if record.Topic != "xbits.zeek.meta" {
			t.Fatalf("topic=%q", record.Topic)
		}
		event, err := envelope.ParseEvent(record.Value)
		if err != nil {
			t.Fatalf("parse produced envelope: %v", err)
		}
		if event.Engine != "zeek" || event.Stream != "meta" || event.Seq != 1 || event.Epoch != 7 ||
			event.Payload != string(payload) || event.Keys.EngineInstanceID != "zeek-01" {
			t.Fatalf("produced event mismatch: %+v", event)
		}
		if string(record.Key) != string(producer.PartitionKey(cfg.ProbeID, cfg.Iface, "zeek", "meta")) {
			t.Fatalf("partition key mismatch: %q", record.Key)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("gateway did not produce admitted event")
	}

	// Second concurrent connection for the same scope is rejected busy without
	// consuming seq (it writes a valid frame that must never be admitted).
	second, err := net.Dial("unix", cfg.Bindings[0].SocketPath)
	if err != nil {
		t.Fatalf("dial second ingress: %v", err)
	}
	defer func() { _ = second.Close() }()
	_ = second.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = second.Write(encodeFrame(payload))
	if _, readErr := second.Read(make([]byte, 1)); readErr == nil {
		t.Fatal("second concurrent connection must be closed busy")
	}
	time.Sleep(50 * time.Millisecond)
	select {
	case extra := <-fake.records:
		t.Fatalf("busy connection must not produce an event: %+v", extra)
	default:
	}

	// Checkpoint lives under root/<engine>/<instance>/<stream>.json and has no
	// payload/log content.
	checkpointPath, _ := scope.CheckpointPath(cfg.CheckpointRoot, "zeek", "zeek-01", "meta")
	checkpoint, err := scope.LoadCheckpoint(checkpointPath)
	if err != nil || checkpoint.Epoch != 7 || checkpoint.LastSeq != 1 {
		t.Fatalf("checkpoint=%+v err=%v", checkpoint, err)
	}
	rawCheckpoint, _ := os.ReadFile(checkpointPath)
	if strings.Contains(string(rawCheckpoint), "CReviewConn0001") {
		t.Fatal("checkpoint must not contain payload/log lines")
	}

	cancel()
	gw.stop()
	if _, err := os.Stat(readyPath); !os.IsNotExist(err) {
		t.Fatalf("ready file must be removed on clean stop: err=%v", err)
	}
}
