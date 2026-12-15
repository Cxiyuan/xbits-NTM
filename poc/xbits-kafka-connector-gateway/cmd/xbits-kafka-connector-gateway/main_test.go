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
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/sideband"
)

func testHighWaterRoot(t *testing.T) string {
	t.Helper()
	// Keep unit tests off slow shared disk fsync while still exercising the
	// real 0700/0600 persistent high-water implementation (scope tests cover
	// the on-disk permission/rollback/fail-closed paths directly).
	if dir, err := os.MkdirTemp("/dev/shm", "xbits-epoch-highwater-"); err == nil {
		if scope.CheckTmpfs(dir) == nil {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			return filepath.Join(dir, "epoch-highwater")
		}
		_ = os.RemoveAll(dir)
	}
	return filepath.Join(t.TempDir(), "epoch-highwater")
}

func testConfig(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	cfg := DefaultConfig()
	cfg.ProbeID = "probe-review-01"
	cfg.Iface = "eth0"
	cfg.SocketDir = filepath.Join(root, "sockets")
	cfg.ReadyRoot = root
	cfg.CheckpointRoot = root
	cfg.EpochHighWaterRoot = testHighWaterRoot(t)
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

func intPtr(value int) *int { return &value }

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
		SidebandUID:             1000,
		SidebandWindowMS:        50,
		InitialEpoch:            1,
		Kafka:                   producer.Config{Brokers: []string{"127.0.0.1:9092"}},
		ControlMetricIntervalMS: 5000,
	}
	groupUIDs := map[string]uint32{"suricata": 1001, "zeek": 1002, "ndpi": 1003, "recorder": 1004}
	for _, spec := range specs {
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
			PeerUID:              groupUIDs[spec.engine],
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

func TestGatewayDeployExampleConfigValidatesReferenceUIDs(t *testing.T) {
	examplePath := filepath.Join("..", "..", "deploy", "config.example.json")
	cfg, err := loadConfig(examplePath)
	if err != nil {
		t.Fatalf("load gateway deploy example: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("gateway deploy example must validate: %v", err)
	}
	wantGroupUID := map[string]uint32{"suricata": 1001, "zeek": 1002, "ndpi": 1003, "recorder": 1004}
	if cfg.CaptureAttestationUID() != 1000 {
		t.Fatalf("example sideband UID=%d want 1000", cfg.CaptureAttestationUID())
	}
	seenGroups := map[string]bool{}
	for _, binding := range cfg.Bindings {
		group := binding.Engine + "/" + binding.InstanceID
		if wantGroupUID[binding.Engine] != binding.PeerUID {
			t.Fatalf("example binding %s peer_uid=%d want %d", binding.SourceID, binding.PeerUID, wantGroupUID[binding.Engine])
		}
		seenGroups[group] = true
	}
	if len(seenGroups) != 4 || len(cfg.Bindings) != 7 {
		t.Fatalf("example groups=%d bindings=%d want 4 groups/7 bindings", len(seenGroups), len(cfg.Bindings))
	}
}

func TestCaptureAttestationUIDIndependentFallback(t *testing.T) {
	cfg := testConfig(t)
	cfg.SidebandUID = 1000
	cfg.CaptureAttestation = CaptureAttestationConfig{
		Enabled:            true,
		SocketPath:         cfg.SidebandSocket,
		RecorderInstanceID: "rec-01",
		WindowMS:           50,
	}
	if got := cfg.CaptureAttestationUID(); got != 1000 {
		t.Fatalf("partial override without uid must fall back to sideband_uid=1000, got %d", got)
	}
	cfg.CaptureAttestation.UID = intPtr(4321)
	if got := cfg.CaptureAttestationUID(); got != 4321 {
		t.Fatalf("explicit uid must override sideband_uid, got %d", got)
	}
	cfg.CaptureAttestation.TrustedUID = intPtr(5000)
	if got := cfg.CaptureAttestationUID(); got != 5000 {
		t.Fatalf("explicit trusted_uid must override uid, got %d", got)
	}
	cfg.CaptureAttestation.TrustedUID = nil
	cfg.CaptureAttestation.UID = intPtr(0)
	if got := cfg.CaptureAttestationUID(); got != 0 {
		t.Fatalf("explicit uid=0 must be preserved, got %d", got)
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "sideband_uid") {
		t.Fatalf("explicit uid=0 must fail Validate as non-zero sideband_uid, got %v", err)
	}
}

func TestPeerUIDGroupValidationPositiveAndNegative(t *testing.T) {
	cfg := testConfig(t)
	cfg.SidebandUID = 1000
	cfg.Bindings[0].PeerUID = 1001
	sameGroup := cfg.Bindings[0]
	sameGroup.SourceID = "suri-eve-src"
	sameGroup.Stream = "eve"
	sameGroup.SocketPath = filepath.Join(cfg.SocketDir, "suricata-suri-01-eve.sock")
	sameGroup.PeerUID = 1001
	cfg.Bindings = append(cfg.Bindings, sameGroup)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("same engine instance sharing one peer_uid must pass: %v", err)
	}

	diffUID := cfg
	diffUID.Bindings = append([]routing.SourceBinding(nil), cfg.Bindings...)
	diffUID.Bindings[1].PeerUID = 1003
	if err := diffUID.Validate(); err == nil ||
		!strings.Contains(err.Error(), "(engine=suricata, instance_id=suri-01)") ||
		!strings.Contains(err.Error(), "peer_uid") {
		t.Fatalf("same group different peer_uid must fail with group/uid detail, got %v", err)
	}

	crossGroup := cfg
	crossGroup.Bindings = append([]routing.SourceBinding(nil), cfg.Bindings[:1]...)
	crossGroup.Bindings = append(crossGroup.Bindings, routing.SourceBinding{
		SourceID: "zeek-meta-src", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "zeek", Stream: "meta", PayloadSchemaVersion: "zeek.json.v9",
		InstanceID: "zeek-01", CapturePointID: "cp-review-01",
		Framing:    routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "zeek-zeek-01-meta.sock"),
		PeerUID:    1001,
	})
	if err := crossGroup.Validate(); err == nil || !strings.Contains(err.Error(), "peer_uid") ||
		!strings.Contains(err.Error(), "(engine=zeek, instance_id=zeek-01)") {
		t.Fatalf("cross-group peer_uid reuse must fail, got %v", err)
	}

	sidebandConflict := cfg
	sidebandConflict.SidebandUID = 1001
	if err := sidebandConflict.Validate(); err == nil ||
		!strings.Contains(err.Error(), "sideband_uid") ||
		!strings.Contains(err.Error(), "(engine=suricata, instance_id=suri-01)") {
		t.Fatalf("sideband_uid equal to engine group UID must fail, got %v", err)
	}

	zeroSideband := cfg
	zeroSideband.SidebandUID = 0
	if err := zeroSideband.Validate(); err == nil || !strings.Contains(err.Error(), "sideband_uid") {
		t.Fatalf("sideband_uid=0 must fail, got %v", err)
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

func TestCaptureAttestationConfigDefaultsAndOverrides(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.CaptureAttestationEnabled() {
		t.Fatal("capture_attestation must default to enabled (fail-closed)")
	}
	if cfg.CaptureAttestationWindow() != 50*time.Millisecond {
		t.Fatalf("default capture attestation window=%v", cfg.CaptureAttestationWindow())
	}
	if got := cfg.CaptureAttestationSocketPath(); got != "/run/xbits/sideband/capture-attest.sock" {
		t.Fatalf("default capture attestation socket=%q", got)
	}

	// Config omitting capture_attestation keeps the default enabled=true.
	base := testConfig(t)
	base.SocketDir = "/run/xbits/sockets"
	base.Bindings[0].SocketPath = "/run/xbits/sockets/suricata-suri-01-alert.sock"
	data, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	delete(raw, "capture_attestation")
	omitted, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	omittedPath := filepath.Join(dir, "omitted.json")
	if err := os.WriteFile(omittedPath, omitted, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(omittedPath)
	if err != nil {
		t.Fatalf("load omitted capture_attestation: %v", err)
	}
	if !loaded.CaptureAttestationEnabled() {
		t.Fatal("omitted capture_attestation must keep enabled=true")
	}

	raw["capture_attestation"] = map[string]any{
		"enabled":              false,
		"socket_path":          "/tmp/explicit-attest.sock",
		"uid":                  0,
		"recorder_instance_id": "rec-01",
		"window_ms":            25,
	}
	explicit, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	explicitPath := filepath.Join(dir, "explicit.json")
	if err := os.WriteFile(explicitPath, explicit, 0o600); err != nil {
		t.Fatal(err)
	}
	disabled, err := loadConfig(explicitPath)
	if err != nil {
		t.Fatalf("load explicit capture_attestation: %v", err)
	}
	if disabled.CaptureAttestationEnabled() {
		t.Fatal("explicit capture_attestation.enabled=false must disable")
	}
	if disabled.CaptureAttestationSocketPath() != "/tmp/explicit-attest.sock" ||
		disabled.CaptureAttestationWindow() != 25*time.Millisecond ||
		disabled.CaptureAttestationRecorderInstanceID() != "rec-01" {
		t.Fatalf("explicit capture_attestation effective fields=%+v", disabled.CaptureAttestation)
	}
}

func TestCaptureAttestationExplicitlyDisabledSkipsPairingWithoutTimeout(t *testing.T) {
	cfg := testConfig(t)
	cfg.CaptureAttestation = CaptureAttestationConfig{
		Enabled:            false,
		SocketPath:         filepath.Join(t.TempDir(), "sideband", "capture-attest.sock"),
		UID:                intPtr(int(cfg.Bindings[0].PeerUID) + 1001),
		RecorderInstanceID: "rec-01",
		WindowMS:           100,
	}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	prepareAdmission(t, gw, cfg.Bindings[0], "suri-disabled-conn")
	alertPayload := []byte(`{"event_type":"alert","note":"disabled attestation"}`)
	started := time.Now()
	if err := gw.admitFrame(context.Background(), &cfg.Bindings[0], &ingress.Frame{Payload: alertPayload}, "suri-disabled-conn"); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	if elapsed >= 80*time.Millisecond {
		t.Fatalf("explicitly disabled attestation must not wait pairing window, elapsed=%v", elapsed)
	}
	item, ok := gw.queues.Dequeue(queue.LaneSuricata)
	if !ok {
		t.Fatal("alert was not forwarded when capture attestation disabled")
	}
	event, err := envelope.ParseEvent(item.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if event.Capture != nil {
		t.Fatalf("disabled attestation event must not carry capture: %+v", event.Capture)
	}
	if counters := gw.pairer.Snapshot().Counters; counters["capture_attest_timeout_total"] != 0 {
		t.Fatalf("disabled attestation must not increment timeout counter: %v", counters)
	}
	if snapshot := gw.pairer.Snapshot(); snapshot.Pending != 0 {
		t.Fatalf("disabled attestation must not register pairing frames: pending=%d", snapshot.Pending)
	}
	if gw.CaptureAttestTimeoutTotal() != 0 {
		t.Fatalf("disabled attestation timeout_total=%d want 0", gw.CaptureAttestTimeoutTotal())
	}
}

func TestCaptureAttestationEnabledMissingSocketRecordsTimeout(t *testing.T) {
	cfg := testConfig(t)
	cfg.CaptureAttestation = CaptureAttestationConfig{
		Enabled:            true,
		SocketPath:         filepath.Join(t.TempDir(), "sideband", "capture-attest.sock"),
		UID:                intPtr(int(cfg.Bindings[0].PeerUID) + 1001),
		RecorderInstanceID: "rec-01",
		WindowMS:           10,
	}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	prepareAdmission(t, gw, cfg.Bindings[0], "suri-missing-conn")
	alertPayload := []byte(`{"event_type":"alert","note":"missing socket"}`)
	if err := gw.admitFrame(context.Background(), &cfg.Bindings[0], &ingress.Frame{Payload: alertPayload}, "suri-missing-conn"); err != nil {
		t.Fatal(err)
	}
	item, ok := gw.queues.Dequeue(queue.LaneSuricata)
	if !ok {
		t.Fatal("alert was not forwarded on attestation timeout")
	}
	event, err := envelope.ParseEvent(item.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if event.Capture != nil {
		t.Fatalf("timed-out attestation event must not carry capture: %+v", event.Capture)
	}
	if counters := gw.pairer.Snapshot().Counters; counters["capture_attest_timeout_total"] != 1 {
		t.Fatalf("expected timeout counter=1, got %v", counters)
	}
	if gw.CaptureAttestTimeoutTotal() != 1 {
		t.Fatalf("capture_attest_timeout_total=%d want 1", gw.CaptureAttestTimeoutTotal())
	}
}

func TestCaptureAttestationEnabledPairsAndAttachesCaptureBlock(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("SO_PEERCRED exact non-zero UID integration test requires non-root UID")
	}
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 50
	cfg.ControlMetricIntervalMS = 0
	captureUID := os.Getuid()
	peerUID := uint32(1001)
	if uint32(captureUID) == peerUID {
		peerUID = 2001
	}
	cfg.Bindings = []routing.SourceBinding{{
		SourceID:             "suricata-alert-e2e",
		ProbeID:              cfg.ProbeID,
		Iface:                cfg.Iface,
		Engine:               "suricata",
		Stream:               "alert",
		PayloadSchemaVersion: "suricata.eve.v8",
		InstanceID:           "01",
		CapturePointID:       "cp-review-01",
		Framing:              routing.FramingNewline,
		SocketPath:           filepath.Join(cfg.SocketDir, "suricata-01-alert.sock"),
		PeerUID:              peerUID,
	}}
	attestSocket := filepath.Join(t.TempDir(), "sideband", "capture-attest.sock")
	if err := os.MkdirAll(filepath.Dir(attestSocket), 0o750); err != nil {
		t.Fatal(err)
	}
	cfg.CaptureAttestation = CaptureAttestationConfig{
		Enabled:            true,
		SocketPath:         attestSocket,
		UID:                intPtr(captureUID),
		RecorderInstanceID: "rec-01",
		WindowMS:           50,
	}
	listener, err := net.Listen("unix", attestSocket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(attestSocket, 0o660); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				for {
					request, _, err := sideband.DecodeRequest(c)
					if err != nil {
						return
					}
					pcapState := "captured"
					attestation := sideband.CaptureAttest{
						Schema:                sideband.AttestSchemaV1,
						TransportConnectionID: request.TransportConnectionID,
						CorrelationID:         request.CorrelationID,
						Disposition:           "accepted",
						OutcomeCode:           "CAPTURE_ATTEST_ACCEPTED",
						Accepted:              true,
						PcapState:             &pcapState,
						PairedAt:              time.Now().UTC().Format(time.RFC3339Nano),
						AuditReceipt:          "audit:capture:e2e",
					}
					frame, err := sideband.EncodeAttest(attestation)
					if err != nil {
						return
					}
					if _, err := c.Write(frame); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeProducer()
	gw.producer = fake
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := gw.start(ctx); err != nil {
		t.Fatalf("gateway start: %v", err)
	}
	defer gw.stop()

	deadline := time.Now().Add(2 * time.Second)
	for !gw.sideband.Connected() {
		if time.Now().After(deadline) {
			t.Fatal("gateway sideband client did not connect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	key := scopeKeyForBinding(cfg.Bindings[0])
	if err := gw.scopes.Acquire(key, "suri-e2e"); err != nil {
		t.Fatalf("acquire scope: %v", err)
	}
	payload := []byte(`{"timestamp":"2026-12-14T10:00:00.500000+0000","event_type":"alert","src_ip":"10.0.0.10","src_port":54321,"dst_ip":"10.0.0.20","dst_port":443,"proto":"TCP","alert":{"signature_id":2100101,"rev":1,"signature":"test","category":"test","severity":1}}`)
	if err := gw.admitFrame(ctx, &cfg.Bindings[0], &ingress.Frame{Payload: payload}, "suri-e2e"); err != nil {
		t.Fatalf("admit alert: %v", err)
	}
	select {
	case record := <-fake.records:
		event, err := envelope.ParseEvent(record.Value)
		if err != nil {
			t.Fatal(err)
		}
		if event.Capture == nil || event.Capture.PcapState != "captured" {
			t.Fatalf("paired attestation must attach capture block: %+v", event.Capture)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("gateway did not produce paired alert event")
	}
	if counts := gw.pairer.Snapshot().Counters; counts["accepted"] != 1 || counts["capture_attest_timeout_total"] != 0 {
		t.Fatalf("pair counters=%v", counts)
	}
	if gw.CaptureAttestTimeoutTotal() != 0 {
		t.Fatalf("timeout_total=%d want 0", gw.CaptureAttestTimeoutTotal())
	}
}

func TestPairAlertCaptureContextCancelCountsTimeout(t *testing.T) {
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 100
	cfg.ControlMetricIntervalMS = 0
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	capture := gw.pairAlertCapture(ctx, &cfg.Bindings[0], []byte(`{"event_type":"alert"}`))
	if capture != nil {
		t.Fatalf("cancelled pairing must not attach capture: %+v", capture)
	}
	if gw.CaptureAttestTimeoutTotal() != 1 {
		t.Fatalf("capture_attest_timeout_total=%d want 1", gw.CaptureAttestTimeoutTotal())
	}
	if counters := gw.pairer.Snapshot().Counters; counters["capture_attest_timeout_total"] != 1 {
		t.Fatalf("pairer timeout counter=%v want 1", counters)
	}
}

func TestCaptureAttestationPartialOverrideJSONFallback(t *testing.T) {
	base := testConfig(t)
	base.SidebandUID = 1000
	base.SocketDir = "/run/xbits/sockets"
	base.Bindings[0].SocketPath = "/run/xbits/sockets/suricata-suri-01-alert.sock"
	data, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["capture_attestation"] = map[string]any{
		"enabled":              true,
		"recorder_instance_id": "rec-02",
		"window_ms":            50,
	}
	dir := t.TempDir()
	write := func(name string) Config {
		t.Helper()
		payload, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatalf("load %s: %v", name, err)
		}
		return cfg
	}
	fallback := write("fallback.json")
	if fallback.CaptureAttestationUID() != 1000 || fallback.SidebandUID != 1000 {
		t.Fatalf("partial capture_attestation must fall back to sideband_uid=1000, got uid=%d sideband=%d",
			fallback.CaptureAttestationUID(), fallback.SidebandUID)
	}
	if err := fallback.Validate(); err != nil {
		t.Fatalf("partial override with sideband_uid=1000 must Validate: %v", err)
	}
	raw["capture_attestation"] = map[string]any{
		"enabled": true,
		"uid":     4321,
	}
	explicit := write("explicit.json")
	if explicit.CaptureAttestationUID() != 4321 {
		t.Fatalf("explicit JSON uid=4321 must win, got %d", explicit.CaptureAttestationUID())
	}
	if err := explicit.Validate(); err != nil {
		t.Fatalf("explicit uid=4321 must Validate: %v", err)
	}
	raw["capture_attestation"] = map[string]any{
		"enabled": true,
		"uid":     0,
	}
	zero := write("zero.json")
	if zero.CaptureAttestationUID() != 0 {
		t.Fatalf("explicit JSON uid=0 must be preserved, got %d", zero.CaptureAttestationUID())
	}
	if err := zero.Validate(); err == nil || !strings.Contains(err.Error(), "sideband_uid") {
		t.Fatalf("explicit uid=0 must fail Validate as non-zero sideband_uid, got %v", err)
	}
}
