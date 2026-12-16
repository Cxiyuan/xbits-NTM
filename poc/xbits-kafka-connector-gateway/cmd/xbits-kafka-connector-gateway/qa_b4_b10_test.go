package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// realBlockingProducer implements producer.Producer properly.
type realBlockingProducer struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *realBlockingProducer) Produce(ctx context.Context, _ ...producer.Record) error {
	b.once.Do(func() { close(b.started) })
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.release:
		return nil
	}
}

func (b *realBlockingProducer) Stats() producer.Stats { return producer.Stats{State: "ok"} }
func (b *realBlockingProducer) Close() error          { return nil }

type failingProducer struct{}

func (f *failingProducer) Produce(context.Context, ...producer.Record) error {
	return errors.New("injected kafka failure")
}
func (f *failingProducer) Stats() producer.Stats {
	return producer.Stats{State: "unavailable", Failed: 1}
}
func (f *failingProducer) Close() error { return nil }

func encodeLP(data []byte) []byte {
	frame := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(data)))
	copy(frame[4:], data)
	return frame
}

func readLP(t *testing.T, conn net.Conn, timeout time.Duration) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		t.Fatalf("read ack header: %v", err)
	}
	payload := make([]byte, binary.BigEndian.Uint32(header[:]))
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatalf("read ack payload: %v", err)
	}
	return payload
}

func openTestScope(t *testing.T, gw *gateway, binding routing.SourceBinding) {
	t.Helper()
	if _, err := gw.scopes.OpenScope(scopeKeyForBinding(binding), 7, time.Now().UTC()); err != nil {
		t.Fatalf("open scope: %v", err)
	}
}

func TestB4B5SuppressAuditAckRejectDropAndControlMetric(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 1000
	cfg.SidebandWindowMS = 10
	cfg.QueueLimits = map[string]queue.Limits{queue.LaneControl: {MaxBytes: 1 << 20, MaxItems: 1}}
	recorderBinding := routing.SourceBinding{
		SourceID: "recorder-suppress-audit", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "recorder", Stream: "suppress_audit", PayloadSchemaVersion: "xbits.suppress_audit.v1",
		InstanceID: "rec-01", CapturePointID: "cp-review-01", Framing: routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"), PeerUID: 1002,
	}
	cfg.Bindings = []routing.SourceBinding{recorderBinding}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	openTestScope(t, gw, recorderBinding)
	if err := gw.openControlScope(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	// Hold the single control lane worker on the first prefill so the queue
	// can fill deterministically for the second audit frame.
	blocker := &realBlockingProducer{started: make(chan struct{}), release: make(chan struct{})}
	gw.producer = blocker
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if accepted, err := gw.queues.Enqueue(queue.LaneControl, queue.Item{
		Engine: "gateway", Stream: "control_metric", Priority: routing.PriorityNormal,
		Seq: 999, Topic: "xbits.control", Payload: []byte("prefill"),
	}); err != nil || !accepted {
		t.Fatalf("prefill enqueue accepted=%v err=%v", accepted, err)
	}
	go gw.outboundWorker(ctx, queue.LaneControl)
	select {
	case <-blocker.started:
	case <-time.After(time.Second):
		t.Fatal("outbound worker did not pick up prefill item")
	}

	serverConn, clientConn := net.Pipe()
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		_ = gw.handleConnection(context.Background(), &recorderBinding, serverConn)
	}()
	auditPayload := []byte(`{"schema":"xbits.suppress_audit.v1","audit_id":"s1-audit-000001","event":"applied","request_id":"11111111-1111-4111-8111-111111111111","outcome":"applied"}`)
	// Capability declaration is consumed without seq/allocation and ACK mode enabled.
	if _, err := clientConn.Write(encodeLP([]byte(`{"xbits_suppress_audit_ack_capability":"xbits.suppress_audit.ack.v1"}`))); err != nil {
		t.Fatal(err)
	}
	if _, err := clientConn.Write(encodeLP(auditPayload)); err != nil {
		t.Fatal(err)
	}
	ackPayload := readLP(t, clientConn, 2*time.Second)
	var ack ingress.AuditAck
	if err := json.Unmarshal(ackPayload, &ack); err != nil {
		t.Fatalf("decode ack: %v (%s)", err, ackPayload)
	}
	if ack.Schema != ingress.AuditAckSchema || !ack.AuditAcked || !ack.Accepted || ack.Seq != 1 {
		t.Fatalf("first audit ack mismatch: %+v", ack)
	}

	// Second audit cannot be accepted into the full control lane: gateway must
	// return audit_acked=false and count the drop in dropped_total.
	if _, err := clientConn.Write(encodeLP(auditPayload)); err != nil {
		t.Fatal(err)
	}
	ackPayload = readLP(t, clientConn, 2*time.Second)
	var rejectAck ingress.AuditAck
	if err := json.Unmarshal(ackPayload, &rejectAck); err != nil {
		t.Fatalf("decode reject ack: %v", err)
	}
	if rejectAck.AuditAcked || rejectAck.Accepted || rejectAck.Reason != "suppress_audit_not_accepted" || rejectAck.Seq != 2 {
		t.Fatalf("rejected audit ack mismatch: %+v", rejectAck)
	}
	snapshot, _ := gw.queues.Snapshot(queue.LaneControl)
	dropKey := queue.DropKey{Engine: "recorder", Stream: "suppress_audit", Priority: routing.PriorityHigh, Reason: "queue_full"}
	if snapshot.DroppedTotal < 1 || snapshot.Dropped[dropKey] < 1 {
		t.Fatalf("rejected suppress_audit not counted in dropped_total/by_reason: %+v", snapshot)
	}
	if gw.metrics.auditRejectedTotal != 1 || gw.metrics.auditAckedFalseTotal != 1 {
		t.Fatalf("audit reject metrics mismatch: rejected=%d acked_false=%d", gw.metrics.auditRejectedTotal, gw.metrics.auditAckedFalseTotal)
	}

	// Free lane slot without releasing the blocked worker so the emitted
	// control_metric itself remains queued (gap includes queued, not just drops).
	if _, ok := gw.queues.Dequeue(queue.LaneControl); !ok {
		t.Fatal("expected first accepted audit in control lane")
	}
	if err := gw.emitControlMetric(time.Now().UTC()); err != nil {
		t.Fatalf("emit control metric: %v", err)
	}
	item, ok := gw.queues.Dequeue(queue.LaneControl)
	if !ok {
		t.Fatal("control_metric not enqueued")
	}
	event, err := envelope.ParseEvent(item.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(event.Payload), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["audit_acked_false_total"].(float64) != 1 || payload["audit_rejected_total"].(float64) != 1 {
		t.Fatalf("control_metric missing audit reject/audit_acked=false: %v", payload)
	}
	droppedByReason := payload["dropped_by_reason"].(map[string]any)
	if droppedByReason["recorder/suppress_audit/high/queue_full"].(float64) < 1 {
		t.Fatalf("control_metric missing dropped_by_reason: %v", droppedByReason)
	}
	gap := payload["gap_count"].(map[string]any)
	dropped := payload["dropped_total"].(map[string]any)
	admittedMap := payload["admitted_total"].(map[string]any)
	deliveredMap := payload["delivered_total"].(map[string]any)
	wantGap := admittedMap["control"].(float64) - deliveredMap["control"].(float64)
	if gap["control"].(float64) != wantGap {
		t.Fatalf("gap_count must equal admitted-delivered: gap=%v admitted=%v delivered=%v", gap, admittedMap, deliveredMap)
	}
	if gap["control"].(float64) == dropped["control"].(float64) {
		t.Fatalf("gap_count must be expected-received, not equal dropped_total: gap=%v dropped=%v", gap, dropped)
	}
	if _, ok := payload["queue_bytes"].(map[string]any); !ok {
		t.Fatalf("control_metric missing queue_bytes: %v", payload)
	}
	if payload["checkpoint_filesystem"] != scope.CheckpointFilesystem(cfg.CheckpointRoot) {
		t.Fatalf("checkpoint_filesystem not probed: got %v want %v", payload["checkpoint_filesystem"], scope.CheckpointFilesystem(cfg.CheckpointRoot))
	}
	if _, ok := payload["capture_attest"].(map[string]any); !ok {
		t.Fatalf("control_metric missing capture_attest: %v", payload)
	}
	for _, key := range contractAttestCounters {
		if _, exists := payload[key]; !exists {
			t.Fatalf("control_metric missing contract capture_attest counter %s", key)
		}
	}
	auditEvents := payload["audit_events"].([]any)
	foundAuditReject := false
	for _, raw := range auditEvents {
		entry := raw.(map[string]any)
		if entry["event"] == "suppress_audit_not_accepted" && entry["audit_acked"] == false {
			foundAuditReject = true
		}
	}
	if !foundAuditReject {
		t.Fatalf("structured audit event for suppress_audit_not_accepted/audit_acked=false missing: %v", auditEvents)
	}
	close(blocker.release)
	_ = clientConn.Close()
	_ = serverConn.Close()
	<-handlerDone
}

var _ = fmt.Sprintf

func TestB4B5OldClientAndOtherStreamsUnchanged(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	auditBinding := routing.SourceBinding{
		SourceID: "recorder-suppress-audit", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "recorder", Stream: "suppress_audit", PayloadSchemaVersion: "xbits.suppress_audit.v1",
		InstanceID: "rec-01", CapturePointID: "cp-review-01", Framing: routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"), PeerUID: 1001,
	}
	zeekBinding := routing.SourceBinding{
		SourceID: "zeek-meta", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "zeek", Stream: "meta", PayloadSchemaVersion: "zeek.json.v9",
		InstanceID: "zeek-01", CapturePointID: "cp-review-01", Framing: routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "zeek-zeek-01-meta.sock"), PeerUID: 1002,
	}
	cfg.Bindings = []routing.SourceBinding{auditBinding, zeekBinding}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	openTestScope(t, gw, auditBinding)
	openTestScope(t, gw, zeekBinding)

	// Legacy client sends no capability: audit still admitted and no bytes are
	// written back (old behavior preserved).
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); _ = gw.handleConnection(context.Background(), &auditBinding, serverConn) }()
	auditPayload := []byte(`{"schema":"xbits.suppress_audit.v1","audit_id":"legacy-1","event":"applied","request_id":"11111111-1111-4111-8111-111111111111","outcome":"applied"}`)
	if _, err := clientConn.Write(encodeLP(auditPayload)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if item, ok := gw.queues.Dequeue(queue.LaneControl); ok && item.Stream == "suppress_audit" {
			break
		}
		if time.Now().After(deadline.Add(-100 * time.Millisecond)) {
			t.Fatal("legacy audit was not admitted")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var one [1]byte
	if _, err := clientConn.Read(one[:]); err == nil {
		t.Fatal("legacy client must not receive ACK bytes")
	}
	_ = clientConn.Close()
	_ = serverConn.Close()
	<-done

	// Other streams keep existing behavior even if payload text resembles the
	// suppress_audit capability JSON: it is ordinary event payload, no ACK.
	zeekPayload := []byte(`{"xbits_suppress_audit_ack_capability":"xbits.suppress_audit.ack.v1"}`)
	serverConn2, clientConn2 := net.Pipe()
	done2 := make(chan struct{})
	go func() { defer close(done2); _ = gw.handleConnection(context.Background(), &zeekBinding, serverConn2) }()
	if _, err := clientConn2.Write(encodeLP(zeekPayload)); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if item, ok := gw.queues.Dequeue(queue.LaneZeek); ok {
			event, err := envelope.ParseEvent(item.Payload)
			if err != nil || event.Payload != string(zeekPayload) {
				t.Fatalf("non-audit stream payload altered: item=%+v err=%v", item, err)
			}
			goto zeekAdmitted
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("zeek event was not admitted normally")
zeekAdmitted:
	_ = clientConn2.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := clientConn2.Read(one[:]); err == nil {
		t.Fatal("other streams must not receive suppress_audit ACK frames")
	}
	_ = clientConn2.Close()
	_ = serverConn2.Close()
	<-done2
}

func TestB4EnvelopeBuildFailurePostAdmissionDrop(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	binding := cfg.Bindings[0]
	openTestScope(t, gw, binding)
	if err := gw.scopes.Acquire(scopeKeyForBinding(binding), "conn-1"); err != nil {
		t.Fatal(err)
	}
	broken := binding
	broken.PayloadSchemaVersion = "suricata.eve.v99"
	// Directly call admitFrame with a binding whose schema is invalid so Build
	// fails after seq allocation.
	if err := gw.admitFrame(context.Background(), &broken, &ingress.Frame{Payload: []byte(`{"event_type":"alert"}`)}, "conn-1"); err != nil {
		t.Fatal(err)
	}
	snapshot, _ := gw.queues.Snapshot(queue.LaneSuricata)
	dropKey := queue.DropKey{Engine: "suricata", Stream: "alert", Priority: routing.PriorityHigh, Reason: "envelope_build_failed"}
	if snapshot.Dropped[dropKey] != 1 || snapshot.DroppedTotal != 1 {
		t.Fatalf("envelope_build_failed not reconciled as post-admission drop: %+v", snapshot)
	}
	if gw.metrics.rejectedByReason["envelope_build_failed"] != 1 {
		t.Fatalf("rejected_total{reason=envelope_build_failed} missing: %v", gw.metrics.rejectedByReason)
	}
}

func TestB6ControlMetricDeliveryFailuresPerEngineAndQueueEnqueueError(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 1000
	zeekBinding := routing.SourceBinding{
		SourceID: "zeek-meta", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "zeek", Stream: "meta", PayloadSchemaVersion: "zeek.json.v9",
		InstanceID: "zeek-01", CapturePointID: "cp-review-01", Framing: routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "zeek-zeek-01-meta.sock"), PeerUID: 1001,
	}
	cfg.Bindings = []routing.SourceBinding{zeekBinding}
	cfg.QueueLimits = map[string]queue.Limits{
		queue.LaneControl:  {MaxBytes: 1 << 20, MaxItems: 2},
		queue.LaneSuricata: {MaxBytes: 1 << 20, MaxItems: 10},
	}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	gw.producer = &failingProducer{}
	openTestScope(t, gw, zeekBinding)
	if err := gw.openControlScope(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if accepted, err := gw.queues.Enqueue(queue.LaneZeek, queue.Item{
		Engine: "zeek", Stream: "meta", Priority: routing.PriorityNormal,
		Seq: 1, Topic: "xbits.zeek.meta", Payload: []byte("event"),
	}); err != nil || !accepted {
		t.Fatalf("enqueue zeek: accepted=%v err=%v", accepted, err)
	}
	gw.metrics.recordAdmitted(queue.LaneZeek)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); gw.outboundWorker(ctx, queue.LaneZeek) }()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		gw.metrics.mu.Lock()
		failures := gw.metrics.deliveryFailuresByLane[queue.LaneZeek]
		gw.metrics.mu.Unlock()
		if failures == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if err := gw.emitControlMetric(time.Now().UTC()); err != nil {
		t.Fatalf("emit control metric: %v", err)
	}
	item, ok := gw.queues.Dequeue(queue.LaneControl)
	if !ok {
		t.Fatal("control_metric missing")
	}
	event, err := envelope.ParseEvent(item.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	_ = json.Unmarshal([]byte(event.Payload), &payload)
	delivery := payload["delivery_failures"].(map[string]any)
	if delivery["zeek"].(float64) != 1 {
		t.Fatalf("delivery failures not attributed to zeek engine: %v", delivery)
	}
	gap := payload["gap_count"].(map[string]any)
	if gap["zeek"].(float64) != 1 {
		t.Fatalf("gap_count zeek expected 1 (=admitted-delivered): %v", gap)
	}

	// Fill the control lane and prove emitControlMetric no longer ignores the
	// Enqueue error: it returns error and records the structured event.
	for i := 0; i < 2; i++ {
		if accepted, err := gw.queues.Enqueue(queue.LaneControl, queue.Item{
			Engine: "gateway", Stream: "control_metric", Priority: routing.PriorityNormal,
			Seq: int64(100 + i), Topic: "xbits.control", Payload: []byte("full"),
		}); err != nil || !accepted {
			t.Fatalf("fill control lane %d: accepted=%v err=%v", i, accepted, err)
		}
	}
	if err := gw.emitControlMetric(time.Now().UTC()); err == nil {
		t.Fatal("control_metric enqueue failure must be returned, not ignored")
	}
	if gw.metrics.controlMetricRejected == 0 {
		t.Fatal("control_metric reject counter not incremented")
	}
	recent := gw.recentAuditEvents(32)
	found := false
	for _, entry := range recent {
		if entry["event"] == "control_metric_enqueue_failed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing control_metric_enqueue_failed audit event: %v", recent)
	}
}

func TestB10SourceStatusPollingAndReadyHealthcheckWired(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 1000
	cfg.StatusDir = filepath.Join(t.TempDir(), "status")
	zeekBinding := routing.SourceBinding{
		SourceID: "zeek-meta", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "zeek", Stream: "meta", PayloadSchemaVersion: "zeek.json.v9",
		InstanceID: "zeek-01", CapturePointID: "cp-review-01", Framing: routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "zeek-zeek-01-meta.sock"), PeerUID: 1001,
	}
	cfg.Bindings = []routing.SourceBinding{zeekBinding}
	if err := os.MkdirAll(cfg.StatusDir, 0o755); err != nil {
		t.Fatal(err)
	}
	statusSocket := filepath.Join(cfg.StatusDir, "zeek-zeek-01.sock")
	listener, err := net.Listen("unix", statusSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
			buf := make([]byte, 256)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte(`{"schema":"xbits.source_status.v1","source":"zeek","instance_id":"zeek-01","probe_id":"probe-review-01","iface":"eth0","streams":{"meta":{"offered_total":10,"sent_total":9,"dropped_total":1,"dropped_by_reason":{"queue_full":1},"queue_depth":0,"queue_bytes":0}}}`))
			_ = conn.Close()
		}
	}()
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgCopy := cfg
	gw.producer = newFakeProducer()
	gw.readyHealthcheckInterval = 10 * time.Millisecond
	gw.sourceStatusInterval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := gw.start(ctx); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer gw.stop()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gw.shimMu.Lock()
		_, hasStatus := gw.sourceStatus["zeek-zeek-01"]
		gw.shimMu.Unlock()
		if hasStatus {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	gw.shimMu.Lock()
	status, hasStatus := gw.sourceStatus["zeek-zeek-01"]
	gw.shimMu.Unlock()
	if !hasStatus || status.Streams["meta"].DroppedTotal != 1 {
		t.Fatalf("source_status polling not wired into production loop: %+v", status)
	}
	if err := gw.emitControlMetric(time.Now().UTC()); err != nil {
		t.Fatalf("emit control metric: %v", err)
	}
	item, ok := gw.queues.Dequeue(queue.LaneControl)
	if !ok {
		t.Fatal("control_metric missing")
	}
	event, err := envelope.ParseEvent(item.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	_ = json.Unmarshal([]byte(event.Payload), &payload)
	reported := payload["source_status"].(map[string]any)
	if _, ok := reported["zeek-zeek-01"]; !ok {
		t.Fatalf("control_metric missing source_status: %v", reported)
	}

	// Ready healthcheck loop is wired: remove the socket path and observe
	// failure counter/audit increase without ever connecting to data socket.
	_ = listener.Close()
	_ = os.Remove(statusSocket)
	readyPath, _ := ready.ReadyPath(cfg.ReadyRoot, "zeek", "zeek-01", "meta")
	_ = os.Remove(readyPath)
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		gw.metrics.mu.Lock()
		failures := gw.metrics.readyHealthcheckFailures
		gw.metrics.mu.Unlock()
		if failures > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	gw.metrics.mu.Lock()
	readyFailures := gw.metrics.readyHealthcheckFailures
	gw.metrics.mu.Unlock()
	if readyFailures == 0 {
		t.Fatal("ready.Healthcheck periodic loop is not wired")
	}
	_ = cfgCopy
}

func TestB10CheckConfigPureValidationNoSideEffectsAndRejectsEmptyBroker(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t)
	root := filepath.Join(dir, "must-not-be-created")
	cfg.SocketDir = filepath.Join(root, "sockets")
	cfg.ReadyRoot = root
	cfg.CheckpointRoot = root
	cfg.Bindings[0].SocketPath = filepath.Join(cfg.SocketDir, "suricata-suri-01-alert.sock")
	cfg.Kafka.Brokers = nil
	emptyBrokerPath := filepath.Join(dir, "empty-broker.json")
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(emptyBrokerPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty brokers must fail Validate")
	}
	if _, err := newGateway(cfg); err == nil {
		t.Fatal("empty brokers must fail newGateway")
	}
	// Invoke run() --check-config via args to assert pure validation + reject.
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", emptyBrokerPath, "--check-config"}
	if err := run(); err == nil {
		t.Fatal("--check-config with empty brokers must fail")
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("--check-config created side-effect directory %s: err=%v", root, err)
	}
	cfg.Kafka.Brokers = []string{"127.0.0.1:9092"}
	validPath := filepath.Join(dir, "valid.json")
	data, _ = json.Marshal(cfg)
	if err := os.WriteFile(validPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", validPath, "--check-config"}
	if err := run(); err != nil {
		t.Fatalf("--check-config valid config failed: %v", err)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("--check-config created side-effect directory %s: err=%v", root, err)
	}
}

func TestB10SuricataDriftGuardFailClosed(t *testing.T) {
	cfg := testConfig(t)
	cfg.SuricataEVETypes = append([]string(nil), routing.SuricataEVENonAlertTypes[:len(routing.SuricataEVENonAlertTypes)-1]...)
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "drift guard") {
		t.Fatalf("drift in Suricata EVE types must fail Validate, got %v", err)
	}
	good := testConfig(t)
	gw, err := newGateway(good)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	gw.cfg.SuricataEVETypes = append([]string{"alert"}, routing.SuricataEVENonAlertTypes...)
	if err := gw.validateStartupDriftGuard(); err == nil {
		t.Fatal("startup drift guard must fail closed on extra type")
	}
}

func TestNonBlockingConfigDefaultsPathsUIDsAndSocketFailClosed(t *testing.T) {
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 0
	cfg.RecorderInstanceID = ""
	cfg.GatewayInstanceID = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config with defaults failed: %v", err)
	}
	if cfg.SidebandWindowMS != 50 || cfg.RecorderInstanceID != "rec-01" || cfg.GatewayInstanceID != "gateway-01" {
		t.Fatalf("Validate value-receiver defaults not applied to caller: %+v", cfg)
	}
	emptySideband := testConfig(t)
	emptySideband.SidebandSocket = ""
	if err := emptySideband.Validate(); err == nil {
		t.Fatal("empty sideband_socket must fail Validate")
	}
	badSidebandName := testConfig(t)
	badSidebandName.SidebandSocket = filepath.Join(filepath.Dir(badSidebandName.SidebandSocket), "other.sock")
	if err := badSidebandName.Validate(); err == nil {
		t.Fatal("sideband_socket fixed path/name must fail Validate")
	}
	badPattern := testConfig(t)
	badPattern.Bindings[0].SocketPath = filepath.Join(badPattern.SocketDir, "wrong.sock")
	if err := badPattern.Validate(); err == nil {
		t.Fatal("socket path pattern must fail Validate")
	}
	zeroUID := testConfig(t)
	zeroUID.Bindings[0].PeerUID = 0
	if err := zeroUID.Validate(); err == nil {
		t.Fatal("peer_uid 0 must fail Validate")
	}
	sharedUID := testConfig(t)
	second := sharedUID.Bindings[0]
	second.SourceID = "second"
	second.Stream = "eve"
	second.SocketPath = filepath.Join(sharedUID.SocketDir, "suricata-suri-01-eve.sock")
	second.PeerUID = sharedUID.Bindings[0].PeerUID
	sharedUID.Bindings = append(sharedUID.Bindings, second)
	if err := sharedUID.Validate(); err != nil {
		t.Fatalf("same engine instance streams must share peer_uid: %v", err)
	}
	mismatchedUID := testConfig(t)
	mismatch := mismatchedUID.Bindings[0]
	mismatch.SourceID = "second"
	mismatch.Stream = "eve"
	mismatch.SocketPath = filepath.Join(mismatchedUID.SocketDir, "suricata-suri-01-eve.sock")
	mismatch.PeerUID = mismatchedUID.Bindings[0].PeerUID + 1
	mismatchedUID.Bindings = append(mismatchedUID.Bindings, mismatch)
	if err := mismatchedUID.Validate(); err == nil {
		t.Fatal("same engine instance with different peer_uid must fail Validate")
	}
	overLimit := testConfig(t)
	overLimit.Bindings[0].Limits = routing.Limits{MaxPayloadBytes: routing.DefaultMaxPayloadBytes + 1, MaxFrameBytes: routing.DefaultMaxFrameBytes + 1}
	if err := overLimit.Validate(); err == nil {
		t.Fatal("binding limits above frozen max must fail Validate not clamp")
	}

	// prepareSocketPath must fail closed when stale cleanup errors and must
	// never remove a live socket owned by an unparseable/outside ready marker.
	sockDir := t.TempDir()
	socketPath := filepath.Join(sockDir, "x.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	readyRoot := t.TempDir()
	outsideReady := filepath.Join(t.TempDir(), "outside.ready")
	if err := os.WriteFile(outsideReady, []byte(`{"v":"xbits.socket_ready.v1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := prepareSocketPath(socketPath, outsideReady, readyRoot); err == nil {
		t.Fatal("stale cleanup error must fail closed")
	}
	if _, err := os.Lstat(socketPath); err != nil {
		t.Fatalf("live socket was removed after cleanup error: %v", err)
	}
}

func TestB7GatewaySidebandWiringRealPeerAndStructuredAudit(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	pairerCh := gw.pairer.Register("conn-1", "corr-1", true, "suricata", "alert", base)
	att := sideband.CaptureAttest{
		Schema: sideband.AttestSchemaV1, TransportConnectionID: "conn-1", CorrelationID: "corr-1",
		Disposition: "accepted", OutcomeCode: "CAPTURE_ATTEST_ACCEPTED", Accepted: true,
		PcapState: strPtrString("captured"), PairedAt: "2026-12-14T10:00:01.000Z", Detail: nil, AuditReceipt: "audit:rec:1",
	}
	// Positive: actual observed peer UID equals configured recorder binding.
	gw.deliverSidebandAttestation(cfg.SidebandUID, 1234, att, base.Add(10*time.Millisecond))
	result := <-pairerCh
	if result.Status != "paired" || result.Capture == nil || result.Capture.PcapState != "captured" {
		t.Fatalf("paired result=%+v", result)
	}
	// Negative: forged observed peer UID is rejected using actual peer value,
	// not by echoing config.
	forgedCh := gw.pairer.Register("conn-1", "corr-forged", true, "suricata", "alert", base)
	_ = forgedCh
	gw.deliverSidebandAttestation(cfg.SidebandUID+99, 1234, sideband.CaptureAttest{
		Schema: sideband.AttestSchemaV1, TransportConnectionID: "conn-1", CorrelationID: "corr-forged",
		Disposition: "accepted", OutcomeCode: "CAPTURE_ATTEST_ACCEPTED", Accepted: true,
		PcapState: strPtrString("captured"), PairedAt: "2026-12-14T10:00:01.000Z", Detail: nil, AuditReceipt: "audit:rec:2",
	}, base.Add(11*time.Millisecond))
	counters := gw.pairer.Snapshot().Counters
	if counters["accepted"] != 1 || counters["capture_attest_forged_total"] != 1 {
		t.Fatalf("pairer wiring counters=%v", counters)
	}
	// Structured audit events are exposed in gateway audit buffer/control path
	// and carry contract counter names without a synthetic local receipt.
	deadline := time.Now().Add(time.Second)
	var foundAttest, foundForgedPeer bool
	for time.Now().Before(deadline) {
		for _, event := range gw.recentAuditEvents(64) {
			switch event["event"] {
			case "capture_attest_audit":
				if raw, ok := event["audit"].(sideband.AttestAudit); ok {
					if raw.Counter == "capture_attest_forged_total" && raw.AuditReceipt == "" {
						foundAttest = true
					}
				}
				if raw, ok := event["audit"].(map[string]any); ok {
					if raw["counter"] == "capture_attest_forged_total" && raw["audit_receipt"] == "" {
						foundAttest = true
					}
				}
			case "capture_attest_forged_peer":
				foundForgedPeer = true
			}
		}
		if foundAttest && foundForgedPeer {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !foundAttest || !foundForgedPeer {
		t.Fatalf("missing structured sideband wiring audit: attest=%v forged=%v events=%v", foundAttest, foundForgedPeer, gw.recentAuditEvents(64))
	}
}

func strPtrString(value string) *string { return &value }

func TestB7AlertPairingAsyncDoesNotBlockSourceReadLoop(t *testing.T) {
	cfg := testConfig(t)
	cfg.SidebandWindowMS = 50
	cfg.ControlMetricIntervalMS = 0
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	binding := cfg.Bindings[0]
	openTestScope(t, gw, binding)
	serverConn, clientConn := net.Pipe()
	// Deterministically hold pairing open on a test hook: if the source read
	// loop invoked pairing synchronously, the second frame could never reach
	// the pairing hook while the first is still held. No wall-clock threshold
	// is involved in the non-blocking proof.
	pairingStarted := make(chan struct{}, 2)
	releasePairing := make(chan struct{})
	gw.pairAlertHook = func() {
		pairingStarted <- struct{}{}
		<-releasePairing
	}
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			close(releasePairing)
			_ = clientConn.Close()
			_ = serverConn.Close()
		})
	}
	defer cleanup()
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		_ = gw.handleConnection(context.Background(), &binding, serverConn)
	}()
	writeDone := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			payload := []byte(fmt.Sprintf(`{"event_type":"alert","note":"async-%d"}`, i))
			if _, err := clientConn.Write(append(payload, '\n')); err != nil {
				writeDone <- fmt.Errorf("write alert %d: %w", i, err)
				return
			}
		}
		writeDone <- nil
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-pairingStarted:
		case <-time.After(2 * time.Second):
			t.Fatalf("source read loop blocked on synchronous pairing: only %d/2 frames reached async pairing", i)
		}
	}
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("source read loop did not consume both alert frames while pairing was held")
	}
	cleanup()
	<-handlerDone
	var seqs []int64
	for len(seqs) < 2 {
		item, ok := gw.queues.Dequeue(queue.LaneSuricata)
		if !ok {
			t.Fatalf("async alert enqueue missing after completion: seqs=%v", seqs)
		}
		seqs = append(seqs, item.Seq)
	}
	if len(seqs) != 2 || seqs[0] != 1 || seqs[1] != 2 {
		t.Fatalf("async alert enqueue order/seq mismatch: %v", seqs)
	}
}

func TestPMRecorderInstanceNamingUnifiedWithCaptureGatewayExample(t *testing.T) {
	if defaultRecorderInstanceID != "rec-01" {
		t.Fatalf("gateway defaultRecorderInstanceID=%q want rec-01", defaultRecorderInstanceID)
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "capture-gateway", "deploy", "config.example.json"))
	if err != nil {
		t.Fatalf("read capture-gateway example config: %v", err)
	}
	var raw struct {
		Suppression struct {
			RecorderInstanceID string `json:"recorder_instance_id"`
			GatewaySocket      string `json:"gateway_socket"`
		} `json:"suppression"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Suppression.RecorderInstanceID != defaultRecorderInstanceID {
		t.Fatalf("capture-gateway example recorder_instance_id=%q != gateway default %q", raw.Suppression.RecorderInstanceID, defaultRecorderInstanceID)
	}
	wantSocket := "/run/xbits/sockets/recorder-" + raw.Suppression.RecorderInstanceID + "-suppress_audit.sock"
	if raw.Suppression.GatewaySocket != wantSocket {
		t.Fatalf("gateway_socket=%q want %q (instance_id binding mismatch)", raw.Suppression.GatewaySocket, wantSocket)
	}
}

func TestB6ControlMetricIntervalZeroConsistentDisable(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate must allow 0 (disabled) control_metric_interval_ms: %v", err)
	}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	if gw.cfg.ControlMetricIntervalMS != 0 {
		t.Fatalf("newGateway rewrote ControlMetricIntervalMS=0 to %d; config/validate semantics inconsistent", gw.cfg.ControlMetricIntervalMS)
	}
	if err := gw.openControlScope(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if gw.controlBinding != nil {
		t.Fatal("control metric must be disabled when interval=0")
	}
	negative := testConfig(t)
	negative.ControlMetricIntervalMS = -1
	if err := negative.Validate(); err == nil {
		t.Fatal("negative control_metric_interval_ms must fail Validate")
	}
}

func TestB8NoBrokerFailClosedAndKafkaStateNotPresetOK(t *testing.T) {
	noBroker := testConfig(t)
	noBroker.Kafka.Brokers = nil
	if err := noBroker.Validate(); err == nil || !strings.Contains(err.Error(), "kafka.brokers") {
		t.Fatalf("no broker Validate err=%v", err)
	}
	if _, err := newGateway(noBroker); err == nil {
		t.Fatal("newGateway must reject no-broker production config (no NullProducer fallback)")
	}
	// Production producer is the real KafkaProducer, which starts in unknown
	// state until Probe/Produce succeeds; NullProducer is never wired in.
	gw, err := newGateway(testConfig(t))
	if err != nil {
		t.Fatalf("newGateway with broker: %v", err)
	}
	defer gw.stop()
	if _, isNull := gw.producer.(*producer.NullProducer); isNull {
		t.Fatal("production newGateway must not wire NullProducer")
	}
	if state := gw.producer.Stats().State; state == "ok" {
		t.Fatalf("KafkaProducer must not report ok before connectivity probe: %s", state)
	}
}
