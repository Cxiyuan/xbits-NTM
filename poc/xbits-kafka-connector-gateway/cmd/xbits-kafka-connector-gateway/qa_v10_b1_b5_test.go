package main

import (
	"context"
	"encoding/json"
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
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/state"
)

type scriptedProducer struct {
	mu        sync.Mutex
	calls     int
	failCalls map[int]bool
	delivered []producer.Record
}

func (p *scriptedProducer) Produce(_ context.Context, records ...producer.Record) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.failCalls[p.calls] {
		return os.ErrDeadlineExceeded
	}
	p.delivered = append(p.delivered, records...)
	return nil
}
func (p *scriptedProducer) Stats() producer.Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return producer.Stats{State: "ok", Produced: uint64(len(p.delivered)), Failed: uint64(len(p.failCalls))}
}
func (p *scriptedProducer) Close() error { return nil }

func (p *scriptedProducer) snapshot() (int, []producer.Record) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls, append([]producer.Record(nil), p.delivered...)
}

func newRecorderGateway(t *testing.T) (Config, *gateway, routing.SourceBinding) {
	t.Helper()
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	cfg.SidebandWindowMS = 10
	cfg.Bindings = []routing.SourceBinding{{
		SourceID: "recorder-suppress-audit", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "recorder", Stream: "suppress_audit", PayloadSchemaVersion: "xbits.suppress_audit.v1",
		InstanceID: "rec-01", CapturePointID: "cp-review-01",
		Framing:    routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"), PeerUID: 1001,
	}}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestGateway(t, gw)
	key := scopeKeyForBinding(cfg.Bindings[0])
	if _, err := gw.scopes.OpenScope(key, 7, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	return cfg, gw, cfg.Bindings[0]
}

func ingressFrameForTest(payload []byte) *ingress.Frame { return &ingress.Frame{Payload: payload} }

func TestV10B5StrictValidatorRejectsBadAuditBeforeAckAndSeq(t *testing.T) {
	_, gw, binding := newRecorderGateway(t)
	defer gw.stop()
	key := scopeKeyForBinding(binding)
	valid := string(validAuditPayload("audit-v10-1", "22222222-2222-4222-8222-222222222222"))
	badPayloads := []string{
		strings.Replace(valid, `"sid":2100101,"rev":1`, `"sid":9000001,"rev":0`, 1),
		strings.Replace(valid, `"sid":2100101,"rev":1`, `"sid":0,"rev":1`, 1),
		strings.Replace(valid, `"reason_code":"R_FALSE_POSITIVE_WEB_SCANNER"`, `"reason_code":"R_HEADER_REDACTION_FAILED"`, 1),
		strings.Replace(valid, `"reason_code":"R_FALSE_POSITIVE_WEB_SCANNER"`, `"reason_code":"R_SELF_INVENTED"`, 1),
		strings.Replace(valid, `"action":"applied"`, `"action":"invented_action"`, 1),
		strings.Replace(valid, `"outcome_code":"S1_APPLIED"`, `"outcome_code":"SUP_INVENTED"`, 1),
		strings.Replace(valid, `"timestamp":"2026-12-14T10:00:00Z"`, `"timestamp":""`, 1),
		strings.Replace(valid, `"timestamp":"2026-12-14T10:00:00Z"`, `"unavailable_reasons":{"timestamp":"R_FIELD_NOT_APPLICABLE"},"timestamp":""`, 1),
		"{malformed",
		valid + " trailing",
	}
	for i, payload := range badPayloads {
		_, _, _, _, rejected, err := gw.prepareFrame(&binding, ingressFrameForTest([]byte(payload)), "recorder-conn")
		if err != nil {
			t.Fatalf("bad payload %d prepareFrame error: %v", i, err)
		}
		if rejected == nil || rejected.Accepted || rejected.AuditAcked || rejected.Reason != "audit_validation_failed" {
			t.Fatalf("bad payload %d not rejected by strict validator: %+v", i, rejected)
		}
	}
	if status, ok := gw.scopes.Status(key); !ok || status.LastSeq != 0 {
		t.Fatalf("invalid audit consumed seq: status=%+v ok=%v", status, ok)
	}
	if gw.metrics.auditRejectedTotal != int64(len(badPayloads)) || gw.metrics.auditAcceptedTotal != 0 {
		t.Fatalf("audit rejection counters accepted=%d rejected=%d", gw.metrics.auditAcceptedTotal, gw.metrics.auditRejectedTotal)
	}
}

func TestV10B5AuditAckFalseOnMalformedFrameOverConnection(t *testing.T) {
	_, gw, binding := newRecorderGateway(t)
	defer gw.stop()
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = gw.handleConnection(context.Background(), &binding, server)
	}()
	bad := []byte(strings.Replace(string(validAuditPayload("audit-bad", "22222222-2222-4222-8222-222222222222")), `"timestamp":"2026-12-14T10:00:00Z"`, `"timestamp":""`, 1))
	if _, err := client.Write(encodeLP(ingress.AuditAckCapabilityPayload())); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(encodeLP(bad)); err != nil {
		t.Fatal(err)
	}
	payload := readLP(t, client, 2*time.Second)
	var ack map[string]any
	if err := json.Unmarshal(payload, &ack); err != nil {
		t.Fatal(err)
	}
	if ack["audit_acked"] != false || ack["accepted"] != false || ack["reason"] != "audit_validation_failed" {
		t.Fatalf("malformed suppress_audit ACK mismatch: %v", ack)
	}
	if seq, _ := ack["seq"].(float64); seq != 0 {
		t.Fatalf("malformed audit must not consume/ack seq: %v", ack)
	}
	_ = client.Close()
	<-done
	if status, _ := gw.scopes.Status(scopeKeyForBinding(binding)); status.LastSeq != 0 {
		t.Fatalf("malformed frame consumed seq: %+v", status)
	}
}

func TestV10B5FlushAuditPositiveAckOnlyNegativeRetryAndRestart(t *testing.T) {
	cfg, gw, binding := newRecorderGateway(t)
	if err := gw.scopes.Acquire(scopeKeyForBinding(binding), "recorder-conn"); err != nil {
		t.Fatal(err)
	}
	scripted := &scriptedProducer{}
	gw.producer = scripted
	ctx := context.Background()
	now := time.Now().UTC()
	_ = now
	if err := gw.admitFrame(ctx, &binding, ingressFrameForTest(validAuditPayload("audit-v10-a", "22222222-2222-4222-8222-222222222222")), "recorder-conn"); err != nil {
		t.Fatal(err)
	}
	if err := gw.admitFrame(ctx, &binding, ingressFrameForTest(validAuditPayload("audit-v10-b", "22222222-2222-4222-8222-222222222223")), "recorder-conn"); err != nil {
		t.Fatal(err)
	}
	// admitted audit markers are queued but flushAudit drives the durable outbox.
	for {
		if _, ok := gw.queues.Dequeue("control"); !ok {
			break
		}
	}
	if st := gw.auditOutboxSnapshot(); st["pending"].(int) != 2 || st["cursor"].(uint64) != 0 || st["published"].(uint64) != 0 {
		t.Fatalf("initial outbox state=%v", st)
	}
	scripted.failCalls = map[int]bool{2: true}
	if err := gw.flushAudit(ctx); err == nil {
		t.Fatal("negative ACK must return error")
	}
	st := gw.auditOutboxSnapshot()
	if st["cursor"].(uint64) != 1 || st["published"].(uint64) != 1 || st["failed"].(uint64) != 1 || st["pending"].(int) != 1 {
		t.Fatalf("negative ACK advanced cursor/published or dropped audit: %v", st)
	}
	calls, delivered := scripted.snapshot()
	if calls != 2 || len(delivered) != 1 {
		t.Fatalf("before retry calls=%d delivered=%d", calls, len(delivered))
	}
	firstEvent, err := envelope.ParseEvent(delivered[0].Value)
	if err != nil || !strings.Contains(firstEvent.Payload, "audit-v10-a") {
		t.Fatalf("first delivered envelope mismatch: %+v err=%v", firstEvent, err)
	}

	if err := gw.flushAudit(ctx); err != nil {
		t.Fatalf("retry flush failed: %v", err)
	}
	st = gw.auditOutboxSnapshot()
	if st["cursor"].(uint64) != 2 || st["published"].(uint64) != 2 || st["failed"].(uint64) != 1 || st["pending"].(int) != 0 {
		t.Fatalf("retry stats=%v", st)
	}
	calls, delivered = scripted.snapshot()
	if calls != 3 || len(delivered) != 2 {
		t.Fatalf("after retry calls=%d delivered=%d", calls, len(delivered))
	}
	secondEvent, _ := envelope.ParseEvent(delivered[1].Value)
	if !strings.Contains(secondEvent.Payload, "audit-v10-b") {
		t.Fatalf("second delivered envelope payload=%s", secondEvent.Payload)
	}

	// Add one more pending audit then restart: the durable ledger recovers
	// cursor/published/failed and retries the pending record without loss.
	if err := gw.admitFrame(ctx, &binding, ingressFrameForTest(validAuditPayload("audit-v10-c", "22222222-2222-4222-8222-222222222224")), "recorder-conn"); err != nil {
		t.Fatal(err)
	}
	gw.recordAuditEvent("v10_custom_audit_op", map[string]any{"detail": "persisted"})
	gw.stop()

	restarted, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("restart gateway: %v", err)
	}
	defer restarted.stop()
	if err := restarted.ensureStateLoaded(); err != nil {
		t.Fatalf("restart state load: %v", err)
	}
	st = restarted.auditOutboxSnapshot()
	if st["cursor"].(uint64) != 2 || st["published"].(uint64) != 2 || st["failed"].(uint64) != 1 || st["pending"].(int) != 1 {
		t.Fatalf("restart outbox state=%v", st)
	}
	foundAudit := false
	for _, event := range restarted.recentAuditEvents(64) {
		if event["event"] == "v10_custom_audit_op" {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("gateway audit ledger restart recovery missing event: %v", restarted.recentAuditEvents(64))
	}
	scripted2 := &scriptedProducer{}
	restarted.producer = scripted2
	if err := restarted.flushAudit(ctx); err != nil {
		t.Fatalf("restart flush pending audit: %v", err)
	}
	st = restarted.auditOutboxSnapshot()
	if st["cursor"].(uint64) != 3 || st["published"].(uint64) != 3 || st["failed"].(uint64) != 1 || st["pending"].(int) != 0 {
		t.Fatalf("post-restart flush state=%v", st)
	}
}

func TestV10B5CorruptLocalStateFailsClosedAndManualResetCLI(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	cfg.Bindings = []routing.SourceBinding{{
		SourceID: "recorder-suppress-audit", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "recorder", Stream: "suppress_audit", PayloadSchemaVersion: "xbits.suppress_audit.v1",
		InstanceID: "rec-01", CapturePointID: "cp-review-01",
		Framing:    routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"), PeerUID: 1001,
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "gateway-config.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--init-local-state"}
	if err := run(); err != nil {
		t.Fatalf("--init-local-state: %v", err)
	}
	if err := state.VerifyStateFiles(cfg.StateRoot); err != nil {
		t.Fatalf("state after init: %v", err)
	}
	if _, err := os.Stat(registrationSidecarPath(configPath)); err != nil {
		t.Fatalf("registration sidecar missing: %v", err)
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--init-local-state"}
	if err := run(); err == nil {
		t.Fatal("second --init-local-state must be rejected as already initialized")
	}
	// Lose progress state after init -> startup fail-closed, manual reset repairs.
	if err := os.Remove(state.ProgressPath(cfg.StateRoot)); err != nil {
		t.Fatal(err)
	}
	if _, err := newGateway(cfg); err == nil {
		t.Fatal("missing persistent progress after init must fail closed at startup")
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state"}
	if err := run(); err != nil {
		t.Fatalf("--reset-local-state: %v", err)
	}
	if err := state.VerifyStateFiles(cfg.StateRoot); err != nil {
		t.Fatalf("state after manual reset: %v", err)
	}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("newGateway after reset: %v", err)
	}
	defer gw.stop()
	initializeTestGateway(t, gw)
	result, err := gw.scopes.OpenScope(scopeKeyForBinding(cfg.Bindings[0]), cfg.InitialEpoch, time.Now().UTC())
	if err != nil || result.FailClosed {
		t.Fatalf("open after manual reset result=%+v err=%v", result, err)
	}
}
