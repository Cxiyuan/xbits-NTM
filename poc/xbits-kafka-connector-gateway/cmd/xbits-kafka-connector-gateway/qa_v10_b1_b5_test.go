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
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/scope"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/state"
)

type scriptedProducer struct {
	mu        sync.Mutex
	calls     int
	failCalls map[int]bool
	attempted []producer.Record
	delivered []producer.Record
}

func (p *scriptedProducer) Produce(_ context.Context, records ...producer.Record) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.attempted = append(p.attempted, records...)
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

func (p *scriptedProducer) attemptedSnapshot() []producer.Record {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]producer.Record(nil), p.attempted...)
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
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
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
	attemptedAfterRetry := scripted.attemptedSnapshot()
	if len(attemptedAfterRetry) != 2 || attemptedAfterRetry[0].IdempotencyKey == "" || attemptedAfterRetry[1].IdempotencyKey == "" {
		t.Fatalf("audit records missing deterministic idempotency key: %+v", attemptedAfterRetry)
	}
	if attemptedAfterRetry[0].IdempotencyKey != "audit-outbox:1:audit-v10-a" ||
		attemptedAfterRetry[1].IdempotencyKey != "audit-outbox:2:audit-v10-b" {
		t.Fatalf("unexpected idempotency keys: %q %q", attemptedAfterRetry[0].IdempotencyKey, attemptedAfterRetry[1].IdempotencyKey)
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
	attempted := scripted.attemptedSnapshot()
	if len(attempted) != 3 || attempted[1].IdempotencyKey != attempted[2].IdempotencyKey {
		t.Fatalf("retry after negative ACK must reuse idempotency key: %+v", attempted)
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
	if _, err := os.Stat(registrationSidecarPath(cfg.StateRoot)); err != nil {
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
	if err := run(); err == nil {
		t.Fatal("--reset-local-state without explicit confirmation must be rejected")
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state", "--confirm-local-state-reset"}
	if err := run(); err == nil {
		t.Fatal("full-loss reset without higher confirmed epoch must be rejected")
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "8"}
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
	if err != nil || result.FailClosed || result.Epoch != 8 {
		t.Fatalf("open after manual reset result=%+v err=%v", result, err)
	}
}

func writeCLIConfig(t *testing.T, cfg *Config) string {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "gateway-config.json")
	data, err := json.Marshal(*cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestV10B1bInitRejectsExistingTracesAndResetPreservesAuditProgress(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	cfg.Bindings = []routing.SourceBinding{{
		SourceID: "recorder-suppress-audit", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "recorder", Stream: "suppress_audit", PayloadSchemaVersion: "xbits.suppress_audit.v1",
		InstanceID: "rec-01", CapturePointID: "cp-review-01",
		Framing:    routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"), PeerUID: 1001,
	}}
	configPath := writeCLIConfig(t, &cfg)
	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--init-local-state"}
	if err := run(); err != nil {
		t.Fatalf("init: %v", err)
	}
	now := time.Now().UTC()
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestGateway(t, gw)
	key := scopeKeyForBinding(cfg.Bindings[0])
	if _, err := gw.scopes.OpenScope(key, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := gw.scopes.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gw.scopes.NextSeq(key, "conn-1", now); err != nil {
		t.Fatal(err)
	}
	// Persist progress and one accepted+published audit outbox record.
	if err := gw.stateStore.RecordProgress(cfg.ProbeID, cfg.Iface, "recorder", "rec-01", "suppress_audit", "xbits.control", 7, 1, now); err != nil {
		t.Fatal(err)
	}
	if err := gw.admitFrame(context.Background(), &cfg.Bindings[0], ingressFrameForTest(validAuditPayload("audit-b1b-1", "22222222-2222-4222-8222-222222222222")), "conn-1"); err != nil {
		t.Fatal(err)
	}
	gw.producer = &scriptedProducer{}
	if err := gw.flushAudit(context.Background()); err != nil {
		t.Fatal(err)
	}
	gw.stop()
	// Delete only init.anchor: OpenScope must fail closed and --init must not
	// overwrite progress/audit-progress/outbox.
	if err := os.Remove(state.InitAnchorPath(cfg.StateRoot)); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--init-local-state"}
	if err := run(); err == nil {
		t.Fatal("--init-local-state must reject when existing progress/outbox/sidecar traces exist")
	}
	apBefore, found, err := state.LoadAuditProgress(cfg.StateRoot)
	if err != nil || !found || apBefore.Cursor != 1 || apBefore.Published != 1 {
		t.Fatalf("rejected init changed audit progress: %+v found=%v err=%v", apBefore, found, err)
	}
	outboxBefore, err := state.OpenOutbox(cfg.StateRoot)
	if err != nil || outboxBefore.Pending() != 0 || len(outboxBefore.Entries()) != 1 {
		t.Fatalf("rejected init changed outbox: pending=%d entries=%d err=%v", outboxBefore.Pending(), len(outboxBefore.Entries()), err)
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state"}
	if err := run(); err == nil {
		t.Fatal("reset must require explicit --confirm-local-state-reset")
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state", "--confirm-local-state-reset"}
	if err := run(); err != nil {
		t.Fatalf("confirmed reset with preserved persistent history: %v", err)
	}
	if err := state.VerifyStateFiles(cfg.StateRoot); err != nil {
		t.Fatalf("state after reset: %v", err)
	}
	apAfter, found, err := state.LoadAuditProgress(cfg.StateRoot)
	if err != nil || !found || apAfter.Cursor != 1 || apAfter.Published != 1 {
		t.Fatalf("reset cleared audit cursor/published: %+v found=%v err=%v", apAfter, found, err)
	}
	outboxAfter, err := state.OpenOutbox(cfg.StateRoot)
	if err != nil || len(outboxAfter.Entries()) != 1 || outboxAfter.Pending() != 0 {
		t.Fatalf("reset cleared audit outbox: entries=%d pending=%d err=%v", len(outboxAfter.Entries()), outboxAfter.Pending(), err)
	}
	progress, found, err := state.LoadProgress(cfg.StateRoot)
	if err != nil || !found || len(progress.Entries) != 1 || progress.Entries[0].LastSeq != 1 {
		t.Fatalf("reset cleared progress: %+v found=%v err=%v", progress, found, err)
	}
	restarted, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("restart after reset: %v", err)
	}
	defer restarted.stop()
	initializeTestGateway(t, restarted)
	result, err := restarted.scopes.OpenScope(key, 7, time.Now().UTC())
	if err != nil || result.FailClosed || result.Epoch != 8 || result.LastSeq != 0 {
		t.Fatalf("restart after reset open=%+v err=%v", result, err)
	}
	if err := restarted.scopes.Acquire(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	if epoch, seq, err := restarted.scopes.NextSeq(key, "conn-2", time.Now().UTC()); err != nil || epoch != 8 || seq != 1 {
		t.Fatalf("after reset next seq epoch=%d seq=%d err=%v (old epoch 7 reused?)", epoch, seq, err)
	}
}

func TestV10B1aCLIFullLossResetRequiresHigherEpoch(t *testing.T) {
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	cfg.Bindings = []routing.SourceBinding{{
		SourceID: "recorder-suppress-audit", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
		Engine: "recorder", Stream: "suppress_audit", PayloadSchemaVersion: "xbits.suppress_audit.v1",
		InstanceID: "rec-01", CapturePointID: "cp-review-01",
		Framing:    routing.FramingLengthPrefixU32BE,
		SocketPath: filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"), PeerUID: 1001,
	}}
	configPath := writeCLIConfig(t, &cfg)
	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--init-local-state"}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestGateway(t, gw)
	key := scopeKeyForBinding(cfg.Bindings[0])
	if _, err := gw.scopes.OpenScope(key, 7, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := gw.scopes.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gw.scopes.NextSeq(key, "conn-1", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	gw.stop()
	// Full local-state/high-water loss while the registration sidecar in
	// state_root survives as the persistent epoch floor anchor.
	clearStateExceptRegistration := func() {
		for _, dir := range []string{cfg.CheckpointRoot, cfg.EpochHighWaterRoot} {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		}
		entries, err := os.ReadDir(cfg.StateRoot)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() == registrationSidecarFile {
				continue
			}
			if err := os.RemoveAll(filepath.Join(cfg.StateRoot, entry.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	clearStateExceptRegistration()
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state", "--confirm-local-state-reset"}
	if err := run(); err == nil {
		t.Fatal("full-loss reset configured=7 must be rejected without higher --reset-epoch")
	}
	if _, err := os.Stat(state.InitAnchorPath(cfg.StateRoot)); !os.IsNotExist(err) {
		t.Fatalf("rejected reset mutated/recreated init anchor: err=%v", err)
	}
	if marker, found, readErr := readRegistrationSidecar(cfg.StateRoot); readErr != nil || !found || marker.LastEpoch != 7 {
		t.Fatalf("rejected reset mutated sidecar: marker=%+v found=%v err=%v", marker, found, readErr)
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "7"}
	if err := run(); err == nil {
		t.Fatal("full-loss reset with --reset-epoch 7 must be rejected")
	}
	if _, err := os.Stat(state.InitAnchorPath(cfg.StateRoot)); !os.IsNotExist(err) {
		t.Fatalf("rejected --reset-epoch 7 mutated/recreated init anchor: err=%v", err)
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "8"}
	if err := run(); err != nil {
		t.Fatalf("full-loss confirmed higher epoch reset: %v", err)
	}
	cpPath, _ := scope.CheckpointPath(cfg.CheckpointRoot, "recorder", "rec-01", "suppress_audit")
	cp, err := scope.LoadCheckpoint(cpPath)
	if err != nil || cp.Epoch != 8 || cp.LastSeq != 0 {
		t.Fatalf("reset checkpoint=%+v err=%v want epoch 8 seq 0 (old epoch 7/seq1 must not be reused)", cp, err)
	}
	anchor, found, err := state.ReadScopeAnchor(cfg.StateRoot, key.Engine, key.InstanceID, key.Stream)
	if err != nil || !found || !anchor.LostHighWater || anchor.LastEpoch != 8 {
		t.Fatalf("lost high-water fact missing after full-loss reset: anchor=%+v found=%v err=%v", anchor, found, err)
	}
	if marker, found, readErr := readRegistrationSidecar(cfg.StateRoot); readErr != nil || !found || marker.LastEpoch != 8 {
		t.Fatalf("sidecar did not record last actual epoch 8: marker=%+v found=%v err=%v", marker, found, readErr)
	}
	// Simulate Seq 8/1 already sent, then full loss again: resubmitting
	// --reset-epoch 8 must be rejected with floor 8 and must not mutate state;
	// only a strictly higher confirmed epoch 9 succeeds.
	gw2, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestGateway(t, gw2)
	if _, err := gw2.scopes.OpenScope(key, 7, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := gw2.scopes.Acquire(key, "conn-r2"); err != nil {
		t.Fatal(err)
	}
	if epoch, seq, err := gw2.scopes.NextSeq(key, "conn-r2", time.Now().UTC()); err != nil || epoch != 8 || seq != 1 {
		t.Fatalf("pre-repeat seq epoch=%d seq=%d err=%v", epoch, seq, err)
	}
	gw2.stop()
	clearStateExceptRegistration()
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "8"}
	if err := run(); err == nil || !strings.Contains(err.Error(), "prior floor 8") {
		t.Fatalf("repeat full-loss reset with --reset-epoch 8 err=%v want floor 8 rejection", err)
	}
	if _, err := os.Stat(state.InitAnchorPath(cfg.StateRoot)); !os.IsNotExist(err) {
		t.Fatalf("rejected repeat reset mutated/recreated init anchor: err=%v", err)
	}
	if marker, found, readErr := readRegistrationSidecar(cfg.StateRoot); readErr != nil || !found || marker.LastEpoch != 8 {
		t.Fatalf("rejected repeat reset changed sidecar: marker=%+v found=%v err=%v", marker, found, readErr)
	}
	os.Args = []string{"xbits-kafka-connector-gateway", "--config", configPath, "--reset-local-state", "--confirm-local-state-reset", "--reset-epoch", "9"}
	if err := run(); err != nil {
		t.Fatalf("repeat full-loss reset with higher epoch 9: %v", err)
	}
	cp9, err := scope.LoadCheckpoint(cpPath)
	if err != nil || cp9.Epoch != 9 || cp9.LastSeq != 0 {
		t.Fatalf("repeat reset checkpoint=%+v err=%v want epoch 9 seq 0", cp9, err)
	}
	if marker, found, readErr := readRegistrationSidecar(cfg.StateRoot); readErr != nil || !found || marker.LastEpoch != 9 {
		t.Fatalf("sidecar after repeat reset marker=%+v found=%v err=%v want last_epoch 9", marker, found, readErr)
	}
}

func TestV10Minor5AuditLedgerFailureRollsBackQueuedMarker(t *testing.T) {
	cfg, gw, binding := newRecorderGateway(t)
	defer gw.stop()
	key := scopeKeyForBinding(binding)
	ledgerPath := filepath.Join(cfg.StateRoot, "audit-outbox.jsonl")
	if err := os.Remove(ledgerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ledgerPath, 0o700); err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = gw.handleConnection(context.Background(), &binding, server)
	}()
	if _, err := client.Write(encodeLP(ingress.AuditAckCapabilityPayload())); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(encodeLP(validAuditPayload("audit-rollback", "22222222-2222-4222-8222-222222222222"))); err != nil {
		t.Fatal(err)
	}
	payload := readLP(t, client, 2*time.Second)
	var ack map[string]any
	if err := json.Unmarshal(payload, &ack); err != nil {
		t.Fatal(err)
	}
	if ack["accepted"] != false || ack["audit_acked"] != false || ack["reason"] != "audit_ledger_write_failed" {
		t.Fatalf("ledger append failure ACK mismatch: %v", ack)
	}
	_ = client.Close()
	<-done
	if _, ok := gw.queues.Dequeue("control"); ok {
		t.Fatal("ledger append failure left a stale queued suppress_audit marker")
	}
	if status, _ := gw.scopes.Status(key); status.LastSeq != 1 {
		t.Fatalf("ledger append failure must keep seq consumed without reuse: %+v", status)
	}
	if st := gw.auditOutboxSnapshot(); st["pending"].(int) != 0 || st["cursor"].(uint64) != 0 || st["published"].(uint64) != 0 {
		t.Fatalf("rejected audit must not enter outbox: %v", st)
	}
	// Restore ledger path and confirm a subsequent valid audit gets next seq
	// and only that audit is flushed with an idempotency key.
	if err := os.Remove(ledgerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// In-memory ledger remains empty after failed append; reopen state outbox
	// by reloading gateway state is not needed because append failed before
	// adding an entry.
	server2, client2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		_ = gw.handleConnection(context.Background(), &binding, server2)
	}()
	if _, err := client2.Write(encodeLP(ingress.AuditAckCapabilityPayload())); err != nil {
		t.Fatal(err)
	}
	if _, err := client2.Write(encodeLP(validAuditPayload("audit-after-rollback", "22222222-2222-4222-8222-222222222223"))); err != nil {
		t.Fatal(err)
	}
	payload2 := readLP(t, client2, 2*time.Second)
	var ack2 map[string]any
	if err := json.Unmarshal(payload2, &ack2); err != nil {
		t.Fatal(err)
	}
	if ack2["accepted"] != true || ack2["audit_acked"] != true {
		t.Fatalf("subsequent audit not accepted: %v", ack2)
	}
	if seq, _ := ack2["seq"].(float64); seq != 2 {
		t.Fatalf("subsequent audit seq=%v want 2 (seq 1 must not be reused)", ack2["seq"])
	}
	_ = client2.Close()
	<-done2
	marker, ok := gw.queues.Dequeue("control")
	if !ok || marker.Seq != 2 {
		t.Fatalf("expected only the accepted audit marker seq=2, got %+v ok=%v", marker, ok)
	}
	scripted := &scriptedProducer{}
	gw.producer = scripted
	if err := gw.flushAudit(context.Background()); err != nil {
		t.Fatalf("flush accepted audit: %v", err)
	}
	attempted := scripted.attemptedSnapshot()
	if len(attempted) != 1 || !strings.Contains(string(attempted[0].Value), "audit-after-rollback") || attempted[0].IdempotencyKey == "" {
		t.Fatalf("flush produced wrong set: %+v", attempted)
	}
}
