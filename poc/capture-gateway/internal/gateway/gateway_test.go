package gateway

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consumer"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/metrics"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/reconciliation"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/source"
)

func TestDefaultSkeletonStartsWithoutInterface(t *testing.T) {
	cfg := config.Default()
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled, Version: "test", Commit: "abc"})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer service.Stop()
	status := service.Status()
	if status.State != StateDisabled || !status.Ready {
		t.Fatalf("status = %s ready=%v, want DISABLED/true", status.State, status.Ready)
	}
	if status.Capture.StartedAt == nil {
		t.Fatal("started_at is nil")
	}
	capabilities := service.Capabilities()
	if capabilities.Fanout.CrossEngineFanout || !capabilities.Fanout.PerEngineSocket {
		t.Fatalf("fanout capability = %+v", capabilities.Fanout)
	}
	if capabilities.Filter.RawBPFExternalAPI {
		t.Fatal("raw BPF was advertised")
	}
}

func TestMockModeStartsThreeIndependentConsumers(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceMock
	cfg.Capture.Profile = config.ProfileMock
	service, err := New(Options{Config: cfg, SourceMode: config.SourceMock, Version: "test", Commit: "abc"})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer service.Stop()
	status := service.Status()
	states := make(map[string]string, len(status.Feeds))
	for _, item := range status.Feeds {
		states[item.FeedID] = string(item.State)
	}
	for _, id := range []string{"suricata", "zeek", "ndpi"} {
		if states[id] != "READY" {
			t.Fatalf("mock consumer %s state = %s, want READY", id, states[id])
		}
	}
	if states["recorder"] != "CONFIGURED" {
		t.Fatalf("recorder state = %s, want CONFIGURED", states["recorder"])
	}
	metrics := service.Metrics()
	revision := metrics.RuleRevision
	if revision != nil {
		t.Fatalf("unexpected rule revision before a filter is applied: %d", *revision)
	}
	if metrics.Capture.NWritten.IsKnown() {
		t.Fatal("recorder output was fabricated as known")
	}
}

func TestDuplicateFanoutFailsOnlyAffectedFeeds(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceMock
	cfg.Capture.Profile = config.ProfileMock
	cfg.FanoutProfiles[config.ProfileMock]["zeek"] = 199
	service, err := New(Options{Config: cfg, SourceMode: config.SourceMock})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer service.Stop()
	status := service.Status()
	states := make(map[string]string, len(status.Feeds))
	failures := make(map[string]string, len(status.Feeds))
	for _, item := range status.Feeds {
		states[item.FeedID] = string(item.State)
		if item.Failure != nil {
			failures[item.FeedID] = item.Failure.Code
		}
	}
	if states["suricata"] != "FAILED" || states["zeek"] != "FAILED" {
		t.Fatalf("duplicate feeds states = %s/%s, want FAILED/FAILED", states["suricata"], states["zeek"])
	}
	if failures["suricata"] != "fanout_id_duplicate" || failures["zeek"] != "fanout_id_duplicate" {
		t.Fatalf("failure codes = %#v", failures)
	}
	for _, item := range status.Feeds {
		if item.FeedID == "suricata" || item.FeedID == "zeek" {
			if item.Failure == nil || *item.ConfiguredFanoutID != 199 || len(item.Failure.Conflicts) != 2 {
				t.Fatalf("duplicate failure does not name id and owners: %+v", item)
			}
		}
	}
	if states["ndpi"] != "READY" {
		t.Fatalf("unaffected feed state = %s, want READY", states["ndpi"])
	}
	if status.State != StateDegraded {
		t.Fatalf("capture state = %s, want DEGRADED", status.State)
	}
}

func TestManagedFanoutConflictFailsFeedWithOwner(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceMock
	cfg.Capture.Profile = config.ProfileMock
	service, err := New(Options{
		Config:         cfg,
		SourceMode:     config.SourceMock,
		ManagedSockets: []config.ManagedSocket{{FeedID: "external-engine", FanoutID: 199}},
	})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer service.Stop()
	for _, item := range service.Status().Feeds {
		if item.FeedID != "suricata" {
			continue
		}
		if item.State != "FAILED" || item.Failure == nil || item.Failure.Code != "fanout_id_in_use" {
			t.Fatalf("suricata did not fail with in_use: %+v", item)
		}
		if len(item.Failure.Conflicts) != 1 || item.Failure.Conflicts[0] != "external-engine" {
			t.Fatalf("failure owner = %#v", item.Failure.Conflicts)
		}
		return
	}
	t.Fatal("suricata feed missing")
}

func TestExplicitLiveModeFailsWithoutFakingSuccess(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceAFPacket
	cfg.Capture.Interface = "definitely-not-an-interface"
	service, err := New(Options{Config: cfg, SourceMode: config.SourceAFPacket})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer service.Stop()
	status := service.Status()
	if status.State != StateFailed || status.Ready {
		t.Fatalf("status = %s ready=%v, want FAILED/false", status.State, status.Ready)
	}
	for _, item := range status.Feeds {
		if item.Engine == config.EngineRecorder {
			continue
		}
		if item.State != "FAILED" || !strings.Contains(item.LastError, "af_packet interface") {
			t.Fatalf("feed %s did not expose explicit failure: %+v", item.FeedID, item)
		}
	}
}

func TestRecordStreamStatsSeparatesOfferedDeliveredAndDropDelta(t *testing.T) {
	gateway := &Gateway{statsLast: make(map[string]source.StreamStats)}
	gateway.recordStreamStats("suricata", source.StreamStats{Known: true, OfferedKnown: true, DeliveredKnown: true})
	capture := gateway.metrics.Capture()
	if !capture.NSent.IsKnown() || capture.NSent.Value() != 0 {
		t.Fatalf("n_sent = %+v, want known 0", capture.NSent)
	}
	if !capture.NReceived.IsKnown() || capture.NReceived.Value() != 0 {
		t.Fatalf("n_received = %+v, want known 0", capture.NReceived)
	}
	if !capture.RingDrops.IsKnown() || capture.RingDrops.Value() != 0 {
		t.Fatalf("ring_drops = %+v, want known 0", capture.RingDrops)
	}

	gateway.recordStreamStats("suricata", source.StreamStats{
		Offered: 100, Delivered: 90, Drops: 5, Known: true, OfferedKnown: true, DeliveredKnown: true,
	})
	capture = gateway.metrics.Capture()
	if capture.NSent.Value() != 100 || capture.NReceived.Value() != 90 || capture.RingDrops.Value() != 5 {
		t.Fatalf("counters = sent:%d received:%d drops:%d, want 100/90/5", capture.NSent.Value(), capture.NReceived.Value(), capture.RingDrops.Value())
	}

	// Drop happens between two observations: the delta must still be counted.
	gateway.recordStreamStats("suricata", source.StreamStats{
		Offered: 120, Delivered: 115, Drops: 10, Known: true, OfferedKnown: true, DeliveredKnown: true,
	})
	capture = gateway.metrics.Capture()
	if capture.NSent.Value() != 120 || capture.NReceived.Value() != 115 || capture.RingDrops.Value() != 10 {
		t.Fatalf("counters = sent:%d received:%d drops:%d, want 120/115/10", capture.NSent.Value(), capture.NReceived.Value(), capture.RingDrops.Value())
	}
	if capture.NSent.Value() == capture.NReceived.Value() {
		t.Fatal("n_sent and n_received were collapsed to the same observation")
	}
}

func TestLiveOfferedUnknownKeepsNSentNull(t *testing.T) {
	gateway := &Gateway{statsLast: make(map[string]source.StreamStats)}
	gateway.recordStreamStats("suricata", source.StreamStats{
		Delivered: 10, Drops: 2, Known: true, OfferedKnown: false, DeliveredKnown: true,
	})
	capture := gateway.metrics.Capture()
	if capture.NSent.IsKnown() {
		t.Fatalf("live n_sent = %+v, want null/unknown", capture.NSent)
	}
	if !capture.NReceived.IsKnown() || capture.NReceived.Value() != 10 {
		t.Fatalf("n_received = %+v, want known 10", capture.NReceived)
	}
	if !capture.RingDrops.IsKnown() || capture.RingDrops.Value() != 2 {
		t.Fatalf("ring_drops = %+v, want known 2", capture.RingDrops)
	}
}

func TestCounterResetDiscardsNegativeDelta(t *testing.T) {
	item, err := feed.New("suricata", 8)
	if err != nil {
		t.Fatalf("new feed: %v", err)
	}
	gateway := &Gateway{
		statsLast: make(map[string]source.StreamStats),
		feeds:     map[string]*feed.Feed{"suricata": item},
	}
	gateway.recordStreamStats("suricata", source.StreamStats{
		Offered: 100, Delivered: 90, Drops: 5, Known: true, OfferedKnown: true, DeliveredKnown: true,
	})
	gateway.recordStreamStats("suricata", source.StreamStats{
		Offered: 80, Delivered: 70, Drops: 4, Known: true, OfferedKnown: true, DeliveredKnown: true,
	})
	capture := gateway.metrics.Capture()
	if !gateway.counterReset {
		t.Fatal("counter_reset was not set")
	}
	if capture.NSent.Value() != 100 || capture.NReceived.Value() != 90 || capture.RingDrops.Value() != 5 {
		t.Fatalf("counters regressed during reset: %+v", capture)
	}
	if item.Snapshot().CounterResets != 1 {
		t.Fatalf("feed counter_resets = %d, want 1", item.Snapshot().CounterResets)
	}
}

func TestFeedRestartIncrementsEpochAndResetsCounters(t *testing.T) {
	item, err := feed.New("suricata", 8)
	if err != nil {
		t.Fatalf("new feed: %v", err)
	}
	item.RecordReceived()
	item.RecordIngested()
	item.RecordRestart()
	snapshot := item.Snapshot()
	if snapshot.Epoch != 2 || snapshot.RestartCount != 1 || snapshot.NReceived != 0 || snapshot.NIngested != 0 {
		t.Fatalf("restart snapshot = %+v, want epoch 2, restart 1, counters 0", snapshot)
	}
}

type oneFrameStream struct {
	sent bool
}

func (s *oneFrameStream) Next(ctx context.Context) (feed.Frame, error) {
	if !s.sent {
		s.sent = true
		return feed.Frame{Data: []byte("x"), Sequence: 0}, nil
	}
	<-ctx.Done()
	return feed.Frame{}, ctx.Err()
}

func (s *oneFrameStream) Close() error { return nil }

func TestUnknownSourceStatsLeavesNSentNull(t *testing.T) {
	item, err := feed.New("suricata", 1)
	if err != nil {
		t.Fatalf("new feed: %v", err)
	}
	if err := item.Start(); err != nil {
		t.Fatalf("start feed: %v", err)
	}
	if err := item.Ready(); err != nil {
		t.Fatalf("ready feed: %v", err)
	}
	gateway := &Gateway{metrics: metrics.Store{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		gateway.runStream(ctx, item, &oneFrameStream{})
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for {
		capture := gateway.metrics.Capture()
		if capture.NReceived.IsKnown() && capture.NReceived.Value() == 1 {
			if capture.NSent.IsKnown() {
				t.Fatalf("n_sent = %+v, want null when source offered is unavailable", capture.NSent)
			}
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("stream frame was not counted")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

func TestPCAPReplayDrivesThreeMockConsumers(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = filepath.Join("..", "..", "testdata", "fixed-64b.pcap")
	for index := range cfg.Feeds {
		if cfg.Feeds[index].Engine != config.EngineRecorder {
			cfg.Feeds[index].QueueCapacity = 1024
		}
	}
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer service.Stop()
	deadline := time.Now().Add(2 * time.Second)
	for {
		metrics := service.Metrics()
		if metrics.Capture.NIngested.IsKnown() && metrics.Capture.NIngested.Value() >= 3*128 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pcap replay did not reach 384 ingested frames: %+v", metrics.Capture)
		}
		time.Sleep(5 * time.Millisecond)
	}
	metrics := service.Metrics()
	if got := metrics.Capture.NReceived.Value(); got != 3*128 {
		t.Fatalf("n_received = %d, want %d (sum of three feed copies)", got, 3*128)
	}
	if got := metrics.Capture.NSent.Value(); got != 128 {
		t.Fatalf("n_sent = %d, want 128 (one capture-level offered population)", got)
	}
	if got := metrics.Capture.NReceived.Value(); got != metrics.Capture.NSent.Value()*3 {
		t.Fatalf("n_received = %d, want n_sent*3 = %d (three feed copies)", got, metrics.Capture.NSent.Value()*3)
	}
	if metrics.Capture.Reconciliation == nil || metrics.Capture.Reconciliation.State != "ok" {
		t.Fatalf("capture reconciliation = %+v, want ok; capture=%+v feeds=%+v", metrics.Capture.Reconciliation, metrics.Capture, metrics.Feeds)
	}
	if metrics.Capture.OfferedSource != "pcap_file" {
		t.Fatalf("offered_source = %q, want pcap_file", metrics.Capture.OfferedSource)
	}
	if metrics.Capture.SourceTotalFrames == nil || *metrics.Capture.SourceTotalFrames != 128 {
		t.Fatalf("source_total_frames = %v, want 128", metrics.Capture.SourceTotalFrames)
	}
	if got := metrics.Capture.MissingSeq.Value(); got != 0 {
		t.Fatalf("missing_seq = %d, want 0", got)
	}
	if got := metrics.Capture.DupSeq.Value(); got != 0 {
		t.Fatalf("dup_seq = %d, want 0", got)
	}
	if metrics.CaptureContinuity != "CONTINUOUS" {
		t.Fatalf("capture_continuity = %q, want CONTINUOUS", metrics.CaptureContinuity)
	}
	if !metrics.Capture.FeedQueueDrops.IsKnown() || metrics.Capture.FeedQueueDrops.Value() != 0 {
		t.Fatalf("feed_queue_drops = %+v, want known 0", metrics.Capture.FeedQueueDrops)
	}
	for _, item := range service.Status().Feeds {
		if item.Engine == config.EngineRecorder {
			continue
		}
		if item.Drops != 0 || item.GapCount != 0 {
			t.Fatalf("feed %s drops/gaps = %d/%d, want 0/0", item.FeedID, item.Drops, item.GapCount)
		}
		var found bool
		for _, feedMetrics := range metrics.Feeds {
			if feedMetrics.FeedID != item.FeedID {
				continue
			}
			found = true
			if feedMetrics.NReceived != 128 || feedMetrics.NIngested != 128 || feedMetrics.RingDrops != 0 {
				t.Fatalf("feed %s metrics = %+v, want received/ingested/ring 128/128/0", item.FeedID, feedMetrics)
			}
			if feedMetrics.Reconciliation == nil || feedMetrics.Reconciliation.State != "ok" {
				t.Fatalf("feed %s reconciliation = %+v, want ok", item.FeedID, feedMetrics.Reconciliation)
			}
			if feedMetrics.Reconciliation.Scope == nil || feedMetrics.Reconciliation.Scope.Diverged {
				t.Fatalf("feed %s scope = %+v, want converged", item.FeedID, feedMetrics.Reconciliation.Scope)
			}
			if feedMetrics.Reconciliation.SentSampledAt == nil || feedMetrics.Reconciliation.IngestedSampledAt == nil || feedMetrics.Reconciliation.SampleIntervalMS == nil || feedMetrics.Reconciliation.TickSendRateFPS == nil {
				t.Fatalf("feed %s required sampling fields are null: %+v", item.FeedID, feedMetrics.Reconciliation)
			}
		}
		if !found {
			t.Fatalf("feed %s missing from metrics", item.FeedID)
		}
	}
}

func TestMetricsScopeMismatchUsesAppliedConfig(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = filepath.Join("..", "..", "testdata", "fixed-64b.pcap")
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer service.Stop()
	// Wait for both comparison samples, otherwise the reconciliation result
	// short-circuits on missing timestamps and the scope check never runs.
	deadline := time.Now().Add(2 * time.Second)
	for {
		ready := false
		for _, item := range service.Metrics().Feeds {
			if item.FeedID != "suricata" || item.Reconciliation == nil {
				continue
			}
			ready = item.Reconciliation.SentSampledAt != nil && item.Reconciliation.IngestedSampledAt != nil
		}
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("reconciliation samples never became available")
		}
		time.Sleep(5 * time.Millisecond)
	}
	service.applied.Feeds[0].Interface = "eth-mismatch"
	metrics := service.Metrics()
	for _, item := range metrics.Feeds {
		if item.FeedID != "suricata" {
			continue
		}
		if item.Reconciliation == nil || item.Reconciliation.State != "unknown" || item.Reconciliation.ScopeError != "invalid_scope" {
			t.Fatalf("suricata reconciliation = %+v, want unknown/invalid_scope", item.Reconciliation)
		}
		scope := item.Reconciliation.Scope
		if scope == nil || !scope.Diverged || !containsString(scope.DifferingFields, "interface") {
			t.Fatalf("scope = %+v, want diverged with interface", scope)
		}
		return
	}
	t.Fatal("suricata feed metrics missing")
}

func TestStoppedMockConsumerOnlyDropsThatFeed(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceMock
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.MockPPS = 10000
	for index := range cfg.Feeds {
		switch cfg.Feeds[index].ID {
		case "zeek":
			cfg.Feeds[index].QueueCapacity = 1
		default:
			cfg.Feeds[index].QueueCapacity = 128
		}
	}
	service, err := New(Options{
		Config:     cfg,
		SourceMode: config.SourceMock,
		ConsumerOptions: map[string]consumer.Options{
			"zeek": {Stopped: true},
		},
	})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer service.Stop()
	deadline := time.Now().Add(2 * time.Second)
	for {
		status := service.Status()
		zeekDrops, othersDrops := uint64(0), uint64(0)
		for _, item := range status.Feeds {
			switch item.FeedID {
			case "zeek":
				zeekDrops = item.Drops
			case "suricata", "ndpi":
				othersDrops += item.Drops
			}
		}
		if zeekDrops > 0 {
			if othersDrops != 0 {
				t.Fatalf("stopped consumer affected other feeds: total drops %d", othersDrops)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stopped consumer did not cause local queue drops")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := service.SetConsumerOptions("zeek", consumer.Options{}); err != nil {
		t.Fatalf("resume consumer: %v", err)
	}
}

func TestReloadAllowsSafeFieldsAndRejectsCaptureChanges(t *testing.T) {
	cfg := config.Default()
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	next := cfg
	next.Revision = cfg.Revision + 1
	next.Limits.MaxFilters = 32
	if err := service.Reload(context.Background(), next); err != nil {
		t.Fatalf("safe reload: %v", err)
	}
	if got := service.Status().AppliedConfig.ConfigRevision; got != next.Revision {
		t.Fatalf("applied revision = %d, want %d", got, next.Revision)
	}
	bad := next
	bad.Revision = next.Revision + 1
	bad.Capture.Interface = "eth0"
	if err := service.Reload(context.Background(), bad); err == nil {
		t.Fatal("reload accepted a capture/interface change without restart")
	}
}

func TestCapabilitiesAdvertiseP1Sources(t *testing.T) {
	cfg := config.Default()
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	available := make(map[string]bool)
	for _, source := range service.Capabilities().Sources {
		available[source.Name] = source.Available
	}
	if !available[config.SourceAFPacket] || !available[config.SourcePCAP] {
		t.Fatalf("P1 sources are not advertised: %#v", available)
	}
}

func TestObservationScopesAreConstructedIndependently(t *testing.T) {
	start := time.Unix(100, 0).UTC()
	end := start.Add(time.Second)
	stat := source.StreamStats{ObservationKnown: true, Interface: "eth0", FilterHash: "none", Direction: "forward"}
	sourceScope := sourceObservationScope(stat, start, end, time.Millisecond)
	applied := config.AppliedConfig{Feeds: []config.AppliedFeed{{FeedID: "suricata", Interface: "eth1"}}}
	gatewayScope := gatewayObservationScope(applied, "suricata", config.SourceAFPacket, "none", start, end, time.Millisecond)
	if sourceScope.Equal(gatewayScope) {
		t.Fatalf("source and gateway scopes unexpectedly equal: %+v", sourceScope)
	}
}

func TestFeedReconciliationScopeMismatchIsUnknown(t *testing.T) {
	snapshot := feed.Snapshot{FeedID: "suricata", NReceived: 10, NIngested: 10, Epoch: 1}
	sent := time.Unix(100, 0).UTC()
	ingested := time.Unix(100, 1_000_000).UTC()
	interval := uint64(1)
	tick := 10000.0
	source := reconciliation.Scope{Interface: "eth0", FilterHash: "a", Direction: "forward", WindowStart: sent, WindowEnd: ingested, SamplingInterval: time.Millisecond}
	gatewayScope := source
	gatewayScope.Interface = "eth1"
	rec := reconcileFeed(10, "complete", snapshot, &sent, &ingested, &interval, &tick, source, gatewayScope)
	if rec.State != "unknown" || rec.ScopeError != "invalid_scope" {
		t.Fatalf("reconciliation = %+v, want unknown invalid_scope", rec)
	}
}

func TestFeedReconciliationRequiredSamplingNullIsUnknown(t *testing.T) {
	snapshot := feed.Snapshot{FeedID: "suricata", NReceived: 1, NIngested: 1, Epoch: 1}
	scope := reconciliation.Scope{Interface: "eth0", FilterHash: "x", Direction: "forward"}
	rec := reconcileFeed(1, "complete", snapshot, nil, nil, nil, nil, scope, scope)
	if rec.State != "unknown" || rec.Unexplained != nil {
		t.Fatalf("reconciliation = %+v, want unknown with null unexplained", rec)
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func newReplayGateway(t *testing.T) *Gateway {
	t.Helper()
	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = filepath.Join("..", "..", "testdata", "fixed-64b.pcap")
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	return service
}

// TestDataPlaneFilterDropsEveryFrameWhenNothingMatches proves the filter runs on
// the capture path: a filter that cannot match the replayed UDP flows leaves
// every feed with zero frames while the filtered_out counter equals every copy
// the sources delivered.
func TestDataPlaneFilterDropsEveryFrameWhenNothingMatches(t *testing.T) {
	service := newReplayGateway(t)
	if _, err := service.ApplyFilter(context.Background(), "deny-all", filter.Spec{
		Rules: []filter.Rule{{Protocols: []string{"tcp"}}},
	}); err != nil {
		t.Fatalf("apply filter: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	metrics := service.Metrics()
	status := service.Status()
	service.Stop()
	if got := metrics.Capture.NIngested.Value(); got != 0 {
		t.Fatalf("n_ingested = %d, want 0 with a match-nothing filter", got)
	}
	for _, item := range status.Feeds {
		if item.FeedID == config.EngineRecorder {
			continue
		}
		if item.NReceived != 0 {
			t.Fatalf("feed %s n_received = %d, want 0 with a match-nothing filter", item.FeedID, item.NReceived)
		}
	}
	if !metrics.Capture.FilteredOut.IsKnown() || metrics.Capture.FilteredOut.Value() != 3*128 {
		t.Fatalf("filtered_out = %+v, want %d (three feed copies filtered)", metrics.Capture.FilteredOut, 3*128)
	}
}

// TestDataPlaneFilterForwardsOnlyMatchingFrames is the match-some counterpart:
// a filter that matches the whole exported flow set forwards 100% of the copies
// and filters nothing out.
func TestDataPlaneFilterForwardsOnlyMatchingFrames(t *testing.T) {
	service := newReplayGateway(t)
	if _, err := service.ApplyFilter(context.Background(), "allow-udp-9000", filter.Spec{
		Rules: []filter.Rule{{Protocols: []string{"udp"}, DstPorts: []string{"9000"}}},
	}); err != nil {
		t.Fatalf("apply filter: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		metrics := service.Metrics()
		if metrics.Capture.NIngested.IsKnown() && metrics.Capture.NIngested.Value() >= 3*128 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("matching filter did not forward every frame: %+v", metrics.Capture)
		}
		time.Sleep(5 * time.Millisecond)
	}
	metrics := service.Metrics()
	status := service.Status()
	service.Stop()
	if got := metrics.Capture.NReceived.Value(); got != 3*128 {
		t.Fatalf("source-side n_received = %d, want %d", got, 3*128)
	}
	for _, item := range status.Feeds {
		if item.FeedID == config.EngineRecorder {
			continue
		}
		if item.NReceived != 128 {
			t.Fatalf("feed %s n_received = %d, want 128 with a matching filter", item.FeedID, item.NReceived)
		}
	}
	if metrics.Capture.FilteredOut.IsKnown() && metrics.Capture.FilteredOut.Value() != 0 {
		t.Fatalf("filtered_out = %d, want 0", metrics.Capture.FilteredOut.Value())
	}
}

// TestAppliedConfigCarriesFilters keeps the persisted contract honest: an
// applied filter must be visible in applied-config.json, not only in memory.
func TestAppliedConfigCarriesFilters(t *testing.T) {
	dir := t.TempDir()
	service := newReplayGateway(t)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	service.stateDir = dir
	status, err := service.ApplyFilter(context.Background(), "f1", filter.Spec{
		Rules: []filter.Rule{{SrcCIDRs: []string{"10.0.0.1/32"}}},
	})
	if err != nil {
		t.Fatalf("apply filter: %v", err)
	}
	if status.Revision != 1 {
		t.Fatalf("revision = %d, want 1", status.Revision)
	}
	applied := service.Status().AppliedConfig
	if len(applied.Filters) != 1 || applied.Filters[0].ID != "f1" {
		t.Fatalf("applied filters = %+v, want the f1 filter", applied.Filters)
	}
	payload, err := os.ReadFile(filepath.Join(dir, "applied-config.json"))
	if err != nil {
		t.Fatalf("read applied config: %v", err)
	}
	if !strings.Contains(string(payload), "\"filters\"") || !strings.Contains(string(payload), "\"f1\"") {
		t.Fatalf("applied-config.json does not carry the filter: %s", payload)
	}
	if item, exists := service.GetFilter("f1"); !exists || item.Hash == "" {
		t.Fatalf("GetFilter = %+v exists=%v", item, exists)
	}
	if _, exists := service.GetFilter("missing"); exists {
		t.Fatal("GetFilter reported a filter that was never applied")
	}
}

// TestRecordingTapsExactlyOneCopyPerFrame guards the recorder against writing
// one copy per feed: three feeds share one post-filter stream, so the artifact
// must hold one packet per captured frame.
func TestRecordingTapsExactlyOneCopyPerFrame(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = filepath.Join("..", "..", "testdata", "fixed-64b.pcap")
	cfg.Recording.Directory = filepath.Join(dir, "rec")
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if _, err := service.ApplyFilter(context.Background(), "allow-udp", filter.Spec{
		Rules: []filter.Rule{{Protocols: []string{"udp"}}},
	}); err != nil {
		t.Fatalf("apply filter: %v", err)
	}
	duration := uint64(60)
	ttl := uint64(300)
	if _, err := service.StartRecording(context.Background(), "rec-tap", nil, recording.Limits{
		Mode: recording.ModeTriggered, Trigger: "unit-test", DurationSeconds: &duration, TTLSeconds: ttl,
	}); err != nil {
		t.Fatalf("start recording: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		metrics := service.Metrics()
		if metrics.Capture.NIngested.IsKnown() && metrics.Capture.NIngested.Value() >= 3*128 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("replay did not finish under a recording: %+v", metrics.Capture)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	status, err := service.StopRecording("rec-tap")
	if err != nil {
		t.Fatalf("stop recording: %v", err)
	}
	service.Stop()
	if status.Manifest == nil {
		t.Fatalf("recording status = %+v, want a manifest", status)
	}
	if status.Manifest.Packets != 128 {
		t.Fatalf("recorded packets = %d, want 128 (one copy per frame)", status.Manifest.Packets)
	}
	if status.Manifest.Format != "pcapng" || !status.Manifest.Complete {
		t.Fatalf("manifest = %+v", status.Manifest)
	}
	artifact := filepath.Join(cfg.Recording.Directory, "rec-tap.pcapng")
	payload, err := os.ReadFile(artifact)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	if len(payload) < 64 || payload[0] != 0x0a || payload[1] != 0x0d || payload[2] != 0x0d || payload[3] != 0x0a {
		t.Fatalf("artifact does not start with a pcapng section header")
	}
}

// TestFilteredFramesNoLongerLookLikeCaptureGaps is the end-to-end positive case
// on the alternating corpus: half the frames are filtered, yet the capture is
// continuous because the feed advances its expectation past filtered frames.
func TestFilteredFramesNoLongerLookLikeCaptureGaps(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = filepath.Join("..", "..", "testdata", "alternating-12.pcap")
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if _, err := service.ApplyFilter(context.Background(), "allow-9000", filter.Spec{
		Rules: []filter.Rule{{Protocols: []string{"udp"}, DstPorts: []string{"9000"}}},
	}); err != nil {
		t.Fatalf("apply filter: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		metrics := service.Metrics()
		if metrics.Capture.NIngested.IsKnown() && metrics.Capture.NIngested.Value() >= 3*6 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("replay did not deliver six frames per feed: %+v", metrics.Capture)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	metrics := service.Metrics()
	service.Stop()
	if !metrics.Capture.MissingSeq.IsKnown() || metrics.Capture.MissingSeq.Value() != 0 {
		t.Fatalf("missing_seq = %+v, want 0 after filtered frames", metrics.Capture.MissingSeq)
	}
	if metrics.CaptureContinuity != "CONTINUOUS" {
		t.Fatalf("capture_continuity = %q, want CONTINUOUS", metrics.CaptureContinuity)
	}
	if !metrics.Capture.FilteredOut.IsKnown() || metrics.Capture.FilteredOut.Value() != 3*6 {
		t.Fatalf("filtered_out = %+v, want %d", metrics.Capture.FilteredOut, 3*6)
	}
	if !metrics.Capture.FilteredSkip.IsKnown() || metrics.Capture.FilteredSkip.Value() != 3*6 {
		t.Fatalf("expected_advanced_by_filter = %+v, want %d", metrics.Capture.FilteredSkip, 3*6)
	}
}

// gapStream emits 1, 2, 4: frame 3 vanished without being filtered, which must
// stay visible as a capture gap.
type gapStream struct {
	reads int
}

func (g *gapStream) Next(ctx context.Context) (feed.Frame, error) {
	sequences := []uint64{1, 2, 4}
	if g.reads >= len(sequences) {
		return feed.Frame{}, io.EOF
	}
	sequence := sequences[g.reads]
	g.reads++
	return feed.Frame{Timestamp: time.Now().UTC(), Sequence: sequence, Data: make([]byte, 60)}, nil
}

func (g *gapStream) Close() error { return nil }

type gapSource struct{}

func (gapSource) Name() string { return "gap" }

func (gapSource) OpenFeed(context.Context, source.OpenRequest) (source.Stream, error) {
	return &gapStream{}, nil
}

func TestRealGapStillReportsGapsDetected(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceAFPacket
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.Interface = "lo"
	service, err := New(Options{Config: cfg, SourceMode: config.SourceAFPacket})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	service.source = gapSource{}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		metrics := service.Metrics()
		if metrics.Capture.MissingSeq.IsKnown() && metrics.Capture.MissingSeq.Value() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a real gap was not reported: %+v", metrics.Capture)
		}
		time.Sleep(5 * time.Millisecond)
	}
	metrics := service.Metrics()
	service.Stop()
	if metrics.CaptureContinuity != "GAPS_DETECTED" {
		t.Fatalf("capture_continuity = %q, want GAPS_DETECTED", metrics.CaptureContinuity)
	}
}

// TestDeliveredByFilterIsAnExactCorpusCount proves the reconciliation number the
// QA script relies on: with an active filter, every injected frame is counted
// once per feed, so the sum equals the injected frame count exactly.
func TestDeliveredByFilterIsAnExactCorpusCount(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = filepath.Join("..", "..", "testdata", "fixed-64b.pcap")
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if _, err := service.ApplyFilter(context.Background(), "udp-9000", filter.Spec{
		Rules: []filter.Rule{{Protocols: []string{"udp"}, DstPorts: []string{"9000"}}},
	}); err != nil {
		t.Fatalf("apply filter: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		metrics := service.Metrics()
		if metrics.Capture.NIngested.IsKnown() && metrics.Capture.NIngested.Value() >= 3*128 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("replay did not finish: %+v", metrics.Capture)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	status := service.Status()
	service.Stop()
	var total uint64
	for _, item := range status.Feeds {
		if item.FeedID == config.EngineRecorder {
			continue
		}
		if item.MatchedDelivered != 128 {
			t.Fatalf("feed %s delivered_by_filter = %d, want 128", item.FeedID, item.MatchedDelivered)
		}
		total += item.MatchedDelivered
	}
	if total != 3*128 {
		t.Fatalf("sum delivered_by_filter = %d, want %d", total, 3*128)
	}
}

// TestQueueFullDropsAreNeverContinuous is the negative mechanism that can
// actually produce a gap: consumers do not read, the feed queue fills, frames
// drop, and the capture must stop claiming CONTINUOUS while filtered_out stays 0.
func TestQueueFullDropsAreNeverContinuous(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = filepath.Join("..", "..", "testdata", "fixed-64b.pcap")
	cfg.Capture.ConsumerStopped = true
	for index := range cfg.Feeds {
		if cfg.Feeds[index].Engine != config.EngineRecorder {
			cfg.Feeds[index].QueueCapacity = 4
		}
	}
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		metrics := service.Metrics()
		if metrics.Capture.FeedQueueDrops.IsKnown() && metrics.Capture.FeedQueueDrops.Value() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("feed queues never filled: %+v", metrics.Capture)
		}
		time.Sleep(5 * time.Millisecond)
	}
	metrics := service.Metrics()
	service.Stop()
	if metrics.CaptureContinuity == "CONTINUOUS" {
		t.Fatalf("queue drops were reported as continuous: %+v", metrics.Capture)
	}
	// missing_seq stays a pure sequence-hole counter; the loss is carried by the
	// derived missing_frames field, which must equal the drop count here.
	if !metrics.Capture.MissingFrames.IsKnown() || metrics.Capture.MissingFrames.Value() == 0 {
		t.Fatalf("queue drops did not surface as missing_frames: %+v", metrics.Capture.MissingFrames)
	}
	if metrics.Capture.MissingSeq.IsKnown() && metrics.Capture.MissingSeq.Value() != 0 {
		t.Fatalf("queue drops leaked into missing_seq: %d", metrics.Capture.MissingSeq.Value())
	}
	if metrics.Capture.FilteredOut.IsKnown() && metrics.Capture.FilteredOut.Value() != 0 {
		t.Fatalf("queue drops leaked into filtered_out: %d", metrics.Capture.FilteredOut.Value())
	}
}

// TestMissingFramesInvariants locks the derived counter's contract so a future
// change to one field cannot silently break the relation.
func TestMissingFramesInvariants(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = filepath.Join("..", "..", "testdata", "fixed-64b.pcap")
	cfg.Capture.ConsumerStopped = true
	for index := range cfg.Feeds {
		if cfg.Feeds[index].Engine != config.EngineRecorder {
			cfg.Feeds[index].QueueCapacity = 4
		}
	}
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		metrics := service.Metrics()
		if metrics.Capture.FeedQueueDrops.IsKnown() && metrics.Capture.FeedQueueDrops.Value() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("feed queues never filled")
		}
		time.Sleep(5 * time.Millisecond)
	}
	metrics := service.Metrics()
	service.Stop()
	missingFrames := metrics.Capture.MissingFrames.Value()
	drops := metrics.Capture.FeedQueueDrops.Value()
	ring := captureInteger(metrics.Capture.RingDrops)
	holes := captureInteger(metrics.Capture.MissingSeq)
	if missingFrames < drops+ring {
		t.Fatalf("missing_frames=%d < drops+ring=%d", missingFrames, drops+ring)
	}
	if missingFrames < holes {
		t.Fatalf("missing_frames=%d < missing_seq=%d", missingFrames, holes)
	}
	if holes == 0 && missingFrames != drops {
		t.Fatalf("with no holes, missing_frames=%d must equal feed_queue_drops=%d", missingFrames, drops)
	}
	if metrics.CaptureContinuity != "CONTINUOUS" && missingFrames == 0 {
		t.Fatalf("continuity=%s with missing_frames=0", metrics.CaptureContinuity)
	}
	if missingFrames == 0 && metrics.CaptureContinuity != "CONTINUOUS" {
		t.Fatalf("missing_frames=0 must imply CONTINUOUS, got %s", metrics.CaptureContinuity)
	}
	for _, feed := range metrics.Feeds {
		if feed.MissingFrames < feed.MissingSeq {
			t.Fatalf("feed %s missing_frames=%d < missing_seq=%d", feed.FeedID, feed.MissingFrames, feed.MissingSeq)
		}
	}
}

func TestRecordingStatusArtifactShapeNeverExposesFilesystemPath(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	sha := strings.Repeat("a", 64)
	completed := recordingStatusFrom(recording.Snapshot{
		ID:        "rec-1",
		State:     recording.StateCompleted,
		Revision:  3,
		UpdatedAt: now,
		Path:      "/var/lib/xbits/recordings/rec-1.pcapng",
		Bytes:     4096,
		Packets:   128,
		Manifest: &recording.Manifest{
			RecordingID: "rec-1",
			Artifact:    "rec-1.pcapng",
			Format:      "pcapng",
			Bytes:       4096,
			Packets:     128,
			FirstPacket: now,
			LastPacket:  now,
			Checksum:    recording.Checksum{Algorithm: "sha256", Value: sha},
			Complete:    true,
		},
	})
	raw, err := json.Marshal(completed)
	if err != nil {
		t.Fatalf("marshal completed: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode completed: %v", err)
	}
	artifact, ok := payload["artifact"].(map[string]any)
	if !ok {
		t.Fatalf("completed artifact = %#v, want object", payload["artifact"])
	}
	if artifact["available"] != true || artifact["size_bytes"] != float64(4096) || artifact["sha256"] != sha || artifact["remote_state"] != "NOT_CONFIGURED" {
		t.Fatalf("completed artifact = %#v", artifact)
	}
	for _, forbidden := range []string{"path", "bytes", "packets"} {
		if _, exists := artifact[forbidden]; exists {
			t.Fatalf("artifact leaks legacy field %q: %s", forbidden, raw)
		}
	}
	if strings.Contains(string(raw), "/var/lib/xbits") {
		t.Fatalf("recording JSON exposes filesystem path: %s", raw)
	}

	active := recordingStatusFrom(recording.Snapshot{
		ID:        "rec-2",
		State:     recording.StateActive,
		Revision:  2,
		UpdatedAt: now,
		Path:      "/var/lib/xbits/recordings/rec-2.pcapng",
	})
	rawActive, err := json.Marshal(active)
	if err != nil {
		t.Fatalf("marshal active: %v", err)
	}
	var activePayload map[string]any
	if err := json.Unmarshal(rawActive, &activePayload); err != nil {
		t.Fatalf("decode active: %v", err)
	}
	activeArtifact, ok := activePayload["artifact"].(map[string]any)
	if !ok {
		t.Fatalf("active artifact = %#v, want object", activePayload["artifact"])
	}
	if activeArtifact["available"] != false || activeArtifact["size_bytes"] != nil || activeArtifact["sha256"] != nil || activeArtifact["remote_state"] != "NOT_CONFIGURED" {
		t.Fatalf("active artifact must not fabricate size/sha: %#v", activeArtifact)
	}
	if _, exists := activeArtifact["path"]; exists || strings.Contains(string(rawActive), "/var/lib/xbits") {
		t.Fatalf("active recording JSON exposes filesystem path: %s", rawActive)
	}
}
