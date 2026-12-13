package gateway

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consumer"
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
		t.Fatalf("n_received = %d, want %d", got, 3*128)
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
	}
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
