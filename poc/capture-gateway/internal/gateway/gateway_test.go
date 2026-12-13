package gateway

import (
	"context"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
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
	if states["ndpi"] != "READY" {
		t.Fatalf("unaffected feed state = %s, want READY", states["ndpi"])
	}
	if status.State != StateDegraded {
		t.Fatalf("capture state = %s, want DEGRADED", status.State)
	}
}

func TestExplicitLiveModeFailsWithoutFakingSuccess(t *testing.T) {
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceAFPacket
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
		if item.State != "FAILED" || item.LastError == "" {
			t.Fatalf("feed %s did not expose explicit failure: %+v", item.FeedID, item)
		}
	}
}
