package gateway

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/metrics"
)

func filterSpecDenyAll() filter.Spec {
	return filter.Spec{Rules: []filter.Rule{{
		SrcCIDRs: []string{"203.0.113.0/24"},
		DstCIDRs: []string{"198.51.100.9/32"},
		DstPorts: []string{"1"},
	}}}
}

func filterSpecAllow9000() filter.Spec {
	return filter.Spec{Rules: []filter.Rule{{
		Protocols: []string{"udp"},
		DstPorts:  []string{"9000"},
	}}}
}

// These tests pin the frame-conservation identities documented in
// api/openapi.yaml (x-counter-reconciliation-policy.frame_conservation). They run
// real gateways over real corpora and print the four numbers for every snapshot
// class, so a regression in one counter cannot hide behind another.

func counterValue(counter metrics.Counter) (uint64, bool) {
	if !counter.IsKnown() {
		return 0, false
	}
	return counter.Value(), true
}

// waitQuiet snapshots the gateway until three consecutive readings agree, so the
// identities are evaluated on a settled state instead of mid-flight counters.
func waitQuiet(t *testing.T, service *Gateway) MetricsView {
	t.Helper()
	var previous MetricsView
	for attempt := 0; attempt < 80; attempt++ {
		time.Sleep(25 * time.Millisecond)
		current := service.Metrics()
		if attempt > 0 && sameCounters(previous, current) {
			return current
		}
		previous = current
	}
	return previous
}

func sameCounters(left, right MetricsView) bool {
	leftCapture, _ := counterValue(left.Capture.NReceived)
	rightCapture, _ := counterValue(right.Capture.NReceived)
	leftFiltered, _ := counterValue(left.Capture.FilteredOut)
	rightFiltered, _ := counterValue(right.Capture.FilteredOut)
	leftIngested, _ := counterValue(left.Capture.NIngested)
	rightIngested, _ := counterValue(right.Capture.NIngested)
	leftDrops, _ := counterValue(left.Capture.FeedQueueDrops)
	rightDrops, _ := counterValue(right.Capture.FeedQueueDrops)
	if leftCapture != rightCapture || leftFiltered != rightFiltered || leftIngested != rightIngested || leftDrops != rightDrops {
		return false
	}
	if len(left.Feeds) != len(right.Feeds) {
		return false
	}
	for index := range left.Feeds {
		if left.Feeds[index].NReceived != right.Feeds[index].NReceived ||
			left.Feeds[index].NIngested != right.Feeds[index].NIngested ||
			left.Feeds[index].FeedQueueDrops != right.Feeds[index].FeedQueueDrops {
			return false
		}
	}
	return true
}

func captureFeedSums(view MetricsView) (received, ingested, queueDrops, ringDrops, queueDepth uint64) {
	for _, feed := range view.Feeds {
		if feed.Role != "capture" {
			// recorder feed is excluded from every capture-level sum
			continue
		}
		received += feed.NReceived
		ingested += feed.NIngested
		queueDrops += feed.FeedQueueDrops
		ringDrops += feed.RingDrops
		queueDepth += uint64(feed.QueueDepth)
	}
	return received, ingested, queueDrops, ringDrops, queueDepth
}

// startReplayGateway builds the gateway, applies the filter (if any) and only then
// starts the capture, so the filter is in effect for the whole replay. Starting
// first would let the first frames through unfiltered and make the snapshot class
// nondeterministic.
func startReplayGateway(t *testing.T, pcap string, spec *filter.Spec, mutate func(*config.Config)) *Gateway {
	t.Helper()
	cfg := config.Default()
	cfg.Capture.Backend = config.SourcePCAP
	cfg.Capture.Profile = config.ProfileMock
	cfg.Capture.ReplayPath = filepath.Join("..", "..", "testdata", pcap)
	if mutate != nil {
		mutate(&cfg)
	}
	service, err := New(Options{Config: cfg, SourceMode: config.SourcePCAP})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if spec != nil {
		if _, err := service.ApplyFilter(context.Background(), "conservation", *spec); err != nil {
			t.Fatalf("apply filter: %v", err)
		}
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(service.Stop)
	return service
}

type snapshotFacts struct {
	perFeed          []FeedMetrics
	name             string
	captureReceived  uint64
	captureKnown     bool
	filteredOut      uint64
	filteredKnown    bool
	sumReceived      uint64
	sumIngested      uint64
	sumQueueDrops    uint64
	sumRingDrops     uint64
	sumQueueDepth    uint64
	missingSeq       uint64
	missingFrames    uint64
	captureQueueDrop uint64
}

func factsOf(name string, view MetricsView) snapshotFacts {
	received, ingested, queueDrops, ringDrops, queueDepth := captureFeedSums(view)
	captureReceived, captureKnown := counterValue(view.Capture.NReceived)
	filtered, filteredKnown := counterValue(view.Capture.FilteredOut)
	missingSeq, _ := counterValue(view.Capture.MissingSeq)
	missingFrames, _ := counterValue(view.Capture.MissingFrames)
	captureQueueDrops, _ := counterValue(view.Capture.FeedQueueDrops)
	return snapshotFacts{
		perFeed: view.Feeds,
		name:    name, captureReceived: captureReceived, captureKnown: captureKnown,
		filteredOut: filtered, filteredKnown: filteredKnown,
		sumReceived: received, sumIngested: ingested,
		sumQueueDrops: queueDrops, sumRingDrops: ringDrops, sumQueueDepth: queueDepth,
		missingSeq: missingSeq, missingFrames: missingFrames,
		captureQueueDrop: captureQueueDrops,
	}
}

// assertIdentities applies the four documented identities and prints the numbers
// for this snapshot class.
func assertIdentities(t *testing.T, facts snapshotFacts) {
	t.Helper()
	right := facts.sumReceived + facts.filteredOut
	t.Logf("snapshot=%s capture.n_received=%d(known=%t) sum(capture feeds n_received)=%d filtered_out=%d sum+rules=%d | per-feed n_ingested=%d queue_drops=%d ring_drops=%d queue_depth=%d | missing_seq=%d missing_frames=%d",
		facts.name, facts.captureReceived, facts.captureKnown, facts.sumReceived, facts.filteredOut, right,
		facts.sumIngested, facts.sumQueueDrops, facts.sumRingDrops, facts.sumQueueDepth,
		facts.missingSeq, facts.missingFrames)

	// (1) capture-level conservation
	if facts.captureKnown && facts.captureReceived != right {
		t.Fatalf("identity 1 failed for %s: capture.n_received=%d != sum(capture feeds)=%d + filtered_out=%d",
			facts.name, facts.captureReceived, facts.sumReceived, facts.filteredOut)
	}
	// (2) per-feed conservation, same snapshot
	for _, feed := range facts.perFeed {
		if feed.NReceived != feed.NIngested+feed.FeedQueueDrops+feed.RingDrops+uint64(feed.QueueDepth) {
			t.Fatalf("identity 2 failed for %s/%s: n_received=%d != n_ingested=%d + queue_drops=%d + ring_drops=%d + queue_depth=%d",
				facts.name, feed.FeedID, feed.NReceived, feed.NIngested, feed.FeedQueueDrops, feed.RingDrops, feed.QueueDepth)
		}
	}
	// (3) derived counters
	if facts.missingFrames != facts.missingSeq+facts.captureQueueDrop+facts.sumRingDrops {
		t.Fatalf("identity 3 failed for %s: missing_frames=%d != missing_seq=%d + feed_queue_drops=%d + ring_drops=%d",
			facts.name, facts.missingFrames, facts.missingSeq, facts.captureQueueDrop, facts.sumRingDrops)
	}
	if facts.captureQueueDrop != facts.sumQueueDrops {
		t.Fatalf("identity 3b failed for %s: capture.feed_queue_drops=%d != sum(feeds)=%d",
			facts.name, facts.captureQueueDrop, facts.sumQueueDrops)
	}
	// (4) the four documented snapshot classes have no sequence holes
	if facts.missingSeq != 0 {
		t.Fatalf("identity 4 failed for %s: missing_seq=%d, want 0", facts.name, facts.missingSeq)
	}
}

// Snapshot class 1: idle (capture disabled). Everything is unknown/zero and the
// conservation identity degenerates to 0 == 0.
func TestConservationIdle(t *testing.T) {
	cfg := config.Default()
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	if err := service.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer service.Stop()
	view := waitQuiet(t, service)
	assertIdentities(t, factsOf("idle", view))
}

// Snapshot class 2: deny-all filter (every frame filtered, nothing delivered).
func TestConservationDenyAll(t *testing.T) {
	deny := filterSpecDenyAll()
	service := startReplayGateway(t, "alternating-12.pcap", &deny, nil)
	view := waitQuiet(t, service)
	facts := factsOf("deny", view)
	if facts.filteredOut == 0 {
		t.Fatalf("deny snapshot has filtered_out=0, the filter never ran")
	}
	if facts.sumReceived != 0 {
		t.Fatalf("deny snapshot delivered %d frames, want 0", facts.sumReceived)
	}
	assertIdentities(t, facts)
}

// Snapshot class 3: partial filter (half the corpus passes).
func TestConservationPartialFilter(t *testing.T) {
	allow := filterSpecAllow9000()
	service := startReplayGateway(t, "alternating-12.pcap", &allow, nil)
	view := waitQuiet(t, service)
	facts := factsOf("allow-partial", view)
	if facts.filteredOut == 0 || facts.sumReceived == 0 {
		t.Fatalf("partial snapshot needs both delivered and filtered frames: filtered_out=%d sum_received=%d",
			facts.filteredOut, facts.sumReceived)
	}
	assertIdentities(t, facts)
}

// Snapshot class 4: queue full (consumers stopped, small feed queues).
func TestConservationQueueFull(t *testing.T) {
	service := startReplayGateway(t, "fixed-64b.pcap", nil, func(cfg *config.Config) {
		cfg.Capture.ConsumerStopped = true
		for index := range cfg.Feeds {
			if cfg.Feeds[index].Engine != config.EngineRecorder {
				cfg.Feeds[index].QueueCapacity = 4
			}
		}
	})
	view := waitQuiet(t, service)
	facts := factsOf("queue-full", view)
	if facts.captureQueueDrop == 0 {
		t.Fatalf("queue-full snapshot has no drops, the queues never filled")
	}
	if facts.missingFrames != facts.captureQueueDrop {
		t.Fatalf("queue-full snapshot: missing_frames=%d must equal feed_queue_drops=%d when there are no holes",
			facts.missingFrames, facts.captureQueueDrop)
	}
	assertIdentities(t, facts)
}
