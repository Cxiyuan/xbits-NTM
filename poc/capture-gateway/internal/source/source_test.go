package source

import (
	"context"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

func TestLiveAndReplaySourcesRejectMissingConfiguration(t *testing.T) {
	if _, err := (AFPacketSource{RingMiB: 128}).OpenFeed(context.Background(), OpenRequest{FanoutID: 199}); err == nil {
		t.Fatal("af_packet source accepted a missing interface")
	}
	if _, err := (PCAPSource{}).OpenFeed(context.Background(), OpenRequest{FeedID: "suricata"}); err == nil {
		t.Fatal("pcap source accepted a missing replay path")
	}
}

func TestMockSourceIsDeterministicAndBounded(t *testing.T) {
	src := MockSource{FrameSize: 64, StartedAt: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	stream, err := src.OpenFeed(context.Background(), OpenRequest{FeedID: "suricata", Engine: config.EngineSuricata, FanoutID: 99})
	if err != nil {
		t.Fatalf("open mock stream: %v", err)
	}
	first, err := stream.Next(context.Background())
	if err != nil {
		t.Fatalf("first next: %v", err)
	}
	second, err := stream.Next(context.Background())
	if err != nil {
		t.Fatalf("second next: %v", err)
	}
	if len(first.Data) != 64 || len(second.Data) != 64 {
		t.Fatalf("frame sizes = %d/%d, want 64/64", len(first.Data), len(second.Data))
	}
	if first.Sequence != 0 || second.Sequence != 1 {
		t.Fatalf("sequences = %d/%d, want 0/1", first.Sequence, second.Sequence)
	}
	if first.Source != "mock:suricata" {
		t.Fatalf("source = %q", first.Source)
	}
}
