package source

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

func TestLiveAndReplayStubsFailExplicitly(t *testing.T) {
	request := OpenRequest{FeedID: "suricata", Engine: "suricata", FanoutID: 99}
	for _, src := range []Source{AFPacketSource{}, PCAPReplaySource{}} {
		stream, err := src.OpenFeed(context.Background(), request)
		if stream != nil {
			t.Fatalf("%s returned a stream", src.Name())
		}
		if !errors.Is(err, ErrNotImplemented) {
			t.Fatalf("%s error = %v, want ErrNotImplemented", src.Name(), err)
		}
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
