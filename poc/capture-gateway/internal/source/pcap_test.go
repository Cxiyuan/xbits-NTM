package source

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"
)

func TestPCAPSourceReplaysFixedFramesWithoutInterface(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "fixed-64b.pcap")
	src := PCAPSource{Path: path, StartedAt: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	stream, err := src.OpenFeed(context.Background(), OpenRequest{FeedID: "suricata", ReplayPath: path})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = stream.Close() }()
	count := 0
	for {
		frame, err := stream.Next(context.Background())
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("next: %v", err)
		}
		if len(frame.Data) != 64 {
			t.Fatalf("frame %d length = %d, want 64", count, len(frame.Data))
		}
		if frame.Sequence != uint64(count) {
			t.Fatalf("sequence = %d, want %d", frame.Sequence, count)
		}
		count++
	}
	if count != 128 {
		t.Fatalf("packet count = %d, want 128", count)
	}
	stats := stream.(*pcapStream).Stats()
	if !stats.Known || stats.Offered != 128 || stats.Delivered != 128 {
		t.Fatalf("stats = %+v, want known offered/delivered 128/128", stats)
	}
}

func TestPCAPSourceRejectsUnsupportedInput(t *testing.T) {
	src := PCAPSource{}
	_, err := src.OpenFeed(context.Background(), OpenRequest{FeedID: "suricata"})
	if err == nil {
		t.Fatal("empty replay path succeeded")
	}
}
