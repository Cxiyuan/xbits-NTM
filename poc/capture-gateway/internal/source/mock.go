package source

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
)

type MockSource struct {
	PPS       int
	FrameSize int
	StartedAt time.Time
}

func (m MockSource) Name() string { return "mock" }

func (m MockSource) OpenFeed(_ context.Context, request OpenRequest) (Stream, error) {
	if request.FeedID == "" {
		return nil, errors.New("mock source requires a feed id")
	}
	if m.PPS < 0 {
		return nil, errors.New("mock pps must be >= 0")
	}
	frameSize := m.FrameSize
	if frameSize == 0 {
		frameSize = 64
	}
	if frameSize < 64 {
		return nil, errors.New("mock frame size must be >= 64")
	}
	startedAt := m.StartedAt
	if startedAt.IsZero() {
		startedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return &mockStream{
		feedID:    request.FeedID,
		pps:       m.PPS,
		frameSize: frameSize,
		startedAt: startedAt.UTC(),
	}, nil
}

type mockStream struct {
	mu        sync.Mutex
	feedID    string
	pps       int
	frameSize int
	startedAt time.Time
	sequence  uint64
	offered   uint64
	delivered uint64
	closed    bool
}

func (s *mockStream) Next(ctx context.Context) (feed.Frame, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return feed.Frame{}, errors.New("mock stream is closed")
	}
	sequence := s.sequence
	s.sequence++
	s.mu.Unlock()

	if s.pps > 0 && sequence > 0 {
		interval := time.Second / time.Duration(s.pps)
		if interval <= 0 {
			interval = time.Nanosecond
		}
		timer := time.NewTimer(interval)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return feed.Frame{}, ctx.Err()
		case <-timer.C:
		}
	}

	payload := make([]byte, s.frameSize)
	binary.BigEndian.PutUint64(payload[:8], sequence)
	for index := 8; index < len(payload); index++ {
		payload[index] = byte(index)
	}
	timestamp := s.startedAt
	if s.pps > 0 {
		timestamp = timestamp.Add(time.Duration(sequence) * time.Second / time.Duration(s.pps))
	}
	s.mu.Lock()
	s.offered++
	s.delivered++
	s.mu.Unlock()
	return feed.Frame{
		Data:      payload,
		Timestamp: timestamp,
		Sequence:  sequence,
		Source:    "mock:" + s.feedID,
	}, nil
}

func (s *mockStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *mockStream) Stats() StreamStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return StreamStats{
		Offered:          s.offered,
		Delivered:        s.delivered,
		Known:            true,
		OfferedKnown:     true,
		DeliveredKnown:   true,
		OfferedSource:    "mock",
		SampledAt:        time.Now().UTC(),
		ObservationKnown: true,
		Interface:        "mock",
		FilterHash:       "none",
		Direction:        "forward",
		WindowStart:      s.startedAt,
		WindowEnd:        time.Now().UTC(),
		SamplingInterval: time.Millisecond,
	}
}
