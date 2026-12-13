// Package consumer implements the P1 mock engine consumer. It reads one feed,
// tracks sequence continuity, and can be configured to read slowly or stop
// reading without blocking the source or other feeds.
package consumer

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
)

var ErrInvalidPPS = errors.New("consumer pps must be >= 0")

type Options struct {
	PPS     int
	Stopped bool
	OnFrame func()
}

type Stats struct {
	Ingested     uint64     `json:"ingested"`
	Missing      uint64     `json:"missing"`
	Duplicate    uint64     `json:"duplicate"`
	Gaps         uint64     `json:"gaps"`
	LastSequence *uint64    `json:"last_sequence"`
	LastPacketAt *time.Time `json:"last_packet_at"`
}

type MockConsumer struct {
	item *feed.Feed

	mu       sync.RWMutex
	options  Options
	stats    Stats
	expected uint64
	haveSeq  bool
}

func New(item *feed.Feed, options Options) (*MockConsumer, error) {
	if item == nil {
		return nil, errors.New("consumer feed is required")
	}
	if options.PPS < 0 {
		return nil, ErrInvalidPPS
	}
	return &MockConsumer{item: item, options: options}, nil
}

func (c *MockConsumer) FeedID() string { return c.item.ID() }

func (c *MockConsumer) SetOptions(options Options) error {
	if options.PPS < 0 {
		return ErrInvalidPPS
	}
	c.mu.Lock()
	if options.OnFrame == nil {
		options.OnFrame = c.options.OnFrame
	}
	c.options = options
	c.mu.Unlock()
	return nil
}

func (c *MockConsumer) Options() Options {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.options
}

func (c *MockConsumer) Snapshot() Stats {
	c.mu.RLock()
	defer c.mu.RUnlock()
	stats := c.stats
	if c.stats.LastSequence != nil {
		last := *c.stats.LastSequence
		stats.LastSequence = &last
	}
	if c.stats.LastPacketAt != nil {
		last := *c.stats.LastPacketAt
		stats.LastPacketAt = &last
	}
	return stats
}

// Run consumes the feed until the context is cancelled. A stopped consumer
// deliberately does not read; the bounded feed queue then drops only this
// feed's copies, which is the P1 isolation control used by later fault tests.
func (c *MockConsumer) Run(ctx context.Context) {
	var lastRead time.Time
	for {
		if err := ctx.Err(); err != nil {
			return
		}
		options := c.Options()
		if options.Stopped {
			if !sleepContext(ctx, 50*time.Millisecond) {
				return
			}
			continue
		}
		if options.PPS > 0 && !lastRead.IsZero() {
			interval := time.Second / time.Duration(options.PPS)
			if interval < time.Nanosecond {
				interval = time.Nanosecond
			}
			wait := interval - time.Since(lastRead)
			if wait > 0 && !sleepContext(ctx, wait) {
				return
			}
		}
		frame, err := c.item.Next(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return
			}
			c.item.Fail(fmt.Errorf("mock consumer: %w", err))
			return
		}
		lastRead = time.Now()
		c.record(frame)
	}
}

func (c *MockConsumer) record(frame feed.Frame) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stats.Ingested++
	c.item.RecordIngested()
	if c.haveSeq {
		switch {
		case frame.Sequence > c.expected:
			missing := frame.Sequence - c.expected
			c.stats.Missing += missing
			c.stats.Gaps++
			c.item.RecordGap()
		case frame.Sequence < c.expected:
			c.stats.Duplicate++
		}
	}
	c.expected = frame.Sequence + 1
	c.haveSeq = true
	sequence := frame.Sequence
	c.stats.LastSequence = &sequence
	last := frame.Timestamp.UTC()
	c.stats.LastPacketAt = &last
	if c.options.OnFrame != nil {
		c.options.OnFrame()
	}
}

func sleepContext(ctx context.Context, duration time.Duration) bool {
	if duration <= 0 {
		return true
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
