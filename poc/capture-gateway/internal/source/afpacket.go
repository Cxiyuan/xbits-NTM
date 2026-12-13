package source

import (
	"context"
	"errors"
	"time"
)

// StreamStats is an optional interface implemented by sources that can expose
// kernel-side capture counters. Unknown counters stay unknown rather than zero.
type StreamStats struct {
	// Offered is a source-declared injection count. It is only meaningful when
	// OfferedKnown is true. AF_PACKET cannot expose upstream offered frames.
	Offered uint64
	// Delivered is the number of frames actually handed to the gateway by the
	// source stream.
	Delivered uint64
	// Drops is the source-side drop counter (for AF_PACKET: tp_drops).
	Drops             uint64
	Known             bool
	OfferedKnown      bool
	DeliveredKnown    bool
	SourceTotalFrames uint64
	SourceTotalKnown  bool
	OfferedSource     string
	SampledAt         time.Time
	// Observation is the source-side boundary actually used by this stream.
	ObservationKnown bool
	Interface        string
	FilterHash       string
	Direction        string
	WindowStart      time.Time
	WindowEnd        time.Time
	SamplingInterval time.Duration
}

type StatsStream interface {
	Stats() StreamStats
}

// AFPacketSource opens one PACKET_FANOUT/TPACKET_V3 socket per feed. The
// configured fanout ID is never changed by this type.
type AFPacketSource struct {
	RingMiB       int
	RetireTimeout time.Duration
}

func (AFPacketSource) Name() string { return "af_packet" }

func (s AFPacketSource) OpenFeed(ctx context.Context, request OpenRequest) (Stream, error) {
	if request.Interface == "" {
		return nil, &UnsupportedError{Component: "af_packet source", Detail: "feed interface is required"}
	}
	if request.FanoutID < 1 || request.FanoutID > 65535 {
		return nil, &UnsupportedError{Component: "af_packet source", Detail: "fanout_id must be between 1 and 65535"}
	}
	if s.RingMiB < 1 {
		return nil, errors.New("af_packet ring size is required")
	}
	return openAFPacket(ctx, request, s.RingMiB, s.RetireTimeout)
}
