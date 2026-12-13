package source

import (
	"context"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
)

// AFPacketSource reserves the live TPACKET_V3 source boundary. The P1 engine
// owns socket setup, ring accounting, and fanout membership.
type AFPacketSource struct{}

func (AFPacketSource) Name() string { return "af_packet" }

func (AFPacketSource) OpenFeed(context.Context, OpenRequest) (Stream, error) {
	return nil, &UnsupportedError{Component: "af_packet source", Detail: "TPACKET_V3 backend is not implemented in P0"}
}

// PCAPReplaySource reserves deterministic PCAP/PCAPNG replay behind the same
// stream interface. It does not touch a network interface.
type PCAPReplaySource struct{}

func (PCAPReplaySource) Name() string { return "pcap_replay" }

func (PCAPReplaySource) OpenFeed(context.Context, OpenRequest) (Stream, error) {
	return nil, &UnsupportedError{Component: "pcap replay source", Detail: "PCAP/PCAPNG replay is not implemented in P0"}
}

type RecorderSink struct{}

func (RecorderSink) WriteFrame(context.Context, feed.Frame) error {
	return &UnsupportedError{Component: "recorder", Detail: "PCAPNG recording is not implemented in P0"}
}
