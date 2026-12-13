package source

import (
	"context"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
)

type RecorderSink struct{}

func (RecorderSink) WriteFrame(context.Context, feed.Frame) error {
	return &UnsupportedError{Component: "recorder", Detail: "PCAPNG recording is not implemented in P1"}
}
