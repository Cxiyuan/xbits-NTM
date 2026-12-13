//go:build !linux

package source

import (
	"context"
	"time"
)

func openAFPacket(_ context.Context, _ OpenRequest, _ int, _ time.Duration) (Stream, error) {
	return nil, &UnsupportedError{Component: "af_packet source", Detail: "TPACKET_V3 is only implemented on Linux"}
}
