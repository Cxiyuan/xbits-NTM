package sourcestatus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	// RequestV1 is the read-only snapshot request sent to a source status
	// socket. Responses are strict xbits.source_status.v1 JSON (no payload).
	RequestV1 = `{"schema":"xbits.source_status.v1","request":"snapshot"}`
	// MaxResponseBytes bounds one source status response.
	MaxResponseBytes = 1 << 20
)

// SocketPathInDir resolves <dir>/<engine>-<instance_id>.sock while keeping
// the frozen /run/xbits/status default via SocketPath.
func SocketPathInDir(dir, engine, instanceID string) (string, error) {
	if dir == "" {
		dir = "/run/xbits/status"
	}
	if !allowedEngines[engine] {
		return "", fmt.Errorf("source status engine invalid: %q", engine)
	}
	if instanceID == "" || !identifierPattern.MatchString(instanceID) {
		return "", fmt.Errorf("source status instance_id invalid: %q", instanceID)
	}
	return filepath.Join(dir, engine+"-"+instanceID+".sock"), nil
}

// Poll reads one bounded source_status snapshot from the read-only AF_UNIX
// status socket. It never sends payload and never blocks beyond the deadline.
func Poll(ctx context.Context, socketPath string) (*Status, error) {
	if socketPath == "" {
		return nil, errors.New("source status socket path is required")
	}
	dialer := net.Dialer{Timeout: 300 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(500 * time.Millisecond)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	// Best-effort snapshot request; a server that writes immediately and
	// closes may cause a write error, which is harmless for the response read.
	_, _ = conn.Write([]byte(RequestV1 + "\n"))
	data, err := io.ReadAll(io.LimitReader(conn, MaxResponseBytes+1))
	if err != nil {
		// A timeout after partial bytes still fails closed; no snapshot.
		return nil, err
	}
	if len(data) > MaxResponseBytes {
		return nil, fmt.Errorf("source status response exceeds %d bytes", MaxResponseBytes)
	}
	if info, statErr := os.Stat(socketPath); statErr == nil && info.Mode()&os.ModeSocket == 0 {
		return nil, fmt.Errorf("source status path %s is not a socket", socketPath)
	}
	status, err := ParseStatus(data)
	if err != nil {
		return nil, err
	}
	return status, nil
}

// StatusDelta is the gateway-computed monotonic delta between snapshots.
type StatusDelta struct {
	OfferedDelta    int64            `json:"offered_delta"`
	FlowsDelta      int64            `json:"flows_delta,omitempty"`
	SentDelta       int64            `json:"sent_delta"`
	DroppedDelta    int64            `json:"dropped_delta"`
	DroppedByReason map[string]int64 `json:"dropped_by_reason_delta"`
}

// ComputeDelta returns non-negative monotonic deltas from previous to current;
// a lower counter (source restart) resets baseline to current (delta=current).
func ComputeDelta(previous, current *Status) map[string]StatusDelta {
	result := map[string]StatusDelta{}
	for stream, now := range current.Streams {
		var prev StreamCounters
		if previous != nil {
			prev = previous.Streams[stream]
		}
		delta := StatusDelta{
			OfferedDelta:    monotonicDelta(prev.OfferedTotal, now.OfferedTotal),
			FlowsDelta:      monotonicDelta(prev.FlowsSeen, now.FlowsSeen),
			SentDelta:       monotonicDelta(prev.SentTotal, now.SentTotal),
			DroppedDelta:    monotonicDelta(prev.DroppedTotal, now.DroppedTotal),
			DroppedByReason: map[string]int64{},
		}
		for reason, value := range now.DroppedByReason {
			delta.DroppedByReason[reason] = monotonicDelta(prev.DroppedByReason[reason], value)
		}
		result[stream] = delta
	}
	return result
}

func monotonicDelta(previous, current int64) int64 {
	if current < previous {
		return current
	}
	return current - previous
}
