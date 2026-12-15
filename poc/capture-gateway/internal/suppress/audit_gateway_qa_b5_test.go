package suppress

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shortAuditSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "qa-sb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "suppress_audit.sock")
}

func TestB5GatewayAuditSinkRejectsMissingRequiredFields(t *testing.T) {
	sink, err := NewGatewayAuditSink(filepath.Join(t.TempDir(), "missing.sock"), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	// QA probe: schema-only minimal event must be rejected, not queued.
	if err := sink.Publish(context.Background(), AuditEvent{Schema: suppressAuditSchema}); err == nil {
		t.Fatal("schema-only empty audit event must be rejected")
	}
	base := sampleGatewayAuditEvent("audit-required")
	for _, mutate := range []struct {
		name string
		fn   func(*AuditEvent)
	}{
		{"missing_audit_id", func(e *AuditEvent) { e.AuditID = "" }},
		{"missing_event", func(e *AuditEvent) { e.Event = "" }},
		{"missing_outcome", func(e *AuditEvent) { e.Outcome = "" }},
		{"missing_request_id", func(e *AuditEvent) { e.RequestID = "" }},
	} {
		event := base
		mutate.fn(&event)
		if err := sink.Publish(context.Background(), event); err == nil {
			t.Fatalf("%s: invalid audit event accepted", mutate.name)
		}
	}
	if sink.Len() != 0 {
		t.Fatalf("rejected events queued: depth=%d", sink.Len())
	}
}

func TestB5GatewayAuditSinkOnlyPublishedAfterGatewayAck(t *testing.T) {
	socketPath := shortAuditSocket(t)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	frames := make(chan []byte, 4)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		for {
			payload, withCapability, readErr := acceptAuditFrameWithCapability(conn)
			if readErr != nil || !withCapability {
				return
			}
			frames <- append([]byte(nil), payload...)
			_ = writeAuditAckFrame(conn, true, "")
		}
	}()
	sink, err := NewGatewayAuditSink(socketPath, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	if err := sink.Publish(context.Background(), sampleGatewayAuditEvent("audit-acked")); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-frames:
		var decoded AuditEvent
		if err := json.Unmarshal(frame, &decoded); err != nil || decoded.AuditID != "audit-acked" {
			t.Fatalf("gateway frame=%s err=%v", frame, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("gateway did not receive audit frame")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		stats := sink.Stats()
		if stats.Published == 1 && stats.Depth == 0 && stats.AckFailed == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("ACK did not mark event published: %+v", sink.Stats())
}

// TestB3CrossRecorderGatewayNotAckedOnRejectDisconnectQueueFull is the
// recorder→gateway negative E2E at the suppress_audit protocol boundary:
// gateway reject, disconnect and queue-full conditions never count an audit
// event as published/acked.
func TestB3CrossRecorderGatewayNotAckedOnRejectDisconnectQueueFull(t *testing.T) {
	t.Run("gateway_reject_audit_acked_false", func(t *testing.T) {
		socketPath := shortAuditSocket(t)
		listener, err := net.Listen("unix", socketPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			if _, _, readErr := acceptAuditFrameWithCapability(conn); readErr != nil {
				return
			}
			_ = writeAuditAckFrame(conn, false, "queue_full audit_acked=false")
		}()
		sink, err := NewGatewayAuditSink(socketPath, 4)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sink.Close() }()
		if err := sink.Publish(context.Background(), sampleGatewayAuditEvent("audit-rejected")); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			stats := sink.Stats()
			if stats.Published == 0 && stats.Rejected == 1 && stats.Dropped == 1 && stats.Depth == 0 {
				if !strings.Contains(stats.LastError, "audit_acked=false") {
					t.Fatalf("reject last error=%q", stats.LastError)
				}
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("gateway rejection must not count published: %+v", sink.Stats())
	})

	t.Run("gateway_disconnect_without_ack", func(t *testing.T) {
		socketPath := shortAuditSocket(t)
		listener, err := net.Listen("unix", socketPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			if _, _, readErr := acceptAuditFrameWithCapability(conn); readErr != nil {
				_ = conn.Close()
				return
			}
			_ = conn.Close() // disconnect before ACK
		}()
		sink, err := NewGatewayAuditSink(socketPath, 4)
		if err != nil {
			t.Fatal(err)
		}
		if err := sink.Publish(context.Background(), sampleGatewayAuditEvent("audit-disconnected")); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			stats := sink.Stats()
			if stats.AckFailed >= 1 && stats.Published == 0 && stats.Depth == 1 {
				_ = sink.Close()
				after := sink.Stats()
				if after.Published != 0 || after.Depth != 0 || after.Dropped != 1 {
					t.Fatalf("Close must explicitly count undelivered audit: %+v", after)
				}
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		_ = sink.Close()
		t.Fatalf("disconnect must not count published: %+v", sink.Stats())
	})

	t.Run("queue_full_local_bounded", func(t *testing.T) {
		sink, err := NewGatewayAuditSink(filepath.Join(t.TempDir(), "absent.sock"), 1)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sink.Close() }()
		if err := sink.Publish(context.Background(), sampleGatewayAuditEvent("audit-1")); err != nil {
			t.Fatal(err)
		}
		if err := sink.Publish(context.Background(), sampleGatewayAuditEvent("audit-2")); err != ErrAuditQueueFull {
			t.Fatalf("second publish=%v want ErrAuditQueueFull", err)
		}
		if stats := sink.Stats(); stats.Depth != 1 || stats.Dropped != 1 || stats.Published != 0 {
			t.Fatalf("queue full stats=%+v", stats)
		}
	})
}

func TestB5GatewayAuditSinkCloseDrainsQueueWithAcks(t *testing.T) {
	socketPath := shortAuditSocket(t)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	received := make(chan string, 8)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		capPayload, err := readAuditFrame(conn)
		if err != nil {
			return
		}
		var capProbe map[string]any
		if json.Unmarshal(capPayload, &capProbe) != nil || capProbe[auditAckCapabilityField] != auditAckCapabilityV1 {
			return
		}
		for {
			payload, readErr := readAuditFrame(conn)
			if readErr != nil {
				return
			}
			var decoded AuditEvent
			if json.Unmarshal(payload, &decoded) == nil {
				received <- decoded.AuditID
			}
			_ = writeAuditAckFrame(conn, true, "")
		}
	}()
	sink, err := NewGatewayAuditSink(socketPath, 8)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"audit-drain-1", "audit-drain-2", "audit-drain-3"} {
		if err := sink.Publish(context.Background(), sampleGatewayAuditEvent(id)); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	start := time.Now()
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Close drain took too long: %v", elapsed)
	}
	stats := sink.Stats()
	if stats.Published != 3 || stats.Depth != 0 || stats.Dropped != 0 {
		t.Fatalf("Close must drain queued audits with ACKs: %+v", stats)
	}
	close(received)
	seen := map[string]bool{}
	for id := range received {
		seen[id] = true
	}
	for _, id := range []string{"audit-drain-1", "audit-drain-2", "audit-drain-3"} {
		if !seen[id] {
			t.Fatalf("gateway missing drained audit %s: %v", id, seen)
		}
	}
}
