package suppress

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func sampleGatewayAuditEvent(id string) AuditEvent {
	tuple := Tuple{
		SrcIP: "10.0.0.10", SrcPort: NullablePort{Set: true, Value: 54321},
		DstIP: "10.0.0.20", DstPort: NullablePort{Set: true, Value: 443}, Protocol: ProtoTCP,
	}
	return AuditEvent{
		Schema:                suppressAuditSchema,
		AuditID:               id,
		Action:                "applied",
		Event:                 "applied",
		RequestID:             "11111111-1111-4111-8111-111111111111",
		SuppressionID:         "22222222-2222-4222-8222-222222222222",
		Epoch:                 7,
		Seq:                   101,
		Outcome:               "applied",
		OutcomeCode:           "S1_APPLIED",
		AuditReceipt:          "audit:test:0001",
		At:                    "2026-12-14T10:00:00Z",
		Timestamp:             "2026-12-14T10:00:00Z",
		ProbeID:               "probe-review-01",
		Iface:                 "eth0",
		SID:                   2100101,
		Rev:                   1,
		Tuple:                 &tuple,
		ReasonCode:            "R_FALSE_POSITIVE_WEB_SCANNER",
		AnalysisConclusionRef: "conclusion:item140:s1-review#fp-001",
		TTLSeconds:            3600,
		KeyID:                 "ephemeral-test-key",
		RulesetSHA256:         "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e",
	}
}

func readAuditFrame(conn net.Conn) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > 8388608 {
		return nil, errors.New("invalid audit frame length")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeAuditAckFrame(conn net.Conn, acked bool, reason string) error {
	ack := suppressAuditAck{
		Schema: suppressAuditAckSchema, AuditAcked: acked, Accepted: acked,
		Reason: reason, At: "2026-12-14T10:00:00Z",
	}
	payload, err := json.Marshal(ack)
	if err != nil {
		return err
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := conn.Write(header[:]); err != nil {
		return err
	}
	_, err = conn.Write(payload)
	return err
}

func acceptAuditFrameWithCapability(conn net.Conn) ([]byte, bool, error) {
	first, err := readAuditFrame(conn)
	if err != nil {
		return nil, false, err
	}
	var capProbe map[string]any
	if json.Unmarshal(first, &capProbe) == nil && capProbe[auditAckCapabilityField] == auditAckCapabilityV1 {
		payload, readErr := readAuditFrame(conn)
		return payload, true, readErr
	}
	return first, false, nil
}

func TestGatewayAuditSinkPublishesRawFramedJSON(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "recorder-suppress_audit.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	received := make(chan []byte, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		payload, withCapability, readErr := acceptAuditFrameWithCapability(conn)
		if readErr == nil {
			if !withCapability {
				received <- nil
				return
			}
			_ = writeAuditAckFrame(conn, true, "")
			received <- payload
		}
	}()
	sink, err := NewGatewayAuditSink(socketPath, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	event := sampleGatewayAuditEvent("audit-1")
	if err := sink.Publish(context.Background(), event); err != nil {
		t.Fatalf("publish: %v", err)
	}
	select {
	case payload := <-received:
		want, _ := json.Marshal(event)
		if payload == nil || string(payload) != string(want) {
			t.Fatalf("audit payload was rewritten: got %s want %s", payload, want)
		}
		var decoded AuditEvent
		if err := json.Unmarshal(payload, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Schema != "xbits.suppress_audit.v1" || decoded.AuditID != "audit-1" {
			t.Fatalf("decoded audit mismatch: %+v", decoded)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("gateway did not receive framed audit record")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		stats := sink.Stats()
		if stats.Published == 1 && stats.Depth == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("sink stats did not record publish: %+v", sink.Stats())
}

func TestGatewayAuditSinkRejectsInvalidSchema(t *testing.T) {
	sink, err := NewGatewayAuditSink(filepath.Join(t.TempDir(), "missing.sock"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	for _, schema := range []string{"", "xbits.suppress_audit.v2", "xbits.other.v1"} {
		event := sampleGatewayAuditEvent("audit-invalid")
		event.Schema = schema
		if err := sink.Publish(context.Background(), event); err == nil {
			t.Fatalf("schema %q must be rejected", schema)
		}
	}
	if sink.Len() != 0 {
		t.Fatalf("invalid schema events must not be queued: depth=%d", sink.Len())
	}
}

func TestGatewayAuditSinkQueueFullAndDisconnectedNeverBlock(t *testing.T) {
	sink, err := NewGatewayAuditSink(filepath.Join(t.TempDir(), "absent.sock"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := sink.Publish(context.Background(), sampleGatewayAuditEvent("audit-1")); err != nil {
			t.Errorf("publish 1: %v", err)
		}
		if err := sink.Publish(context.Background(), sampleGatewayAuditEvent("audit-2")); err != nil {
			t.Errorf("publish 2: %v", err)
		}
		err := sink.Publish(context.Background(), sampleGatewayAuditEvent("audit-3"))
		if !errors.Is(err, ErrAuditQueueFull) {
			t.Errorf("publish 3 = %v want ErrAuditQueueFull", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Publish blocked on full/disconnected gateway queue")
	}
	stats := sink.Stats()
	if stats.Depth != 2 || stats.Dropped != 1 || stats.Capacity != 2 || stats.LastError == "" {
		t.Fatalf("unexpected full queue stats: %+v", stats)
	}
}

func TestGatewayAuditSinkReconnectsAndDrainsQueue(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "recorder-suppress_audit.sock")
	sink, err := NewGatewayAuditSink(socketPath, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	if err := sink.Publish(context.Background(), sampleGatewayAuditEvent("audit-queued")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if sink.Stats().Published != 0 || sink.Len() != 1 {
		t.Fatalf("event should remain queued while gateway is absent: %+v", sink.Stats())
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	received := make(chan string, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		payload, withCapability, readErr := acceptAuditFrameWithCapability(conn)
		if readErr != nil || !withCapability {
			return
		}
		_ = writeAuditAckFrame(conn, true, "")
		var decoded AuditEvent
		if json.Unmarshal(payload, &decoded) == nil {
			received <- decoded.AuditID
		}
	}()
	select {
	case id := <-received:
		if id != "audit-queued" {
			t.Fatalf("received audit id=%q", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("GatewayAuditSink did not reconnect and drain queued event")
	}
}
