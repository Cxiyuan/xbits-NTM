package sideband

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClientRejectsStaleConnectionIDAfterReconnect(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "capture-attest.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	accepted := make(chan *CaptureRequest, 2)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				req, _, err := DecodeRequest(conn)
				if err != nil {
					return
				}
				accepted <- req
				pcapState := "captured"
				attest, err := EncodeAttest(CaptureAttest{
					Schema: AttestSchemaV1, TransportConnectionID: req.TransportConnectionID,
					CorrelationID: req.CorrelationID, Disposition: "accepted",
					OutcomeCode: "CAPTURE_ATTEST_ACCEPTED", Accepted: true, PcapState: &pcapState,
					PairedAt: time.Now().UTC().Format(time.RFC3339Nano), AuditReceipt: "audit:capture:test",
				})
				if err != nil {
					return
				}
				_, _ = conn.Write(attest)
			}(conn)
		}
	}()

	client, err := NewClient(socketPath, uint32(os.Getuid()), DefaultWindow)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	if err := client.Dial(context.Background()); err != nil {
		t.Fatalf("first dial: %v", err)
	}
	firstID := client.ConnectionID()
	firstReq := CaptureRequest{
		Schema: RequestSchemaV1, TransportConnectionID: firstID, CorrelationID: "corr-1",
		ProbeID: "probe-test", Iface: "eth0", RecorderInstanceID: "rec-01", PcapState: "pending",
	}
	if err := client.SendRequest(firstReq, []byte(`{}`)); err != nil {
		t.Fatalf("send first request: %v", err)
	}
	if _, err := client.ReadAttest(); err != nil {
		t.Fatalf("read first attest: %v", err)
	}
	first := <-accepted
	if first.TransportConnectionID != firstID {
		t.Fatalf("first request id=%q want %q", first.TransportConnectionID, firstID)
	}
	// The server closes the first connection after the response; the client
	// must drop the old transport and establish a new connection ID.
	_ = client.Close()
	if err := client.Dial(context.Background()); err != nil {
		t.Fatalf("second dial: %v", err)
	}
	secondID := client.ConnectionID()
	if secondID == firstID || secondID == "" {
		t.Fatalf("reconnect id=%q first=%q", secondID, firstID)
	}
	staleReq := firstReq
	staleReq.CorrelationID = "corr-stale"
	if err := client.SendRequest(staleReq, []byte(`{}`)); !errors.Is(err, ErrConnectionChanged) {
		t.Fatalf("stale connection id error=%v want ErrConnectionChanged", err)
	}
	secondReq := staleReq
	secondReq.TransportConnectionID = secondID
	secondReq.CorrelationID = "corr-2"
	if err := client.SendRequest(secondReq, []byte(`{}`)); err != nil {
		t.Fatalf("send second request: %v", err)
	}
	if _, err := client.ReadAttest(); err != nil {
		t.Fatalf("read second attest: %v", err)
	}
	second := <-accepted
	if second.TransportConnectionID != secondID || second.CorrelationID != "corr-2" {
		t.Fatalf("second request=%+v want id=%q corr=corr-2", second, secondID)
	}
}
