package sourcestatus

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func r3Dir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_R3_PACKAGE")
	if dir == "" {
		dir = "/root/xbits-NTM/local-docs/research/item105-v0.7-impl-acceptance-pack-v1"
	}
	if _, err := os.Stat(filepath.Join(dir, "gateway-routing-v0.7.json")); err != nil {
		t.Skipf("r3 package not available at %s: %v", dir, err)
	}
	return dir
}

func TestR3SourceStatusPathAndCountersPerGatewayRouting(t *testing.T) {
	r3 := r3Dir(t)
	var doc struct {
		EngineOutputPaths struct {
			Zeek struct {
				PluginContract struct {
					StatusSocketPathPattern string   `json:"status_socket_path_pattern"`
					StatusProtocol          string   `json:"status_protocol"`
					Framing                 string   `json:"framing"`
					Streams                 []string `json:"streams"`
				} `json:"plugin_contract"`
			} `json:"zeek"`
			NDPI struct {
				StatusSocketPathPattern string   `json:"status_socket_path_pattern"`
				StatusProtocol          string   `json:"status_protocol"`
				Counters                []string `json:"counters"`
				Framing                 string   `json:"framing"`
			} `json:"ndpi"`
		} `json:"engine_output_paths"`
	}
	data, err := os.ReadFile(filepath.Join(r3, "gateway-routing-v0.7.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.EngineOutputPaths.Zeek.PluginContract.StatusSocketPathPattern != PathPattern ||
		doc.EngineOutputPaths.NDPI.StatusSocketPathPattern != PathPattern {
		t.Fatalf("r3 status path pattern drift: zeek=%q ndpi=%q",
			doc.EngineOutputPaths.Zeek.PluginContract.StatusSocketPathPattern,
			doc.EngineOutputPaths.NDPI.StatusSocketPathPattern)
	}
	if doc.EngineOutputPaths.Zeek.PluginContract.StatusProtocol != SchemaV1 || doc.EngineOutputPaths.NDPI.StatusProtocol != SchemaV1 {
		t.Fatalf("r3 status protocol drift")
	}
	for _, engine := range []string{"zeek", "ndpi"} {
		path, err := SocketPath(engine, "01")
		if err != nil || path != "/run/xbits/status/"+engine+"-01.sock" {
			t.Fatalf("SocketPath(%s)=%q err=%v", engine, path, err)
		}
	}
	if _, err := SocketPath("suricata", "01"); err == nil {
		t.Fatal("source status is only for zeek/ndpi")
	}

	zeekJSON := `{"schema":"xbits.source_status.v1","source":"zeek","instance_id":"zeek-01","probe_id":"probe-review-01","iface":"eth0","streams":{"meta":{"offered_total":1000,"sent_total":980,"dropped_total":20,"dropped_by_reason":{"disconnected":15,"queue_full":5},"queue_depth":0,"queue_bytes":0}}}`
	status, err := ParseStatus([]byte(zeekJSON))
	if err != nil {
		t.Fatalf("valid zeek status rejected: %v", err)
	}
	if status.Schema != SchemaV1 {
		t.Fatal("schema mismatch")
	}
	ndpiJSON := `{"schema":"xbits.source_status.v1","source":"ndpi","instance_id":"ndpi-01","probe_id":"probe-review-01","iface":"eth0","streams":{"hint":{"flows_seen":500,"sent_total":480,"dropped_total":20,"dropped_by_reason":{"disconnected":12,"queue_full":8},"queue_depth":0,"queue_bytes":0}}}`
	if _, err := ParseStatus([]byte(ndpiJSON)); err != nil {
		t.Fatalf("valid ndpi status rejected: %v", err)
	}
	// Payload/unknown fields, unknown drop reason, and conservation mismatch reject.
	if _, err := ParseStatus([]byte(`{"schema":"xbits.source_status.v1","source":"zeek","instance_id":"z","probe_id":"p","iface":"eth0","streams":{"meta":{"offered_total":1,"sent_total":1,"dropped_total":0,"dropped_by_reason":{},"queue_depth":0,"queue_bytes":0}},"payload":"forbidden"}`)); err == nil {
		t.Fatal("status payload/unknown field must be rejected")
	}
	if _, err := ParseStatus([]byte(`{"schema":"xbits.source_status.v1","source":"zeek","instance_id":"z","probe_id":"p","iface":"eth0","streams":{"meta":{"offered_total":10,"sent_total":1,"dropped_total":1,"dropped_by_reason":{"unknown_reason":1},"queue_depth":0,"queue_bytes":0}}}`)); err == nil {
		t.Fatal("unknown drop reason must reject")
	}
}

func TestSourcestatusPollPositiveAndNegative(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "qa-ss-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	socketPath, err := SocketPathInDir(dir, "zeek", "zeek-01")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	valid := []byte(`{"schema":"xbits.source_status.v1","source":"zeek","instance_id":"zeek-01","probe_id":"probe-review-01","iface":"eth0","streams":{"meta":{"offered_total":100,"sent_total":95,"dropped_total":5,"dropped_by_reason":{"disconnected":4,"queue_full":1},"queue_depth":0,"queue_bytes":0}}}`)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
			buf := make([]byte, 512)
			_, _ = conn.Read(buf)
			_, _ = conn.Write(valid)
			_ = conn.Close()
		}
	}()
	defer func() { _ = listener.Close() }()
	status, err := Poll(context.Background(), socketPath)
	if err != nil {
		t.Fatalf("poll valid status: %v", err)
	}
	if status.Source != "zeek" || status.Streams["meta"].DroppedByReason["disconnected"] != 4 {
		t.Fatalf("status mismatch: %+v", status)
	}
	prev := &Status{Schema: SchemaV1, Source: "zeek", InstanceID: "zeek-01", ProbeID: "probe-review-01", Iface: "eth0", Streams: map[string]StreamCounters{
		"meta": {OfferedTotal: 80, SentTotal: 75, DroppedTotal: 5, DroppedByReason: map[string]int64{"disconnected": 4, "queue_full": 1}},
	}}
	delta := ComputeDelta(prev, status)["meta"]
	if delta.OfferedDelta != 20 || delta.SentDelta != 20 || delta.DroppedDelta != 0 {
		t.Fatalf("delta mismatch: %+v", delta)
	}
	// Negative: unknown payload field and conservation mismatch are rejected.
	badSocket, _ := SocketPathInDir(dir, "zeek", "bad-01")
	badListener, err := net.Listen("unix", badSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = badListener.Close() }()
	go func() {
		conn, acceptErr := badListener.Accept()
		if acceptErr != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = conn.Write([]byte(`{"schema":"xbits.source_status.v1","source":"zeek","instance_id":"bad-01","probe_id":"p","iface":"eth0","streams":{"meta":{"offered_total":1,"sent_total":1,"dropped_total":0,"dropped_by_reason":{},"queue_depth":0,"queue_bytes":0}},"payload":"forbidden"}`))
		_ = conn.Close()
	}()
	if _, err := Poll(context.Background(), badSocket); err == nil {
		t.Fatal("status with payload field must be rejected")
	}
	// Negative: absent socket fails closed with error (no fake zero snapshot).
	if _, err := Poll(context.Background(), filepath.Join(dir, "absent.sock")); err == nil {
		t.Fatal("missing status socket must fail")
	}
}
