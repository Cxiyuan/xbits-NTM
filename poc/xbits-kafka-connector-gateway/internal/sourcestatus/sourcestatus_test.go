package sourcestatus

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func r3Dir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_R3_PACKAGE")
	if dir == "" {
		dir = "/root/xbits-NTM/local-docs/research/item105-v0.7-dataplane-batch1-review-r3"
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
