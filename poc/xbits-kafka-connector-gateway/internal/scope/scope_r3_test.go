package scope

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestR3CheckpointContractMatchesGatewayRouting(t *testing.T) {
	r3 := os.Getenv("XBITS_R3_PACKAGE")
	if r3 == "" {
		r3 = "/root/xbits-NTM/local-docs/research/item105-v0.7-dataplane-batch1-review-r3"
	}
	data, err := os.ReadFile(filepath.Join(r3, "gateway-routing-v0.7.json"))
	if err != nil {
		t.Skipf("r3 package not available: %v", err)
	}
	var doc struct {
		SequenceReconciliation struct {
			Checkpoint struct {
				Scope           []string `json:"scope"`
				PathPattern     string   `json:"path_pattern"`
				Filesystem      string   `json:"filesystem"`
				ContentFields   []string `json:"content_fields"`
				ContainsPayload bool     `json:"contains_payload"`
			} `json:"checkpoint"`
		} `json:"sequence_reconciliation"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	cp := doc.SequenceReconciliation.Checkpoint
	if cp.PathPattern != "/run/xbits/<engine>/<instance_id>/<stream>.json" || cp.Filesystem != "tmpfs" || cp.ContainsPayload {
		t.Fatalf("r3 checkpoint contract drift: %+v", cp)
	}
	if !reflect.DeepEqual(cp.ContentFields, []string{"schema", "engine", "instance_id", "stream", "epoch", "last_seq", "updated_at"}) {
		t.Fatalf("r3 checkpoint fields drift: %v", cp.ContentFields)
	}
	if !reflect.DeepEqual(cp.Scope, []string{"engine", "instance_id", "stream"}) {
		t.Fatalf("r3 checkpoint scope drift: %v", cp.Scope)
	}
	path, err := CheckpointPath("/run/xbits", "suricata", "suri-01", "alert")
	if err != nil || path != "/run/xbits/suricata/suri-01/alert.json" {
		t.Fatalf("path=%q err=%v", path, err)
	}
}
