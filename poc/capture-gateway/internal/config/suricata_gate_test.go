package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSuricataStaticGateValidatesDeployConfigAndReverseMutations(t *testing.T) {
	deploy := filepath.Join("..", "..", "deploy", "suricata.yaml")
	gate, err := VerifySuricataConfigFile(deploy)
	if err != nil {
		t.Fatalf("deploy/suricata.yaml must pass startup gate: %v", err)
	}
	if gate.PcapEnabled || !gate.EveEnabled || gate.EveCIDSeed != 4919 {
		t.Fatalf("deploy gate values=%+v", gate)
	}
	data, err := os.ReadFile(deploy)
	if err != nil {
		t.Fatal(err)
	}
	reenabled := strings.Replace(string(data), "enabled: no", "enabled: yes", 1)
	if _, err := VerifySuricataConfigText(reenabled); err == nil || !strings.Contains(err.Error(), "pcap-log") {
		t.Fatalf("pcap-log re-enabled must be rejected, err=%v", err)
	}
	missing := strings.Replace(string(data), "  - pcap-log:", "  - discarded-pcap-log:", 1)
	if _, err := VerifySuricataConfigText(missing); err == nil {
		t.Fatal("missing pcap-log block must be rejected")
	}
	duplicate := string(data) + "\n  - pcap-log:\n      enabled: no\n      mode: multi\n      conditional: alerts\n      use-stream-depth: no\n"
	if _, err := VerifySuricataConfigText(duplicate); err == nil {
		t.Fatal("duplicate pcap-log block must be rejected")
	}
	compose, err := os.ReadFile(filepath.Join("..", "..", "deploy", "docker-compose.engines.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(compose), "./suricata.yaml:/etc/suricata/suricata.yaml:ro") {
		t.Fatal("compose must mount deploy/suricata.yaml read-only into Suricata")
	}
}
