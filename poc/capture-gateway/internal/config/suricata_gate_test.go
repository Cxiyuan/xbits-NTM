package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSuricataStaticGateValidatesAlertOnlyEveDeployConfig(t *testing.T) {
	deploy := filepath.Join("..", "..", "deploy", "suricata.yaml")
	gate, err := VerifySuricataConfigFile(deploy)
	if err != nil {
		t.Fatalf("deploy/suricata.yaml must pass startup gate: %v", err)
	}
	if gate.PcapEnabled || !gate.EveEnabled || !gate.EveCommunityID || gate.EveCIDSeed != 4919 {
		t.Fatalf("deploy gate values=%+v", gate)
	}
	if !equalStringSlices(gate.AlertTypes, SuricataEVEAlertTypes) {
		t.Fatalf("alert types=%v want=%v", gate.AlertTypes, SuricataEVEAlertTypes)
	}
	if gate.AlertFilename != "/run/xbits/sockets/suricata-01-alert.sock" {
		t.Fatalf("alert socket filename=%q", gate.AlertFilename)
	}
	compose, err := os.ReadFile(filepath.Join("..", "..", "deploy", "docker-compose.engines.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(compose), "./suricata.yaml:/etc/suricata/suricata.yaml:ro") {
		t.Fatal("compose must mount deploy/suricata.yaml read-only into Suricata")
	}
}

func TestSuricataStaticGateAcceptsAlertEveWithoutLegacyPcapTuning(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "suricata.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "conditional:") || strings.Contains(text, "use-stream-depth:") {
		t.Fatal("deploy template should not require legacy pcap-log tuning")
	}
	withLegacyPcap := strings.Replace(text, "  - pcap-log:\n", "  - pcap-log:\n      mode: multi\n      conditional: alerts\n      use-stream-depth: no\n", 1)
	if _, err := VerifySuricataConfigText(withLegacyPcap); err != nil {
		t.Fatalf("legacy pcap-log tuning fields must be optional: %v", err)
	}
}

func TestSuricataStaticGateReverseMutationsFailClosed(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "suricata.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	secondEve := `  - eve-log:
      enabled: yes
      filetype: unix_stream
      filename: /run/xbits/sockets/suricata-01-eve.sock
      community-id: true
      community-id-seed: 4919
      types:
        - anomaly
`
	cases := []struct {
		name string
		text string
		want string
	}{
		{"pcap-log enabled yes", strings.Replace(text, "      enabled: no\n", "      enabled: yes\n", 1), "pcap-log"},
		{"pcap-log enabled missing", strings.Replace(text, "      enabled: no\n", "", 1), "pcap-log"},
		{"pcap-log block missing", text[:strings.Index(text, "  - pcap-log:")], "pcap-log"},
		{"second eve output", strings.Replace(text, "  - pcap-log:\n", secondEve+"  - pcap-log:\n", 1), "exactly one alert eve-log"},
		{"file-log output", strings.Replace(text, "  - pcap-log:\n", "  - file-log:\n      enabled: yes\n  - pcap-log:\n", 1), "may only contain eve-log and pcap-log"},
		{"tls-log output", strings.Replace(text, "  - pcap-log:\n", "  - tls-log:\n      enabled: yes\n  - pcap-log:\n", 1), "may only contain eve-log and pcap-log"},
		{"stats output", strings.Replace(text, "  - pcap-log:\n", "  - stats:\n      enabled: yes\n  - pcap-log:\n", 1), "may only contain eve-log and pcap-log"},
		{"packet output", strings.Replace(text, "  - pcap-log:\n", "  - packet:\n      enabled: yes\n  - pcap-log:\n", 1), "may only contain eve-log and pcap-log"},
		{"unix-command top-level", strings.Replace(text, "---\n", "---\nunix-command:\n  enabled: yes\n", 1), "override keys"},
		{"payload top-level", strings.Replace(text, "---\n", "---\npayload: yes\n", 1), "override keys"},
		{"packet top-level", strings.Replace(text, "---\n", "---\npacket: yes\n", 1), "override keys"},
		{"logging top-level", strings.Replace(text, "---\n", "---\nlogging:\n  default-log-level: info\n", 1), "override keys"},
		{"stats top-level", strings.Replace(text, "---\n", "---\nstats:\n  enabled: yes\n", 1), "override keys"},
		{"alert socket has non-alert type", strings.Replace(text, "        - alert\n", "        - alert\n        - tls\n", 1), "alert"},
		{"alert socket duplicate alert type", strings.Replace(text, "        - alert\n", "        - alert\n        - alert\n", 1), "alert"},
		{"alert types missing", strings.Replace(text, "        - alert\n", "", 1), "alert"},
		{"eve community id disabled", strings.Replace(text, "community-id: true", "community-id: false", 1), "community-id"},
		{"alert local regular file", strings.Replace(text, "filetype: unix_stream", "filetype: regular", 1), "filetype"},
		{"alert local json filename", strings.Replace(text, "      filename: /run/xbits/sockets/suricata-01-alert.sock", "      filename: /var/log/suricata/eve.json", 1), "filename"},
		{"top-level mode override", strings.Replace(text, "---\n", "---\nmode: multi\n", 1), "override keys"},
		{"top-level runmode override", strings.Replace(text, "---\n", "---\nrunmode: single\n", 1), "override keys"},
		{"top-level include override", strings.Replace(text, "---\n", "---\ninclude: hidden.yaml\n", 1), "override keys"},
		{"top-level direct eve-log override", strings.Replace(text, "---\n", "---\neve-log:\n  types: [alert]\n", 1), "override keys"},
		{"eve output disabled", strings.Replace(text, "      enabled: yes\n", "      enabled: no\n", 1), "enabled"},
		{"eve payload inner key", strings.Replace(text, "      types:\n", "      payload: yes\n      types:\n", 1), "allowlist"},
		{"eve packet inner key", strings.Replace(text, "      types:\n", "      packet: yes\n      types:\n", 1), "allowlist"},
		{"eve unknown inner key", strings.Replace(text, "      types:\n", "      metadata: yes\n      types:\n", 1), "allowlist"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifySuricataConfigText(tc.text); err == nil {
				t.Fatal("mutation must be rejected fail-closed")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error=%q want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestSuricataStaticGateRejectsNestedDuplicateAndMalformedTopLevelOutputs(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "suricata.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	nested := strings.Replace(text, "outputs:\n", "logging:\n  outputs:\n", 1)
	if _, err := VerifySuricataConfigText(nested); err == nil || !strings.Contains(err.Error(), "override keys") {
		t.Fatalf("nested logging.outputs must be rejected, got %v", err)
	}
	duplicate := strings.Replace(text, "outputs:\n", "outputs:\n  - pcap-log:\n      enabled: no\noutputs:\n", 1)
	if _, err := VerifySuricataConfigText(duplicate); err == nil || !strings.Contains(err.Error(), "duplicate outputs") {
		t.Fatalf("duplicate top-level outputs must be rejected, got %v", err)
	}
	tabbed := strings.Replace(text, "outputs:\n", "\toutputs:\n", 1)
	if _, err := VerifySuricataConfigText(tabbed); err == nil || !strings.Contains(err.Error(), "tab indentation") {
		t.Fatalf("tab-indented outputs must be rejected, got %v", err)
	}
	inline := strings.Replace(text, "outputs:\n", "outputs: []\n", 1)
	if _, err := VerifySuricataConfigText(inline); err == nil || !strings.Contains(err.Error(), "block sequence") {
		t.Fatalf("inline outputs value must be rejected, got %v", err)
	}
	secondDocument := text + "\n---\noutputs: []\n"
	if _, err := VerifySuricataConfigText(secondDocument); err == nil || !strings.Contains(err.Error(), "single YAML document") {
		t.Fatalf("second YAML document must be rejected, got %v", err)
	}
}

func TestSuricataStaticGateMissingFileFailsClosed(t *testing.T) {
	if _, err := VerifySuricataConfigFile(filepath.Join(t.TempDir(), "missing-suricata.yaml")); err == nil {
		t.Fatal("missing config file must fail closed")
	}
}
