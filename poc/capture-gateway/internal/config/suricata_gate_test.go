package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSuricataStaticGateValidatesDualEveDeployConfig(t *testing.T) {
	deploy := filepath.Join("..", "..", "deploy", "suricata.yaml")
	gate, err := VerifySuricataConfigFile(deploy)
	if err != nil {
		t.Fatalf("deploy/suricata.yaml must pass startup gate: %v", err)
	}
	if gate.PcapEnabled || !gate.EveEnabled || !gate.EveCommunityID || gate.EveCIDSeed != 4919 {
		t.Fatalf("deploy gate values=%+v", gate)
	}
	if !equalStringSlices(gate.AlertTypes, []string{"alert"}) {
		t.Fatalf("alert types=%v", gate.AlertTypes)
	}
	if !equalStringSlices(sortedCopy(gate.EveTypes), SuricataEVEConfigKeys()) {
		t.Fatalf("eve types=%v want=%v", gate.EveTypes, SuricataEVEConfigKeys())
	}
	if gate.AlertFilename != "/run/xbits/sockets/suricata-01-alert.sock" ||
		gate.EveFilename != "/run/xbits/sockets/suricata-01-eve.sock" {
		t.Fatalf("socket filenames alert=%q eve=%q", gate.AlertFilename, gate.EveFilename)
	}
	for _, required := range []string{"files", "ike", "krb5", "http2"} {
		if !containsString(gate.EveTypes, required) {
			t.Fatalf("eve types missing mapped key %q: %v", required, gate.EveTypes)
		}
	}
	compose, err := os.ReadFile(filepath.Join("..", "..", "deploy", "docker-compose.engines.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(compose), "./suricata.yaml:/etc/suricata/suricata.yaml:ro") {
		t.Fatal("compose must mount deploy/suricata.yaml read-only into Suricata")
	}
}

func TestSuricataStaticGateAcceptsDualEveWithoutLegacyPcapTuning(t *testing.T) {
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
	deploy := filepath.Join("..", "..", "deploy", "suricata.yaml")
	data, err := os.ReadFile(deploy)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	alertBlock := `  - eve-log:
      enabled: yes
      filetype: unix_stream
      filename: /run/xbits/sockets/suricata-01-alert.sock
      community-id: true
      community-id-seed: 4919
      types:
        - alert
`
	if !strings.Contains(text, alertBlock) {
		t.Fatal("test expects deploy alert block shape")
	}
	thirdBlock := `  - eve-log:
      enabled: yes
      community-id: true
      community-id-seed: 4919
      types:
        - stats
`
	singleEve := strings.Replace(text, alertBlock, "", 1)
	// Old single-block EVE carrying both alert and non-alert types.
	singleCombined := strings.Replace(strings.Replace(text, alertBlock, "", 1), "        - tls\n", "        - tls\n        - alert\n", 1)

	cases := []struct {
		name string
		text string
		want string
	}{
		{
			name: "pcap-log enabled yes",
			text: strings.Replace(text, "      enabled: no\n", "      enabled: yes\n", 1),
			want: "pcap-log",
		},
		{
			name: "pcap-log enabled missing",
			text: strings.Replace(text, "      enabled: no\n", "", 1),
			want: "pcap-log",
		},
		{
			name: "pcap-log block missing",
			text: text[:strings.Index(text, "  - pcap-log:")],
			want: "pcap-log",
		},
		{
			name: "single eve output",
			text: singleEve,
			want: "eve-log",
		},
		{
			name: "single combined eve output",
			text: singleCombined,
			want: "eve-log",
		},
		{
			name: "alert socket has non-alert type",
			text: strings.Replace(text, "        - alert\n", "        - alert\n        - tls\n", 1),
			want: "alert",
		},
		{
			name: "alert socket duplicate alert type",
			text: strings.Replace(text, "        - alert\n", "        - alert\n        - alert\n", 1),
			want: "alert",
		},
		{
			name: "eve missing item",
			text: strings.Replace(text, "        - tls\n", "", 1),
			want: "eve-log",
		},
		{
			name: "eve extra unregistered item",
			text: strings.Replace(text, "        - tls\n", "        - tls\n        - stats\n", 1),
			want: "eve-log",
		},
		{
			name: "eve unknown bitmask token",
			text: strings.Replace(text, "        - tls\n", "        - tls\n        - 0x10000000\n", 1),
			want: "eve-log",
		},
		{
			name: "eve duplicate item",
			text: strings.Replace(text, "        - tls\n", "        - tls\n        - tls\n", 1),
			want: "eve-log",
		},
		{
			name: "canonical fileinfo instead of files key",
			text: strings.Replace(text, "        - files\n", "        - fileinfo\n", 1),
			want: "eve-log",
		},
		{
			name: "deprecated ikev2 config key",
			text: strings.Replace(text, "        - ike\n", "        - ikev2\n", 1),
			want: "ike",
		},
		{
			name: "canonical kerberos instead of krb5 key",
			text: strings.Replace(text, "        - krb5\n", "        - kerberos\n", 1),
			want: "eve-log",
		},
		{
			name: "third eve output",
			text: strings.Replace(text, "  - pcap-log:\n", thirdBlock+"  - pcap-log:\n", 1),
			want: "eve-log",
		},
		{
			name: "eve community id disabled",
			text: strings.Replace(text, "community-id: true", "community-id: false", 1),
			want: "community-id",
		},
		{
			name: "alert local regular file",
			text: strings.Replace(text, "filetype: unix_stream", "filetype: regular", 1),
			want: "filetype",
		},
		{
			name: "eve local json filename",
			text: strings.Replace(text, "      filename: /run/xbits/sockets/suricata-01-eve.sock", "      filename: /var/log/suricata/eve.json", 1),
			want: "filename",
		},
		{
			name: "alert same socket as eve",
			text: strings.Replace(text, "      filename: /run/xbits/sockets/suricata-01-eve.sock", "      filename: /run/xbits/sockets/suricata-01-alert.sock", 1),
			want: "distinct",
		},
		{
			name: "top-level mode override",
			text: strings.Replace(text, "---\n", "---\nmode: multi\n", 1),
			want: "override keys",
		},
		{
			name: "top-level runmode override",
			text: strings.Replace(text, "---\n", "---\nrunmode: single\n", 1),
			want: "override keys",
		},
		{
			name: "top-level include override",
			text: strings.Replace(text, "---\n", "---\ninclude: hidden.yaml\n", 1),
			want: "override keys",
		},
		{
			name: "top-level direct eve-log override",
			text: strings.Replace(text, "---\n", "---\neve-log:\n  types: [alert]\n", 1),
			want: "override keys",
		},
		{
			name: "eve output disabled",
			text: strings.Replace(text, "      enabled: yes\n", "      enabled: no\n", 1),
			want: "enabled",
		},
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

func TestSuricataStaticGateMissingFileFailsClosed(t *testing.T) {
	if _, err := VerifySuricataConfigFile(filepath.Join(t.TempDir(), "missing-suricata.yaml")); err == nil {
		t.Fatal("missing config file must fail closed")
	}
}

func TestSuricataStaticGateIgnoresNestedLoggingOutputs(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "suricata.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	loggingFirst := strings.Replace(text, "---\n", "---\nlogging:\n  outputs:\n    - pcap-log:\n        enabled: yes\n", 1)
	gate, err := VerifySuricataConfigText(loggingFirst)
	if err != nil {
		t.Fatalf("nested logging.outputs before top-level outputs must not interfere: %v", err)
	}
	if gate.PcapEnabled || gate.EveCIDSeed != 4919 || !gate.PgsqlEnabled {
		t.Fatalf("gate=%+v", gate)
	}
	reenabled := strings.Replace(loggingFirst, "      enabled: no\n", "      enabled: yes\n", 1)
	if _, err := VerifySuricataConfigText(reenabled); err == nil || !strings.Contains(err.Error(), "pcap-log") {
		t.Fatalf("top-level pcap-log enabled=yes must still fail, got %v", err)
	}
}

func TestSuricataStaticGateYAMLSemanticBypassMutationsFailClosed(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "suricata.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	indentRoot := func(input string) string {
		lines := strings.Split(input, "\n")
		for i, line := range lines {
			if line != "" && !strings.HasPrefix(line, "%YAML") && !strings.HasPrefix(line, "---") {
				lines[i] = "  " + line
			}
		}
		return strings.Join(lines, "\n")
	}
	indentedMode := indentRoot(strings.Replace(text, "---\n", "---\nmode: multi\n", 1))
	nestedPcap := strings.Replace(
		strings.Replace(text, "      enabled: no\n      filename: pcap", "      enabled: yes\n      filename: pcap", 1),
		"      filename: pcap.%n.%t.pcapng\n",
		"      filename: pcap.%n.%t.pcapng\n      dummy:\n        enabled: no\n",
		1,
	)
	splitSeed := strings.Replace(text,
		"community-id-seed: 4919\n      types:\n        - anomaly",
		"community-id-seed: 9999\n      types:\n        - anomaly", 1)
	cases := []struct {
		name string
		text string
		want string
	}{
		{"indented root with top-level mode", indentedMode, "override keys"},
		{"escaped include key", strings.Replace(text, "---\n", "---\n\"incl\\u0075de\": hidden.yaml\n", 1), "override keys"},
		{"merge key include", strings.Replace(text, "---\n", "---\nbase: &b\n  include: hidden.yaml\n<<: *b\n", 1), "override keys"},
		{"nested dummy enabled cannot mask block enabled", nestedPcap, "pcap-log"},
		{"mapping valued alert type", strings.Replace(text, "        - alert\n", "        - alert:\n", 1), "eve-log"},
		{"two eve blocks different seeds", splitSeed, "community-id-seed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifySuricataConfigText(tc.text); err == nil {
				t.Fatal("semantic mutation must be rejected fail-closed")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error=%q want substring %q", err.Error(), tc.want)
			}
		})
	}
	// Python expected_cid_seed=None parity: equality between blocks is still required.
	expected := 4919
	if _, err := VerifySuricataConfigTextWithExpectedSeed(splitSeed, nil); err == nil || !strings.Contains(err.Error(), "community-id-seed") {
		t.Fatalf("split seeds must fail even without expected seed, got %v", err)
	}
	if _, err := VerifySuricataConfigTextWithExpectedSeed(strings.Replace(text, "community-id-seed: 4919", "community-id-seed: 9999", 2), nil); err != nil {
		t.Fatalf("equal non-default seeds must pass with expected seed unset: %v", err)
	}
	if _, err := VerifySuricataConfigTextWithExpectedSeed(strings.Replace(text, "community-id-seed: 4919", "community-id-seed: 9999", 2), &expected); err == nil {
		t.Fatal("non-default seeds must fail against expected 4919")
	}
}

func TestSuricataStaticGateRequiresPgsqlAppLayerEnabled(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "suricata.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	gate, err := VerifySuricataConfigText(text)
	if err != nil {
		t.Fatalf("deploy config with pgsql app-layer must pass: %v", err)
	}
	if !gate.PgsqlEnabled {
		t.Fatalf("gate.PgsqlEnabled=false want true")
	}
	missingNode := text
	if idx := strings.Index(missingNode, "\napp-layer:\n"); idx >= 0 {
		missingNode = missingNode[:idx]
	}
	if _, err := VerifySuricataConfigText(missingNode); err == nil ||
		!strings.Contains(err.Error(), "app-layer.protocols.pgsql.enabled") {
		t.Fatalf("missing app-layer.protocols.pgsql node must fail closed, got %v", err)
	}
	disabled := strings.Replace(text, "    pgsql:\n      enabled: yes", "    pgsql:\n      enabled: no", 1)
	if _, err := VerifySuricataConfigText(disabled); err == nil ||
		!strings.Contains(err.Error(), "app-layer.protocols.pgsql.enabled") {
		t.Fatalf("app-layer.protocols.pgsql.enabled=no must fail closed, got %v", err)
	}
}
