package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// SuricataConfigGate is the static startup gate mirroring
// src/xbits_ntm/suricata/config.py verify_suricata_config_file for the
// production deploy/suricata.yaml r3 single-evidence-source constraint
// (Suricata pcap-log must be disabled; EVE community-id enabled with seed).
type SuricataConfigGate struct {
	Source          string
	Mode            string
	PcapEnabled     bool
	PcapConditional string
	PcapStreamDepth bool
	EveEnabled      bool
	EveCommunityID  bool
	EveCIDSeed      int
}

type yamlBlock struct {
	name   string
	values map[string]string
}

func parseOutputBlocks(lines []string) []yamlBlock {
	var blocks []yamlBlock
	var current *yamlBlock
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "%YAML") || trimmed == "---" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.HasPrefix(trimmed, "- ") && !strings.HasPrefix(trimmed, "- -") {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			if strings.HasSuffix(item, ":") {
				name := strings.TrimSpace(strings.TrimSuffix(item, ":"))
				blocks = append(blocks, yamlBlock{name: name, values: map[string]string{}})
				current = &blocks[len(blocks)-1]
				continue
			}
			if idx := strings.Index(item, ":"); idx > 0 {
				name := strings.TrimSpace(item[:idx])
				blocks = append(blocks, yamlBlock{name: name, values: map[string]string{}})
				current = &blocks[len(blocks)-1]
				key := strings.TrimSpace(item[idx+1:])
				current.values[strings.TrimSpace(item[:idx])] = key
				continue
			}
		}
		if current == nil {
			continue
		}
		if idx := strings.Index(trimmed, ":"); idx > 0 && indent > 0 {
			key := strings.TrimSpace(trimmed[:idx])
			value := strings.TrimSpace(trimmed[idx+1:])
			value = strings.TrimSpace(strings.SplitN(value, " #", 2)[0])
			current.values[key] = value
		}
	}
	return blocks
}

func parseBool(value string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "yes", "true", "on", "1":
		return true, true
	case "no", "false", "off", "0":
		return false, true
	}
	return false, false
}

// VerifySuricataConfigFile validates the real deployed Suricata YAML file.
func VerifySuricataConfigFile(path string) (SuricataConfigGate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return SuricataConfigGate{}, fmt.Errorf("read suricata config %s: %w", path, err)
	}
	gate, err := VerifySuricataConfigText(string(data))
	if err != nil {
		return gate, err
	}
	gate.Source = path
	return gate, nil
}

// VerifySuricataConfigText performs the static pcap-log/evidence gate over
// Suricata YAML text.
func VerifySuricataConfigText(text string) (SuricataConfigGate, error) {
	gate := SuricataConfigGate{Source: "<memory>"}
	lines := strings.Split(text, "\n")
	blocks := parseOutputBlocks(lines)
	var pcapBlocks, eveBlocks []yamlBlock
	for _, block := range blocks {
		switch block.name {
		case "pcap-log":
			pcapBlocks = append(pcapBlocks, block)
		case "eve-log":
			eveBlocks = append(eveBlocks, block)
		}
	}
	if len(pcapBlocks) != 1 {
		return gate, fmt.Errorf("suricata config must contain exactly one pcap-log output block (found %d)", len(pcapBlocks))
	}
	if len(eveBlocks) != 1 {
		return gate, fmt.Errorf("suricata config must contain exactly one eve-log output block (found %d)", len(eveBlocks))
	}
	pcap := pcapBlocks[0].values
	eve := eveBlocks[0].values
	if enabled, ok := parseBool(pcap["enabled"]); !ok || enabled {
		return gate, errors.New("suricata pcap-log.enabled must be explicitly disabled (no); pcap-log is closed in r3 single-evidence-source policy")
	}
	if strings.TrimSpace(pcap["conditional"]) != "alerts" {
		return gate, fmt.Errorf("suricata pcap-log.conditional must be alerts (got %q)", pcap["conditional"])
	}
	if depth, ok := parseBool(pcap["use-stream-depth"]); !ok || depth {
		return gate, errors.New("suricata pcap-log.use-stream-depth must be no")
	}
	if enabled, ok := parseBool(eve["enabled"]); !ok || !enabled {
		return gate, errors.New("suricata eve-log.enabled must be yes")
	}
	if cid, ok := parseBool(eve["community-id"]); !ok || !cid {
		return gate, errors.New("suricata eve-log.community-id must be yes")
	}
	seed, err := strconv.Atoi(strings.TrimSpace(eve["community-id-seed"]))
	if err != nil || seed < 0 || seed > 65535 {
		return gate, fmt.Errorf("suricata eve-log.community-id-seed must be an integer 0..65535 (got %q)", eve["community-id-seed"])
	}
	mode := strings.TrimSpace(pcap["mode"])
	if mode != "multi" {
		return gate, fmt.Errorf("suricata pcap-log mode must be multi (got %q)", mode)
	}
	gate.Mode = mode
	gate.PcapEnabled = false
	gate.PcapConditional = strings.TrimSpace(pcap["conditional"])
	gate.PcapStreamDepth = false
	gate.EveEnabled = true
	gate.EveCommunityID = true
	gate.EveCIDSeed = seed
	return gate, nil
}
