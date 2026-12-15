package config

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// SuricataEVENonAlertTypes is the frozen r3 canonical non-alert EVE type list
// (17 entries). The static gate compares the real Suricata 8.0.8 config keys
// after the 1:1 canonical->config key mapping below.
var SuricataEVENonAlertTypes = []string{
	"anomaly", "dns", "fileinfo", "flow", "ftp", "http", "http2", "ikev2",
	"kerberos", "mqtt", "pgsql", "quic", "rdp", "smb", "smtp", "ssh", "tls",
}

// suricataEVEConfigKeyMap maps canonical manifest names to Suricata 8.0.8
// eve-log configuration module keys. Canonical names stay unchanged; only the
// configuration keys are normalized.
var suricataEVEConfigKeyMap = map[string]string{
	"fileinfo": "files",
	"ikev2":    "ike",
	"kerberos": "krb5",
}

// suricataEVEDeprecatedConfigKeys documents rejected non-config keys with the
// replacement required in deploy/suricata.yaml.
var suricataEVEDeprecatedConfigKeys = map[string]string{
	"ikev2":    "ike",
	"fileinfo": "files",
	"kerberos": "krb5",
}

// suricataEVEConfigForbiddenTopLevel lists top-level keys that can override or
// mask the verified dual-EVE/pcap configuration. Fail-closed if present.
var suricataEVEConfigForbiddenTopLevel = map[string]bool{
	"mode":             true,
	"runmode":          true,
	"host-mode":        true,
	"conditional":      true,
	"use-stream-depth": true,
	"include":          true,
	"eve-log":          true,
	"pcap-log":         true,
}

// SuricataEVEConfigKeys returns the frozen canonical list mapped to the real
// Suricata 8.0.8 eve-log configuration keys.
func SuricataEVEConfigKeys() []string {
	keys := make([]string, 0, len(SuricataEVENonAlertTypes))
	for _, name := range SuricataEVENonAlertTypes {
		if mapped, ok := suricataEVEConfigKeyMap[name]; ok {
			keys = append(keys, mapped)
		} else {
			keys = append(keys, name)
		}
	}
	sort.Strings(keys)
	return keys
}

// SuricataConfigGate is the static startup gate mirroring
// src/xbits_ntm/suricata/config.py verify_suricata_config_file for the r3
// dual-EVE / single-evidence-source constraint (dual eve-log exactly alert +
// non-alert, pcap-log explicitly disabled, EVE community-id enabled with seed).
type SuricataConfigGate struct {
	Source         string
	PcapEnabled    bool
	EveEnabled     bool
	EveCommunityID bool
	EveCIDSeed     int
	AlertTypes     []string
	EveTypes       []string
	AlertFilename  string
	EveFilename    string
	// Legacy pcap-log tuning values retained for diagnostics only. They are no
	// longer required or validated by the r3 gate.
	Mode            string
	PcapConditional string
	PcapStreamDepth bool
}

type yamlBlock struct {
	name   string
	values map[string]string
	lists  map[string][]string
}

func cleanYAMLScalar(value string) string {
	value = strings.TrimSpace(value)
	if index := strings.Index(value, " #"); index >= 0 {
		value = strings.TrimSpace(value[:index])
	}
	if len(value) >= 2 {
		if (value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'') {
			value = value[1 : len(value)-1]
		}
	}
	return strings.TrimSpace(value)
}

func splitYAMLKeyValue(item string) (string, string) {
	index := strings.Index(item, ":")
	if index < 0 {
		return "", ""
	}
	return strings.TrimSpace(item[:index]), strings.TrimSpace(item[index+1:])
}

func parseInlineYAMLList(value string) ([]string, bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "[") || !strings.HasSuffix(value, "]") {
		return nil, false
	}
	inner := strings.TrimSpace(value[1 : len(value)-1])
	if inner == "" {
		return []string{}, true
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		item := cleanYAMLScalar(part)
		if item != "" {
			out = append(out, item)
		}
	}
	return out, true
}

func parseOutputBlocks(lines []string) []yamlBlock {
	var blocks []yamlBlock
	outputsIndent := -1
	itemIndent := -1
	current := -1
	currentKey := ""
	inTypeSubItem := false
	typeSubIndent := -1
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "%YAML") || trimmed == "---" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if outputsIndent < 0 {
			if trimmed == "outputs:" {
				outputsIndent = indent
			}
			continue
		}
		if indent <= outputsIndent {
			if trimmed == "outputs:" {
				continue
			}
			break
		}
		if inTypeSubItem {
			if indent > typeSubIndent {
				continue
			}
			inTypeSubItem = false
		}
		isItem := strings.HasPrefix(trimmed, "- ") || trimmed == "-"
		if isItem {
			if itemIndent < 0 {
				itemIndent = indent
			}
			if indent == itemIndent {
				item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
				name, value := splitYAMLKeyValue(item)
				if name == "" {
					current = -1
					currentKey = ""
					continue
				}
				name = cleanYAMLScalar(name)
				blocks = append(blocks, yamlBlock{
					name:   name,
					values: map[string]string{},
					lists:  map[string][]string{},
				})
				current = len(blocks) - 1
				currentKey = ""
				if value != "" {
					if name == "eve-log" {
						if parsed, ok := parseInlineYAMLList(value); ok {
							blocks[current].lists["types"] = append(blocks[current].lists["types"], parsed...)
						}
					} else {
						blocks[current].values[name] = cleanYAMLScalar(value)
					}
				}
				continue
			}
			if current < 0 {
				continue
			}
			if currentKey != "" {
				item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
				value := item
				if name, rest := splitYAMLKeyValue(item); name != "" && (rest == "" || strings.Contains(item, ":")) {
					value = cleanYAMLScalar(name)
					if rest == "" {
						inTypeSubItem = true
						typeSubIndent = indent
					}
				} else {
					value = cleanYAMLScalar(value)
				}
				if value != "" {
					blocks[current].lists[currentKey] = append(blocks[current].lists[currentKey], value)
				}
			}
			continue
		}
		if current < 0 {
			continue
		}
		key, value := splitYAMLKeyValue(trimmed)
		if key == "" {
			continue
		}
		key = cleanYAMLScalar(key)
		value = cleanYAMLScalar(value)
		if value == "" {
			blocks[current].values[key] = ""
			currentKey = key
			continue
		}
		blocks[current].values[key] = value
		currentKey = ""
		if key == "types" {
			if parsed, ok := parseInlineYAMLList(value); ok {
				blocks[current].lists["types"] = append(blocks[current].lists["types"], parsed...)
			}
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

func blockTypes(block yamlBlock) []string {
	types := block.lists["types"]
	out := make([]string, len(types))
	copy(out, types)
	return out
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func sortedCopy(values []string) []string {
	out := make([]string, len(values))
	copy(out, values)
	sort.Strings(out)
	return out
}

func equalStringSlices(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func topLevelOverrideKeys(lines []string) []string {
	var found []string
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "%YAML") || trimmed == "---" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent != 0 || strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			continue
		}
		key, _ := splitYAMLKeyValue(trimmed)
		key = cleanYAMLScalar(key)
		if suricataEVEConfigForbiddenTopLevel[key] {
			found = append(found, key)
		}
	}
	sort.Strings(found)
	return found
}

func validateEVEOutputSocket(block yamlBlock, label string) (string, error) {
	filetype := strings.TrimSpace(block.values["filetype"])
	if filetype != "unix_stream" && filetype != "unix_dgram" {
		return "", fmt.Errorf("suricata %s eve-log.filetype must be unix_stream or unix_dgram (got %q)", label, filetype)
	}
	filename := strings.TrimSpace(block.values["filename"])
	lower := strings.ToLower(filename)
	if filename == "" || !strings.HasSuffix(lower, ".sock") || len(filename) <= len(".sock") {
		return "", fmt.Errorf("suricata %s eve-log.filename must be a unix socket path ending .sock (got %q)", label, filename)
	}
	return filename, nil
}

func blockExplicitlyEnabled(block yamlBlock) (bool, error) {
	raw, exists := block.values["enabled"]
	if !exists || strings.TrimSpace(raw) == "" {
		return true, nil
	}
	enabled, ok := parseBool(raw)
	if !ok {
		return false, fmt.Errorf("suricata eve-log.enabled is not a boolean (got %q)", raw)
	}
	return enabled, nil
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

// VerifySuricataConfigText performs the static dual-EVE/pcap-log gate over
// Suricata YAML text.
func VerifySuricataConfigText(text string) (SuricataConfigGate, error) {
	gate := SuricataConfigGate{Source: "<memory>"}
	lines := strings.Split(text, "\n")
	if overrides := topLevelOverrideKeys(lines); len(overrides) > 0 {
		return gate, fmt.Errorf("suricata config must not contain top-level override keys %v (mode/include/direct output override is rejected fail-closed)", overrides)
	}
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
	pcap := pcapBlocks[0].values
	enabled, ok := parseBool(pcap["enabled"])
	if !ok || enabled {
		return gate, errors.New("suricata pcap-log.enabled must be explicitly disabled (no); pcap-log is closed in r3 single-evidence-source policy")
	}
	gate.PcapEnabled = false
	gate.Mode = strings.TrimSpace(pcap["mode"])
	gate.PcapConditional = strings.TrimSpace(pcap["conditional"])
	if depth, ok := parseBool(pcap["use-stream-depth"]); ok && depth {
		gate.PcapStreamDepth = true
	}

	if len(eveBlocks) != 2 {
		return gate, fmt.Errorf("suricata config must contain exactly two eve-log output blocks (alert + non-alert, found %d)", len(eveBlocks))
	}
	var alertBlocks, nonAlertBlocks []yamlBlock
	for _, block := range eveBlocks {
		if containsString(blockTypes(block), "alert") {
			alertBlocks = append(alertBlocks, block)
		} else {
			nonAlertBlocks = append(nonAlertBlocks, block)
		}
	}
	if len(alertBlocks) != 1 {
		return gate, fmt.Errorf("suricata config must contain exactly one alert eve-log output (found %d)", len(alertBlocks))
	}
	if len(nonAlertBlocks) != 1 {
		return gate, fmt.Errorf("suricata config must contain exactly one non-alert eve-log output (found %d)", len(nonAlertBlocks))
	}
	alertBlock := alertBlocks[0]
	eveBlock := nonAlertBlocks[0]

	alertTypes := blockTypes(alertBlock)
	if !equalStringSlices(alertTypes, []string{"alert"}) {
		return gate, fmt.Errorf("suricata alert eve-log types must be exactly [alert] (got %v)", alertTypes)
	}
	alertFilename, err := validateEVEOutputSocket(alertBlock, "alert")
	if err != nil {
		return gate, err
	}
	eveTypes := blockTypes(eveBlock)
	expectedEveTypes := SuricataEVEConfigKeys()
	if !equalStringSlices(sortedCopy(eveTypes), expectedEveTypes) {
		for _, value := range eveTypes {
			if replacement, deprecated := suricataEVEDeprecatedConfigKeys[value]; deprecated {
				return gate, fmt.Errorf("suricata eve-log type %q is not a valid Suricata 8.0.8 config key; use %q", value, replacement)
			}
		}
		return gate, fmt.Errorf("suricata non-alert eve-log types must equal frozen manifest mapped config keys (got %v, want %v)", sortedCopy(eveTypes), expectedEveTypes)
	}
	eveFilename, err := validateEVEOutputSocket(eveBlock, "non-alert")
	if err != nil {
		return gate, err
	}
	if alertFilename == eveFilename {
		return gate, fmt.Errorf("suricata alert and non-alert eve-log sockets must be distinct (both %q)", alertFilename)
	}

	var seed int
	for index, block := range eveBlocks {
		blockEnabled, err := blockExplicitlyEnabled(block)
		if err != nil {
			return gate, err
		}
		if !blockEnabled {
			return gate, errors.New("suricata eve-log.enabled must not be disabled")
		}
		communityID, ok := parseBool(block.values["community-id"])
		if !ok || !communityID {
			return gate, errors.New("suricata eve-log.community-id must be yes")
		}
		parsedSeed, err := strconv.Atoi(strings.TrimSpace(block.values["community-id-seed"]))
		if err != nil || parsedSeed < 0 || parsedSeed > 65535 {
			return gate, fmt.Errorf("suricata eve-log.community-id-seed must be an integer 0..65535 (got %q)", block.values["community-id-seed"])
		}
		if index == 0 {
			seed = parsedSeed
		}
	}

	gate.EveEnabled = true
	gate.EveCommunityID = true
	gate.EveCIDSeed = seed
	gate.AlertTypes = alertTypes
	gate.EveTypes = eveTypes
	gate.AlertFilename = alertFilename
	gate.EveFilename = eveFilename
	return gate, nil
}
