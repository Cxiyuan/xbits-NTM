package config

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// SuricataEVEAlertTypes is the frozen r3 alert-only EVE type list. The second
// non-alert EVE output and xbits.suri.eve are intentionally removed.
var SuricataEVEAlertTypes = []string{"alert"}

// suricataEVEConfigForbiddenTopLevel lists top-level keys that can override or
// mask the verified alert-EVE/pcap configuration. Fail-closed if present.
var suricataEVEConfigForbiddenTopLevel = map[string]bool{
	"mode":             true,
	"runmode":          true,
	"host-mode":        true,
	"conditional":      true,
	"use-stream-depth": true,
	"include":          true,
	"eve-log":          true,
	"pcap-log":         true,
	"unix-command":     true,
	"payload":          true,
	"packet":           true,
	"logging":          true,
	"stats":            true,
}

// SuricataConfigGate is the static startup gate mirroring
// src/xbits_ntm/suricata/config.py verify_suricata_config_file for the r3
// alert-only / single-evidence-source constraint (exactly one alert eve-log,
// pcap-log explicitly disabled, EVE community-id enabled with seed).
type SuricataConfigGate struct {
	Source         string
	PcapEnabled    bool
	EveEnabled     bool
	EveCommunityID bool
	EveCIDSeed     int
	AlertTypes     []string
	AlertFilename  string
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

func leadingIndent(line string) (int, error) {
	indent := 0
	for _, char := range line {
		switch char {
		case ' ':
			indent++
		case '\t':
			return 0, errors.New("tab indentation is not valid YAML")
		default:
			return indent, nil
		}
	}
	return indent, nil
}

func yamlScalarKey(line string) string {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
	}
	key, _ := splitYAMLKeyValue(trimmed)
	return cleanYAMLScalar(key)
}

// parseOutputBlocks strictly parses only the top-level outputs: block. Nested
// logging.outputs, duplicate top-level outputs, tab/indent anomalies and
// document fragments are rejected instead of being silently merged or masked.
func parseOutputBlocks(lines []string) ([]yamlBlock, error) {
	outputsSeen := false
	outputsStart := -1
	outputsEnd := len(lines)
	inOutputs := false
	contentSeen := false
	documentEnded := false
	for index, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "%YAML") {
			if contentSeen {
				return nil, errors.New("suricata config must be a single YAML document (directive after content is rejected)")
			}
			continue
		}
		if trimmed == "---" {
			if contentSeen || documentEnded {
				return nil, errors.New("suricata config must be a single YAML document (duplicate document marker is rejected)")
			}
			continue
		}
		if trimmed == "..." {
			if documentEnded {
				return nil, errors.New("suricata config must be a single YAML document (duplicate document end is rejected)")
			}
			documentEnded = true
			continue
		}
		if documentEnded {
			return nil, errors.New("suricata config must be a single YAML document (content after document end is rejected)")
		}
		indent, err := leadingIndent(line)
		if err != nil {
			return nil, err
		}
		if indent == 0 && (strings.HasPrefix(trimmed, "- ") || trimmed == "-") {
			return nil, errors.New("suricata config must not contain a top-level sequence outside outputs")
		}
		key := yamlScalarKey(trimmed)
		if key == "outputs" {
			if indent != 0 {
				return nil, errors.New("suricata config nested outputs is rejected; only top-level outputs: is accepted")
			}
			if outputsSeen {
				return nil, errors.New("suricata config must contain exactly one top-level outputs: block (duplicate outputs is rejected)")
			}
			_, value := splitYAMLKeyValue(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")))
			if strings.TrimSpace(value) != "" {
				return nil, errors.New("suricata config outputs must be a block sequence, not an inline value")
			}
			outputsSeen = true
			outputsStart = index
			inOutputs = true
			contentSeen = true
			continue
		}
		if inOutputs && indent == 0 {
			inOutputs = false
			outputsEnd = index
		}
		if indent == 0 && suricataEVEConfigForbiddenTopLevel[key] {
			return nil, fmt.Errorf("suricata config must not contain top-level override keys [%s] (mode/include/direct output override is rejected fail-closed)", key)
		}
		contentSeen = true
	}
	if !outputsSeen {
		return nil, errors.New("suricata config must contain a top-level outputs: block")
	}
	if !inOutputs {
		// outputsEnd already points at the first top-level key after outputs.
	} else {
		outputsEnd = len(lines)
	}

	var blocks []yamlBlock
	itemIndent := -1
	propertyIndent := -1
	current := -1
	currentKey := ""
	seenValues := map[int]map[string]bool{}
	inTypeSubItem := false
	typeSubIndent := -1
	for _, raw := range lines[outputsStart+1 : outputsEnd] {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent, err := leadingIndent(line)
		if err != nil {
			return nil, err
		}
		if indent <= 0 {
			return nil, errors.New("suricata config outputs must be an indented block sequence")
		}
		if inTypeSubItem {
			if indent > typeSubIndent {
				continue
			}
			inTypeSubItem = false
		}
		isItem := strings.HasPrefix(trimmed, "- ") || trimmed == "-"
		if isItem && current >= 0 && currentKey != "" && indent > itemIndent {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			value := item
			if name, rest := splitYAMLKeyValue(item); name != "" && rest == "" {
				value = cleanYAMLScalar(name)
				inTypeSubItem = true
				typeSubIndent = indent
			} else {
				value = cleanYAMLScalar(value)
			}
			if value != "" {
				blocks[current].lists[currentKey] = append(blocks[current].lists[currentKey], value)
			}
			continue
		}
		if isItem {
			if itemIndent < 0 {
				itemIndent = indent
			} else if indent != itemIndent {
				return nil, fmt.Errorf("suricata config outputs list has inconsistent indentation (item indent %d, expected %d)", indent, itemIndent)
			}
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			name, value := splitYAMLKeyValue(item)
			if name == "" {
				return nil, errors.New("suricata config outputs list item must be a mapping with a name")
			}
			name = cleanYAMLScalar(name)
			blocks = append(blocks, yamlBlock{
				name:   name,
				values: map[string]string{},
				lists:  map[string][]string{},
			})
			current = len(blocks) - 1
			seenValues[current] = map[string]bool{}
			currentKey = ""
			propertyIndent = -1
			if value != "" {
				if name == "eve-log" {
					return nil, errors.New("suricata config eve-log must be a mapping block, not an inline value")
				}
				cleaned := cleanYAMLScalar(value)
				if cleaned == "" {
					return nil, fmt.Errorf("suricata config output %s has an empty inline value", name)
				}
				blocks[current].values[name] = cleaned
				if name == "types" {
					if parsed, ok := parseInlineYAMLList(value); ok {
						blocks[current].lists["types"] = append(blocks[current].lists["types"], parsed...)
					} else {
						return nil, errors.New("suricata config types must be a block or inline list")
					}
				}
			}
			continue
		}
		if current < 0 {
			return nil, errors.New("suricata config outputs contains a property before any list item")
		}
		if propertyIndent < 0 {
			propertyIndent = indent
		}
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			return nil, errors.New("suricata config outputs contains a nested list item without a list key")
		}
		if indent != propertyIndent {
			return nil, fmt.Errorf("suricata config output %s%s has inconsistent property indentation (got %d, expected %d)", blocks[current].name, currentKey, indent, propertyIndent)
		}
		key, value := splitYAMLKeyValue(trimmed)
		if key == "" {
			return nil, errors.New("suricata config outputs contains a property without a key")
		}
		key = cleanYAMLScalar(key)
		if seenValues[current][key] {
			return nil, fmt.Errorf("suricata config output %s contains duplicate property %q", blocks[current].name, key)
		}
		seenValues[current][key] = true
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
			} else {
				return nil, errors.New("suricata config types must be a block or inline list")
			}
		}
	}
	if len(blocks) == 0 {
		return nil, errors.New("suricata config outputs must contain at least one output block")
	}
	return blocks, nil
}

// allowedEveLogKeys is the complete inner-key whitelist for the alert EVE
// output. Unknown keys (payload/packet/metadata or future module options) are
// rejected fail-closed instead of being silently ignored.
var allowedEveLogKeys = map[string]bool{
	"enabled":           true,
	"filetype":          true,
	"filename":          true,
	"community-id":      true,
	"community-id-seed": true,
	"types":             true,
}

func validateEveLogKeys(block yamlBlock) error {
	for key := range block.values {
		if !allowedEveLogKeys[key] {
			return fmt.Errorf("suricata eve-log key %q is not in the frozen allowlist (payload/payload-buffer-size/payload-printable/packet/metadata are rejected)", key)
		}
	}
	for key := range block.lists {
		if !allowedEveLogKeys[key] {
			return fmt.Errorf("suricata eve-log list key %q is not in the frozen allowlist", key)
		}
	}
	return nil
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

// VerifySuricataConfigText performs the static alert-EVE/pcap-log gate over
// Suricata YAML text.
func VerifySuricataConfigText(text string) (SuricataConfigGate, error) {
	gate := SuricataConfigGate{Source: "<memory>"}
	lines := strings.Split(text, "\n")
	if overrides := topLevelOverrideKeys(lines); len(overrides) > 0 {
		return gate, fmt.Errorf("suricata config must not contain top-level override keys %v (mode/include/direct output override is rejected fail-closed)", overrides)
	}
	blocks, err := parseOutputBlocks(lines)
	if err != nil {
		return gate, err
	}
	var pcapBlocks, eveBlocks []yamlBlock
	for _, block := range blocks {
		switch block.name {
		case "pcap-log":
			pcapBlocks = append(pcapBlocks, block)
		case "eve-log":
			eveBlocks = append(eveBlocks, block)
		default:
			return gate, fmt.Errorf("suricata outputs may only contain eve-log and pcap-log blocks (found %q; file-log/tls-log/stats/packet/unix-command are rejected)", block.name)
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

	if len(eveBlocks) != 1 {
		return gate, fmt.Errorf("suricata config must contain exactly one alert eve-log output block (found %d); a second non-alert EVE output is rejected", len(eveBlocks))
	}
	for _, block := range eveBlocks {
		if err := validateEveLogKeys(block); err != nil {
			return gate, err
		}
	}
	alertBlock := eveBlocks[0]
	alertTypes := blockTypes(alertBlock)
	if !equalStringSlices(alertTypes, SuricataEVEAlertTypes) {
		return gate, fmt.Errorf("suricata alert eve-log types must be exactly [alert] (got %v)", alertTypes)
	}
	alertFilename, err := validateEVEOutputSocket(alertBlock, "alert")
	if err != nil {
		return gate, err
	}
	blockEnabled, err := blockExplicitlyEnabled(alertBlock)
	if err != nil {
		return gate, err
	}
	if !blockEnabled {
		return gate, errors.New("suricata eve-log.enabled must not be disabled")
	}
	communityID, ok := parseBool(alertBlock.values["community-id"])
	if !ok || !communityID {
		return gate, errors.New("suricata eve-log.community-id must be yes")
	}
	seed, err := strconv.Atoi(strings.TrimSpace(alertBlock.values["community-id-seed"]))
	if err != nil || seed < 0 || seed > 65535 {
		return gate, fmt.Errorf("suricata eve-log.community-id-seed must be an integer 0..65535 (got %q)", alertBlock.values["community-id-seed"])
	}

	gate.EveEnabled = true
	gate.EveCommunityID = true
	gate.EveCIDSeed = seed
	gate.AlertTypes = alertTypes
	gate.AlertFilename = alertFilename
	return gate, nil
}
