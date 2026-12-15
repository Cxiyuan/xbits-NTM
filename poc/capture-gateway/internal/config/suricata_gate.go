package config

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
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

// DefaultSuricataCIDSeed is the deployment template seed. The Go startup gate
// rejects drift from this seed; Python callers may pass expected_cid_seed=None
// to enforce only the two-block equality invariant.
const DefaultSuricataCIDSeed = 4919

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
	PgsqlEnabled   bool
	// Legacy pcap-log tuning values retained for diagnostics only. They are no
	// longer required or validated by the r3 gate.
	Mode            string
	PcapConditional string
	PcapStreamDepth bool
}

func asBoolValue(value any) (bool, bool) {
	switch typed := value.(type) {
	case bool:
		return typed, true
	case int:
		return typed != 0, true
	case int8:
		return typed != 0, true
	case int16:
		return typed != 0, true
	case int32:
		return typed != 0, true
	case int64:
		return typed != 0, true
	case uint:
		return typed != 0, true
	case uint8:
		return typed != 0, true
	case uint16:
		return typed != 0, true
	case uint32:
		return typed != 0, true
	case uint64:
		return typed != 0, true
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "yes", "true", "on", "1":
			return true, true
		case "no", "false", "off", "0":
			return false, true
		}
	}
	return false, false
}

func asCIDSeedValue(value any) (int, bool) {
	var parsed int64
	switch typed := value.(type) {
	case int:
		parsed = int64(typed)
	case int8:
		parsed = int64(typed)
	case int16:
		parsed = int64(typed)
	case int32:
		parsed = int64(typed)
	case int64:
		parsed = typed
	case uint:
		if uint64(typed) > 65535 {
			return 0, false
		}
		parsed = int64(typed)
	case uint8:
		parsed = int64(typed)
	case uint16:
		parsed = int64(typed)
	case uint32:
		parsed = int64(typed)
	case uint64:
		if typed > 65535 {
			return 0, false
		}
		parsed = int64(typed)
	default:
		return 0, false
	}
	if parsed < 0 || parsed > 65535 {
		return 0, false
	}
	return int(parsed), true
}

func blockTypes(block map[string]any) []string {
	raw, exists := block["types"]
	if !exists || raw == nil {
		return nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil
	}
	types := make([]string, 0, len(list))
	for _, item := range list {
		if text, ok := item.(string); ok {
			types = append(types, strings.TrimSpace(text))
			continue
		}
		// Non-scalar entries (for example `- alert:` parsed as a mapping) are
		// never valid Suricata type names; keep them as invalid tokens so set
		// equality fails closed.
		types = append(types, fmt.Sprintf("<invalid:%v>", item))
	}
	return types
}

func blockString(block map[string]any, key string) string {
	value, exists := block[key]
	if !exists || value == nil {
		return ""
	}
	text, ok := value.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(text)
}

func blockExplicitlyEnabled(block map[string]any) (bool, error) {
	value, exists := block["enabled"]
	if !exists || value == nil {
		return true, nil
	}
	enabled, ok := asBoolValue(value)
	if !ok {
		return false, fmt.Errorf("suricata eve-log.enabled is not a boolean (got %v)", value)
	}
	return enabled, nil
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

func yamlMap(value any) (map[string]any, bool) {
	if value == nil {
		return nil, false
	}
	mapping, ok := value.(map[string]any)
	return mapping, ok
}

func parseSuricataConfigYAML(text string) (map[string]any, error) {
	var raw any
	if err := yaml.Unmarshal([]byte(text), &raw); err != nil {
		return nil, fmt.Errorf("cannot parse Suricata configuration: %w", err)
	}
	mapping, ok := yamlMap(raw)
	if !ok {
		return nil, errors.New("Suricata configuration must be a YAML mapping")
	}
	return mapping, nil
}

func forbiddenTopLevelKeys(config map[string]any) []string {
	var found []string
	for key := range config {
		if suricataEVEConfigForbiddenTopLevel[key] {
			found = append(found, key)
		}
	}
	sort.Strings(found)
	return found
}

func outputBlocks(config map[string]any, name string) ([]map[string]any, error) {
	raw, exists := config["outputs"]
	if !exists || raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, errors.New("suricata outputs must be a YAML list")
	}
	var blocks []map[string]any
	for _, item := range items {
		mapping, ok := yamlMap(item)
		if !ok {
			continue
		}
		value, exists := mapping[name]
		if !exists || value == nil {
			continue
		}
		block, ok := yamlMap(value)
		if !ok {
			continue
		}
		blocks = append(blocks, block)
	}
	return blocks, nil
}

func validateEVEOutputSocket(block map[string]any, label string) (string, error) {
	filetype := blockString(block, "filetype")
	if filetype != "unix_stream" && filetype != "unix_dgram" {
		return "", fmt.Errorf("suricata %s eve-log.filetype must be unix_stream or unix_dgram (got %q)", label, filetype)
	}
	filename := blockString(block, "filename")
	lower := strings.ToLower(filename)
	if filename == "" || !strings.HasSuffix(lower, ".sock") || len(filename) <= len(".sock") {
		return "", fmt.Errorf("suricata %s eve-log.filename must be a unix socket path ending .sock (got %q)", label, filename)
	}
	return filename, nil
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
// Suricata YAML text using real YAML parsing (escaped keys, merge keys and
// nested same-name keys follow YAML semantics). The two EVE community-id seeds
// must be equal and match DefaultSuricataCIDSeed.
func VerifySuricataConfigText(text string) (SuricataConfigGate, error) {
	expected := DefaultSuricataCIDSeed
	return verifySuricataConfigText(text, &expected)
}

// VerifySuricataConfigTextWithExpectedSeed is the parity entry point for
// callers that want the Python expected_cid_seed=None behavior (pass nil to
// enforce only equality between the two EVE blocks).
func VerifySuricataConfigTextWithExpectedSeed(text string, expectedCIDSeed *int) (SuricataConfigGate, error) {
	return verifySuricataConfigText(text, expectedCIDSeed)
}

func verifySuricataConfigText(text string, expectedCIDSeed *int) (SuricataConfigGate, error) {
	gate := SuricataConfigGate{Source: "<memory>"}
	config, err := parseSuricataConfigYAML(text)
	if err != nil {
		return gate, err
	}
	if overrides := forbiddenTopLevelKeys(config); len(overrides) > 0 {
		return gate, fmt.Errorf("suricata config must not contain top-level override keys %v (mode/include/direct output override is rejected fail-closed)", overrides)
	}
	pcapBlocks, err := outputBlocks(config, "pcap-log")
	if err != nil {
		return gate, err
	}
	eveBlocks, err := outputBlocks(config, "eve-log")
	if err != nil {
		return gate, err
	}
	if len(pcapBlocks) != 1 {
		return gate, fmt.Errorf("suricata config must contain exactly one pcap-log output block (found %d)", len(pcapBlocks))
	}
	pcap := pcapBlocks[0]
	enabledValue, enabledExists := pcap["enabled"]
	enabled, ok := asBoolValue(enabledValue)
	if !enabledExists || !ok || enabled {
		return gate, errors.New("suricata pcap-log.enabled must be explicitly disabled (no); pcap-log is closed in r3 single-evidence-source policy")
	}
	gate.PcapEnabled = false
	gate.Mode = blockString(pcap, "mode")
	gate.PcapConditional = blockString(pcap, "conditional")
	if depthValue, exists := pcap["use-stream-depth"]; exists && depthValue != nil {
		if depth, ok := asBoolValue(depthValue); ok && depth {
			gate.PcapStreamDepth = true
		}
	}

	if len(eveBlocks) != 2 {
		return gate, fmt.Errorf("suricata config must contain exactly two eve-log output blocks (alert + non-alert, found %d)", len(eveBlocks))
	}
	var alertBlocks, nonAlertBlocks []map[string]any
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

	if containsString(eveTypes, "pgsql") {
		appLayer, ok := yamlMap(config["app-layer"])
		if !ok {
			return gate, errors.New("suricata app-layer.protocols.pgsql.enabled must be yes when eve-log emits pgsql (missing app-layer.protocols.pgsql node)")
		}
		protocols, ok := yamlMap(appLayer["protocols"])
		if !ok {
			return gate, errors.New("suricata app-layer.protocols.pgsql.enabled must be yes when eve-log emits pgsql (missing app-layer.protocols.pgsql node)")
		}
		pgsql, ok := yamlMap(protocols["pgsql"])
		if !ok {
			return gate, errors.New("suricata app-layer.protocols.pgsql.enabled must be yes when eve-log emits pgsql (missing app-layer.protocols.pgsql node)")
		}
		pgsqlEnabledRaw, exists := pgsql["enabled"]
		pgsqlEnabled, ok := asBoolValue(pgsqlEnabledRaw)
		if !exists || !ok || !pgsqlEnabled {
			return gate, errors.New("suricata app-layer.protocols.pgsql.enabled must be enabled (yes/true) when eve-log includes pgsql")
		}
		gate.PgsqlEnabled = true
	}

	seeds := make([]int, 0, len(eveBlocks))
	for _, block := range eveBlocks {
		blockEnabled, err := blockExplicitlyEnabled(block)
		if err != nil {
			return gate, err
		}
		if !blockEnabled {
			return gate, errors.New("suricata eve-log.enabled must not be disabled")
		}
		communityID, ok := asBoolValue(block["community-id"])
		if !ok || !communityID {
			return gate, errors.New("suricata eve-log.community-id must be yes")
		}
		rawSeed, exists := block["community-id-seed"]
		parsedSeed, ok := asCIDSeedValue(rawSeed)
		if !exists || !ok {
			return gate, fmt.Errorf("suricata eve-log.community-id-seed must be an integer 0..65535 (got %v)", rawSeed)
		}
		seeds = append(seeds, parsedSeed)
	}
	for _, seed := range seeds[1:] {
		if seed != seeds[0] {
			return gate, fmt.Errorf("suricata eve-log community-id-seed blocks must match (got %v)", seeds)
		}
	}
	if expectedCIDSeed != nil {
		for _, seed := range seeds {
			if seed != *expectedCIDSeed {
				return gate, fmt.Errorf("suricata eve-log.community-id-seed must equal expected seed %d (got %d)", *expectedCIDSeed, seed)
			}
		}
	}

	gate.EveEnabled = true
	gate.EveCommunityID = true
	gate.EveCIDSeed = seeds[0]
	gate.AlertTypes = alertTypes
	gate.EveTypes = eveTypes
	gate.AlertFilename = alertFilename
	gate.EveFilename = eveFilename
	return gate, nil
}
