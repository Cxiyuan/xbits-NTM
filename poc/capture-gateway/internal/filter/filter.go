// Package filter compiles structured IPv4/IPv6 five-tuple filters into the
// gateway's canonical representation. Raw BPF is intentionally not part of this
// package or the external API.
package filter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const Version = "filter/v1"

type Direction string

const (
	DirectionForward       Direction = "forward"
	DirectionBidirectional Direction = "bidirectional"
)

// Spec is the external filter contract. Lists are OR within a dimension and
// dimensions are AND within a rule. Rules are OR. An empty dimension is a
// wildcard.
type Spec struct {
	Interface string `json:"interface,omitempty"`
	Rules     []Rule `json:"rules"`
}

type Rule struct {
	Protocols   []string `json:"protocols,omitempty"`
	SrcCIDRs    []string `json:"src_cidrs,omitempty"`
	DstCIDRs    []string `json:"dst_cidrs,omitempty"`
	SrcPorts    []string `json:"src_ports,omitempty"`
	DstPorts    []string `json:"dst_ports,omitempty"`
	Direction   string   `json:"direction,omitempty"`
	AnyEndpoint bool     `json:"any_endpoint,omitempty"`
}

type Tuple struct {
	Source            netip.Addr
	Destination       netip.Addr
	SourcePort        uint16
	DestPort          uint16
	Protocol          string
	Interface         string
	Fragmented        bool
	FragmentOffset    uint16
	L4HeaderAvailable bool
	Truncated         bool
	Malformed         bool
}

type Compiled struct {
	Version   string `json:"version"`
	Hash      string `json:"hash"`
	Interface string `json:"interface,omitempty"`
	Rules     int    `json:"rules"`

	rules []compiledRule
}

// ValidationError is a structured semantic filter validation failure. A
// rule-level failure carries the 0-based RuleIndex and the rule field name;
// spec-level failures leave RuleIndex nil. Message keeps the historical
// human-readable error text and is never replaced by the structured locator.
type ValidationError struct {
	RuleIndex *int
	Field     string
	Message   string
}

func (e *ValidationError) Error() string { return e.Message }

func ruleValidationError(index int, field, message string) error {
	i := index
	return &ValidationError{RuleIndex: &i, Field: field, Message: message}
}

type canonicalSpec struct {
	Interface string          `json:"interface,omitempty"`
	Rules     []canonicalRule `json:"rules"`
}

type canonicalRule struct {
	Protocols   []string `json:"protocols,omitempty"`
	SrcCIDRs    []string `json:"src_cidrs,omitempty"`
	DstCIDRs    []string `json:"dst_cidrs,omitempty"`
	SrcPorts    []string `json:"src_ports,omitempty"`
	DstPorts    []string `json:"dst_ports,omitempty"`
	Direction   string   `json:"direction"`
	AnyEndpoint bool     `json:"any_endpoint"`
}

type compiledRule struct {
	protocols   map[string]struct{}
	srcPrefixes []netip.Prefix
	dstPrefixes []netip.Prefix
	srcPorts    []portRange
	dstPorts    []portRange
	bidirectional bool
	anyEndpoint bool
}

type portRange struct {
	first uint16
	last  uint16
}

type protocolInfo struct {
	name string
}

var protocolsByName = map[string]protocolInfo{
	"icmp":   {name: "icmp"},
	"tcp":    {name: "tcp"},
	"udp":    {name: "udp"},
	"icmpv6": {name: "icmpv6"},
}

var protocolsByNumber = map[uint8]protocolInfo{
	1:  protocolsByName["icmp"],
	6:  protocolsByName["tcp"],
	17: protocolsByName["udp"],
	58: protocolsByName["icmpv6"],
}

var protocolOrder = map[string]int{
	"icmp":   1,
	"tcp":    6,
	"udp":    17,
	"icmpv6": 58,
}

// Compile validates, canonicalizes, and hashes a filter. The hash covers only
// canonical semantics; it is stable across equivalent input ordering.
func Compile(spec Spec) (*Compiled, error) {
	if len(spec.Rules) == 0 {
		return nil, &ValidationError{Field: "rules", Message: "filter must contain at least one rule"}
	}
	if spec.Interface != strings.TrimSpace(spec.Interface) {
		return nil, &ValidationError{Field: "interface", Message: "interface must not contain leading or trailing whitespace"}
	}

	canonical := canonicalSpec{Interface: strings.TrimSpace(spec.Interface), Rules: make([]canonicalRule, 0, len(spec.Rules))}
	compiled := &Compiled{Version: Version, Interface: canonical.Interface, Rules: len(spec.Rules), rules: make([]compiledRule, 0, len(spec.Rules))}

	for index, input := range spec.Rules {
		rule, canonicalRule, err := compileRule(index, input)
		if err != nil {
			return nil, err
		}
		canonical.Rules = append(canonical.Rules, canonicalRule)
		compiled.rules = append(compiled.rules, rule)
	}

	sort.Slice(canonical.Rules, func(i, j int) bool {
		left, _ := json.Marshal(canonical.Rules[i])
		right, _ := json.Marshal(canonical.Rules[j])
		return string(left) < string(right)
	})
	payload, err := json.Marshal(canonical)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical filter: %w", err)
	}
	digest := sha256.Sum256(payload)
	compiled.Hash = "sha256:" + hex.EncodeToString(digest[:])
	return compiled, nil
}

func compileRule(index int, input Rule) (compiledRule, canonicalRule, error) {
	prefix := fmt.Sprintf("rules[%d]", index)
	direction := Direction(strings.ToLower(strings.TrimSpace(input.Direction)))
	if direction == "" {
		direction = DirectionForward
	}
	if direction != DirectionForward && direction != DirectionBidirectional {
		return compiledRule{}, canonicalRule{}, ruleValidationError(index, "direction", fmt.Sprintf("%s.direction must be %q or %q", prefix, DirectionForward, DirectionBidirectional))
	}
	if input.AnyEndpoint && direction == DirectionBidirectional {
		return compiledRule{}, canonicalRule{}, ruleValidationError(index, "any_endpoint", fmt.Sprintf("%s cannot combine any_endpoint with bidirectional direction", prefix))
	}

	protocols, err := canonicalProtocols(input.Protocols)
	if err != nil {
		return compiledRule{}, canonicalRule{}, ruleValidationError(index, "protocols", fmt.Sprintf("%s.protocols: %s", prefix, err.Error()))
	}
	srcCIDRs, srcPrefixes, err := canonicalCIDRs(input.SrcCIDRs)
	if err != nil {
		return compiledRule{}, canonicalRule{}, ruleValidationError(index, "src_cidrs", fmt.Sprintf("%s.src_cidrs: %s", prefix, err.Error()))
	}
	dstCIDRs, dstPrefixes, err := canonicalCIDRs(input.DstCIDRs)
	if err != nil {
		return compiledRule{}, canonicalRule{}, ruleValidationError(index, "dst_cidrs", fmt.Sprintf("%s.dst_cidrs: %s", prefix, err.Error()))
	}
	srcPorts, srcRanges, err := canonicalPorts(input.SrcPorts)
	if err != nil {
		return compiledRule{}, canonicalRule{}, ruleValidationError(index, "src_ports", fmt.Sprintf("%s.src_ports: %s", prefix, err.Error()))
	}
	dstPorts, dstRanges, err := canonicalPorts(input.DstPorts)
	if err != nil {
		return compiledRule{}, canonicalRule{}, ruleValidationError(index, "dst_ports", fmt.Sprintf("%s.dst_ports: %s", prefix, err.Error()))
	}

	protocolSet := make(map[string]struct{}, len(protocols))
	for _, protocol := range protocols {
		protocolSet[protocol] = struct{}{}
	}
	compiledRule := compiledRule{
		protocols:     protocolSet,
		srcPrefixes:   srcPrefixes,
		dstPrefixes:   dstPrefixes,
		srcPorts:      srcRanges,
		dstPorts:      dstRanges,
		bidirectional: direction == DirectionBidirectional,
		anyEndpoint:   input.AnyEndpoint,
	}
	canonicalRule := canonicalRule{
		Protocols:   protocols,
		SrcCIDRs:    srcCIDRs,
		DstCIDRs:    dstCIDRs,
		SrcPorts:    srcPorts,
		DstPorts:    dstPorts,
		Direction:   string(direction),
		AnyEndpoint: input.AnyEndpoint,
	}
	return compiledRule, canonicalRule, nil
}

func canonicalProtocols(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	protocols := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.ToLower(strings.TrimSpace(raw))
		var info protocolInfo
		var ok bool
		if number, parseErr := strconv.ParseUint(value, 10, 8); parseErr == nil {
			info, ok = protocolsByNumber[uint8(number)]
			if !ok {
				return nil, fmt.Errorf("protocol number %d is not supported", number)
			}
		} else {
			info, ok = protocolsByName[value]
			if !ok {
				return nil, fmt.Errorf("protocol %q is not supported", raw)
			}
		}
		if _, exists := seen[info.name]; exists {
			continue
		}
		seen[info.name] = struct{}{}
		protocols = append(protocols, info.name)
	}
	sort.Slice(protocols, func(i, j int) bool { return protocolOrder[protocols[i]] < protocolOrder[protocols[j]] })
	return protocols, nil
}

func canonicalCIDRs(values []string) ([]string, []netip.Prefix, error) {
	seen := make(map[string]netip.Prefix, len(values))
	for _, raw := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		canonical := prefix.Masked()
		seen[canonical.String()] = canonical
	}
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	prefixes := make([]netip.Prefix, 0, len(keys))
	for _, key := range keys {
		prefixes = append(prefixes, seen[key])
	}
	return keys, prefixes, nil
}

func canonicalPorts(values []string) ([]string, []portRange, error) {
	ranges := make([]portRange, 0, len(values))
	for _, raw := range values {
		parsed, err := parsePortRange(raw)
		if err != nil {
			return nil, nil, err
		}
		ranges = append(ranges, parsed)
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].first == ranges[j].first {
			return ranges[i].last < ranges[j].last
		}
		return ranges[i].first < ranges[j].first
	})
	merged := make([]portRange, 0, len(ranges))
	for _, current := range ranges {
		if len(merged) == 0 {
			merged = append(merged, current)
			continue
		}
		last := &merged[len(merged)-1]
		if uint32(current.first) <= uint32(last.last)+1 {
			if current.last > last.last {
				last.last = current.last
			}
			continue
		}
		merged = append(merged, current)
	}
	canonical := make([]string, 0, len(merged))
	for _, value := range merged {
		if value.first == value.last {
			canonical = append(canonical, strconv.Itoa(int(value.first)))
			continue
		}
		canonical = append(canonical, fmt.Sprintf("%d-%d", value.first, value.last))
	}
	return canonical, merged, nil
}

func parsePortRange(raw string) (portRange, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return portRange{}, errors.New("port range is empty")
	}
	parts := strings.Split(value, "-")
	if len(parts) > 2 {
		return portRange{}, fmt.Errorf("invalid port range %q", raw)
	}
	first, err := parsePort(parts[0])
	if err != nil {
		return portRange{}, fmt.Errorf("invalid port range %q: %w", raw, err)
	}
	last := first
	if len(parts) == 2 {
		last, err = parsePort(parts[1])
		if err != nil {
			return portRange{}, fmt.Errorf("invalid port range %q: %w", raw, err)
		}
	}
	if first > last {
		return portRange{}, fmt.Errorf("port range %q starts after it ends", raw)
	}
	return portRange{first: first, last: last}, nil
}

func parsePort(raw string) (uint16, error) {
	value, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
	if err != nil || value == 0 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return uint16(value), nil
}

// Match returns true when a packet metadata tuple satisfies the filter. A
// malformed or truncated packet never matches. A rule with port constraints
// requires an available L4 header; a first fragment can qualify, while a
// non-initial fragment normally cannot.
func (compiled *Compiled) Match(tuple Tuple) bool {
	if compiled == nil || tuple.Malformed || tuple.Truncated {
		return false
	}
	if compiled.Interface != "" && compiled.Interface != tuple.Interface {
		return false
	}
	for _, rule := range compiled.rules {
		if matchRule(rule, tuple) {
			return true
		}
		if rule.bidirectional && matchRule(rule, reverseTuple(tuple)) {
			return true
		}
	}
	return false
}

func matchRule(rule compiledRule, tuple Tuple) bool {
	if len(rule.protocols) > 0 {
		if _, ok := rule.protocols[strings.ToLower(tuple.Protocol)]; !ok {
			return false
		}
	}
	if !tuple.L4HeaderAvailable && (len(rule.srcPorts) > 0 || len(rule.dstPorts) > 0) {
		return false
	}
	if rule.anyEndpoint {
		prefixes := append(append([]netip.Prefix(nil), rule.srcPrefixes...), rule.dstPrefixes...)
		ports := append(append([]portRange(nil), rule.srcPorts...), rule.dstPorts...)
		return matchEndpoint(tuple.Source, tuple.SourcePort, prefixes, ports) || matchEndpoint(tuple.Destination, tuple.DestPort, prefixes, ports)
	}
	return matchEndpoint(tuple.Source, tuple.SourcePort, rule.srcPrefixes, rule.srcPorts) &&
		matchEndpoint(tuple.Destination, tuple.DestPort, rule.dstPrefixes, rule.dstPorts)
}

func matchEndpoint(address netip.Addr, port uint16, prefixes []netip.Prefix, ports []portRange) bool {
	if len(prefixes) > 0 && !containsAddress(prefixes, address) {
		return false
	}
	if len(ports) > 0 && !containsPort(ports, port) {
		return false
	}
	return true
}

func containsAddress(prefixes []netip.Prefix, address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func containsPort(ranges []portRange, port uint16) bool {
	for _, current := range ranges {
		if port >= current.first && port <= current.last {
			return true
		}
	}
	return false
}

func reverseTuple(tuple Tuple) Tuple {
	return Tuple{
		Source:            tuple.Destination,
		Destination:       tuple.Source,
		SourcePort:        tuple.DestPort,
		DestPort:          tuple.SourcePort,
		Protocol:          tuple.Protocol,
		Interface:         tuple.Interface,
		Fragmented:        tuple.Fragmented,
		FragmentOffset:    tuple.FragmentOffset,
		L4HeaderAvailable: tuple.L4HeaderAvailable,
		Truncated:         tuple.Truncated,
		Malformed:         tuple.Malformed,
	}
}
