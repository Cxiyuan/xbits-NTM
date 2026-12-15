package filter

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestCompileCanonicalizesEquivalentFilters(t *testing.T) {
	first := Spec{Rules: []Rule{{
		Protocols: []string{"tcp", "6"},
		SrcCIDRs:  []string{"10.1.2.3/8", "10.0.0.0/8"},
		DstCIDRs:  []string{"192.0.2.10/32"},
		SrcPorts:  []string{"443", "400-500", "450-600"},
		DstPorts:  []string{"8443", "443"},
		Direction: "forward",
	}}}
	second := Spec{Rules: []Rule{{
		Protocols: []string{"6"},
		SrcCIDRs:  []string{"10.0.0.0/8"},
		DstCIDRs:  []string{"192.0.2.10/32"},
		SrcPorts:  []string{"400-600"},
		DstPorts:  []string{"443", "8443"},
	}}}

	left, err := Compile(first)
	if err != nil {
		t.Fatalf("compile first: %v", err)
	}
	right, err := Compile(second)
	if err != nil {
		t.Fatalf("compile second: %v", err)
	}
	if left.Hash != right.Hash {
		t.Fatalf("canonical hashes differ: %s vs %s", left.Hash, right.Hash)
	}
	if !strings.HasPrefix(left.Hash, "sha256:") || len(left.Hash) != len("sha256:")+64 {
		t.Fatalf("unexpected hash format %q", left.Hash)
	}
}

func TestCompileRejectsInvalidFilters(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		want string
	}{
		{name: "no rules", spec: Spec{}, want: "at least one rule"},
		{name: "bad cidr", spec: Spec{Rules: []Rule{{SrcCIDRs: []string{"10.0.0.0/99"}}}}, want: "invalid CIDR"},
		{name: "bad port", spec: Spec{Rules: []Rule{{DstPorts: []string{"70000"}}}}, want: "invalid port"},
		{name: "reversed port", spec: Spec{Rules: []Rule{{DstPorts: []string{"200-100"}}}}, want: "starts after"},
		{name: "bad protocol", spec: Spec{Rules: []Rule{{Protocols: []string{"gre"}}}}, want: "not supported"},
		{name: "bad direction", spec: Spec{Rules: []Rule{{Direction: "sideways"}}}, want: "direction"},
		{name: "any endpoint plus bidirectional", spec: Spec{Rules: []Rule{{AnyEndpoint: true, Direction: "bidirectional"}}}, want: "cannot combine"},
		{name: "interface whitespace", spec: Spec{Interface: " eth0", Rules: []Rule{{Protocols: []string{"tcp"}}}}, want: "whitespace"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Compile(test.spec)
			if err == nil {
				t.Fatal("Compile succeeded, want error")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %q, want substring %q", err, test.want)
			}
		})
	}
}

func TestMatchStructuredFiveTuple(t *testing.T) {
	compiled, err := Compile(Spec{Interface: "eth0", Rules: []Rule{{
		Protocols: []string{"tcp"},
		SrcCIDRs:  []string{"10.0.0.0/8"},
		DstCIDRs:  []string{"192.0.2.10/32"},
		SrcPorts:  []string{"1024-65535"},
		DstPorts:  []string{"443"},
	}}})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	matching := Tuple{
		Source:            netip.MustParseAddr("10.1.2.3"),
		Destination:       netip.MustParseAddr("192.0.2.10"),
		SourcePort:        50000,
		DestPort:          443,
		Protocol:          "tcp",
		Interface:         "eth0",
		L4HeaderAvailable: true,
	}
	if !compiled.Match(matching) {
		t.Fatal("forward tuple did not match")
	}
	reversed := reverseTuple(matching)
	if compiled.Match(reversed) {
		t.Fatal("forward-only filter matched reverse tuple")
	}
	if compiled.Match(Tuple{Source: matching.Source, Destination: matching.Destination, SourcePort: 50000, DestPort: 80, Protocol: "tcp", Interface: "eth0", L4HeaderAvailable: true}) {
		t.Fatal("wrong destination port matched")
	}
	if compiled.Match(Tuple{Source: matching.Source, Destination: matching.Destination, SourcePort: 50000, DestPort: 443, Protocol: "tcp", Interface: "eth1", L4HeaderAvailable: true}) {
		t.Fatal("wrong interface matched")
	}
}

func TestMatchBidirectionalAndAnyEndpoint(t *testing.T) {
	bidirectional, err := Compile(Spec{Rules: []Rule{{
		Protocols: []string{"udp"},
		SrcCIDRs:  []string{"10.0.0.0/8"},
		DstPorts:  []string{"53"},
		Direction: "bidirectional",
	}}})
	if err != nil {
		t.Fatalf("compile bidirectional: %v", err)
	}
	if !bidirectional.Match(Tuple{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("10.0.0.2"), SourcePort: 53, DestPort: 40000, Protocol: "udp", L4HeaderAvailable: true}) {
		t.Fatal("bidirectional filter did not match reverse orientation")
	}

	anyEndpoint, err := Compile(Spec{Rules: []Rule{{
		Protocols:   []string{"tcp"},
		SrcCIDRs:    []string{"10.0.0.0/8", "2001:db8::/32"},
		SrcPorts:    []string{"443"},
		AnyEndpoint: true,
	}}})
	if err != nil {
		t.Fatalf("compile any endpoint: %v", err)
	}
	if !anyEndpoint.Match(Tuple{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("2001:db8::10"), SourcePort: 50000, DestPort: 443, Protocol: "tcp", L4HeaderAvailable: true}) {
		t.Fatal("any-endpoint filter did not match destination endpoint")
	}
}

func TestFragmentsAndMalformedPackets(t *testing.T) {
	withPorts, err := Compile(Spec{Rules: []Rule{{
		Protocols: []string{"udp"},
		DstCIDRs:  []string{"192.0.2.0/24"},
		DstPorts:  []string{"53"},
	}}})
	if err != nil {
		t.Fatalf("compile port filter: %v", err)
	}
	firstFragment := Tuple{
		Source:            netip.MustParseAddr("198.51.100.1"),
		Destination:       netip.MustParseAddr("192.0.2.53"),
		DestPort:          53,
		Protocol:          "udp",
		Fragmented:        true,
		FragmentOffset:    0,
		L4HeaderAvailable: true,
	}
	if !withPorts.Match(firstFragment) {
		t.Fatal("port filter did not match a first fragment with an L4 header")
	}
	nonInitialFragment := firstFragment
	nonInitialFragment.FragmentOffset = 1480
	nonInitialFragment.L4HeaderAvailable = false
	nonInitialFragment.DestPort = 0
	if withPorts.Match(nonInitialFragment) {
		t.Fatal("port filter matched a non-initial fragment without an L4 header")
	}

	withoutPorts, err := Compile(Spec{Rules: []Rule{{
		Protocols: []string{"udp"},
		DstCIDRs:  []string{"192.0.2.0/24"},
	}}})
	if err != nil {
		t.Fatalf("compile IP filter: %v", err)
	}
	if !withoutPorts.Match(nonInitialFragment) {
		t.Fatal("IP/protocol filter did not match a non-initial fragment")
	}
	malformed := firstFragment
	malformed.Malformed = true
	if withoutPorts.Match(malformed) {
		t.Fatal("malformed packet matched a filter")
	}
	truncated := firstFragment
	truncated.Truncated = true
	if withoutPorts.Match(truncated) {
		t.Fatal("truncated packet matched a filter")
	}
}

func TestMatchIPv6(t *testing.T) {
	compiled, err := Compile(Spec{Rules: []Rule{{
		Protocols: []string{"icmpv6", "58"},
		SrcCIDRs:  []string{"2001:db8::/32"},
	}}})
	if err != nil {
		t.Fatalf("compile IPv6 filter: %v", err)
	}
	if !compiled.Match(Tuple{Source: netip.MustParseAddr("2001:db8::1"), Destination: netip.MustParseAddr("2001:db8::2"), Protocol: "icmpv6"}) {
		t.Fatal("IPv6 filter did not match")
	}
}

func TestCompileReportsStructuredValidationLocators(t *testing.T) {
	ruleIndex := func(value int) *int { return &value }
	tests := []struct {
		name       string
		spec       Spec
		wantIndex  *int
		wantField  string
		wantSubstr string
	}{
		{
			name:       "second rule cidr",
			spec:       Spec{Rules: []Rule{{Protocols: []string{"tcp"}}, {DstCIDRs: []string{"10.0.0.0/99"}}}},
			wantIndex:  ruleIndex(1),
			wantField:  "dst_cidrs",
			wantSubstr: "rules[1].dst_cidrs:",
		},
		{
			name:       "direction field",
			spec:       Spec{Rules: []Rule{{Direction: "sideways"}}},
			wantIndex:  ruleIndex(0),
			wantField:  "direction",
			wantSubstr: "rules[0].direction",
		},
		{
			name:       "protocols field",
			spec:       Spec{Rules: []Rule{{Protocols: []string{"gre"}}}},
			wantIndex:  ruleIndex(0),
			wantField:  "protocols",
			wantSubstr: "rules[0].protocols:",
		},
		{
			name:       "ports field",
			spec:       Spec{Rules: []Rule{{SrcPorts: []string{"70000"}}}},
			wantIndex:  ruleIndex(0),
			wantField:  "src_ports",
			wantSubstr: "rules[0].src_ports:",
		},
		{
			name:       "empty rules is spec-level",
			spec:       Spec{},
			wantIndex:  nil,
			wantField:  "rules",
			wantSubstr: "at least one rule",
		},
		{
			name:       "interface whitespace is spec-level",
			spec:       Spec{Interface: " eth0", Rules: []Rule{{Protocols: []string{"tcp"}}}},
			wantIndex:  nil,
			wantField:  "interface",
			wantSubstr: "interface must not contain leading or trailing whitespace",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Compile(test.spec)
			if err == nil {
				t.Fatal("Compile succeeded, want ValidationError")
			}
			var validation *ValidationError
			if !errors.As(err, &validation) {
				t.Fatalf("error %T is not *ValidationError: %v", err, err)
			}
			if validation.Field != test.wantField {
				t.Fatalf("field = %q, want %q", validation.Field, test.wantField)
			}
			if test.wantIndex == nil {
				if validation.RuleIndex != nil {
					t.Fatalf("rule_index = %d, want nil for spec-level error", *validation.RuleIndex)
				}
			} else if validation.RuleIndex == nil || *validation.RuleIndex != *test.wantIndex {
				t.Fatalf("rule_index = %v, want %d", validation.RuleIndex, *test.wantIndex)
			}
			if !strings.Contains(validation.Message, test.wantSubstr) {
				t.Fatalf("message = %q, want substring %q", validation.Message, test.wantSubstr)
			}
		})
	}
}
