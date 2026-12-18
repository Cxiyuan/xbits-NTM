package routing

import (
	"errors"
	"strings"
	"testing"
)

func testBinding() SourceBinding {
	return SourceBinding{
		SourceID:             "suri-alert-src",
		ProbeID:              "probe-review-01",
		Iface:                "eth0",
		Engine:               "suricata",
		Stream:               "alert",
		PayloadSchemaVersion: "suricata.eve.v8",
		InstanceID:           "suri-01",
		CapturePointID:       "cp-review-01",
		RunID:                "run-review-20261214",
		Framing:              FramingNewline,
		SocketPath:           "/run/xbits/sockets/suricata-suri-01-alert.sock",
		PeerUID:              1001,
	}
}

func TestDefaultRoutingMapping(t *testing.T) {
	table := NewTable()
	cases := []struct {
		engine, stream, topic string
		priority              Priority
		encoding              string
		lane                  string
		restricted            bool
	}{
		{"suricata", "alert", "xbits.suri.alert", PriorityHigh, "json", "data", false},
		{"zeek", "meta", "xbits.zeek.meta", PriorityNormal, "json", "data", false},
		{"zeek", "weird", "xbits.zeek.meta", PriorityNormal, "json", "data", false},
		{"zeek", "raw", "xbits.raw.zeek", PriorityNormal, "raw_base64", "data", true},
		{"ndpi", "hint", "xbits.ndpi.hint", PriorityLow, "json", "data", false},
		{"recorder", "suppress_audit", "xbits.control", PriorityHigh, "json", "control", false},
		{"gateway", "control_metric", "xbits.control", PriorityNormal, "json", "control", false},
	}
	for _, tc := range cases {
		route, ok := table.LookupRoute(tc.engine, tc.stream)
		if !ok {
			t.Fatalf("missing route %s/%s", tc.engine, tc.stream)
		}
		if route.Topic != tc.topic || route.Priority != tc.priority || route.PayloadEncoding != tc.encoding || route.QueueLane != tc.lane || route.Restricted != tc.restricted {
			t.Fatalf("route %s/%s = %+v", tc.engine, tc.stream, route)
		}
		if !table.AllowsTopic(route.Topic) {
			t.Fatalf("route topic %s not allowlisted", route.Topic)
		}
	}
	for _, forbidden := range []string{"xbits.zeek.weird", "xbits.raw.suricata", "xbits.raw.ndpi", "anything.else"} {
		if table.AllowsTopic(forbidden) {
			t.Fatalf("topic %s must not be allowlisted", forbidden)
		}
	}
	if _, ok := table.LookupRoute("zeek", "alert"); ok {
		t.Fatal("zeek/alert must not be allowed")
	}
	if _, ok := table.LookupRoute("suricata", "meta"); ok {
		t.Fatal("suricata/meta must not be allowed")
	}
	if _, ok := table.LookupRoute("suricata", "eve"); ok {
		t.Fatal("suricata/eve must not be allowed after the second EVE removal")
	}
}

func TestBindingLookupExactSocketAndUID(t *testing.T) {
	table := NewTable()
	binding := testBinding()
	if err := table.AddBinding(binding); err != nil {
		t.Fatalf("add binding: %v", err)
	}
	got, ok := table.LookupBinding(binding.SocketPath, binding.PeerUID)
	if !ok || got.InstanceID != "suri-01" || got.Engine != "suricata" || got.Stream != "alert" || got.CapturePointID != "cp-review-01" {
		t.Fatalf("lookup failed: %+v ok=%v", got, ok)
	}
	if _, ok := table.LookupBinding(binding.SocketPath, binding.PeerUID+1); ok {
		t.Fatal("wrong UID must not resolve binding")
	}
	if _, ok := table.LookupBinding("/run/xbits/sockets/other.sock", binding.PeerUID); ok {
		t.Fatal("wrong socket path must not resolve binding")
	}
	if err := table.AddBinding(binding); err == nil {
		t.Fatal("duplicate socket binding must fail")
	}
}

func TestBindingValidationReasons(t *testing.T) {
	routes := DefaultRoutes()
	cases := []struct {
		name   string
		mutate func(*SourceBinding)
		reason string
	}{
		{"missing schema", func(b *SourceBinding) { b.PayloadSchemaVersion = "" }, "schema_version_missing"},
		{"unknown major", func(b *SourceBinding) { b.PayloadSchemaVersion = "suricata.eve.v99" }, "schema_major_unknown"},
		{"wrong stream", func(b *SourceBinding) { b.Stream = "weird" }, "stream_not_allowed_for_engine"},
		{"encoding mismatch", func(b *SourceBinding) {
			b.PayloadEncoding = "json"
			b.Engine = "zeek"
			b.Stream = "raw"
			b.PayloadSchemaVersion = "zeek.raw.v9"
			b.Framing = FramingLengthPrefixU32BE
		}, "payload_encoding_mismatch"},
	}
	for _, tc := range cases {
		binding := testBinding()
		tc.mutate(&binding)
		err := ValidateBinding(binding, routes)
		var validation *ValidationError
		if !errors.As(err, &validation) || validation.Reason != tc.reason {
			t.Fatalf("%s: got %v want reason %s", tc.name, err, tc.reason)
		}
	}
	if err := ValidatePayloadSchemaVersion("zeek.json.v9", routes[routeKey("zeek", "meta")]); err != nil {
		t.Fatalf("valid schema version rejected: %v", err)
	}
}

func TestDeriveInstanceIDStable(t *testing.T) {
	a := DeriveInstanceID("probe-review-01", "eth0", "zeek", "meta")
	b := DeriveInstanceID("probe-review-01", "eth0", "zeek", "meta")
	c := DeriveInstanceID("probe-review-01", "eth0", "zeek", "raw")
	if a != b {
		t.Fatal("derived instance id must be deterministic")
	}
	if a == c {
		t.Fatal("derived instance id must be per stream")
	}
	if a == "" {
		t.Fatal("derived instance id must be non-empty")
	}
}

func TestPeerUIDGroupSharedAndUniqueRules(t *testing.T) {
	// Same (engine, instance_id) group shares one UID across streams: pass.
	table := NewTable()
	base := testBinding()
	if err := table.AddBinding(base); err != nil {
		t.Fatalf("add first binding: %v", err)
	}
	sameGroup := base
	sameGroup.SourceID = "suri-alert-secondary-src"
	sameGroup.Stream = "alert"
	sameGroup.SocketPath = "/run/xbits/sockets/suricata-suri-01-alert-secondary.sock"
	sameGroup.PeerUID = base.PeerUID
	if err := table.AddBinding(sameGroup); err != nil {
		t.Fatalf("same engine instance must share one peer_uid: %v", err)
	}

	// Same group with a different UID: reject with group/uid detail.
	tableMismatch := NewTable()
	if err := tableMismatch.AddBinding(base); err != nil {
		t.Fatalf("add base binding: %v", err)
	}
	conflictingUID := base
	conflictingUID.SourceID = "suri-alert-bad"
	conflictingUID.Stream = "alert"
	conflictingUID.SocketPath = "/run/xbits/sockets/suricata-suri-01-alert-bad.sock"
	conflictingUID.PeerUID = base.PeerUID + 1
	if err := tableMismatch.AddBinding(conflictingUID); err == nil {
		t.Fatal("same engine instance with different peer_uid must fail")
	} else if !strings.Contains(err.Error(), "(engine=suricata, instance_id=suri-01)") ||
		!strings.Contains(err.Error(), "peer_uid") {
		t.Fatalf("same-group mismatch error lacks group/uid detail: %v", err)
	}

	// Different (engine, instance_id) group reusing a UID: reject.
	otherGroup := base
	otherGroup.SourceID = "zeek-meta-src"
	otherGroup.Engine = "zeek"
	otherGroup.Stream = "meta"
	otherGroup.InstanceID = "zeek-01"
	otherGroup.PayloadSchemaVersion = "zeek.json.v9"
	otherGroup.Framing = FramingLengthPrefixU32BE
	otherGroup.SocketPath = "/run/xbits/sockets/zeek-zeek-01-meta.sock"
	otherGroup.PeerUID = base.PeerUID
	if err := table.AddBinding(otherGroup); err == nil {
		t.Fatal("different engine group reusing peer_uid must fail")
	} else if !strings.Contains(err.Error(), "peer_uid") ||
		!strings.Contains(err.Error(), "(engine=zeek, instance_id=zeek-01)") {
		t.Fatalf("cross-group collision error lacks group/uid detail: %v", err)
	}

	// Different instance of same engine reusing a UID: reject (distinct group).
	secondInstance := base
	secondInstance.SourceID = "suri-02-alert"
	secondInstance.InstanceID = "suri-02"
	secondInstance.SocketPath = "/run/xbits/sockets/suricata-suri-02-alert.sock"
	secondInstance.PeerUID = base.PeerUID
	if err := table.AddBinding(secondInstance); err == nil {
		t.Fatal("different engine instance reusing peer_uid must fail")
	}

	// UID 0 is always rejected.
	zero := base
	zero.SourceID = "zero-src"
	zero.InstanceID = "suri-03"
	zero.SocketPath = "/run/xbits/sockets/suricata-suri-03-alert.sock"
	zero.PeerUID = 0
	if err := table.AddBinding(zero); err == nil {
		t.Fatal("peer_uid 0 must fail")
	} else if !strings.Contains(err.Error(), "(engine=suricata, instance_id=suri-03)") {
		t.Fatalf("uid zero error lacks group detail: %v", err)
	}
}
