// Package routing holds the protected source-binding table and the r3
// engine/stream -> topic/priority/encoding mapping for
// xbits-kafka-connector-gateway.
package routing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// r3-confirmed ingress limits: max_payload_bytes=8388608 (8 MiB),
// max_frame_bytes=33554432 (32 MiB), max_kafka_record_bytes=33554432.
const (
	DefaultMaxPayloadBytes = 8388608
	DefaultMaxFrameBytes   = 33554432
	MaxKafkaRecordBytes    = 33554432
)

// Framing is the payload_frame framing mode declared by the source binding.
type Framing string

const (
	FramingNewline           Framing = "newline"
	FramingLengthPrefixU32BE Framing = "length_prefix_u32be"
	FramingDatagram          Framing = "datagram"
)

// Priority is the routing priority band.
type Priority string

const (
	PriorityHigh   Priority = "high"
	PriorityNormal Priority = "normal"
	PriorityLow    Priority = "low"
)

// Limits bounds payload and frame sizes.
type Limits struct {
	MaxPayloadBytes int64 `json:"max_payload_bytes"`
	MaxFrameBytes   int64 `json:"max_frame_bytes"`
}

// SourceBinding is protected gateway configuration keyed by socket path and
// SO_PEERCRED exact UID. It is never sent to Kafka.
type SourceBinding struct {
	SourceID             string  `json:"source_id"`
	ProbeID              string  `json:"probe_id"`
	Iface                string  `json:"iface"`
	Engine               string  `json:"engine"`
	Stream               string  `json:"stream"`
	PayloadSchemaVersion string  `json:"payload_schema_version"`
	InstanceID           string  `json:"instance_id"`
	CapturePointID       string  `json:"capture_point_id"`
	RunID                string  `json:"run_id,omitempty"`
	Framing              Framing `json:"framing"`
	SocketPath           string  `json:"socket_path"`
	PeerUID              uint32  `json:"peer_uid"`
	PayloadEncoding      string  `json:"payload_encoding,omitempty"`
	Limits               Limits  `json:"limits"`
}

// EffectiveLimits applies the draft defaults when zero values are configured.
func (b SourceBinding) EffectiveLimits() Limits {
	limits := b.Limits
	if limits.MaxPayloadBytes <= 0 {
		limits.MaxPayloadBytes = DefaultMaxPayloadBytes
	}
	if limits.MaxFrameBytes <= 0 {
		limits.MaxFrameBytes = DefaultMaxFrameBytes
	}
	return limits
}

// Route is one allowlisted engine/stream -> topic route.
type Route struct {
	Topic               string
	Priority            Priority
	PayloadEncoding     string
	PayloadSchemaPrefix string
	KnownMajorVersions  []int
	Restricted          bool
	QueueLane           string // data or control
	RetentionClass      string
	ConsumerRoles       []string
	DirectAnalystLLM    bool
}

// ValidationError carries the gateway reject reason labels used by metrics.
type ValidationError struct {
	Reason string
	Detail string
}

func (e *ValidationError) Error() string {
	if e.Detail == "" {
		return e.Reason
	}
	return e.Reason + ": " + e.Detail
}

func routeKey(engine, stream string) string {
	return engine + "/" + stream
}

var payloadSchemaVersionPattern = regexp.MustCompile(`^([a-z][a-z0-9_.-]+)\.v([1-9][0-9]*)$`)

// DefaultRoutes returns the Batch 1 review draft routing table plus the R-01
// approved xbits.control audit/metrics uplink.
func DefaultRoutes() map[string]Route {
	routes := map[string]Route{}
	add := func(engine, stream string, route Route) {
		routes[routeKey(engine, stream)] = route
	}
	ingestRole := []string{"platform_ingest_service"}
	add("suricata", "alert", Route{Topic: "xbits.suri.alert", Priority: PriorityHigh, PayloadEncoding: "json", PayloadSchemaPrefix: "suricata.eve", KnownMajorVersions: []int{8}, QueueLane: "data", RetentionClass: "security_event", ConsumerRoles: ingestRole})
	add("suricata", "eve", Route{Topic: "xbits.suri.eve", Priority: PriorityNormal, PayloadEncoding: "json", PayloadSchemaPrefix: "suricata.eve", KnownMajorVersions: []int{8}, QueueLane: "data", RetentionClass: "metadata_standard", ConsumerRoles: ingestRole})
	add("zeek", "meta", Route{Topic: "xbits.zeek.meta", Priority: PriorityNormal, PayloadEncoding: "json", PayloadSchemaPrefix: "zeek.json", KnownMajorVersions: []int{9}, QueueLane: "data", RetentionClass: "metadata_standard", ConsumerRoles: ingestRole})
	add("zeek", "weird", Route{Topic: "xbits.zeek.meta", Priority: PriorityNormal, PayloadEncoding: "json", PayloadSchemaPrefix: "zeek.json", KnownMajorVersions: []int{9}, QueueLane: "data", RetentionClass: "metadata_standard", ConsumerRoles: ingestRole})
	add("zeek", "raw", Route{Topic: "xbits.raw.zeek", Priority: PriorityNormal, PayloadEncoding: "raw_base64", PayloadSchemaPrefix: "zeek.raw", KnownMajorVersions: []int{9}, Restricted: true, QueueLane: "data", RetentionClass: "raw_credential_log", ConsumerRoles: []string{"platform_analysis_service", "security_admin_via_audited_service"}, DirectAnalystLLM: false})
	add("ndpi", "hint", Route{Topic: "xbits.ndpi.hint", Priority: PriorityLow, PayloadEncoding: "json", PayloadSchemaPrefix: "ndpi.json", KnownMajorVersions: []int{6}, QueueLane: "data", RetentionClass: "metadata_standard", ConsumerRoles: ingestRole})
	add("recorder", "suppress_audit", Route{Topic: "xbits.control", Priority: PriorityHigh, PayloadEncoding: "json", PayloadSchemaPrefix: "xbits.suppress_audit", KnownMajorVersions: []int{1}, QueueLane: "control", RetentionClass: "control_audit", ConsumerRoles: []string{"platform_ingest_service", "platform_audit_service"}})
	add("gateway", "control_metric", Route{Topic: "xbits.control", Priority: PriorityNormal, PayloadEncoding: "json", PayloadSchemaPrefix: "xbits.control_metric", KnownMajorVersions: []int{1}, QueueLane: "control", RetentionClass: "control_audit", ConsumerRoles: []string{"platform_ingest_service", "platform_audit_service"}})
	return routes
}

// DefaultTopicAllowlist is the exact allowlist of topics the gateway may
// produce to. Raw namespaces for suricata/ndpi are reserved, not provisioned.
func DefaultTopicAllowlist() map[string]struct{} {
	topics := []string{
		"xbits.suri.alert",
		"xbits.suri.eve",
		"xbits.zeek.meta",
		"xbits.ndpi.hint",
		"xbits.raw.zeek",
		"xbits.control",
	}
	result := make(map[string]struct{}, len(topics))
	for _, topic := range topics {
		result[topic] = struct{}{}
	}
	return result
}

// Table is the in-memory routing and source-binding table.
type Table struct {
	mu       sync.RWMutex
	routes   map[string]Route
	topics   map[string]struct{}
	bindings map[string]*SourceBinding // keyed by socket path
}

// NewTable creates a routing table with the draft default routes.
func NewTable() *Table {
	return &Table{
		routes:   DefaultRoutes(),
		topics:   DefaultTopicAllowlist(),
		bindings: make(map[string]*SourceBinding),
	}
}

// AddBinding registers a protected source binding. Lookup stays exact on
// socket path + peer UID; one (engine, instance_id) group shares one dedicated
// non-zero peer_uid across all its streams/sockets, while different engine
// instances must use distinct UIDs.
func (t *Table) AddBinding(binding SourceBinding) error {
	if err := ValidateBinding(binding, t.routes); err != nil {
		return err
	}
	if binding.PayloadEncoding == "" {
		binding.PayloadEncoding = t.routes[routeKey(binding.Engine, binding.Stream)].PayloadEncoding
	}
	if binding.Limits.MaxPayloadBytes <= 0 {
		binding.Limits.MaxPayloadBytes = DefaultMaxPayloadBytes
	}
	if binding.Limits.MaxFrameBytes <= 0 {
		binding.Limits.MaxFrameBytes = DefaultMaxFrameBytes
	}
	copyBinding := binding
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.bindings[binding.SocketPath]; exists {
		return fmt.Errorf("duplicate source binding for socket %s", binding.SocketPath)
	}
	paths := make([]string, 0, len(t.bindings))
	for existingPath := range t.bindings {
		paths = append(paths, existingPath)
	}
	sort.Strings(paths)
	allBindings := make([]SourceBinding, 0, len(paths)+1)
	for _, existingPath := range paths {
		allBindings = append(allBindings, *t.bindings[existingPath])
	}
	allBindings = append(allBindings, copyBinding)
	if err := ValidatePeerUIDGroups(allBindings); err != nil {
		return err
	}
	t.bindings[binding.SocketPath] = &copyBinding
	return nil
}

// PeerUIDGroupLabel renders the instance identity used for peer_uid grouping.
func PeerUIDGroupLabel(binding SourceBinding) string {
	return fmt.Sprintf("(engine=%s, instance_id=%s)", binding.Engine, binding.InstanceID)
}

// ValidatePeerUIDGroups enforces the B1 peer_uid model: every binding in one
// (engine, instance_id) group shares the same dedicated non-zero UID, and
// different groups use distinct UIDs. UID 0, wildcards and ranges are rejected.
func ValidatePeerUIDGroups(bindings []SourceBinding) error {
	groupUIDs := make(map[string]uint32)
	groupMembers := make(map[string]string)
	uidGroups := make(map[uint32]string)
	uidMembers := make(map[uint32]string)
	for _, binding := range bindings {
		label := PeerUIDGroupLabel(binding)
		if binding.PeerUID == 0 {
			return &ValidationError{
				Reason: "peer_uid_invalid",
				Detail: fmt.Sprintf("peer_uid must be a dedicated non-zero UID for engine group %s (binding %s)", label, binding.SourceID),
			}
		}
		groupKey := binding.Engine + "\x00" + binding.InstanceID
		if existingUID, exists := groupUIDs[groupKey]; exists {
			if existingUID != binding.PeerUID {
				return fmt.Errorf("engine group %s must share one peer_uid: binding %s uses peer_uid %d but binding %s uses peer_uid %d",
					label, groupMembers[groupKey], existingUID, binding.SourceID, binding.PeerUID)
			}
			continue
		}
		if ownerLabel, exists := uidGroups[binding.PeerUID]; exists {
			return fmt.Errorf("peer_uid %d must be unique per engine group: shared by %s (binding %s) and %s (binding %s)",
				binding.PeerUID, ownerLabel, uidMembers[binding.PeerUID], label, binding.SourceID)
		}
		groupUIDs[groupKey] = binding.PeerUID
		groupMembers[groupKey] = binding.SourceID
		uidGroups[binding.PeerUID] = label
		uidMembers[binding.PeerUID] = binding.SourceID
	}
	return nil
}

// ValidateBinding checks allowlist, stream, framing, encoding and schema
// version presence/known-major rules for one source binding.
func ValidateBinding(binding SourceBinding, routes map[string]Route) error {
	if routes == nil {
		routes = DefaultRoutes()
	}
	if binding.SocketPath == "" || binding.ProbeID == "" || binding.Iface == "" ||
		binding.Engine == "" || binding.Stream == "" || binding.InstanceID == "" ||
		binding.CapturePointID == "" || binding.SourceID == "" {
		return &ValidationError{Reason: "binding_incomplete", Detail: "required source binding field missing"}
	}
	if binding.PeerUID == 0 {
		return &ValidationError{
			Reason: "peer_uid_invalid",
			Detail: fmt.Sprintf("peer_uid must be a dedicated non-zero UID shared by engine group %s", PeerUIDGroupLabel(binding)),
		}
	}
	switch binding.Framing {
	case FramingNewline, FramingLengthPrefixU32BE, FramingDatagram:
	default:
		return &ValidationError{Reason: "framing_not_allowed", Detail: string(binding.Framing)}
	}
	route, ok := routes[routeKey(binding.Engine, binding.Stream)]
	if !ok {
		return &ValidationError{Reason: "stream_not_allowed_for_engine", Detail: routeKey(binding.Engine, binding.Stream)}
	}
	encoding := binding.PayloadEncoding
	if encoding == "" {
		encoding = route.PayloadEncoding
	}
	if encoding != route.PayloadEncoding {
		return &ValidationError{Reason: "payload_encoding_mismatch", Detail: encoding + " != " + route.PayloadEncoding}
	}
	if _, ok := DefaultTopicAllowlist()[route.Topic]; !ok {
		return &ValidationError{Reason: "topic_not_allowlisted", Detail: route.Topic}
	}
	if binding.Limits.MaxPayloadBytes > DefaultMaxPayloadBytes || binding.Limits.MaxFrameBytes > DefaultMaxFrameBytes {
		return &ValidationError{Reason: "limits_invalid", Detail: "configured limits exceed frozen max_payload_bytes/max_frame_bytes"}
	}
	limits := binding.EffectiveLimits()
	if limits.MaxPayloadBytes <= 0 || limits.MaxFrameBytes <= 0 {
		return &ValidationError{Reason: "limits_invalid", Detail: "zero or negative limit"}
	}
	if limits.MaxPayloadBytes > limits.MaxFrameBytes {
		return &ValidationError{Reason: "limits_invalid", Detail: "max_payload_bytes exceeds max_frame_bytes"}
	}
	return ValidatePayloadSchemaVersion(binding.PayloadSchemaVersion, route)
}

// ValidatePayloadSchemaVersion checks explicit schema version presence, format
// and known major version.
func ValidatePayloadSchemaVersion(version string, route Route) error {
	if strings.TrimSpace(version) == "" {
		return &ValidationError{Reason: "schema_version_missing"}
	}
	if len(version) > 128 {
		return &ValidationError{Reason: "schema_version_invalid", Detail: "too long"}
	}
	matches := payloadSchemaVersionPattern.FindStringSubmatch(version)
	if matches == nil {
		return &ValidationError{Reason: "schema_version_invalid", Detail: version}
	}
	if matches[1] != route.PayloadSchemaPrefix {
		return &ValidationError{Reason: "schema_version_invalid", Detail: "prefix mismatch"}
	}
	major, err := strconv.Atoi(matches[2])
	if err != nil {
		return &ValidationError{Reason: "schema_version_invalid", Detail: version}
	}
	for _, known := range route.KnownMajorVersions {
		if major == known {
			return nil
		}
	}
	return &ValidationError{Reason: "schema_major_unknown", Detail: version}
}

// LookupBinding requires both exact socket path and exact peer UID.
func (t *Table) LookupBinding(socketPath string, peerUID uint32) (*SourceBinding, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	binding, ok := t.bindings[socketPath]
	if !ok || binding.PeerUID != peerUID {
		return nil, false
	}
	copyBinding := *binding
	return &copyBinding, true
}

// LookupRoute returns the route for engine/stream from the allowlist.
func (t *Table) LookupRoute(engine, stream string) (Route, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	route, ok := t.routes[routeKey(engine, stream)]
	return route, ok
}

// AllowsTopic reports whether topic is on the gateway produce allowlist.
func (t *Table) AllowsTopic(topic string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.topics[topic]
	return ok
}

// SuricataEVENonAlertTypes is the frozen r3 non-alert EVE type set (17 types)
// for the eve socket drift guard (set equality; fail-closed on any difference).
var SuricataEVENonAlertTypes = []string{
	"anomaly", "dns", "fileinfo", "flow", "ftp", "http", "http2", "ikev2",
	"kerberos", "mqtt", "pgsql", "quic", "rdp", "smb", "smtp", "ssh", "tls",
}

// ValidateSuricataEVETypes enforces r3 set equality against the frozen list.
func ValidateSuricataEVETypes(types []string) error {
	if len(types) != len(SuricataEVENonAlertTypes) {
		return fmt.Errorf("suricata eve socket types count=%d want %d", len(types), len(SuricataEVENonAlertTypes))
	}
	seen := make(map[string]struct{}, len(types))
	for _, value := range types {
		seen[value] = struct{}{}
	}
	for _, required := range SuricataEVENonAlertTypes {
		if _, ok := seen[required]; !ok {
			return fmt.Errorf("suricata eve socket missing type %q", required)
		}
	}
	if len(seen) != len(SuricataEVENonAlertTypes) {
		return fmt.Errorf("suricata eve socket has duplicate/unregistered type")
	}
	return nil
}

// DeriveInstanceID deterministically derives the r3 instance id:
// inst_<first16 hex SHA-256(UTF-8 JCS({"schema":"xbits.instance.v1",
// "probe_id":...,"iface":...,"engine":...,"stream":...}))>.
// JCS sorts object keys by UTF-16 code units; all keys are ASCII so canonical
// key order is engine, iface, probe_id, schema, stream.
func DeriveInstanceID(probeID, iface, engine, stream string) string {
	quote := func(value string) string {
		encoded, _ := json.Marshal(value)
		return string(encoded)
	}
	canonical := fmt.Sprintf(`{"engine":%s,"iface":%s,"probe_id":%s,"schema":"xbits.instance.v1","stream":%s}`,
		quote(engine), quote(iface), quote(probeID), quote(stream))
	sum := sha256.Sum256([]byte(canonical))
	return "inst_" + hex.EncodeToString(sum[:8])
}

// ErrNoBinding is returned by helper lookups requiring a binding.
var ErrNoBinding = errors.New("no source binding for socket path and peer uid")
