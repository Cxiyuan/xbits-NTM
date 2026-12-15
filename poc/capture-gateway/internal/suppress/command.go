// Package suppress implements recorder-side evidence-capture suppression,
// synced to the r3 review package: xbits.suppress.v1.schema.json (sha
// 33b69209...) and xbits.suppress_ack.v1.schema.json (sha e0467c47...), plus
// the independent mTLS control server, TTL/override runtime, decision gate,
// conservation counters, and the recorder evidence path integration. The
// asynchronous Kafka suppress_audit uplink remains an interface boundary until
// the Kafka connector gateway control-stream wiring is merged.
package suppress

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SchemaV1    = "xbits.suppress.v1"
	SchemaAckV1 = "xbits.suppress_ack.v1"
	SigPrefix   = SchemaV1 + "\n"

	// MaxCommandBytes is a conservative protocol frame bound for the draft.
	// MaxCommandBytes is a local implementation frame guard; r3 does not define
	// a separate S1 control-frame byte limit beyond schema field bounds.
	MaxCommandBytes = 1 << 20

	// r3-confirmed S1 limits:
	// rules/suppression_ids <= 256; expanded entries 4096; ttl_s 1..604800;
	// >86400s triggers high-risk audit/alert; clock_skew_s <= 5s.
	MaxRulesPerCommand        = 256
	MaxSuppressionIDs         = 256
	DefaultMaxExpandedEntries = 4096
	MaxTTLSeconds             = 604800
	HighRiskTTLSeconds        = 86400
	DefaultClockSkew          = 5 * time.Second
)

// Op is the three-state command operation.
type Op string

const (
	OpSuppress  Op = "suppress"
	OpRelease   Op = "release"
	OpResumeAll Op = "resume_all"
)

// RuleUnit selects the suppression unit shape carried in rules[].
type RuleUnit string

const (
	UnitRuleTuple RuleUnit = "rule_tuple"
	UnitRuleGroup RuleUnit = "rule_group"
)

// Protocol is the directional five-tuple protocol enum.
type Protocol string

const (
	ProtoTCP   Protocol = "tcp"
	ProtoUDP   Protocol = "udp"
	ProtoICMP  Protocol = "icmp"
	ProtoSCTP  Protocol = "sctp"
	ProtoOther Protocol = "other"
)

// Scope identifies the recorder control scope.
type Scope struct {
	ProbeID string `json:"probe_id"`
	Iface   string `json:"iface"`
	Engine  string `json:"engine"`
}

// NullablePort distinguishes a missing field from an explicit JSON null.
type NullablePort struct {
	Set   bool
	Null  bool
	Value int
}

func (p *NullablePort) UnmarshalJSON(data []byte) error {
	p.Set = true
	if strings.TrimSpace(string(data)) == "null" {
		p.Null = true
		return nil
	}
	var value int
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	p.Null = false
	p.Value = value
	return nil
}

func (p NullablePort) MarshalJSON() ([]byte, error) {
	if p.Null || !p.Set {
		return []byte("null"), nil
	}
	return []byte(fmt.Sprintf("%d", p.Value)), nil
}

// Tuple is the directional five-tuple. Reverse-direction suppression requires
// a separate explicit rule entry; equality is intentionally directional.
type Tuple struct {
	SrcIP    string       `json:"src_ip"`
	SrcPort  NullablePort `json:"src_port"`
	DstIP    string       `json:"dst_ip"`
	DstPort  NullablePort `json:"dst_port"`
	Protocol Protocol     `json:"protocol"`
}

// Rule is one rules[] item: either rule_tuple or rule_group.
type Rule struct {
	SuppressionID   string   `json:"suppression_id"`
	Unit            RuleUnit `json:"unit"`
	SID             *uint32  `json:"sid,omitempty"`
	Rev             *uint32  `json:"rev,omitempty"`
	RuleGroupID     string   `json:"rule_group_id,omitempty"`
	RuleGroupSHA256 string   `json:"rule_group_sha256,omitempty"`
	Tuple           Tuple    `json:"tuple"`
}

// Command is the xbits.suppress.v1 command structure.
type Command struct {
	Schema                string   `json:"schema"`
	RequestID             string   `json:"request_id"`
	Op                    Op       `json:"op"`
	Scope                 Scope    `json:"scope"`
	IssuedAt              string   `json:"issued_at"`
	NotBefore             string   `json:"not_before"`
	ExpiresAt             string   `json:"expires_at"`
	TTLSeconds            int      `json:"ttl_s"`
	Epoch                 int64    `json:"epoch"`
	Seq                   int64    `json:"seq"`
	RulesetVersion        string   `json:"ruleset_version,omitempty"`
	RulesetSHA256         string   `json:"ruleset_sha256,omitempty"`
	Rules                 []Rule   `json:"rules,omitempty"`
	SuppressionIDs        []string `json:"suppression_ids,omitempty"`
	ReasonCode            string   `json:"reason_code"`
	AnalysisConclusionRef string   `json:"analysis_conclusion_ref"`
	KeyID                 string   `json:"key_id"`
	SigAlg                string   `json:"sig_alg"`
	Sig                   string   `json:"sig"`

	// Wire/canonical data used for replay digest and signature verification.
	RawWire             []byte `json:"-"`
	CanonicalWithoutSig []byte `json:"-"`
	CanonicalWithSig    []byte `json:"-"`
	DigestSHA256        string `json:"-"`
	rawObject           map[string]any
}

// Ack is the draft xbits.suppress_ack.v1 response shape.
// Ack is the authoritative r3 xbits.suppress_ack.v1 response shape.
// applied/released/resumed/duplicate have null rejection_reason and never set
// fail_open_cleared; rejected carries a non-empty rejection_reason and an
// audit_receipt, with fail_open_cleared=true only when the runtime table and
// applied-request ledger were actually cleared.
type Ack struct {
	Schema          string  `json:"schema"`
	RequestID       string  `json:"request_id"`
	Disposition     string  `json:"disposition"`
	OutcomeCode     string  `json:"outcome_code"`
	Epoch           int64   `json:"epoch"`
	Seq             int64   `json:"seq"`
	ActiveEntries   int     `json:"active_entries"`
	AppliedAt       string  `json:"applied_at"`
	AuditReceipt    string  `json:"audit_receipt"`
	RejectionReason *string `json:"rejection_reason"`
	FailOpenCleared bool    `json:"fail_open_cleared"`
	ClearedEntries  int     `json:"cleared_entries,omitempty"`
	ClearedRequests int     `json:"-"`
}

// IllegalFrameError marks a control-plane illegal frame (malformed JSON,
// duplicate keys, invalid UTF-8, trailing data, oversized frame). It is treated
// as a control-plane security failure (fail-open + clear table).
type IllegalFrameError struct {
	Err error
}

func (e *IllegalFrameError) Error() string {
	if e == nil || e.Err == nil {
		return "illegal frame"
	}
	return "illegal frame: " + e.Err.Error()
}

func (e *IllegalFrameError) Unwrap() error { return e.Err }

// SchemaError marks a command schema/type/field validation rejection. By the
// PM fail-open dichotomy this is a business rejection: reject only the command
// and keep existing active entries unchanged.
type SchemaError struct {
	Path        string
	Detail      string
	OutcomeCode string
	Counter     string
	HTTPStatus  int
}

func (e *SchemaError) Error() string {
	if e.Path == "" {
		return "schema violation: " + e.Detail
	}
	return fmt.Sprintf("schema violation at %s: %s", e.Path, e.Detail)
}

func (e *SchemaError) outcome() Outcome {
	code := e.OutcomeCode
	if code == "" {
		code = "SUP_VALIDATION_REJECTED"
	}
	counter := e.Counter
	if counter == "" {
		counter = "validation_rejected_total"
	}
	status := e.HTTPStatus
	if status == 0 {
		status = 400
	}
	return Outcome{
		Category:                CategoryBusinessRejection,
		TableState:              "unchanged",
		ExistingActivePreserved: true,
		AuditEvent:              "rejected",
		OutcomeCode:             code,
		Counter:                 counter,
		HTTPStatus:              status,
	}
}

var (
	uuidPattern          = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	sha256Pattern        = regexp.MustCompile(`^[a-f0-9]{64}$`)
	utcSecondPattern     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	probeIDPattern       = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
	ifacePattern         = regexp.MustCompile(`^[A-Za-z0-9_.:@+-]+$`)
	rulesetVersionPat    = regexp.MustCompile(`^[A-Za-z0-9._:+-]+$`)
	reasonCodePattern    = regexp.MustCompile(`^R_[A-Z0-9_]+$`)
	conclusionRefPattern = regexp.MustCompile(`^[A-Za-z0-9._:/#-]+$`)
	keyIDPattern         = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
	sigPattern           = regexp.MustCompile(`^[A-Za-z0-9+/]{86}==$`)
	ipv4Pattern          = regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$`)
	ipv6Pattern          = regexp.MustCompile(`^[0-9A-Fa-f:.]+$`)
	integerNumberPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
)

var commandAllowedFields = setOf(
	"schema", "request_id", "op", "scope", "issued_at", "not_before",
	"expires_at", "ttl_s", "epoch", "seq", "ruleset_version", "ruleset_sha256",
	"rules", "suppression_ids", "reason_code", "analysis_conclusion_ref",
	"key_id", "sig_alg", "sig",
)

var requiredCommandFields = []string{
	"schema", "request_id", "op", "scope", "issued_at", "not_before",
	"expires_at", "ttl_s", "epoch", "seq", "reason_code",
	"analysis_conclusion_ref", "key_id", "sig_alg", "sig",
}

var scopeAllowedFields = setOf("probe_id", "iface", "engine")
var ruleAllowedFields = setOf("suppression_id", "unit", "sid", "rev", "rule_group_id", "rule_group_sha256", "tuple")
var tupleAllowedFields = setOf("src_ip", "src_port", "dst_ip", "dst_port", "protocol")

func setOf(values ...string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}

// ParseCommand strictly parses wire bytes and validates the xbits.suppress.v1
// schema. Malformed JSON/UTF-8/duplicate keys/trailing data return
// *IllegalFrameError. Schema/type violations return *SchemaError.
func ParseCommand(data []byte) (*Command, error) {
	if len(data) == 0 {
		return nil, &IllegalFrameError{Err: errors.New("empty command frame")}
	}
	if len(data) > MaxCommandBytes {
		return nil, &IllegalFrameError{Err: fmt.Errorf("command frame %d bytes exceeds %d", len(data), MaxCommandBytes)}
	}
	value, err := ParseStrictJSON(data)
	if err != nil {
		return nil, &IllegalFrameError{Err: err}
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, &SchemaError{Detail: "command must be a JSON object"}
	}

	withoutSig := cloneObjectWithout(object, "sig")
	canonicalWithoutSig, err := CanonicalJSON(withoutSig)
	if err != nil {
		return nil, &IllegalFrameError{Err: err}
	}
	canonicalWithSig, err := CanonicalJSON(object)
	if err != nil {
		return nil, &IllegalFrameError{Err: err}
	}
	sum := sha256.Sum256(canonicalWithSig)

	if err := ValidateCommandObject(object); err != nil {
		return nil, err
	}

	var cmd Command
	if err := json.Unmarshal(canonicalWithSig, &cmd); err != nil {
		return nil, &SchemaError{Detail: "cannot decode command: " + err.Error()}
	}
	cmd.RawWire = append([]byte(nil), data...)
	cmd.CanonicalWithoutSig = canonicalWithoutSig
	cmd.CanonicalWithSig = canonicalWithSig
	cmd.DigestSHA256 = hex.EncodeToString(sum[:])
	cmd.rawObject = object
	return &cmd, nil
}

// ValidateSchema re-runs schema validation against an already parsed command.
func ValidateSchema(cmd *Command) error {
	if cmd == nil {
		return &SchemaError{Detail: "nil command"}
	}
	if cmd.rawObject == nil {
		encoded, err := json.Marshal(cmd)
		if err != nil {
			return &SchemaError{Detail: err.Error()}
		}
		value, err := ParseStrictJSON(encoded)
		if err != nil {
			return &SchemaError{Detail: err.Error()}
		}
		object, ok := value.(map[string]any)
		if !ok {
			return &SchemaError{Detail: "command must be a JSON object"}
		}
		return ValidateCommandObject(object)
	}
	return ValidateCommandObject(cmd.rawObject)
}

// ValidateCommandObject validates a generic JSON object against the draft
// xbits.suppress.v1 schema semantics.
func ValidateCommandObject(object map[string]any) error {
	for key := range object {
		if _, ok := commandAllowedFields[key]; !ok {
			return &SchemaError{Path: "/" + key, Detail: "unexpected additional property"}
		}
	}
	for _, field := range requiredCommandFields {
		if _, ok := object[field]; !ok {
			return &SchemaError{Path: "/" + field, Detail: "required field is missing"}
		}
	}

	if err := expectString(object, "schema", "/schema", 128, nil); err != nil {
		return err
	}
	if object["schema"] != SchemaV1 {
		return &SchemaError{Path: "/schema", Detail: fmt.Sprintf("must equal %q", SchemaV1)}
	}
	if err := expectUUID(object, "request_id", "/request_id"); err != nil {
		return err
	}

	opValue, err := expectStringValue(object, "op", "/op", 32)
	if err != nil {
		return err
	}
	op := Op(opValue)
	switch op {
	case OpSuppress, OpRelease, OpResumeAll:
	default:
		return &SchemaError{Path: "/op", Detail: "must be suppress, release or resume_all"}
	}

	scope, err := expectObject(object, "scope", "/scope")
	if err != nil {
		return err
	}
	if err := validateScope(scope); err != nil {
		return err
	}

	for _, field := range []string{"issued_at", "not_before", "expires_at"} {
		value, err := expectStringValue(object, field, "/"+field, 32)
		if err != nil {
			return err
		}
		if !utcSecondPattern.MatchString(value) {
			return &SchemaError{Path: "/" + field, Detail: "must be UTC second format YYYY-MM-DDTHH:MM:SSZ"}
		}
		if _, err := time.Parse("2006-01-02T15:04:05Z", value); err != nil {
			return &SchemaError{Path: "/" + field, Detail: "invalid calendar date-time"}
		}
	}

	ttl, err := expectInt(object, "ttl_s", "/ttl_s")
	if err != nil {
		return err
	}
	if ttl < 1 || ttl > MaxTTLSeconds {
		return &SchemaError{
			Path:        "/ttl_s",
			Detail:      fmt.Sprintf("must be between 1 and %d", MaxTTLSeconds),
			OutcomeCode: "SUP_TTL_WINDOW_MISMATCH",
			Counter:     "bad_ttl_rejected_total",
			HTTPStatus:  422,
		}
	}
	for _, field := range []string{"epoch", "seq"} {
		value, err := expectInt(object, field, "/"+field)
		if err != nil {
			return err
		}
		if value < 1 || value > 9007199254740991 {
			return &SchemaError{Path: "/" + field, Detail: "must be between 1 and 9007199254740991"}
		}
	}

	if err := expectString(object, "reason_code", "/reason_code", 96, reasonCodePattern); err != nil {
		return err
	}
	if err := expectString(object, "analysis_conclusion_ref", "/analysis_conclusion_ref", 256, conclusionRefPattern); err != nil {
		return err
	}
	if err := expectString(object, "key_id", "/key_id", 128, keyIDPattern); err != nil {
		return err
	}
	if err := expectString(object, "sig_alg", "/sig_alg", 32, nil); err != nil {
		return err
	}
	if object["sig_alg"] != "ed25519" {
		return &SchemaError{Path: "/sig_alg", Detail: "must equal ed25519"}
	}
	if err := expectString(object, "sig", "/sig", 128, sigPattern); err != nil {
		return err
	}

	// Optional ruleset fields and op mutual-exclusion rules.
	rulesPresent := hasKey(object, "rules")
	idsPresent := hasKey(object, "suppression_ids")
	rulesetVersionPresent := hasKey(object, "ruleset_version")
	rulesetSHAPresent := hasKey(object, "ruleset_sha256")

	switch op {
	case OpSuppress:
		if idsPresent {
			return &SchemaError{Path: "/suppression_ids", Detail: "not allowed when op=suppress"}
		}
		if !rulesPresent {
			return &SchemaError{Path: "/rules", Detail: "required when op=suppress"}
		}
		if !rulesetVersionPresent {
			return &SchemaError{Path: "/ruleset_version", Detail: "required when op=suppress"}
		}
		if !rulesetSHAPresent {
			return &SchemaError{Path: "/ruleset_sha256", Detail: "required when op=suppress"}
		}
		if err := expectString(object, "ruleset_version", "/ruleset_version", 128, rulesetVersionPat); err != nil {
			return err
		}
		if err := expectSHA256(object, "ruleset_sha256", "/ruleset_sha256"); err != nil {
			return err
		}
		if err := validateRules(object["rules"]); err != nil {
			return err
		}
	case OpRelease:
		for _, field := range []string{"rules", "ruleset_version", "ruleset_sha256"} {
			if hasKey(object, field) {
				return &SchemaError{Path: "/" + field, Detail: "not allowed when op=release"}
			}
		}
		if !idsPresent {
			return &SchemaError{Path: "/suppression_ids", Detail: "required when op=release"}
		}
		if err := validateSuppressionIDs(object["suppression_ids"]); err != nil {
			return err
		}
	case OpResumeAll:
		for _, field := range []string{"rules", "suppression_ids", "ruleset_version", "ruleset_sha256"} {
			if hasKey(object, field) {
				return &SchemaError{Path: "/" + field, Detail: "not allowed when op=resume_all"}
			}
		}
	}
	return nil
}

func validateScope(scope map[string]any) error {
	for key := range scope {
		if _, ok := scopeAllowedFields[key]; !ok {
			return &SchemaError{Path: "/scope/" + key, Detail: "unexpected additional property"}
		}
	}
	for _, field := range []string{"probe_id", "iface", "engine"} {
		if _, ok := scope[field]; !ok {
			return &SchemaError{Path: "/scope/" + field, Detail: "required field is missing"}
		}
	}
	if err := expectString(scope, "probe_id", "/scope/probe_id", 128, probeIDPattern); err != nil {
		return err
	}
	if err := expectString(scope, "iface", "/scope/iface", 64, ifacePattern); err != nil {
		return err
	}
	engine, err := expectStringValue(scope, "engine", "/scope/engine", 32)
	if err != nil {
		return err
	}
	if engine != "recorder" {
		return &SchemaError{Path: "/scope/engine", Detail: "must equal recorder"}
	}
	return nil
}

func validateRules(value any) error {
	rules, ok := value.([]any)
	if !ok {
		return &SchemaError{Path: "/rules", Detail: "must be an array"}
	}
	if len(rules) < 1 || len(rules) > MaxRulesPerCommand {
		return &SchemaError{Path: "/rules", Detail: fmt.Sprintf("must contain between 1 and %d items", MaxRulesPerCommand)}
	}
	for index, rawRule := range rules {
		path := fmt.Sprintf("/rules/%d", index)
		rule, ok := rawRule.(map[string]any)
		if !ok {
			return &SchemaError{Path: path, Detail: "must be an object"}
		}
		for key := range rule {
			if _, ok := ruleAllowedFields[key]; !ok {
				return &SchemaError{Path: path + "/" + key, Detail: "unexpected additional property"}
			}
		}
		for _, field := range []string{"suppression_id", "unit", "tuple"} {
			if _, ok := rule[field]; !ok {
				return &SchemaError{Path: path + "/" + field, Detail: "required field is missing"}
			}
		}
		if err := expectUUID(rule, "suppression_id", path+"/suppression_id"); err != nil {
			return err
		}
		unitValue, err := expectStringValue(rule, "unit", path+"/unit", 32)
		if err != nil {
			return err
		}
		unit := RuleUnit(unitValue)
		switch unit {
		case UnitRuleTuple:
			if hasKey(rule, "rule_group_id") {
				return &SchemaError{Path: path + "/rule_group_id", Detail: "not allowed for unit=rule_tuple"}
			}
			if hasKey(rule, "rule_group_sha256") {
				return &SchemaError{Path: path + "/rule_group_sha256", Detail: "not allowed for unit=rule_tuple"}
			}
			if !hasKey(rule, "sid") {
				return &SchemaError{Path: path + "/sid", Detail: "required for unit=rule_tuple"}
			}
			if !hasKey(rule, "rev") {
				return &SchemaError{Path: path + "/rev", Detail: "required for unit=rule_tuple"}
			}
			sid, err := expectInt(rule, "sid", path+"/sid")
			if err != nil {
				return err
			}
			if sid < 1 || sid > 4294967295 {
				return &SchemaError{Path: path + "/sid", Detail: "must be between 1 and 4294967295"}
			}
			rev, err := expectInt(rule, "rev", path+"/rev")
			if err != nil {
				return err
			}
			if rev < 0 || rev > 4294967295 {
				return &SchemaError{Path: path + "/rev", Detail: "must be between 0 and 4294967295"}
			}
		case UnitRuleGroup:
			if hasKey(rule, "sid") {
				return &SchemaError{Path: path + "/sid", Detail: "not allowed for unit=rule_group"}
			}
			if hasKey(rule, "rev") {
				return &SchemaError{Path: path + "/rev", Detail: "not allowed for unit=rule_group"}
			}
			if !hasKey(rule, "rule_group_id") {
				return &SchemaError{Path: path + "/rule_group_id", Detail: "required for unit=rule_group"}
			}
			if !hasKey(rule, "rule_group_sha256") {
				return &SchemaError{Path: path + "/rule_group_sha256", Detail: "required for unit=rule_group"}
			}
			if err := expectString(rule, "rule_group_id", path+"/rule_group_id", 128, rulesetVersionPat); err != nil {
				return err
			}
			if err := expectSHA256(rule, "rule_group_sha256", path+"/rule_group_sha256"); err != nil {
				return err
			}
		default:
			return &SchemaError{Path: path + "/unit", Detail: "must be rule_tuple or rule_group"}
		}
		tuple, err := expectObject(rule, "tuple", path+"/tuple")
		if err != nil {
			return err
		}
		if err := validateTuple(tuple, path+"/tuple"); err != nil {
			return err
		}
	}
	return nil
}

func validateSuppressionIDs(value any) error {
	ids, ok := value.([]any)
	if !ok {
		return &SchemaError{Path: "/suppression_ids", Detail: "must be an array"}
	}
	if len(ids) < 1 || len(ids) > MaxSuppressionIDs {
		return &SchemaError{Path: "/suppression_ids", Detail: fmt.Sprintf("must contain between 1 and %d items", MaxSuppressionIDs)}
	}
	seen := map[string]struct{}{}
	for index, rawID := range ids {
		id, ok := rawID.(string)
		if !ok {
			return &SchemaError{Path: fmt.Sprintf("/suppression_ids/%d", index), Detail: "must be a string"}
		}
		if !uuidPattern.MatchString(id) {
			return &SchemaError{Path: fmt.Sprintf("/suppression_ids/%d", index), Detail: "must be a lowercase UUID"}
		}
		if _, exists := seen[id]; exists {
			return &SchemaError{Path: "/suppression_ids", Detail: "items must be unique"}
		}
		seen[id] = struct{}{}
	}
	return nil
}

func validateTuple(tuple map[string]any, path string) error {
	for key := range tuple {
		if _, ok := tupleAllowedFields[key]; !ok {
			return &SchemaError{Path: path + "/" + key, Detail: "unexpected additional property"}
		}
	}
	for _, field := range []string{"src_ip", "src_port", "dst_ip", "dst_port", "protocol"} {
		if _, ok := tuple[field]; !ok {
			return &SchemaError{Path: path + "/" + field, Detail: "required field is missing"}
		}
	}
	for _, field := range []string{"src_ip", "dst_ip"} {
		ip, err := expectStringValue(tuple, field, path+"/"+field, 45)
		if err != nil {
			return err
		}
		if !validIPLiteral(ip) {
			return &SchemaError{Path: path + "/" + field, Detail: "must be a canonical single IPv4 or IPv6 literal"}
		}
	}
	protoValue, err := expectStringValue(tuple, "protocol", path+"/protocol", 16)
	if err != nil {
		return err
	}
	proto := Protocol(protoValue)
	switch proto {
	case ProtoTCP, ProtoUDP, ProtoSCTP, ProtoICMP, ProtoOther:
	default:
		return &SchemaError{Path: path + "/protocol", Detail: "must be tcp, udp, icmp, sctp or other"}
	}
	for _, field := range []string{"src_port", "dst_port"} {
		raw := tuple[field]
		switch proto {
		case ProtoTCP, ProtoUDP, ProtoSCTP:
			number, ok := raw.(json.Number)
			if !ok || !integerNumberPattern.MatchString(number.String()) {
				return &SchemaError{Path: path + "/" + field, Detail: "must be an integer port for tcp/udp/sctp"}
			}
			value, err := number.Int64()
			if err != nil || value < 0 || value > 65535 {
				return &SchemaError{Path: path + "/" + field, Detail: "must be between 0 and 65535"}
			}
		default:
			if raw != nil {
				return &SchemaError{Path: path + "/" + field, Detail: "must be null for icmp/other"}
			}
		}
	}
	return nil
}

func validIPLiteral(value string) bool {
	if value == "" || len(value) > 45 {
		return false
	}
	if strings.ContainsAny(value, "/% ") {
		return false
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return false
	}
	if strings.Contains(value, ":") {
		if !ipv6Pattern.MatchString(value) {
			return false
		}
		// Reject IPv4-mapped IPv6 forms that change flow identity.
		return ip.To4() == nil
	}
	return ipv4Pattern.MatchString(value) && ip.To4() != nil
}

func hasKey(object map[string]any, key string) bool {
	_, ok := object[key]
	return ok
}

func expectObject(object map[string]any, field, path string) (map[string]any, error) {
	raw, ok := object[field]
	if !ok {
		return nil, &SchemaError{Path: path, Detail: "required field is missing"}
	}
	value, ok := raw.(map[string]any)
	if !ok {
		return nil, &SchemaError{Path: path, Detail: "must be an object"}
	}
	return value, nil
}

func expectStringValue(object map[string]any, field, path string, maxLength int) (string, error) {
	raw, ok := object[field]
	if !ok {
		return "", &SchemaError{Path: path, Detail: "required field is missing"}
	}
	value, ok := raw.(string)
	if !ok {
		return "", &SchemaError{Path: path, Detail: "must be a string"}
	}
	if maxLength > 0 && len(value) > maxLength {
		return "", &SchemaError{Path: path, Detail: fmt.Sprintf("must be at most %d bytes", maxLength)}
	}
	return value, nil
}

func expectString(object map[string]any, field, path string, maxLength int, pattern *regexp.Regexp) error {
	value, err := expectStringValue(object, field, path, maxLength)
	if err != nil {
		return err
	}
	if len(value) == 0 && maxLength > 0 && field != "event_ts" {
		return &SchemaError{Path: path, Detail: "must be non-empty"}
	}
	if pattern != nil && !pattern.MatchString(value) {
		return &SchemaError{Path: path, Detail: "must match pattern " + pattern.String()}
	}
	return nil
}

func expectInt(object map[string]any, field, path string) (int64, error) {
	raw, ok := object[field]
	if !ok {
		return 0, &SchemaError{Path: path, Detail: "required field is missing"}
	}
	number, ok := raw.(json.Number)
	if !ok || !integerNumberPattern.MatchString(number.String()) {
		return 0, &SchemaError{Path: path, Detail: "must be an integer"}
	}
	value, err := number.Int64()
	if err != nil {
		return 0, &SchemaError{Path: path, Detail: "integer out of range"}
	}
	return value, nil
}

func expectUUID(object map[string]any, field, path string) error {
	return expectString(object, field, path, 36, uuidPattern)
}

func expectSHA256(object map[string]any, field, path string) error {
	if err := expectString(object, field, path, 64, sha256Pattern); err != nil {
		return err
	}
	if object[field] == strings.Repeat("0", 64) {
		return &SchemaError{Path: path, Detail: "must not be all zeros"}
	}
	return nil
}

func cloneObjectWithout(object map[string]any, skip string) map[string]any {
	clone := make(map[string]any, len(object))
	for key, value := range object {
		if key == skip {
			continue
		}
		clone[key] = value
	}
	return clone
}

// ParseStrictJSON parses one JSON value while rejecting invalid UTF-8,
// duplicate object keys at any depth and trailing data.
func ParseStrictJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := parseJSONValue(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return nil, errors.New("trailing data after JSON value")
		}
		return nil, err
	}
	return value, nil
}

func parseJSONValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return token, nil
	}
	switch delim {
	case '{':
		object := make(map[string]any)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, errors.New("object key must be a string")
			}
			if _, exists := object[key]; exists {
				return nil, fmt.Errorf("duplicate object key %q", key)
			}
			value, err := parseJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		endToken, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if endToken != json.Delim('}') {
			return nil, errors.New("unterminated object")
		}
		return object, nil
	case '[':
		array := make([]any, 0)
		for decoder.More() {
			value, err := parseJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		endToken, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if endToken != json.Delim(']') {
			return nil, errors.New("unterminated array")
		}
		return array, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}
