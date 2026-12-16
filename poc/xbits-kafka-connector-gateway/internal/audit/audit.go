// Package audit owns the single strict suppress_audit validator shared by all
// gateway ingress/Publish/ledger/export paths. It is aligned to the frozen r3
// active reason-code registry (status + scope) and rejects retired/invented
// codes, malformed sid/rev pairs, invented action/outcome codes, missing
// timestamps and blanket R_FIELD_NOT_APPLICABLE bypasses.
package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const SchemaV1 = "xbits.suppress_audit.v1"

type ReasonStatus string

const (
	ReasonActive  ReasonStatus = "active"
	ReasonRetired ReasonStatus = "retired"
	ReasonUnknown ReasonStatus = "unknown"
)

type ReasonCode struct {
	Status ReasonStatus
	Scopes map[string]struct{}
}

// r3 active registry snapshot (base reason-codes-v0.7 + batch1 r3 delta:
// R_FIELD_ENUM_UNKNOWN and R_FALSE_POSITIVE_WEB_SCANNER added,
// R_HEADER_REDACTION_FAILED and R_FILE_CONTENT_DECISION_PENDING retired).
var activeRegistry = map[string]ReasonCode{
	"R_PROTOCOL_OUT_OF_SCOPE":                   {ReasonActive, setOf("field", "control")},
	"R_PROTOCOL_DEFERRED":                       {ReasonActive, setOf("field", "control")},
	"R_ANALYZER_UNAVAILABLE":                    {ReasonActive, setOf("field", "control")},
	"R_ANALYZER_RECORD_MISSING":                 {ReasonActive, setOf("field", "control")},
	"R_ENCRYPTED_CONTENT":                       {ReasonActive, setOf("field", "evidence")},
	"R_REASSEMBLY_INCOMPLETE":                   {ReasonActive, setOf("field", "evidence")},
	"R_CAPTURE_LOSS":                            {ReasonActive, setOf("field", "evidence", "control")},
	"R_MALFORMED_RECORD":                        {ReasonActive, setOf("field", "control")},
	"R_FIELD_STRUCTURALLY_ABSENT":               {ReasonActive, setOf("field")},
	"R_FIELD_NOT_APPLICABLE":                    {ReasonActive, setOf("field")},
	"R_OBJECT_PENDING":                          {ReasonActive, setOf("object", "control")},
	"R_OBJECT_UPLOAD_FAILED":                    {ReasonActive, setOf("object", "control")},
	"R_OBJECT_MISSING":                          {ReasonActive, setOf("object", "control")},
	"R_OBJECT_TRUNCATED":                        {ReasonActive, setOf("object", "control")},
	"R_OBJECT_BACKPRESSURE":                     {ReasonActive, setOf("object", "control")},
	"R_MATCH_SPAN_UNAVAILABLE":                  {ReasonActive, setOf("evidence")},
	"R_MATCH_SPAN_AMBIGUOUS":                    {ReasonActive, setOf("evidence")},
	"R_RAW_CREDENTIAL_ACCESS":                   {ReasonActive, setOf("field", "control")},
	"R_C20_TRUNCATED_NOT_APPLICABLE":            {ReasonActive, setOf("control")},
	"R_C20_MALFORMED_NOT_APPLICABLE":            {ReasonActive, setOf("control")},
	"R_C20_ENCRYPTED_NOT_APPLICABLE":            {ReasonActive, setOf("control")},
	"R_C20_ANALYZER_UNAVAILABLE_NOT_APPLICABLE": {ReasonActive, setOf("control")},
	"R_FIELD_ENUM_UNKNOWN":                      {ReasonActive, setOf("field")},
	"R_FALSE_POSITIVE_WEB_SCANNER":              {ReasonActive, setOf("control", "evidence")},
}

var retiredRegistry = map[string]struct{}{
	"R_HEADER_REDACTION_FAILED":       {},
	"R_FILE_CONTENT_DECISION_PENDING": {},
}

func setOf(values ...string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		out[value] = struct{}{}
	}
	return out
}

// CheckReason resolves a reason code against the active/retired registry.
func CheckReason(code string) ReasonStatus {
	if _, ok := retiredRegistry[code]; ok {
		return ReasonRetired
	}
	if _, ok := activeRegistry[code]; ok {
		return ReasonActive
	}
	return ReasonUnknown
}

// ReasonAllowsScope reports whether code is active and allowed in scope.
func ReasonAllowsScope(code, scope string) bool {
	entry, ok := activeRegistry[code]
	if !ok {
		return false
	}
	_, allowed := entry.Scopes[scope]
	return allowed
}

var (
	uuidPattern       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	sha256Pattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
	ifacePattern      = regexp.MustCompile(`^[A-Za-z0-9_.:@+-]+$`)
	utcStampPattern   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)
)

var allowedActions = setOf(
	"applied", "released", "resumed", "duplicate", "rejected", "expired",
	"fail_open_cleared", "capture_all_override_on", "capture_all_override_off",
	"high_risk_ttl",
)

var allowedOutcomeCodes = setOf(
	"S1_APPLIED", "S1_RELEASED", "S1_RESUMED", "SUP_DUPLICATE_ACK",
	"SUP_MALFORMED_FRAME", "SUP_SIGNATURE_INVALID", "SUP_SCOPE_MISMATCH",
	"SUP_EPOCH_MISMATCH", "SUP_SEQ_REPLAY", "SUP_DISCONNECTED",
	"SUP_RULESET_RELOAD_FAILED", "SUP_LEDGER_UNAVAILABLE", "SUP_AUDIT_UNAVAILABLE",
	"SUP_UNKNOWN_RULE", "SUP_PROTECTED_RULE", "SUP_CAPACITY_FULL",
	"SUP_ENTRY_CONFLICT", "SUP_NOT_YET_VALID", "SUP_TTL_WINDOW_MISMATCH",
	"SUP_DUPLICATE_ENTRY", "SUP_EXPIRED", "SUP_TIME_ORDER_INVALID",
	"SUP_REASON_CODE_UNKNOWN", "SUP_REASON_CODE_RETIRED", "SUP_RULESET_MISMATCH",
	"SUP_RATE_LIMITED", "SUP_UNIT_INVALID", "SUP_OP_INVALID",
	"SUP_TIME_PARSE_INVALID", "SUP_IDENTITY_MISMATCH", "SUP_SEQ_OUT_OF_ORDER",
	"SUP_REQUEST_DIGEST_CONFLICT", "SUP_AUTH_INVALID", "SUP_KEY_REVOKED",
	"SUP_KEY_UNKNOWN", "SUP_CAPTURE_ALL_OVERRIDE_ACTIVE", "SUP_REQUEST_ID_REUSE",
	"SUP_APPLIED",
)

var allowedOutcomes = setOf(
	"applied", "released", "resumed", "duplicate", "rejected", "expired",
	"fail_open_cleared", "capture_all_override_on", "capture_all_override_off",
	"override_cleared", "capture_normal", "high_risk_ttl",
)

// Fields that may be legitimately marked unavailable with an explicit active
// field-scope registry reason. Core identity/enumeration/timestamp fields are
// deliberately absent: malformed data can never be waived with
// R_FIELD_NOT_APPLICABLE.
var allowedUnavailableFields = setOf(
	"tuple", "sid", "rev", "rule_group_id", "rule_group_sha256", "ttl_s", "audit_receipt",
)

type Tuple struct {
	SrcIP    string `json:"src_ip"`
	SrcPort  *int   `json:"src_port"`
	DstIP    string `json:"dst_ip"`
	DstPort  *int   `json:"dst_port"`
	Protocol string `json:"protocol"`
}

// Event is the r3 §7 suppress_audit event shape with strict JSON decoding.
type Event struct {
	Schema                string            `json:"schema"`
	AuditID               string            `json:"audit_id"`
	Action                string            `json:"action,omitempty"`
	Event                 string            `json:"event"`
	Reason                string            `json:"reason,omitempty"`
	FailureClass          string            `json:"failure_class,omitempty"`
	Detail                string            `json:"detail,omitempty"`
	RequestID             string            `json:"request_id,omitempty"`
	SuppressionID         string            `json:"suppression_id,omitempty"`
	SuppressionIDs        []string          `json:"suppression_ids,omitempty"`
	Epoch                 int64             `json:"epoch,omitempty"`
	Seq                   int64             `json:"seq,omitempty"`
	Outcome               string            `json:"outcome,omitempty"`
	OutcomeCode           string            `json:"outcome_code,omitempty"`
	AuditReceipt          string            `json:"audit_receipt,omitempty"`
	At                    string            `json:"at,omitempty"`
	Timestamp             string            `json:"timestamp,omitempty"`
	ProbeID               string            `json:"probe_id"`
	Iface                 string            `json:"iface"`
	SID                   uint32            `json:"sid"`
	Rev                   uint32            `json:"rev"`
	RuleGroupID           string            `json:"rule_group_id"`
	RuleGroupSHA256       string            `json:"rule_group_sha256"`
	Tuple                 *Tuple            `json:"tuple"`
	ReasonCode            string            `json:"reason_code"`
	AnalysisConclusionRef string            `json:"analysis_conclusion_ref"`
	TTLSeconds            int               `json:"ttl_s"`
	KeyID                 string            `json:"key_id"`
	RulesetSHA256         string            `json:"ruleset_sha256"`
	OverrideReason        string            `json:"override_reason"`
	OverrideInterval      string            `json:"override_interval"`
	HighRiskTTL           bool              `json:"high_risk_ttl,omitempty"`
	UnavailableReasons    map[string]string `json:"unavailable_reasons,omitempty"`
}

// ValidateAuditEvent is the single strict validator used by Publish, ingress,
// ledger append and export paths.
func ValidateAuditEvent(event Event) error {
	var problems []string
	if event.Schema != SchemaV1 {
		problems = append(problems, fmt.Sprintf("schema must be %s (got %q)", SchemaV1, event.Schema))
	}
	if strings.TrimSpace(event.AuditID) == "" || len(event.AuditID) > 256 {
		problems = append(problems, "audit_id is required (1..256)")
	}
	if event.Event == "" {
		problems = append(problems, "event is required")
	} else if _, ok := allowedActions[event.Event]; !ok {
		problems = append(problems, fmt.Sprintf("event %q is not an allowed action/event", event.Event))
	}
	if event.Action == "" {
		problems = append(problems, "action is required")
	} else if _, ok := allowedActions[event.Action]; !ok {
		problems = append(problems, fmt.Sprintf("action %q is not an allowed action", event.Action))
	}
	for field, value := range map[string]string{
		"request_id": event.RequestID, "probe_id": event.ProbeID, "iface": event.Iface,
		"outcome": event.Outcome, "outcome_code": event.OutcomeCode,
		"reason_code": event.ReasonCode, "key_id": event.KeyID,
		"ruleset_sha256": event.RulesetSHA256, "timestamp": event.Timestamp,
	} {
		if strings.TrimSpace(value) == "" {
			problems = append(problems, field+" is required")
		}
	}
	if event.RequestID != "" && !uuidPattern.MatchString(event.RequestID) {
		problems = append(problems, "request_id must be a UUID")
	}
	if event.ProbeID != "" && (len(event.ProbeID) > 128 || !identifierPattern.MatchString(event.ProbeID)) {
		problems = append(problems, "probe_id invalid")
	}
	if event.Iface != "" && (len(event.Iface) > 64 || !ifacePattern.MatchString(event.Iface)) {
		problems = append(problems, "iface invalid")
	}
	if event.Timestamp != "" {
		if !utcStampPattern.MatchString(event.Timestamp) {
			problems = append(problems, "timestamp must be UTC RFC3339 with trailing Z")
		} else if parsed, err := time.Parse(time.RFC3339Nano, event.Timestamp); err != nil {
			problems = append(problems, "timestamp invalid RFC3339")
		} else if _, offset := parsed.Zone(); offset != 0 {
			problems = append(problems, "timestamp must be UTC (offset 0)")
		}
	}
	if event.Outcome != "" {
		if _, codeOK := allowedOutcomeCodes[event.Outcome]; !codeOK {
			if _, ok := allowedOutcomes[event.Outcome]; !ok {
				problems = append(problems, fmt.Sprintf("outcome %q is not an allowed outcome", event.Outcome))
			}
		}
	}
	if event.OutcomeCode != "" {
		if _, ok := allowedOutcomeCodes[event.OutcomeCode]; !ok {
			problems = append(problems, fmt.Sprintf("outcome_code %q is not a registered outcome code", event.OutcomeCode))
		}
	}
	if event.ReasonCode != "" {
		status := CheckReason(event.ReasonCode)
		if status != ReasonActive {
			problems = append(problems, fmt.Sprintf("reason_code %q is %s (must be active registry code)", event.ReasonCode, status))
		} else if !ReasonAllowsScope(event.ReasonCode, "control") {
			problems = append(problems, fmt.Sprintf("reason_code %q is not allowed in control scope", event.ReasonCode))
		}
	}
	if event.KeyID != "" && (len(event.KeyID) > 128 || !identifierPattern.MatchString(event.KeyID)) {
		problems = append(problems, "key_id invalid")
	}
	if event.RulesetSHA256 != "" && !sha256Pattern.MatchString(event.RulesetSHA256) {
		problems = append(problems, "ruleset_sha256 must be 64 lowercase hex")
	}

	unavailable := map[string]bool{}
	for field, code := range event.UnavailableReasons {
		if field == "" {
			problems = append(problems, "unavailable_reasons has empty field name")
			continue
		}
		if _, allowed := allowedUnavailableFields[field]; !allowed {
			problems = append(problems, fmt.Sprintf("unavailable_reasons[%s] is not an allowed unavailable field (malformed events cannot use blanket R_FIELD_NOT_APPLICABLE)", field))
			continue
		}
		if eventHasValue(event, field) {
			problems = append(problems, fmt.Sprintf("unavailable_reasons[%s] must not accompany a present value", field))
			continue
		}
		if CheckReason(code) != ReasonActive {
			problems = append(problems, fmt.Sprintf("unavailable_reasons[%s]=%q is %s, not an active registry code", field, code, CheckReason(code)))
			continue
		}
		if !ReasonAllowsScope(code, "field") {
			problems = append(problems, fmt.Sprintf("unavailable_reasons[%s]=%q is not allowed in field scope", field, code))
			continue
		}
		unavailable[field] = true
	}

	if event.AuditReceipt == "" && !unavailable["audit_receipt"] {
		problems = append(problems, "audit_receipt is required or needs an active unavailable_reasons entry")
	}
	if event.TTLSeconds < 0 || (event.TTLSeconds == 0 && !unavailable["ttl_s"]) {
		problems = append(problems, "ttl_s must be positive or carry an active unavailable_reasons entry")
	}
	if event.Tuple == nil && !unavailable["tuple"] {
		problems = append(problems, "tuple is required or needs an active unavailable_reasons entry")
	}
	if event.Tuple != nil && event.Tuple.Protocol != "" {
		switch event.Tuple.Protocol {
		case "tcp", "udp", "icmp", "sctp", "other":
		default:
			problems = append(problems, fmt.Sprintf("tuple.protocol %q invalid", event.Tuple.Protocol))
		}
	}

	// Rule identity: valid sid/rev pair (both non-zero), or complete
	// rule_group_id+sha256, or explicit active unavailable reasons for a
	// complete identity shape. Partial/illegal pairs such as 9000001/0 or 0/1
	// are always rejected and cannot be waived.
	hasSID := event.SID != 0
	hasRev := event.Rev != 0
	if hasSID != hasRev {
		problems = append(problems, fmt.Sprintf("sid/rev must be a complete non-zero pair (got sid=%d rev=%d)", event.SID, event.Rev))
	}
	hasRuleGroupID := strings.TrimSpace(event.RuleGroupID) != ""
	hasRuleGroupSHA := strings.TrimSpace(event.RuleGroupSHA256) != ""
	if hasRuleGroupID != hasRuleGroupSHA {
		problems = append(problems, "rule_group_id and rule_group_sha256 must be provided together")
	}
	if hasRuleGroupSHA && !sha256Pattern.MatchString(event.RuleGroupSHA256) {
		problems = append(problems, "rule_group_sha256 must be 64 lowercase hex")
	}
	validTupleIdentity := event.SID != 0 && event.Rev != 0 && !unavailable["sid"] && !unavailable["rev"]
	validGroupIdentity := hasRuleGroupID && hasRuleGroupSHA && !unavailable["rule_group_id"] && !unavailable["rule_group_sha256"]
	sidUnavailable := event.SID == 0 && event.Rev == 0 && unavailable["sid"] && unavailable["rev"]
	groupUnavailable := event.RuleGroupID == "" && event.RuleGroupSHA256 == "" && unavailable["rule_group_id"] && unavailable["rule_group_sha256"]
	if !validTupleIdentity && !validGroupIdentity && !sidUnavailable && !groupUnavailable {
		problems = append(problems, "sid+rev or rule_group_id+rule_group_sha256 required (or explicit active unavailable_reasons for a complete identity shape)")
	}
	if hasRuleGroupID && !validGroupIdentity && sidUnavailable {
		problems = append(problems, "incomplete rule_group identity cannot be waived by sid/rev unavailability")
	}
	if len(problems) > 0 {
		return fmt.Errorf("suppress_audit %s violates strict §7 schema: %s", event.AuditID, strings.Join(problems, "; "))
	}
	return nil
}

func eventHasValue(event Event, field string) bool {
	switch field {
	case "tuple":
		return event.Tuple != nil
	case "sid":
		return event.SID != 0
	case "rev":
		return event.Rev != 0
	case "rule_group_id":
		return event.RuleGroupID != ""
	case "rule_group_sha256":
		return event.RuleGroupSHA256 != ""
	case "ttl_s":
		return event.TTLSeconds != 0
	case "audit_receipt":
		return event.AuditReceipt != ""
	default:
		return false
	}
}

// validateAuditEvent is retained as the unexported alias so every internal
// path shares the exact same exported validator implementation.
func validateAuditEvent(event Event) error { return ValidateAuditEvent(event) }

// ValidateAuditEvents validates every event in a snapshot/export with the
// same strict validator.
func ValidateAuditEvents(events []Event) error {
	for index := range events {
		if err := ValidateAuditEvent(events[index]); err != nil {
			return fmt.Errorf("event[%d]: %w", index, err)
		}
	}
	return nil
}

// ParseAndValidate strictly parses one raw suppress_audit JSON payload (no
// trailing data/unknown fields/invalid UTF-8) and applies the single strict
// validator. Publish/ingress/import paths all use this entry point.
func checkDuplicateKeys(payload []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	var walk func(first json.Token) error
	walk = func(first json.Token) error {
		switch first {
		case json.Delim('{'):
			seen := map[string]bool{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return errors.New("object key must be string")
				}
				if seen[key] {
					return fmt.Errorf("duplicate object key %q", key)
				}
				seen[key] = true
				valueToken, err := decoder.Token()
				if err != nil {
					return err
				}
				if err := walk(valueToken); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		case json.Delim('['):
			for decoder.More() {
				valueToken, err := decoder.Token()
				if err != nil {
					return err
				}
				if err := walk(valueToken); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		default:
			return nil
		}
	}
	return walk(token)
}

func ParseAndValidate(payload []byte) (*Event, error) {
	if len(payload) == 0 || !utf8.Valid(payload) {
		return nil, errors.New("suppress_audit payload must be valid UTF-8 JSON")
	}
	if err := checkDuplicateKeys(payload); err != nil {
		return nil, fmt.Errorf("malformed suppress_audit JSON: %w", err)
	}
	var event Event
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&event); err != nil {
		return nil, fmt.Errorf("malformed suppress_audit JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("malformed suppress_audit JSON: trailing data")
		}
		return nil, fmt.Errorf("malformed suppress_audit JSON: trailing data: %w", err)
	}
	if err := ValidateAuditEvent(event); err != nil {
		return nil, err
	}
	return &event, nil
}

// Publish runs the single strict validator before invoking accept. Invalid or
// malformed events are rejected before any queue/ledger/publish side effect.
func Publish(payload []byte, accept func(*Event) error) error {
	event, err := ParseAndValidate(payload)
	if err != nil {
		return err
	}
	if accept == nil {
		return nil
	}
	return accept(event)
}
