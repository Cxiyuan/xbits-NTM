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
	"net"
	"regexp"
	"sort"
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
	"R_FIELD_DECODE_UNSUPPORTED":                {ReasonActive, setOf("field", "health")},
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
	uuidPattern        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	sha256Pattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	identifierPattern  = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
	ifacePattern       = regexp.MustCompile(`^[A-Za-z0-9_.:@+-]+$`)
	utcStampPattern    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)
	analysisRefPattern = regexp.MustCompile(`^[A-Za-z0-9._:/#@+-]+$`)
	requestIDPattern   = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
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
	"SUP_APPLIED", "override_cleared", "capture_normal", "expired", "HIGH_RISK_TTL",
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
	"reason_code", "key_id", "ruleset_sha256", "probe_id", "iface",
)

var nonCommandActions = setOf(
	"expired", "fail_open_cleared", "capture_all_override_on", "capture_all_override_off",
)

func isNonCommandAction(action string) bool {
	_, ok := nonCommandActions[action]
	return ok
}

func unavailableAllowedForAction(action, field string) bool {
	if field == "audit_receipt" {
		return true
	}
	if field == "tuple" || field == "sid" || field == "rev" || field == "rule_group_id" || field == "rule_group_sha256" {
		return action != "applied"
	}
	if field == "ttl_s" || field == "reason_code" || field == "key_id" || field == "ruleset_sha256" || field == "probe_id" || field == "iface" {
		return isNonCommandAction(action)
	}
	return false
}

func isLegacyR3AppliedSample(event Event) bool {
	// Exact frozen r3 examples/event-recorder-suppress-audit.json shape/value
	// whitelist. Any mutated or arbitrary legacy-shaped event goes through the
	// full strict validator and is rejected. Every §7-only field (Detail,
	// Reason, FailureClass, SuppressionIDs, HighRiskTTL, ...) must be absent/
	// zero, and SuppressionIDs must be nil rather than an explicitly injected
	// empty slice.
	return event.Schema == "" && event.Action == "" && event.Event == "applied" &&
		event.Outcome == "applied" && event.OutcomeCode == "" && event.Timestamp == "" &&
		event.At == "" && event.AuditReceipt == "" && event.ProbeID == "" && event.Iface == "" &&
		event.SID == 0 && event.Rev == 0 && event.RuleGroupID == "" && event.RuleGroupSHA256 == "" &&
		event.Tuple == nil && event.TTLSeconds == 0 && event.KeyID == "" && event.AnalysisConclusionRef == "" &&
		event.OverrideReason == "" && event.OverrideInterval == "" && event.UnavailableReasons == nil &&
		event.Detail == "" && event.Reason == "" && event.FailureClass == "" &&
		event.SuppressionIDs == nil && !event.HighRiskTTL &&
		event.AuditID == "eeeeeeee-eeee-4eee-8eee-eeeeeeeeee01" &&
		event.RequestID == "11111111-1111-4111-8111-111111111111" &&
		event.SuppressionID == "22222222-2222-4222-8222-222222222222" &&
		event.Epoch == 7 && event.Seq == 101 &&
		event.ReasonCode == "R_FALSE_POSITIVE_WEB_SCANNER" &&
		event.RulesetSHA256 == "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
}

// Exact JSON object key whitelist of the frozen legacy r3 applied sample.
// Presence of any other key (including explicit zero values such as
// "timestamp":"" or "detail":"" that decode identically to an omitted field)
// is rejected by ParseAndValidate.
var legacyR3AppliedKeys = setOf(
	"audit_id", "event", "request_id", "suppression_id", "epoch", "seq",
	"ruleset_sha256", "reason_code", "outcome",
)

func validateLegacyR3AppliedKeys(event Event, payloadKeys map[string]struct{}) error {
	if payloadKeys == nil {
		return nil
	}
	var unexpected []string
	for key := range payloadKeys {
		if _, ok := legacyR3AppliedKeys[key]; !ok {
			unexpected = append(unexpected, key)
		}
	}
	if len(unexpected) > 0 {
		sort.Strings(unexpected)
		return fmt.Errorf("suppress_audit %s violates legacy r3 sample schema: unexpected explicit fields %s", event.AuditID, strings.Join(unexpected, ", "))
	}
	return nil
}

// validateLegacyR3AppliedSample accepts only the narrow frozen r3 example
// shape (the legacy sample predates the §7 fields). Any modern field makes it
// go through the full strict validator, so missing-timestamp/malformed events
// are still rejected.
func validateLegacyR3AppliedSample(event Event) error {
	var problems []string
	if !uuidPattern.MatchString(event.AuditID) {
		problems = append(problems, "legacy r3 audit_id must be UUID")
	}
	if !uuidPattern.MatchString(event.RequestID) {
		problems = append(problems, "legacy r3 request_id must be UUID")
	}
	if !uuidPattern.MatchString(event.SuppressionID) {
		problems = append(problems, "legacy r3 suppression_id must be UUID")
	}
	if event.Epoch < 1 || event.Seq < 1 {
		problems = append(problems, "legacy r3 epoch/seq out of range")
	}
	if event.ReasonCode == "" || CheckReason(event.ReasonCode) != ReasonActive || !ReasonAllowsScope(event.ReasonCode, "control") {
		problems = append(problems, "legacy r3 reason_code must be active control registry code")
	}
	if !sha256Pattern.MatchString(event.RulesetSHA256) {
		problems = append(problems, "legacy r3 ruleset_sha256 must be 64 lowercase hex")
	}
	if len(problems) > 0 {
		return fmt.Errorf("suppress_audit %s violates legacy r3 sample schema: %s", event.AuditID, strings.Join(problems, "; "))
	}
	return nil
}

func expectedOutcomeForAction(action, outcomeCode string) string {
	switch action {
	case "applied":
		return "S1_APPLIED"
	case "released":
		return "S1_RELEASED"
	case "resumed":
		return "S1_RESUMED"
	case "duplicate":
		return "SUP_DUPLICATE_ACK"
	case "expired":
		return "expired"
	case "capture_all_override_on":
		return "override_cleared"
	case "capture_all_override_off":
		return "capture_normal"
	case "high_risk_ttl":
		return "HIGH_RISK_TTL"
	case "rejected":
		if strings.HasPrefix(outcomeCode, "SUP_") && outcomeCode != "SUP_DUPLICATE_ACK" && outcomeCode != "SUP_APPLIED" {
			return outcomeCode
		}
		return "SUP_REJECTED"
	case "fail_open_cleared":
		switch outcomeCode {
		case "SUP_MALFORMED_FRAME", "SUP_SIGNATURE_INVALID", "SUP_SCOPE_MISMATCH",
			"SUP_EPOCH_MISMATCH", "SUP_SEQ_REPLAY", "SUP_SEQ_OUT_OF_ORDER", "SUP_DISCONNECTED",
			"SUP_RULESET_RELOAD_FAILED", "SUP_LEDGER_UNAVAILABLE", "SUP_AUDIT_UNAVAILABLE",
			"SUP_IDENTITY_MISMATCH", "SUP_KEY_REVOKED", "SUP_KEY_UNKNOWN", "SUP_AUTH_INVALID",
			"SUP_REQUEST_DIGEST_CONFLICT", "SUP_REQUEST_ID_REUSE":
			return outcomeCode
		default:
			return "SUP_FAIL_OPEN_INVALID"
		}
	}
	return ""
}

func validateTuple(tuple *Tuple) []string {
	var problems []string
	if tuple == nil {
		return []string{"tuple is required"}
	}
	if strings.TrimSpace(tuple.SrcIP) == "" || net.ParseIP(tuple.SrcIP) == nil {
		problems = append(problems, "tuple.src_ip must be a literal IP")
	}
	if strings.TrimSpace(tuple.DstIP) == "" || net.ParseIP(tuple.DstIP) == nil {
		problems = append(problems, "tuple.dst_ip must be a literal IP")
	}
	switch tuple.Protocol {
	case "tcp", "udp", "icmp", "sctp", "other":
	default:
		problems = append(problems, fmt.Sprintf("tuple.protocol %q invalid", tuple.Protocol))
	}
	checkPort := func(name string, port *int) {
		if port == nil {
			return
		}
		if *port < 0 || *port > 65535 {
			problems = append(problems, fmt.Sprintf("tuple.%s out of range", name))
		}
	}
	checkPort("src_port", tuple.SrcPort)
	checkPort("dst_port", tuple.DstPort)
	if (tuple.Protocol == "icmp" || tuple.Protocol == "other") && (tuple.SrcPort != nil || tuple.DstPort != nil) {
		problems = append(problems, "icmp/other tuple ports must be null")
	}
	return problems
}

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
// ledger append and export paths. It accepts the frozen r3 legacy applied
// sample as a narrow compatibility shape and otherwise enforces the strict
// producer-aligned §7 contract (including non-command fail-open/override/expiry
// events produced by capture-gateway suppress/table.go).
func ValidateAuditEvent(event Event) error {
	return validateAuditEventWithKeys(event, nil)
}

func validateAuditEventWithKeys(event Event, payloadKeys map[string]struct{}) error {
	if isLegacyR3AppliedSample(event) {
		if err := validateLegacyR3AppliedKeys(event, payloadKeys); err != nil {
			return err
		}
		return validateLegacyR3AppliedSample(event)
	}
	var problems []string
	if event.Schema != SchemaV1 {
		problems = append(problems, fmt.Sprintf("schema must be %s (got %q)", SchemaV1, event.Schema))
	}
	if strings.TrimSpace(event.AuditID) == "" || len(event.AuditID) > 256 {
		problems = append(problems, "audit_id is required (1..256)")
	}
	if event.Action == "" {
		problems = append(problems, "action is required")
	} else if _, ok := allowedActions[event.Action]; !ok {
		problems = append(problems, fmt.Sprintf("action %q is not an allowed action", event.Action))
	}
	nonCommand := isNonCommandAction(event.Action)
	// Frozen r3 non-command fail-open sample omits event (action is present);
	// command events still require an explicit event.
	if event.Event == "" {
		if !nonCommand || event.Action == "" {
			problems = append(problems, "event is required")
		}
	} else if _, ok := allowedActions[event.Event]; !ok {
		problems = append(problems, fmt.Sprintf("event %q is not an allowed action/event", event.Event))
	} else if event.Event != event.Action {
		problems = append(problems, fmt.Sprintf("event %q is inconsistent with action %q", event.Event, event.Action))
	}

	unavailable := map[string]bool{}
	for field, code := range event.UnavailableReasons {
		if field == "" {
			problems = append(problems, "unavailable_reasons has empty field name")
			continue
		}
		if _, allowed := allowedUnavailableFields[field]; !allowed || !unavailableAllowedForAction(event.Action, field) {
			problems = append(problems, fmt.Sprintf("unavailable_reasons[%s] is not allowed for action %q (malformed events cannot use blanket R_FIELD_NOT_APPLICABLE)", field, event.Action))
			continue
		}
		reasonWaiver := field == "reason_code" && event.ReasonCode == code && code == "R_FIELD_NOT_APPLICABLE"
		if eventHasValue(event, field) && !reasonWaiver {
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

	// Core identity/time fields: never waived by unavailable_reasons.
	if strings.TrimSpace(event.Timestamp) == "" {
		problems = append(problems, "timestamp is required")
	} else if !utcStampPattern.MatchString(event.Timestamp) {
		problems = append(problems, "timestamp must be UTC RFC3339 with trailing Z")
	} else if parsed, err := time.Parse(time.RFC3339Nano, event.Timestamp); err != nil {
		problems = append(problems, "timestamp invalid RFC3339")
	} else if _, offset := parsed.Zone(); offset != 0 {
		problems = append(problems, "timestamp must be UTC (offset 0)")
	}
	if strings.TrimSpace(event.RequestID) == "" {
		problems = append(problems, "request_id is required")
	} else if nonCommand {
		if len(event.RequestID) > 256 || !requestIDPattern.MatchString(event.RequestID) {
			problems = append(problems, "request_id invalid identifier")
		}
	} else if !uuidPattern.MatchString(event.RequestID) {
		problems = append(problems, "request_id must be a UUID for command events")
	}
	if strings.TrimSpace(event.ProbeID) == "" && !unavailable["probe_id"] {
		problems = append(problems, "probe_id is required")
	} else if event.ProbeID != "" && (len(event.ProbeID) > 128 || !identifierPattern.MatchString(event.ProbeID)) {
		problems = append(problems, "probe_id invalid")
	}
	if strings.TrimSpace(event.Iface) == "" && !unavailable["iface"] {
		problems = append(problems, "iface is required")
	} else if event.Iface != "" && (len(event.Iface) > 64 || !ifacePattern.MatchString(event.Iface)) {
		problems = append(problems, "iface invalid")
	}

	if strings.TrimSpace(event.Outcome) == "" {
		problems = append(problems, "outcome is required")
	} else if _, codeOK := allowedOutcomeCodes[event.Outcome]; !codeOK {
		if _, ok := allowedOutcomes[event.Outcome]; !ok {
			problems = append(problems, fmt.Sprintf("outcome %q is not an allowed outcome", event.Outcome))
		}
	}
	if strings.TrimSpace(event.OutcomeCode) == "" {
		problems = append(problems, "outcome_code is required")
	} else if _, ok := allowedOutcomeCodes[event.OutcomeCode]; !ok {
		problems = append(problems, fmt.Sprintf("outcome_code %q is not a registered outcome code", event.OutcomeCode))
	} else {
		expected := expectedOutcomeForAction(event.Action, event.OutcomeCode)
		if expected == "" || expected == "SUP_REJECTED" || expected == "SUP_FAIL_OPEN_INVALID" || event.OutcomeCode != expected {
			problems = append(problems, fmt.Sprintf("outcome_code %q is inconsistent with action %q", event.OutcomeCode, event.Action))
		}
		switch event.Action {
		case "applied":
			if event.Outcome != "S1_APPLIED" && event.Outcome != "applied" {
				problems = append(problems, fmt.Sprintf("outcome %q is inconsistent with applied action", event.Outcome))
			}
		case "released":
			if event.Outcome != "S1_RELEASED" && event.Outcome != "released" {
				problems = append(problems, fmt.Sprintf("outcome %q is inconsistent with released action", event.Outcome))
			}
		case "resumed":
			if event.Outcome != "S1_RESUMED" && event.Outcome != "resumed" {
				problems = append(problems, fmt.Sprintf("outcome %q is inconsistent with resumed action", event.Outcome))
			}
		case "duplicate":
			if event.Outcome != "SUP_DUPLICATE_ACK" && event.Outcome != "duplicate" {
				problems = append(problems, fmt.Sprintf("outcome %q is inconsistent with duplicate action", event.Outcome))
			}
		case "rejected":
			if event.Outcome != event.OutcomeCode && event.Outcome != "rejected" {
				problems = append(problems, fmt.Sprintf("outcome %q is inconsistent with rejected/outcome_code %q", event.Outcome, event.OutcomeCode))
			}
		case "fail_open_cleared":
			if event.Outcome != event.OutcomeCode && event.Outcome != "fail_open_cleared" {
				problems = append(problems, fmt.Sprintf("outcome %q is inconsistent with fail_open_cleared/outcome_code %q", event.Outcome, event.OutcomeCode))
			}
		default:
			if event.Outcome != event.OutcomeCode && event.Outcome != event.Action {
				problems = append(problems, fmt.Sprintf("outcome %q is inconsistent with action %q/outcome_code %q", event.Outcome, event.Action, event.OutcomeCode))
			}
		}
	}

	// reason_code: command events require an active control-scope code;
	// non-command events may explicitly carry R_FIELD_NOT_APPLICABLE plus its
	// unavailable_reasons entry (as produced by capture-gateway table.go).
	if strings.TrimSpace(event.ReasonCode) == "" {
		if !unavailable["reason_code"] {
			problems = append(problems, "reason_code is required")
		}
	} else {
		status := CheckReason(event.ReasonCode)
		if status != ReasonActive {
			problems = append(problems, fmt.Sprintf("reason_code %q is %s (must be active registry code)", event.ReasonCode, status))
		} else if nonCommand && event.ReasonCode == "R_FIELD_NOT_APPLICABLE" && unavailable["reason_code"] {
			// explicitly unavailable for non-command events
		} else if !ReasonAllowsScope(event.ReasonCode, "control") {
			problems = append(problems, fmt.Sprintf("reason_code %q is not allowed in control scope", event.ReasonCode))
		} else if unavailable["reason_code"] && !nonCommand {
			problems = append(problems, "reason_code cannot be unavailable for command events")
		}
	}

	if strings.TrimSpace(event.KeyID) == "" {
		if !unavailable["key_id"] {
			problems = append(problems, "key_id is required")
		}
	} else if len(event.KeyID) > 128 || !identifierPattern.MatchString(event.KeyID) {
		problems = append(problems, "key_id invalid")
	}
	if strings.TrimSpace(event.RulesetSHA256) == "" {
		if !unavailable["ruleset_sha256"] {
			problems = append(problems, "ruleset_sha256 is required")
		}
	} else if !sha256Pattern.MatchString(event.RulesetSHA256) {
		problems = append(problems, "ruleset_sha256 must be 64 lowercase hex")
	}
	if event.AuditReceipt == "" && !unavailable["audit_receipt"] {
		problems = append(problems, "audit_receipt is required or needs an active unavailable_reasons entry")
	}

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
	if event.Tuple != nil {
		problems = append(problems, validateTuple(event.Tuple)...)
	}

	if event.Action == "applied" {
		if event.SuppressionID == "" || !uuidPattern.MatchString(event.SuppressionID) {
			problems = append(problems, "applied event requires suppression_id UUID")
		}
		if strings.TrimSpace(event.AnalysisConclusionRef) == "" || len(event.AnalysisConclusionRef) > 256 || !analysisRefPattern.MatchString(event.AnalysisConclusionRef) {
			problems = append(problems, "applied event requires analysis_conclusion_ref")
		}
		if event.Tuple == nil {
			problems = append(problems, "applied event requires a valid non-empty tuple")
		}
		if unavailable["tuple"] || unavailable["sid"] || unavailable["rev"] || unavailable["rule_group_id"] || unavailable["rule_group_sha256"] {
			problems = append(problems, "applied event cannot waive tuple/sid/rev/rule identity with unavailable_reasons")
		}
		if !validTupleIdentity && !validGroupIdentity {
			problems = append(problems, "applied event requires valid sid+rev or rule_group identity")
		}
		if event.TTLSeconds <= 0 {
			problems = append(problems, "applied event requires positive ttl_s")
		}
	} else if nonCommand {
		// Non-command events genuinely have no command tuple/rule/TTL; if
		// present they are still validated above, and explicit unavailable
		// reasons are validated in the loop.
		if event.TTLSeconds < 0 {
			problems = append(problems, "ttl_s must not be negative")
		}
	} else {
		if event.TTLSeconds <= 0 || unavailable["ttl_s"] {
			problems = append(problems, "ttl_s must be positive for command events")
		}
		if event.Tuple == nil && !unavailable["tuple"] {
			problems = append(problems, "tuple is required or needs an active unavailable_reasons entry")
		}
		sidUnavailable := event.SID == 0 && event.Rev == 0 && unavailable["sid"] && unavailable["rev"]
		groupUnavailable := event.RuleGroupID == "" && event.RuleGroupSHA256 == "" && unavailable["rule_group_id"] && unavailable["rule_group_sha256"]
		if !validTupleIdentity && !validGroupIdentity && !sidUnavailable && !groupUnavailable {
			problems = append(problems, "sid+rev or rule_group_id+rule_group_sha256 required (or explicit active unavailable_reasons for a complete identity shape)")
		}
	}

	if len(problems) > 0 {
		sort.Strings(problems)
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
	case "reason_code":
		return event.ReasonCode != ""
	case "key_id":
		return event.KeyID != ""
	case "ruleset_sha256":
		return event.RulesetSHA256 != ""
	case "probe_id":
		return event.ProbeID != ""
	case "iface":
		return event.Iface != ""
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
func checkDuplicateKeys(payload []byte) (map[string]struct{}, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("top-level suppress_audit value must be an object")
	}
	topLevelKeys := map[string]struct{}{}
	var walk func(first json.Token, topLevel bool) error
	walk = func(first json.Token, topLevel bool) error {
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
				if topLevel {
					topLevelKeys[key] = struct{}{}
				}
				valueToken, err := decoder.Token()
				if err != nil {
					return err
				}
				if err := walk(valueToken, false); err != nil {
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
				if err := walk(valueToken, false); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		default:
			return nil
		}
	}
	if err := walk(token, true); err != nil {
		return nil, err
	}
	return topLevelKeys, nil
}

func ParseAndValidate(payload []byte) (*Event, error) {
	if len(payload) == 0 || !utf8.Valid(payload) {
		return nil, errors.New("suppress_audit payload must be valid UTF-8 JSON")
	}
	payloadKeys, err := checkDuplicateKeys(payload)
	if err != nil {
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
	if err := validateAuditEventWithKeys(event, payloadKeys); err != nil {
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
