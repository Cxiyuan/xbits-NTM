package suppress

import (
	"errors"
	"fmt"
	"time"
)

// ValidateAuditEvent validates one §7 control-plane audit event against the
// unified required-field table shared with the Kafka connector gateway:
//
//	request_id, probe_id, iface, action, outcome, outcome_code, timestamp,
//	audit_receipt (or explicit unavailable reason), sid+rev or rule_group_id+
//	rule_group_sha256, tuple, reason_code, ttl_s, key_id, ruleset_sha256.
//
// A field is satisfied by a present value or by unavailable_reasons[field]
// resolving to an active (non-retired) r3 registry reason code.
func ValidateAuditEvent(event AuditEvent) error {
	var problems []string
	registry := DefaultReasonRegistry()
	unavailable := func(field string) bool {
		code, ok := event.UnavailableReasons[field]
		if !ok || code == "" {
			return false
		}
		return registry.Check(code) == ReasonActive
	}
	requireString := func(field, value string) {
		if value == "" && !unavailable(field) {
			problems = append(problems, field+" is required or needs an active unavailable_reasons entry")
		}
	}
	requireString("request_id", event.RequestID)
	requireString("probe_id", event.ProbeID)
	requireString("iface", event.Iface)
	requireString("action", event.Action)
	requireString("outcome", event.Outcome)
	requireString("outcome_code", event.OutcomeCode)
	requireString("timestamp", event.Timestamp)
	requireString("reason_code", event.ReasonCode)
	requireString("key_id", event.KeyID)
	requireString("ruleset_sha256", event.RulesetSHA256)
	requireString("audit_receipt", event.AuditReceipt)
	if event.Timestamp == "" && unavailable("timestamp") {
		// allowed via explicit unavailable reason
	} else if event.Timestamp != "" {
		if _, err := time.Parse(time.RFC3339Nano, event.Timestamp); err != nil {
			if _, err2 := time.Parse(time.RFC3339, event.Timestamp); err2 != nil {
				problems = append(problems, "timestamp must be UTC RFC3339")
			}
		}
	}
	if event.TTLSeconds <= 0 && !unavailable("ttl_s") {
		problems = append(problems, "ttl_s must be positive or carry an unavailable_reasons entry")
	}
	if event.Tuple == nil && !unavailable("tuple") {
		problems = append(problems, "tuple is required or needs an unavailable_reasons entry")
	}
	hasRuleTuple := event.SID != 0 && !unavailable("sid") && !unavailable("rev")
	hasRuleGroup := event.RuleGroupID != "" && event.RuleGroupSHA256 != "" &&
		!unavailable("rule_group_id") && !unavailable("rule_group_sha256")
	if !hasRuleTuple && !hasRuleGroup {
		// Accept explicit unavailability for either complete identity shape.
		sidUnavailable := unavailable("sid") && unavailable("rev")
		groupUnavailable := unavailable("rule_group_id") && unavailable("rule_group_sha256")
		if !sidUnavailable && !groupUnavailable {
			problems = append(problems, "sid+rev or rule_group_id+rule_group_sha256 required (or explicit unavailable_reasons)")
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("audit event %s violates §7 schema: %v", event.AuditID, problems)
	}
	return nil
}

// ValidateAuditEvents validates every event in a snapshot.
func ValidateAuditEvents(events []AuditEvent) error {
	for index := range events {
		if err := ValidateAuditEvent(events[index]); err != nil {
			return errors.Join(err)
		}
	}
	return nil
}
