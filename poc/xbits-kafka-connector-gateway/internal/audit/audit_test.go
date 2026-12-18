package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validEvent() Event {
	return Event{
		Schema: SchemaV1, AuditID: "audit-1", Action: "applied", Event: "applied",
		RequestID:     "11111111-1111-4111-8111-111111111111",
		SuppressionID: "22222222-2222-4222-8222-222222222222",
		ProbeID:       "probe-review-01", Iface: "eth0",
		Outcome: "applied", OutcomeCode: "S1_APPLIED",
		Timestamp: "2026-12-14T10:00:00Z", AuditReceipt: "audit:test:1",
		ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER",
		SID:        2100101, Rev: 1,
		Tuple:                 &Tuple{SrcIP: "10.0.0.10", DstIP: "10.0.0.20", Protocol: "tcp"},
		TTLSeconds:            3600,
		KeyID:                 "review-key",
		RulesetSHA256:         strings.Repeat("a", 64),
		AnalysisConclusionRef: "conclusion:test",
	}
}

func TestB5StrictValidatorPositive(t *testing.T) {
	if err := ValidateAuditEvent(validEvent()); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}
	if err := validateAuditEvent(validEvent()); err != nil {
		t.Fatalf("unexported alias rejected valid event: %v", err)
	}
	if err := ValidateAuditEvents([]Event{validEvent()}); err != nil {
		t.Fatalf("exported snapshot validator rejected valid event: %v", err)
	}
	// Active field-scoped reason explicitly satisfies genuinely unavailable
	// fields on non-command events (applied never waives tuple/rule identity).
	e := validEvent()
	e.Action, e.Event = "fail_open_cleared", "fail_open_cleared"
	e.Outcome, e.OutcomeCode = "SUP_MALFORMED_FRAME", "SUP_MALFORMED_FRAME"
	e.SuppressionID = ""
	e.Tuple = nil
	e.UnavailableReasons = map[string]string{"tuple": "R_FIELD_NOT_APPLICABLE"}
	if err := ValidateAuditEvent(e); err != nil {
		t.Fatalf("active unavailable reason for non-command tuple rejected: %v", err)
	}
	e = validEvent()
	e.AuditReceipt = ""
	e.UnavailableReasons = map[string]string{"audit_receipt": "R_FIELD_NOT_APPLICABLE"}
	if err := ValidateAuditEvent(e); err != nil {
		t.Fatalf("active unavailable reason for audit_receipt rejected: %v", err)
	}
	// Complete rule-group identity is valid.
	e = validEvent()
	e.SID, e.Rev = 0, 0
	e.RuleGroupID = "rg-review-001"
	e.RuleGroupSHA256 = strings.Repeat("b", 64)
	if err := ValidateAuditEvent(e); err != nil {
		t.Fatalf("rule group identity rejected: %v", err)
	}
}

func TestB5StrictValidatorRejectsAllNegativeCases(t *testing.T) {
	cases := []struct {
		name string
		fn   func(*Event)
	}{
		{"illegal_sid_9000001_rev_0", func(e *Event) { e.SID, e.Rev = 9000001, 0 }},
		{"illegal_sid_0_rev_1", func(e *Event) { e.SID, e.Rev = 0, 1 }},
		{"retired_reason_code", func(e *Event) { e.ReasonCode = "R_HEADER_REDACTION_FAILED" }},
		{"retired_reason_code_file_content", func(e *Event) { e.ReasonCode = "R_FILE_CONTENT_DECISION_PENDING" }},
		{"self_invented_reason_code", func(e *Event) { e.ReasonCode = "R_SELF_INVENTED" }},
		{"reason_code_wrong_scope", func(e *Event) { e.ReasonCode = "R_FIELD_ENUM_UNKNOWN" }},
		{"self_invented_action", func(e *Event) { e.Action = "invented_action" }},
		{"self_invented_event", func(e *Event) { e.Event = "invented_event" }},
		{"self_invented_outcome_code", func(e *Event) { e.OutcomeCode = "SUP_INVENTED" }},
		{"self_invented_outcome", func(e *Event) { e.Outcome = "invented" }},
		{"missing_timestamp", func(e *Event) { e.Timestamp = "" }},
		{"non_utc_timestamp", func(e *Event) { e.Timestamp = "2026-12-14T10:00:00+08:00" }},
		{"missing_timestamp_with_blanket_reason", func(e *Event) {
			e.Timestamp = ""
			e.UnavailableReasons = map[string]string{"timestamp": "R_FIELD_NOT_APPLICABLE"}
		}},
		{"blanket_reason_on_malformed_action", func(e *Event) {
			e.Action = ""
			e.UnavailableReasons = map[string]string{"action": "R_FIELD_NOT_APPLICABLE"}
		}},
		{"malformed_unavailable_reason_retired", func(e *Event) {
			e.RequestID = ""
			e.UnavailableReasons = map[string]string{"request_id": "R_HEADER_REDACTION_FAILED"}
		}},
		{"malformed_unavailable_reason_invented", func(e *Event) {
			e.Tuple = nil
			e.UnavailableReasons = map[string]string{"tuple": "R_SELF_INVENTED"}
		}},
		{"malformed_unavailable_reason_wrong_scope", func(e *Event) {
			e.Tuple = nil
			e.UnavailableReasons = map[string]string{"tuple": "R_FALSE_POSITIVE_WEB_SCANNER"}
		}},
		{"retired_reason_on_present_field", func(e *Event) {
			e.UnavailableReasons = map[string]string{"tuple": "R_FILE_CONTENT_DECISION_PENDING"}
		}},
		{"missing_audit_receipt", func(e *Event) { e.AuditReceipt = "" }},
		{"missing_tuple", func(e *Event) { e.Tuple = nil }},
		{"missing_ttl", func(e *Event) { e.TTLSeconds = 0 }},
		{"missing_reason_code", func(e *Event) { e.ReasonCode = "" }},
		{"missing_key_id", func(e *Event) { e.KeyID = "" }},
		{"missing_ruleset_sha", func(e *Event) { e.RulesetSHA256 = "" }},
		{"incomplete_rule_group", func(e *Event) {
			e.SID, e.Rev = 0, 0
			e.RuleGroupID = "rg-review-001"
			e.RuleGroupSHA256 = ""
		}},
		{"malformed_schema", func(e *Event) { e.Schema = "xbits.suppress_audit.v2" }},
		{"event_action_mismatch", func(e *Event) { e.Event = "released" }},
		{"rejected_sup_applied", func(e *Event) {
			e.Action, e.Event = "rejected", "rejected"
			e.Outcome, e.OutcomeCode = "SUP_APPLIED", "SUP_APPLIED"
		}},
		{"action_outcome_cross_field_mismatch", func(e *Event) {
			e.Action, e.Event = "released", "released"
			e.Outcome, e.OutcomeCode = "rejected", "S1_APPLIED"
		}},
		{"applied_empty_tuple", func(e *Event) {
			e.Tuple = &Tuple{}
		}},
		{"applied_forged_ip_tuple", func(e *Event) {
			e.Tuple = &Tuple{SrcIP: "not-an-ip", DstIP: "10.0.0.20", Protocol: "tcp"}
		}},
		{"applied_missing_suppression_id", func(e *Event) { e.SuppressionID = "" }},
		{"applied_missing_analysis_conclusion_ref", func(e *Event) { e.AnalysisConclusionRef = "" }},
		{"applied_missing_sid_rev_blanket_unavailable", func(e *Event) {
			e.SID, e.Rev = 0, 0
			e.Tuple = &Tuple{SrcIP: "10.0.0.10", DstIP: "10.0.0.20", Protocol: "tcp"}
			e.UnavailableReasons = map[string]string{
				"sid": "R_FIELD_NOT_APPLICABLE", "rev": "R_FIELD_NOT_APPLICABLE",
				"rule_group_id": "R_FIELD_NOT_APPLICABLE", "rule_group_sha256": "R_FIELD_NOT_APPLICABLE",
			}
		}},
		{"applied_missing_tuple_blanket_unavailable", func(e *Event) {
			e.Tuple = nil
			e.UnavailableReasons = map[string]string{"tuple": "R_FIELD_NOT_APPLICABLE"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validEvent()
			tc.fn(&e)
			err1 := ValidateAuditEvent(e)
			err2 := validateAuditEvent(e)
			if err1 == nil {
				t.Fatalf("%s accepted by exported validator", tc.name)
			}
			if err2 == nil {
				t.Fatalf("%s accepted by internal validator alias", tc.name)
			}
			if err1.Error() != err2.Error() {
				t.Fatalf("%s validator paths diverged: %q vs %q", tc.name, err1, err2)
			}
		})
	}
}

func TestB5PublishAndMalformedPayloadRejectBeforeAccept(t *testing.T) {
	base := `{"schema":"xbits.suppress_audit.v1","audit_id":"audit-1","event":"applied","action":"applied","request_id":"11111111-1111-4111-8111-111111111111","probe_id":"probe-review-01","iface":"eth0","outcome":"applied","outcome_code":"S1_APPLIED","suppression_id":"22222222-2222-4222-8222-222222222222","analysis_conclusion_ref":"conclusion:test","timestamp":"2026-12-14T10:00:00Z","audit_receipt":"audit:test:1","reason_code":"R_FALSE_POSITIVE_WEB_SCANNER","sid":2100101,"rev":1,"tuple":{"src_ip":"10.0.0.10","src_port":54321,"dst_ip":"10.0.0.20","dst_port":443,"protocol":"tcp"},"ttl_s":3600,"key_id":"review-key","ruleset_sha256":"` + strings.Repeat("a", 64) + `"}`
	accepted := 0
	if err := Publish([]byte(base), func(*Event) error { accepted++; return nil }); err != nil || accepted != 1 {
		t.Fatalf("valid publish failed: err=%v accepted=%d", err, accepted)
	}
	accepted = 0
	malformed := []string{
		"",
		"{",
		base + " trailing",
		strings.Replace(base, `"schema"`, `"unknown_field":1,"schema"`, 1),
		strings.Replace(base, `"schema"`, `"schema":"xbits.suppress_audit.v1","schema"`, 1),
		strings.Replace(base, `"sid":2100101,"rev":1`, `"sid":9000001,"rev":0`, 1),
		strings.Replace(base, `"reason_code":"R_FALSE_POSITIVE_WEB_SCANNER"`, `"reason_code":"R_HEADER_REDACTION_FAILED"`, 1),
	}
	for i, payload := range malformed {
		if err := Publish([]byte(payload), func(*Event) error { accepted++; return nil }); err == nil {
			t.Fatalf("malformed payload %d accepted", i)
		}
	}
	if accepted != 0 {
		t.Fatalf("malformed publish reached accept %d times", accepted)
	}
}

func TestB5RealProducer12EventsAndFrozenR3SamplesPassStrictValidator(t *testing.T) {
	type fixtureEvent struct {
		name    string
		payload string
	}
	loadFixture := func(name string) []fixtureEvent {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Events []struct {
				Label   string          `json:"label"`
				Action  string          `json:"action"`
				Name    string          `json:"name"`
				Payload string          `json:"payload"`
				Event   json.RawMessage `json:"event"`
			} `json:"events"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		var events []fixtureEvent
		for _, entry := range doc.Events {
			ev := fixtureEvent{name: entry.Label}
			if ev.name == "" {
				ev.name = entry.Name
			}
			if entry.Action != "" {
				ev.name = ev.name + "/" + entry.Action
			}
			switch {
			case entry.Payload != "":
				ev.payload = entry.Payload
			case len(entry.Event) > 0:
				ev.payload = string(entry.Event)
			}
			events = append(events, ev)
		}
		return events
	}

	producerEvents := loadFixture("producer_events.json")
	if len(producerEvents) != 12 {
		t.Fatalf("producer fixture events=%d want 12", len(producerEvents))
	}
	for index, item := range producerEvents {
		if _, err := ParseAndValidate([]byte(item.payload)); err != nil {
			t.Fatalf("producer event %d (%s) rejected: %v\npayload=%s", index, item.name, err, item.payload)
		}
		t.Logf("PASS producer[%02d] %s", index+1, item.name)
	}
	r3Events := loadFixture("r3_events.json")
	if len(r3Events) != 2 {
		t.Fatalf("r3 fixture events=%d want 2", len(r3Events))
	}
	for index, item := range r3Events {
		if _, err := ParseAndValidate([]byte(item.payload)); err != nil {
			t.Fatalf("frozen r3 sample %d (%s) rejected: %v\npayload=%s", index, item.name, err, item.payload)
		}
		t.Logf("PASS r3[%d] %s", index+1, item.name)
	}
}

func TestV10LegacyR3SampleMutatedFieldsRejected(t *testing.T) {
	base := Event{
		Event: "applied", Outcome: "applied",
		AuditID:       "eeeeeeee-eeee-4eee-8eee-eeeeeeeeee01",
		RequestID:     "11111111-1111-4111-8111-111111111111",
		SuppressionID: "22222222-2222-4222-8222-222222222222",
		Epoch:         7, Seq: 101, ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER",
		RulesetSHA256: "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e",
	}
	if err := ValidateAuditEvent(base); err != nil {
		t.Fatalf("exact legacy r3 sample rejected: %v", err)
	}
	mutations := []struct {
		name string
		fn   func(*Event)
	}{
		{"audit_id", func(e *Event) { e.AuditID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeee02" }},
		{"request_id", func(e *Event) { e.RequestID = "11111111-1111-4111-8111-111111111112" }},
		{"suppression_id", func(e *Event) { e.SuppressionID = "22222222-2222-4222-8222-222222222223" }},
		{"reason_code", func(e *Event) { e.ReasonCode = "R_SELF_INVENTED" }},
		{"ruleset_sha256", func(e *Event) { e.RulesetSHA256 = strings.Repeat("b", 64) }},
		{"epoch", func(e *Event) { e.Epoch = 8 }},
		{"seq", func(e *Event) { e.Seq = 102 }},
		{"added_timestamp_like_field", func(e *Event) { e.Schema = "xbits.suppress_audit.v1" }},
		{"added_detail", func(e *Event) { e.Detail = "injected" }},
		{"added_reason", func(e *Event) { e.Reason = "injected" }},
		{"added_failure_class", func(e *Event) { e.FailureClass = "injected" }},
		{"added_suppression_ids", func(e *Event) { e.SuppressionIDs = []string{"22222222-2222-4222-8222-222222222222"} }},
		{"added_empty_suppression_ids", func(e *Event) { e.SuppressionIDs = []string{} }},
		{"added_high_risk_ttl", func(e *Event) { e.HighRiskTTL = true }},
		{"added_empty_unavailable_reasons", func(e *Event) { e.UnavailableReasons = map[string]string{} }},
	}
	for _, tc := range mutations {
		e := base
		tc.fn(&e)
		if err := ValidateAuditEvent(e); err == nil {
			t.Fatalf("mutated legacy sample %s accepted", tc.name)
		}
	}
}

const frozenLegacyR3AppliedPayload = `{"audit_id": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeee01", "event": "applied", "request_id": "11111111-1111-4111-8111-111111111111", "suppression_id": "22222222-2222-4222-8222-222222222222", "epoch": 7, "seq": 101, "ruleset_sha256": "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e", "reason_code": "R_FALSE_POSITIVE_WEB_SCANNER", "outcome": "applied"}`

func legacyPayloadWithExtra(extra string) string {
	return strings.TrimSuffix(frozenLegacyR3AppliedPayload, "}") + "," + extra + "}"
}

func TestQAProbe524LegacyOmittedKnownFieldsAccepted(t *testing.T) {
	event, err := ParseAndValidate([]byte(frozenLegacyR3AppliedPayload))
	if err != nil {
		t.Fatalf("frozen legacy r3 sample with omitted known fields rejected: %v", err)
	}
	if event.Detail != "" || event.Reason != "" || event.FailureClass != "" ||
		event.SuppressionIDs != nil || event.HighRiskTTL {
		t.Fatalf("omitted legacy fields decoded with non-zero values: %+v", event)
	}
	if err := ValidateAuditEvent(*event); err != nil {
		t.Fatalf("validated decoded legacy event rejected: %v", err)
	}
}

func TestQAProbe524LegacyInjectedKnownFieldsRejected(t *testing.T) {
	cases := []struct {
		name  string
		extra string
	}{
		{"detail_value", `"detail":"injected"`},
		{"detail_zero", `"detail":""`},
		{"reason_value", `"reason":"injected"`},
		{"reason_zero", `"reason":""`},
		{"failure_class_value", `"failure_class":"injected"`},
		{"failure_class_zero", `"failure_class":""`},
		{"suppression_ids_value", `"suppression_ids":["22222222-2222-4222-8222-222222222222"]`},
		{"suppression_ids_zero", `"suppression_ids":[]`},
		{"high_risk_ttl_true", `"high_risk_ttl":true`},
		{"high_risk_ttl_zero", `"high_risk_ttl":false`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := legacyPayloadWithExtra(tc.extra)
			if _, err := ParseAndValidate([]byte(payload)); err == nil {
				t.Fatalf("injected legacy field %s accepted", tc.name)
			}
			if err := Publish([]byte(payload), func(*Event) error { return nil }); err == nil {
				t.Fatalf("injected legacy field %s reached Publish accept", tc.name)
			}
		})
	}
}

func TestQAProbe524LegacyExplicitZeroValuesRejected(t *testing.T) {
	cases := []struct {
		name  string
		extra string
	}{
		{"schema_zero", `"schema":""`},
		{"action_zero", `"action":""`},
		{"outcome_code_zero", `"outcome_code":""`},
		{"audit_receipt_zero", `"audit_receipt":""`},
		{"timestamp_zero", `"timestamp":""`},
		{"at_zero", `"at":""`},
		{"probe_id_zero", `"probe_id":""`},
		{"iface_zero", `"iface":""`},
		{"sid_zero", `"sid":0`},
		{"rev_zero", `"rev":0`},
		{"rule_group_id_zero", `"rule_group_id":""`},
		{"rule_group_sha256_zero", `"rule_group_sha256":""`},
		{"tuple_null", `"tuple":null`},
		{"ttl_s_zero", `"ttl_s":0`},
		{"key_id_zero", `"key_id":""`},
		{"analysis_conclusion_ref_zero", `"analysis_conclusion_ref":""`},
		{"override_reason_zero", `"override_reason":""`},
		{"override_interval_zero", `"override_interval":""`},
		{"unavailable_reasons_empty", `"unavailable_reasons":{}`},
		{"unavailable_reasons_null", `"unavailable_reasons":null`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := legacyPayloadWithExtra(tc.extra)
			if _, err := ParseAndValidate([]byte(payload)); err == nil {
				t.Fatalf("explicit legacy zero value %s accepted", tc.name)
			}
		})
	}
}
