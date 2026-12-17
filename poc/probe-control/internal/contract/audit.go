package contract

import (
	"bytes"
	"strings"
	"time"
)

const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

var auditEventTypes = map[string]struct{}{
	"ADMIN_INIT": {}, "CERT_INSTALLED": {}, "CERT_QUARANTINED": {}, "REGISTRATION_CONFIRMED": {},
	"SNAPSHOT_RECEIVED": {}, "SNAPSHOT_VERIFIED": {}, "SNAPSHOT_REJECTED": {},
	"STATE_APPLY_INTENT": {}, "STATE_APPLIED": {}, "STATE_APPLY_FAILED": {},
	"STATE_ROLLBACK_REJECTED": {}, "EXPLICIT_CLEAR": {}, "RULE_RELEASED": {},
	"RULE_TOMBSTONED": {}, "ALERT_RAISED": {}, "ALERT_RESOLVED": {}, "ADMIN_RESET": {},
	"ADMIN_REKEY": {}, "ADMIN_CONFIRM_REPLAY": {}, "ADMIN_AUTH_FAILURE": {},
	"KEYRING_UPDATED": {}, "RECONCILE": {}, "PLATFORM_ERROR": {}, "CLOCK_ROLLBACK": {},
	"INTEGRITY_FAILURE": {}, "AUDIT_TRUNCATION_DETECTED": {},
	"AUDIT_BATCH_NACK_RETRYABLE": {}, "AUDIT_BATCH_QUARANTINED": {},
	"AUDIT_UNQUARANTINED": {}, "AUDIT_BATCH_ACKED": {},
}

var alertCodes = map[string]struct{}{
	"PLATFORM_UNREACHABLE": {}, "REDIS_UNAVAILABLE": {}, "APPLY_FAILED": {},
	"AUDIT_QUARANTINE": {}, "STORAGE_DEGRADED": {}, "CLOCK_ROLLBACK": {},
	"KEY_REVOKED": {}, "KEY_RETIRED": {}, "INTEGRITY_FAILURE": {},
	"INTEGRITY_KEY_UNAVAILABLE": {}, "INCOMPLETE_INITIALIZATION": {},
	"STATE_ROLLBACK_DETECTED": {}, "LOCAL_STATE_LOST": {}, "AUDIT_TRUNCATED": {},
	"KEYRING_INTEGRITY_FAILURE": {}, "REGISTRATION_REVOKED": {}, "CERT_INVALID": {},
	"ADMIN_AUTH_FAILURE": {},
}

func isFrozenErrorCode(s string) bool {
	_, ok := errorMessages[ErrorCode(s)]
	return ok
}

type AuditEvent struct {
	Schema        string
	IdentityEpoch string
	Seq           int64
	EventID       string
	ProbeID       string
	OccurredAt    time.Time
	Type          string
	Payload       Value
	PrevHash      string
	EventHash     string
	EventMAC      *string
	raw           Value
}

func (e AuditEvent) Value() Value { return e.raw.Clone() }
func (e AuditEvent) BaseValue() Value {
	return e.raw.WithoutKeys("event_hash", "event_mac")
}
func (e AuditEvent) MACInput() Value { return e.raw.WithoutKeys("event_mac") }

func (e AuditEvent) ComputeHash() (string, *ValidationError) {
	return DomainSHA256Hex(DOMAIN_AUDIT_EVENT, e.BaseValue())
}

func (e AuditEvent) ComputeMAC(integrityKey []byte) (string, *ValidationError) {
	return DomainHMACHex(integrityKey, DOMAIN_AUDIT_EVENT_MAC, e.MACInput())
}

func ParseAuditEventValue(v Value, requireMAC bool) (AuditEvent, *ValidationError) {
	required := []string{
		"schema", "identity_epoch", "seq", "event_id", "probe_id", "occurred_at",
		"type", "payload", "prev_hash", "event_hash",
	}
	if requireMAC {
		required = append(required, "event_mac")
	}
	fields, err := exactObject(v, "audit_event", required)
	if err != nil {
		return AuditEvent{}, err
	}
	if err := requireSchema(fields, SchemaAuditEvent, "audit_event"); err != nil {
		return AuditEvent{}, err
	}
	epoch, err := stringField(fields, "identity_epoch", "audit_event")
	if err != nil || !isUUIDv4(epoch) {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.identity_epoch")
	}
	seq, err := intField(fields, "seq", "audit_event")
	if err != nil || seq < 1 {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.seq")
	}
	eventID, err := stringField(fields, "event_id", "audit_event")
	if err != nil || !isUUIDv4(eventID) {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.event_id")
	}
	probeID, err := stringField(fields, "probe_id", "audit_event")
	if err != nil || !isProbeID(probeID) {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.probe_id")
	}
	occurredText, err := stringField(fields, "occurred_at", "audit_event")
	if err != nil {
		return AuditEvent{}, err
	}
	occurred, err := parseUTC(occurredText, "audit_event.occurred_at")
	if err != nil {
		return AuditEvent{}, err
	}
	eventType, err := stringField(fields, "type", "audit_event")
	if err != nil {
		return AuditEvent{}, err
	}
	if _, ok := auditEventTypes[eventType]; !ok {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.type")
	}
	if eventType == "ADMIN_INIT" && seq != 1 {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.seq")
	}
	if seq == 1 && eventType != "ADMIN_INIT" {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.type")
	}
	payload := fields["payload"]
	if payload.Kind() != KindObject {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.payload")
	}
	if len(MustCanonicalize(payload)) > 8*1024 {
		return AuditEvent{}, fail(ERR_LIMIT, "audit_event.payload")
	}
	if err := validateAuditPayload(eventType, payload, seq); err != nil {
		return AuditEvent{}, err
	}
	prevHash, err := stringField(fields, "prev_hash", "audit_event")
	if err != nil || !isHex64(prevHash) {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.prev_hash")
	}
	eventHash, err := stringField(fields, "event_hash", "audit_event")
	if err != nil || !isHex64(eventHash) {
		return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.event_hash")
	}
	var eventMAC *string
	if requireMAC {
		mac, err := stringField(fields, "event_mac", "audit_event")
		if err != nil || !isHex64(mac) {
			return AuditEvent{}, fail(ERR_SCHEMA, "audit_event.event_mac")
		}
		eventMAC = &mac
	}
	event := AuditEvent{
		Schema: SchemaAuditEvent, IdentityEpoch: epoch, Seq: seq, EventID: eventID,
		ProbeID: probeID, OccurredAt: occurred, Type: eventType, Payload: payload.Clone(),
		PrevHash: prevHash, EventHash: eventHash, EventMAC: eventMAC, raw: v.Clone(),
	}
	hash, hashErr := event.ComputeHash()
	if hashErr != nil {
		return AuditEvent{}, hashErr
	}
	if !constantHexEqual(hash, eventHash) {
		return AuditEvent{}, fail(ERR_DISK_INTEGRITY, "audit_event.event_hash")
	}
	return event, nil
}

func VerifyAuditEventMAC(event AuditEvent, integrityKey []byte) *ValidationError {
	if event.EventMAC == nil {
		return fail(ERR_DISK_INTEGRITY, "audit_event.event_mac")
	}
	want, err := event.ComputeMAC(integrityKey)
	if err != nil {
		return err
	}
	if !constantHexEqual(*event.EventMAC, want) {
		return fail(ERR_DISK_INTEGRITY, "audit_event.event_mac")
	}
	return nil
}

func auditPayload(fields map[string]Value, required []string, f string) (map[string]Value, *ValidationError) {
	return exactObject(ObjectValue(fields), f, required)
}

func validateAuditPayload(t string, v Value, seq int64) *ValidationError {
	switch t {
	case "ADMIN_INIT":
		fields, err := exactObject(v, "payload", []string{
			"identity_epoch", "reset_generation", "client_public_key_fingerprint_sha256",
			"keyring_revision", "keyring_sha256", "bootstrap_keyring_sha256",
			"previous_identity_epoch", "recovery_evidence_sha256", "actor", "reason",
		})
		if err != nil {
			return err
		}
		if seq != 1 {
			return fail(ERR_SCHEMA, "payload.seq")
		}
		if err := uuidField(fields, "identity_epoch", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "reset_generation", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "client_public_key_fingerprint_sha256", "payload"); err != nil {
			return err
		}
		if err := positiveIntField(fields, "keyring_revision", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "keyring_sha256", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "bootstrap_keyring_sha256", "payload"); err != nil {
			return err
		}
		if err := nullableUUIDField(fields, "previous_identity_epoch", "payload"); err != nil {
			return err
		}
		if err := nullableHashField(fields, "recovery_evidence_sha256", "payload"); err != nil {
			return err
		}
		if _, err := parseActorValue(fields["actor"], "payload.actor"); err != nil {
			return err
		}
		return validateReasonTextField(fields, "reason", "payload")
	case "CERT_INSTALLED":
		fields, err := exactObject(v, "payload", []string{
			"cert_fingerprint_sha256", "cert_not_after", "previous_cert_fingerprint_sha256", "actor", "reason",
		})
		if err != nil {
			return err
		}
		for _, k := range []string{"cert_fingerprint_sha256"} {
			if err := hashField(fields, k, "payload"); err != nil {
				return err
			}
		}
		if err := timestampField(fields, "cert_not_after", "payload"); err != nil {
			return err
		}
		if err := nullableHashField(fields, "previous_cert_fingerprint_sha256", "payload"); err != nil {
			return err
		}
		if _, err := parseActorValue(fields["actor"], "payload.actor"); err != nil {
			return err
		}
		return validateReasonTextField(fields, "reason", "payload")
	case "CERT_QUARANTINED":
		fields, err := exactObject(v, "payload", []string{"cert_fingerprint_sha256", "reason_code"})
		if err != nil {
			return err
		}
		if err := hashField(fields, "cert_fingerprint_sha256", "payload"); err != nil {
			return err
		}
		return errorCodeField(fields, "reason_code", "payload")
	case "REGISTRATION_CONFIRMED":
		fields, err := exactObject(v, "payload", []string{"cert_fingerprint_sha256", "registered_at", "platform_key_id"})
		if err != nil {
			return err
		}
		if err := hashField(fields, "cert_fingerprint_sha256", "payload"); err != nil {
			return err
		}
		if err := timestampField(fields, "registered_at", "payload"); err != nil {
			return err
		}
		return keyIDField(fields, "platform_key_id", "payload")
	case "SNAPSHOT_RECEIVED", "SNAPSHOT_VERIFIED":
		fields, err := exactObject(v, "payload", []string{"state_revision", "records_digest_sha256", "record_count"})
		if err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "state_revision", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "records_digest_sha256", "payload"); err != nil {
			return err
		}
		return nonnegativeIntField(fields, "record_count", "payload")
	case "SNAPSHOT_REJECTED":
		fields, err := exactObject(v, "payload", []string{"state_revision", "records_digest_sha256", "error_code", "detail_code"})
		if err != nil {
			return err
		}
		if err := nullableNonnegativeIntField(fields, "state_revision", "payload"); err != nil {
			return err
		}
		if err := nullableHashField(fields, "records_digest_sha256", "payload"); err != nil {
			return err
		}
		if err := errorCodeField(fields, "error_code", "payload"); err != nil {
			return err
		}
		return nullableDetailCodeField(fields, "detail_code", "payload")
	case "STATE_APPLY_INTENT":
		fields, err := exactObject(v, "payload", []string{"apply_id", "state_revision", "records_digest_sha256", "component"})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "apply_id", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "state_revision", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "records_digest_sha256", "payload"); err != nil {
			return err
		}
		return componentField(fields, "component", "payload")
	case "STATE_APPLIED":
		fields, err := exactObject(v, "payload", []string{
			"apply_id", "state_revision", "records_digest_sha256", "record_count",
			"active_rule_count", "component", "applied_at",
		})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "apply_id", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "state_revision", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "records_digest_sha256", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "record_count", "payload"); err != nil {
			return err
		}
		recordCount, _ := intField(fields, "record_count", "payload")
		if err := nonnegativeIntField(fields, "active_rule_count", "payload"); err != nil {
			return err
		}
		activeCount, _ := intField(fields, "active_rule_count", "payload")
		if recordCount > 1024 || activeCount > recordCount {
			return fail(ERR_SCHEMA, "payload.active_rule_count")
		}
		if err := componentField(fields, "component", "payload"); err != nil {
			return err
		}
		return timestampField(fields, "applied_at", "payload")
	case "STATE_APPLY_FAILED":
		fields, err := exactObject(v, "payload", []string{"apply_id", "state_revision", "records_digest_sha256", "component", "error_code"})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "apply_id", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "state_revision", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "records_digest_sha256", "payload"); err != nil {
			return err
		}
		if err := componentField(fields, "component", "payload"); err != nil {
			return err
		}
		return errorCodeField(fields, "error_code", "payload")
	case "STATE_ROLLBACK_REJECTED":
		fields, err := exactObject(v, "payload", []string{"received_state_revision", "local_state_revision", "error_code"})
		if err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "received_state_revision", "payload"); err != nil {
			return err
		}
		if _, err := nullableIntField(fields, "local_state_revision", "payload"); err != nil {
			return err
		}
		return errorCodeField(fields, "error_code", "payload")
	case "EXPLICIT_CLEAR":
		fields, err := exactObject(v, "payload", []string{"state_revision", "previous_active_rule_count", "actor", "reason_code"})
		if err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "state_revision", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "previous_active_rule_count", "payload"); err != nil {
			return err
		}
		if _, err := parseActorValue(fields["actor"], "payload.actor"); err != nil {
			return err
		}
		reason, err := stringField(fields, "reason_code", "payload")
		if err != nil || reason != R_S1_ADMIN_CLEAR {
			return fail(ERR_SCHEMA, "payload.reason_code")
		}
		return nil
	case "RULE_RELEASED":
		fields, err := exactObject(v, "payload", []string{"command_id", "target_command_id", "suppression_id", "reason_code"})
		if err != nil {
			return err
		}
		if err := commandIDField(fields, "command_id", "payload"); err != nil {
			return err
		}
		if err := commandIDField(fields, "target_command_id", "payload"); err != nil {
			return err
		}
		if err := uuidField(fields, "suppression_id", "payload"); err != nil {
			return err
		}
		reason, err := stringField(fields, "reason_code", "payload")
		if err != nil {
			return err
		}
		if _, ok := releaseReasonCodes[reason]; !ok {
			return fail(ERR_REASON_INVALID, "payload.reason_code")
		}
		return nil
	case "RULE_TOMBSTONED":
		fields, err := exactObject(v, "payload", []string{"command_id", "suppression_id"})
		if err != nil {
			return err
		}
		if err := commandIDField(fields, "command_id", "payload"); err != nil {
			return err
		}
		return uuidField(fields, "suppression_id", "payload")
	case "ALERT_RAISED":
		fields, err := exactObject(v, "payload", []string{"code", "severity", "detail_code"})
		if err != nil {
			return err
		}
		if err := alertCodeField(fields, "code", "payload"); err != nil {
			return err
		}
		if err := severityField(fields, "severity", "payload"); err != nil {
			return err
		}
		return nullableDetailCodeField(fields, "detail_code", "payload")
	case "ALERT_RESOLVED":
		fields, err := exactObject(v, "payload", []string{"code", "detail_code", "resolved_at"})
		if err != nil {
			return err
		}
		if err := alertCodeField(fields, "code", "payload"); err != nil {
			return err
		}
		if err := nullableDetailCodeField(fields, "detail_code", "payload"); err != nil {
			return err
		}
		return timestampField(fields, "resolved_at", "payload")
	case "ADMIN_RESET":
		fields, err := exactObject(v, "payload", []string{
			"reset_id", "reset_generation", "previous_state_revision",
			"previous_records_digest_sha256", "previous_cert_fingerprint_sha256", "actor", "reason",
		})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "reset_id", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "reset_generation", "payload"); err != nil {
			return err
		}
		if err := nullableNonnegativeIntField(fields, "previous_state_revision", "payload"); err != nil {
			return err
		}
		if err := nullableHashField(fields, "previous_records_digest_sha256", "payload"); err != nil {
			return err
		}
		if err := nullableHashField(fields, "previous_cert_fingerprint_sha256", "payload"); err != nil {
			return err
		}
		if _, err := parseActorValue(fields["actor"], "payload.actor"); err != nil {
			return err
		}
		return validateReasonTextField(fields, "reason", "payload")
	case "ADMIN_REKEY":
		fields, err := exactObject(v, "payload", []string{
			"reset_generation", "old_client_public_key_fingerprint_sha256",
			"new_client_public_key_fingerprint_sha256", "new_key_generation", "actor", "reason",
		})
		if err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "reset_generation", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "old_client_public_key_fingerprint_sha256", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "new_client_public_key_fingerprint_sha256", "payload"); err != nil {
			return err
		}
		if err := positiveIntField(fields, "new_key_generation", "payload"); err != nil {
			return err
		}
		if _, err := parseActorValue(fields["actor"], "payload.actor"); err != nil {
			return err
		}
		return validateReasonTextField(fields, "reason", "payload")
	case "ADMIN_CONFIRM_REPLAY":
		fields, err := exactObject(v, "payload", []string{"operation", "challenge_id", "actor", "reason"})
		if err != nil {
			return err
		}
		if err := adminOperationField(fields, "operation", "payload"); err != nil {
			return err
		}
		if err := uuidField(fields, "challenge_id", "payload"); err != nil {
			return err
		}
		if _, err := parseActorValue(fields["actor"], "payload.actor"); err != nil {
			return err
		}
		return validateReasonTextField(fields, "reason", "payload")
	case "ADMIN_AUTH_FAILURE":
		fields, err := exactObject(v, "payload", []string{"operation", "error_code", "requester_uid", "requester_gid"})
		if err != nil {
			return err
		}
		if err := adminOperationField(fields, "operation", "payload"); err != nil {
			return err
		}
		if err := errorCodeField(fields, "error_code", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "requester_uid", "payload"); err != nil {
			return err
		}
		return nonnegativeIntField(fields, "requester_gid", "payload")
	case "KEYRING_UPDATED":
		fields, err := exactObject(v, "payload", []string{
			"mode", "previous_revision", "keyring_revision", "keyring_sha256", "actor", "reason",
		})
		if err != nil {
			return err
		}
		mode, err := stringField(fields, "mode", "payload")
		if err != nil || (mode != "update" && mode != "recover") {
			return fail(ERR_SCHEMA, "payload.mode")
		}
		if err := nullableNonnegativeIntField(fields, "previous_revision", "payload"); err != nil {
			return err
		}
		if err := positiveIntField(fields, "keyring_revision", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "keyring_sha256", "payload"); err != nil {
			return err
		}
		if _, err := parseActorValue(fields["actor"], "payload.actor"); err != nil {
			return err
		}
		return validateReasonTextField(fields, "reason", "payload")
	case "RECONCILE":
		fields, err := exactObject(v, "payload", []string{"field", "local_value", "platform_value"})
		if err != nil {
			return err
		}
		field, err := stringField(fields, "field", "payload")
		if err != nil {
			return err
		}
		switch field {
		case "state_revision":
			if _, err := nullableIntField(fields, "local_value", "payload"); err != nil {
				return err
			}
			_, err := nullableIntField(fields, "platform_value", "payload")
			return err
		case "records_digest_sha256":
			if err := nullableHashField(fields, "local_value", "payload"); err != nil {
				return err
			}
			return nullableHashField(fields, "platform_value", "payload")
		default:
			return fail(ERR_SCHEMA, "payload.field")
		}
	case "PLATFORM_ERROR":
		fields, err := exactObject(v, "payload", []string{"operation", "error_code", "http_status", "retryable"})
		if err != nil {
			return err
		}
		if err := operationField(fields, "operation", "payload"); err != nil {
			return err
		}
		if err := errorCodeField(fields, "error_code", "payload"); err != nil {
			return err
		}
		if _, err := nullableIntField(fields, "http_status", "payload"); err != nil {
			return err
		}
		_, err = boolField(fields, "retryable", "payload")
		return err
	case "CLOCK_ROLLBACK":
		fields, err := exactObject(v, "payload", []string{"previous_wall_clock_at", "observed_wall_clock_at", "delta_seconds"})
		if err != nil {
			return err
		}
		if err := timestampField(fields, "previous_wall_clock_at", "payload"); err != nil {
			return err
		}
		if err := timestampField(fields, "observed_wall_clock_at", "payload"); err != nil {
			return err
		}
		_, err = intField(fields, "delta_seconds", "payload")
		return err
	case "INTEGRITY_FAILURE":
		fields, err := exactObject(v, "payload", []string{"file", "error_code", "detail_code"})
		if err != nil {
			return err
		}
		if err := fileField(fields, "file", "payload"); err != nil {
			return err
		}
		if err := errorCodeField(fields, "error_code", "payload"); err != nil {
			return err
		}
		return nullableDetailCodeField(fields, "detail_code", "payload")
	case "AUDIT_TRUNCATION_DETECTED":
		fields, err := exactObject(v, "payload", []string{"expected_last_seq", "observed_last_seq", "error_code"})
		if err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "expected_last_seq", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "observed_last_seq", "payload"); err != nil {
			return err
		}
		return errorCodeField(fields, "error_code", "payload")
	case "AUDIT_BATCH_NACK_RETRYABLE", "AUDIT_BATCH_QUARANTINED":
		fields, err := exactObject(v, "payload", []string{
			"batch_id", "first_seq", "last_seq", "ack_seq", "ack_fields_digest_sha256",
			"error_code", "platform_state_revision", "platform_records_digest_sha256",
		})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "batch_id", "payload"); err != nil {
			return err
		}
		if err := positiveIntField(fields, "first_seq", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "last_seq", "payload"); err != nil {
			return err
		}
		firstSeq, _ := intField(fields, "first_seq", "payload")
		lastSeq, _ := intField(fields, "last_seq", "payload")
		if lastSeq < firstSeq {
			return fail(ERR_SCHEMA, "payload.last_seq")
		}
		if err := positiveIntField(fields, "ack_seq", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "ack_fields_digest_sha256", "payload"); err != nil {
			return err
		}
		if err := errorCodeField(fields, "error_code", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "platform_state_revision", "payload"); err != nil {
			return err
		}
		return hashField(fields, "platform_records_digest_sha256", "payload")
	case "AUDIT_UNQUARANTINED":
		fields, err := exactObject(v, "payload", []string{"batch_id", "batch_digest_sha256", "actor", "reason"})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "batch_id", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "batch_digest_sha256", "payload"); err != nil {
			return err
		}
		if _, err := parseActorValue(fields["actor"], "payload.actor"); err != nil {
			return err
		}
		return validateReasonTextField(fields, "reason", "payload")
	case "AUDIT_BATCH_ACKED":
		fields, err := exactObject(v, "payload", []string{
			"batch_id", "first_seq", "acked_last_seq", "ack_seq", "ack_fields_digest_sha256",
			"platform_state_revision", "platform_records_digest_sha256",
		})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "batch_id", "payload"); err != nil {
			return err
		}
		if err := positiveIntField(fields, "first_seq", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "acked_last_seq", "payload"); err != nil {
			return err
		}
		firstSeq, _ := intField(fields, "first_seq", "payload")
		ackedLastSeq, _ := intField(fields, "acked_last_seq", "payload")
		if ackedLastSeq < firstSeq {
			return fail(ERR_SCHEMA, "payload.acked_last_seq")
		}
		if err := positiveIntField(fields, "ack_seq", "payload"); err != nil {
			return err
		}
		if err := hashField(fields, "ack_fields_digest_sha256", "payload"); err != nil {
			return err
		}
		if err := nonnegativeIntField(fields, "platform_state_revision", "payload"); err != nil {
			return err
		}
		return hashField(fields, "platform_records_digest_sha256", "payload")
	default:
		return fail(ERR_SCHEMA, "audit_event.type")
	}
}

func uuidField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil || !isUUIDv4(s) {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func nullableUUIDField(fields map[string]Value, key, field string) *ValidationError {
	s, err := nullableStringField(fields, key, field)
	if err != nil {
		return err
	}
	if s != nil && !isUUIDv4(*s) {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func commandIDField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil || !isCommandID(s) {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func hashField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil || !isHex64(s) {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func nullableHashField(fields map[string]Value, key, field string) *ValidationError {
	s, err := nullableStringField(fields, key, field)
	if err != nil {
		return err
	}
	if s != nil && !isHex64(*s) {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func timestampField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil {
		return err
	}
	_, err = parseUTC(s, field+"."+key)
	return err
}
func positiveIntField(fields map[string]Value, key, field string) *ValidationError {
	n, err := intField(fields, key, field)
	if err != nil {
		return err
	}
	if n < 1 {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func nonnegativeIntField(fields map[string]Value, key, field string) *ValidationError {
	n, err := intField(fields, key, field)
	if err != nil {
		return err
	}
	if n < 0 {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func nullableNonnegativeIntField(fields map[string]Value, key, field string) *ValidationError {
	n, err := nullableIntField(fields, key, field)
	if err != nil {
		return err
	}
	if n != nil && *n < 0 {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func errorCodeField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil || !isFrozenErrorCode(s) {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func alertCodeField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	if _, ok := alertCodes[s]; !ok {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func severityField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil || (s != "warning" && s != "critical") {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func nullableDetailCodeField(fields map[string]Value, key, field string) *ValidationError {
	s, err := nullableStringField(fields, key, field)
	if err != nil {
		return err
	}
	return validateDetailCode(s, field+"."+key)
}
func reasonCodeField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil {
		return err
	}
	if _, ok := envelopeReasonCodes[s]; !ok {
		return fail(ERR_REASON_INVALID, field+"."+key)
	}
	return nil
}
func validateReasonTextField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil {
		return err
	}
	return validateReasonText(s, field+"."+key)
}
func componentField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil {
		return err
	}
	if len([]rune(s)) < 1 || len([]rune(s)) > 64 {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func keyIDField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil || !isKeyID(s) {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}
func fileField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil || len([]rune(s)) < 1 || len([]rune(s)) > 256 {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}

var adminOperations = map[string]struct{}{
	"status": {}, "init": {}, "install-cert": {}, "reset": {}, "rekey": {},
	"keyring-update": {}, "keyring-recover": {}, "audit-unquarantine": {},
}

func adminOperationField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil {
		return err
	}
	if _, ok := adminOperations[s]; !ok {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}

var platformOperations = map[string]struct{}{
	"registration-status": {}, "summary": {}, "full": {}, "audit-batches": {},
}

func operationField(fields map[string]Value, key, field string) *ValidationError {
	s, err := stringField(fields, key, field)
	if err != nil {
		return err
	}
	if _, ok := platformOperations[s]; !ok {
		return fail(ERR_SCHEMA, field+"."+key)
	}
	return nil
}

type AuditHead struct {
	LastSeq       int64
	LastEventHash string
}

func ValidateAuditChain(events []AuditEvent, integrityKey []byte, probeID, identityEpoch string, expectedLastSeq int64) (AuditHead, *ValidationError) {
	if int64(len(events)) < expectedLastSeq {
		return AuditHead{}, fail(ERR_AUDIT_TRUNCATED, "audit")
	}
	seenIDs := make(map[string]struct{}, len(events))
	prev := zeroHash
	for i, e := range events {
		wantSeq := int64(i + 1)
		if e.Seq != wantSeq {
			return AuditHead{}, fail(ERR_AUDIT_TRUNCATED, "audit.seq")
		}
		if e.ProbeID != probeID || e.IdentityEpoch != identityEpoch {
			return AuditHead{}, fail(ERR_HISTORY_MISMATCH, "audit.identity")
		}
		if e.PrevHash != prev {
			return AuditHead{}, fail(ERR_AUDIT_TRUNCATED, "audit.prev_hash")
		}
		if _, dup := seenIDs[e.EventID]; dup {
			return AuditHead{}, fail(ERR_DISK_INTEGRITY, "audit.event_id")
		}
		seenIDs[e.EventID] = struct{}{}
		if err := VerifyAuditEventMAC(e, integrityKey); err != nil {
			return AuditHead{}, err
		}
		prev = e.EventHash
	}
	return AuditHead{LastSeq: int64(len(events)), LastEventHash: prev}, nil
}

// ParseAuditLines validates canonical JCS+LF lines and the full local chain.
func ParseAuditLines(data []byte, integrityKey []byte, probeID, identityEpoch string, expectedLastSeq int64) ([]AuditEvent, AuditHead, *ValidationError) {
	if len(data) == 0 {
		if expectedLastSeq > 0 {
			return nil, AuditHead{}, fail(ERR_AUDIT_TRUNCATED, "audit")
		}
		return nil, AuditHead{LastSeq: 0, LastEventHash: zeroHash}, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, AuditHead{}, fail(ERR_AUDIT_TRUNCATED, "audit")
	}
	lines := bytes.Split(data[:len(data)-1], []byte{'\n'})
	events := make([]AuditEvent, 0, len(lines))
	for _, line := range lines {
		if len(line) == 0 {
			return nil, AuditHead{}, fail(ERR_AUDIT_TRUNCATED, "audit")
		}
		v, err := ParseStrictJSON(line, DefaultParseLimits)
		if err != nil {
			return nil, AuditHead{}, err
		}
		canon, err := Canonicalize(v)
		if err != nil {
			return nil, AuditHead{}, err
		}
		if !bytes.Equal(canon, line) {
			return nil, AuditHead{}, fail(ERR_DISK_INTEGRITY, "audit.canonical")
		}
		e, err := ParseAuditEventValue(v, true)
		if err != nil {
			return nil, AuditHead{}, err
		}
		events = append(events, e)
	}
	head, err := ValidateAuditChain(events, integrityKey, probeID, identityEpoch, expectedLastSeq)
	if err != nil {
		return nil, AuditHead{}, err
	}
	return events, head, nil
}

func AuditEventValue(e AuditEvent) Value { return e.raw.Clone() }

func BuildAuditEventValue(event AuditEvent, integrityKey []byte) (Value, *ValidationError) {
	base := eBaseValue(event)
	hash, err := DomainSHA256Hex(DOMAIN_AUDIT_EVENT, base)
	if err != nil {
		return Value{}, err
	}
	withHash := base.WithField("event_hash", StringValue(hash))
	mac, err := DomainHMACHex(integrityKey, DOMAIN_AUDIT_EVENT_MAC, withHash)
	if err != nil {
		return Value{}, err
	}
	return withHash.WithField("event_mac", StringValue(mac)), nil
}

func eBaseValue(e AuditEvent) Value {
	if e.raw.Kind() == KindObject {
		return e.raw.WithoutKeys("event_hash", "event_mac")
	}
	return ObjectValue(map[string]Value{
		"schema": StringValue(SchemaAuditEvent), "identity_epoch": StringValue(e.IdentityEpoch),
		"seq": IntValue(e.Seq), "event_id": StringValue(e.EventID), "probe_id": StringValue(e.ProbeID),
		"occurred_at": StringValue(formatUTC(e.OccurredAt)), "type": StringValue(e.Type),
		"payload": e.Payload.Clone(), "prev_hash": StringValue(e.PrevHash),
	})
}

type AuditBatch struct {
	Schema               string
	ProbeID              string
	IdentityEpoch        string
	BatchID              string
	FirstSeq             int64
	LastSeq              int64
	BatchDigestSHA256    string
	AppliedStateRevision int64
	AppliedRecordsDigest string
	Events               []AuditEvent
	raw                  Value
}

func (b AuditBatch) Value() Value              { return b.raw.Clone() }
func (b AuditBatch) WithoutBatchDigest() Value { return b.raw.WithoutKeys("batch_digest_sha256") }

func ParseAuditBatchValue(v Value) (AuditBatch, *ValidationError) {
	fields, err := exactObject(v, "audit_batch", []string{
		"schema", "probe_id", "identity_epoch", "batch_id", "first_seq", "last_seq",
		"batch_digest_sha256", "applied_state_revision", "applied_records_digest_sha256", "events",
	})
	if err != nil {
		return AuditBatch{}, err
	}
	if err := requireSchema(fields, SchemaAuditBatch, "audit_batch"); err != nil {
		return AuditBatch{}, err
	}
	probeID, err := stringField(fields, "probe_id", "audit_batch")
	if err != nil || !isProbeID(probeID) {
		return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "audit_batch")
	if err != nil || !isUUIDv4(epoch) {
		return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.identity_epoch")
	}
	batchID, err := stringField(fields, "batch_id", "audit_batch")
	if err != nil || !isUUIDv4(batchID) {
		return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.batch_id")
	}
	first, err := intField(fields, "first_seq", "audit_batch")
	if err != nil || first < 1 {
		return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.first_seq")
	}
	last, err := intField(fields, "last_seq", "audit_batch")
	if err != nil || last < first {
		return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.last_seq")
	}
	if last-first+1 > 256 {
		return AuditBatch{}, fail(ERR_LIMIT, "audit_batch.events")
	}
	rev, err := intField(fields, "applied_state_revision", "audit_batch")
	if err != nil || rev < 0 {
		return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.applied_state_revision")
	}
	appliedDigest, err := stringField(fields, "applied_records_digest_sha256", "audit_batch")
	if err != nil || !isHex64(appliedDigest) {
		return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.applied_records_digest_sha256")
	}
	eventVals, err := arrayField(fields, "events", "audit_batch")
	if err != nil {
		return AuditBatch{}, err
	}
	if len(eventVals) < 1 || int64(len(eventVals)) != last-first+1 {
		return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.events")
	}
	events := make([]AuditEvent, 0, len(eventVals))
	for i, ev := range eventVals {
		e, err := ParseAuditEventValue(ev, false)
		if err != nil {
			return AuditBatch{}, err
		}
		if e.Seq != first+int64(i) || e.ProbeID != probeID || e.IdentityEpoch != epoch {
			return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.events")
		}
		if i > 0 && e.PrevHash != events[i-1].EventHash {
			return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.events")
		}
		events = append(events, e)
	}
	digestText, err := stringField(fields, "batch_digest_sha256", "audit_batch")
	if err != nil || !isHex64(digestText) {
		return AuditBatch{}, fail(ERR_SCHEMA, "audit_batch.batch_digest_sha256")
	}
	want, hashErr := DomainSHA256Hex(DOMAIN_AUDIT_BATCH, v.WithoutKeys("batch_digest_sha256"))
	if hashErr != nil {
		return AuditBatch{}, hashErr
	}
	if !constantHexEqual(digestText, want) {
		return AuditBatch{}, fail(ERR_DISK_INTEGRITY, "audit_batch.batch_digest_sha256")
	}
	return AuditBatch{
		Schema: SchemaAuditBatch, ProbeID: probeID, IdentityEpoch: epoch, BatchID: batchID,
		FirstSeq: first, LastSeq: last, BatchDigestSHA256: digestText,
		AppliedStateRevision: rev, AppliedRecordsDigest: appliedDigest, Events: events, raw: v.Clone(),
	}, nil
}

func ParseAuditBatch(data []byte) (AuditBatch, *ValidationError) {
	if len(data) > 1024*1024 {
		return AuditBatch{}, fail(ERR_LIMIT, "audit_batch")
	}
	v, err := ParseStrictJSON(data, DefaultParseLimits)
	if err != nil {
		return AuditBatch{}, err
	}
	return ParseAuditBatchValue(v)
}

func CanonicalAuditLines(events []AuditEvent) ([]byte, *ValidationError) {
	var out bytes.Buffer
	for _, e := range events {
		b, err := Canonicalize(e.raw)
		if err != nil {
			return nil, err
		}
		out.Write(b)
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

func HasAuditTypeValue(raw string) bool {
	t := strings.TrimSpace(raw)
	_, ok := auditEventTypes[t]
	return ok
}
