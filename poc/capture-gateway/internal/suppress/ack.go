package suppress

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

var (
	ackOutcomePattern  = regexp.MustCompile(`^(?:S1_(?:APPLIED|RELEASED|RESUMED)|SUP_[A-Z0-9_]+)$`)
	ackRejectedPattern = regexp.MustCompile(`^SUP_[A-Z0-9_]+$`)
	ackUTCStampPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)
)

// ValidateAck validates the r3 xbits.suppress_ack.v1 authoritative response
// shape (additionalProperties=false semantics are enforced by only accepting
// the defined fields when parsing JSON in tests).
func ValidateAck(ack Ack) error {
	if ack.Schema != SchemaAckV1 {
		return errors.New("ack schema must be xbits.suppress_ack.v1")
	}
	if !uuidPattern.MatchString(ack.RequestID) {
		return errors.New("ack request_id must be a UUID")
	}
	switch ack.Disposition {
	case "applied":
		if ack.OutcomeCode != "S1_APPLIED" {
			return errors.New("applied ack outcome_code must be S1_APPLIED")
		}
	case "released":
		if ack.OutcomeCode != "S1_RELEASED" {
			return errors.New("released ack outcome_code must be S1_RELEASED")
		}
	case "resumed":
		if ack.OutcomeCode != "S1_RESUMED" {
			return errors.New("resumed ack outcome_code must be S1_RESUMED")
		}
	case "duplicate":
		if ack.OutcomeCode != "SUP_DUPLICATE_ACK" {
			return errors.New("duplicate ack outcome_code must be SUP_DUPLICATE_ACK")
		}
	case "rejected":
		if !ackRejectedPattern.MatchString(ack.OutcomeCode) || ack.OutcomeCode == "SUP_DUPLICATE_ACK" {
			return errors.New("rejected ack requires SUP_* outcome_code other than SUP_DUPLICATE_ACK")
		}
	default:
		return fmt.Errorf("invalid ack disposition %q", ack.Disposition)
	}
	if !ackOutcomePattern.MatchString(ack.OutcomeCode) {
		return errors.New("ack outcome_code pattern mismatch")
	}
	if ack.Epoch < 1 || ack.Epoch > 9007199254740991 {
		return errors.New("ack epoch out of range")
	}
	if ack.Seq < 1 || ack.Seq > 9007199254740991 {
		return errors.New("ack seq out of range")
	}
	if ack.ActiveEntries < 0 || ack.ActiveEntries > 4096 {
		return errors.New("ack active_entries out of range")
	}
	if !ackUTCStampPattern.MatchString(ack.AppliedAt) {
		return errors.New("ack applied_at must be UTC timestamp")
	}
	if _, err := time.Parse(time.RFC3339Nano, ack.AppliedAt); err != nil {
		return fmt.Errorf("ack applied_at invalid: %v", err)
	}
	if len(ack.AuditReceipt) == 0 || len(ack.AuditReceipt) > 256 {
		return errors.New("ack audit_receipt must be 1..256 bytes")
	}
	if ack.Disposition == "rejected" {
		if ack.RejectionReason == nil || len(*ack.RejectionReason) == 0 || len(*ack.RejectionReason) > 512 {
			return errors.New("rejected ack requires non-empty rejection_reason (1..512)")
		}
	} else if ack.RejectionReason != nil {
		return errors.New("non-rejected ack must have null rejection_reason")
	}
	if ack.Disposition != "rejected" && ack.FailOpenCleared {
		return errors.New("fail_open_cleared only allowed on rejected ack")
	}
	if ack.ClearedEntries < 0 || ack.ClearedEntries > 4096 {
		return errors.New("ack cleared_entries out of range")
	}
	return nil
}
