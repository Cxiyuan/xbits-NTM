package contract

import (
	"errors"
	"fmt"
)

// ErrorCode is the frozen v1.5 control-interface error code.
type ErrorCode string

const (
	ERR_SCHEMA                        ErrorCode = "ERR_SCHEMA"
	ERR_LIMIT                         ErrorCode = "ERR_LIMIT"
	ERR_HISTORY_FULL                  ErrorCode = "ERR_HISTORY_FULL"
	ERR_STORAGE_BACKPRESSURE          ErrorCode = "ERR_STORAGE_BACKPRESSURE"
	ERR_CERT_INVALID                  ErrorCode = "ERR_CERT_INVALID"
	ERR_TLS_REVOKED                   ErrorCode = "ERR_TLS_REVOKED"
	ERR_SIGNATURE_INVALID             ErrorCode = "ERR_SIGNATURE_INVALID"
	ERR_UNKNOWN_KEY_ID                ErrorCode = "ERR_UNKNOWN_KEY_ID"
	ERR_KEY_RETIRED                   ErrorCode = "ERR_KEY_RETIRED"
	ERR_KEY_REVOKED                   ErrorCode = "ERR_KEY_REVOKED"
	ERR_VERIFICATION_KEY_UNAVAILABLE  ErrorCode = "ERR_VERIFICATION_KEY_UNAVAILABLE"
	ERR_PROBE_MISMATCH                ErrorCode = "ERR_PROBE_MISMATCH"
	ERR_IFACE_MISMATCH                ErrorCode = "ERR_IFACE_MISMATCH"
	ERR_PROBE_NOT_REGISTERED          ErrorCode = "ERR_PROBE_NOT_REGISTERED"
	ERR_REGISTRATION_REQUIRED         ErrorCode = "ERR_REGISTRATION_REQUIRED"
	ERR_COMMAND_TYPE_UNSUPPORTED      ErrorCode = "ERR_COMMAND_TYPE_UNSUPPORTED"
	ERR_ACTOR_NOT_ADMIN               ErrorCode = "ERR_ACTOR_NOT_ADMIN"
	ERR_REASON_INVALID                ErrorCode = "ERR_REASON_INVALID"
	ERR_CLOCK_SKEW                    ErrorCode = "ERR_CLOCK_SKEW"
	ERR_TIME_WINDOW                   ErrorCode = "ERR_TIME_WINDOW"
	ERR_REVISION_ROLLBACK             ErrorCode = "ERR_REVISION_ROLLBACK"
	ERR_REVISION_SAME_DIFF_CONTENT    ErrorCode = "ERR_REVISION_SAME_DIFF_CONTENT"
	ERR_RECORD_DISAPPEARED            ErrorCode = "ERR_RECORD_DISAPPEARED"
	ERR_TOMBSTONE_RESURRECTION        ErrorCode = "ERR_TOMBSTONE_RESURRECTION"
	ERR_COMMAND_ID_REUSE              ErrorCode = "ERR_COMMAND_ID_REUSE"
	ERR_DUPLICATE_CONFLICT            ErrorCode = "ERR_DUPLICATE_CONFLICT"
	ERR_RELEASE_TARGET_MISMATCH       ErrorCode = "ERR_RELEASE_TARGET_MISMATCH"
	ERR_NONCE_REPLAY                  ErrorCode = "ERR_NONCE_REPLAY"
	ERR_HISTORY_MISMATCH              ErrorCode = "ERR_HISTORY_MISMATCH"
	ERR_CONTENT_SHA256_MISMATCH       ErrorCode = "ERR_CONTENT_SHA256_MISMATCH"
	ERR_CONTENT_MD5_MISMATCH          ErrorCode = "ERR_CONTENT_MD5_MISMATCH"
	ERR_AUDIT_ACK_SIGNATURE           ErrorCode = "ERR_AUDIT_ACK_SIGNATURE"
	ERR_AUDIT_ACK_MISMATCH            ErrorCode = "ERR_AUDIT_ACK_MISMATCH"
	ERR_AUDIT_ACK_REPLAY              ErrorCode = "ERR_AUDIT_ACK_REPLAY"
	ERR_AUDIT_QUARANTINED             ErrorCode = "ERR_AUDIT_QUARANTINED"
	ERR_APPLY_FAILED                  ErrorCode = "ERR_APPLY_FAILED"
	ERR_DISK_WRITE                    ErrorCode = "ERR_DISK_WRITE"
	ERR_DISK_INTEGRITY                ErrorCode = "ERR_DISK_INTEGRITY"
	ERR_STATE_LOST                    ErrorCode = "ERR_STATE_LOST"
	ERR_STATE_ROLLBACK_DETECTED       ErrorCode = "ERR_STATE_ROLLBACK_DETECTED"
	ERR_APPLIED_AUDIT_MISSING         ErrorCode = "ERR_APPLIED_AUDIT_MISSING"
	ERR_AUDIT_TRUNCATED               ErrorCode = "ERR_AUDIT_TRUNCATED"
	ERR_INTEGRITY_KEY_UNAVAILABLE     ErrorCode = "ERR_INTEGRITY_KEY_UNAVAILABLE"
	ERR_INCOMPLETE_INITIALIZATION     ErrorCode = "ERR_INCOMPLETE_INITIALIZATION"
	ERR_RESET_INCOMPLETE              ErrorCode = "ERR_RESET_INCOMPLETE"
	ERR_KEYRING_INVALID               ErrorCode = "ERR_KEYRING_INVALID"
	ERR_KEYRING_INTEGRITY_FAILURE     ErrorCode = "ERR_KEYRING_INTEGRITY_FAILURE"
	ERR_KEYRING_ROLLBACK              ErrorCode = "ERR_KEYRING_ROLLBACK"
	ERR_REDIS                         ErrorCode = "ERR_REDIS"
	ERR_PLATFORM_UNREACHABLE          ErrorCode = "ERR_PLATFORM_UNREACHABLE"
	ERR_AUDIT_TIMEOUT                 ErrorCode = "ERR_AUDIT_TIMEOUT"
	ERR_AUDIT_NACK                    ErrorCode = "ERR_AUDIT_NACK"
	ERR_RATE_LIMITED                  ErrorCode = "ERR_RATE_LIMITED"
	ERR_ADMIN_LOCKED                  ErrorCode = "ERR_ADMIN_LOCKED"
	ERR_ADMIN_UNAUTHORIZED            ErrorCode = "ERR_ADMIN_UNAUTHORIZED"
	ERR_ADMIN_CONFIRM_INVALID         ErrorCode = "ERR_ADMIN_CONFIRM_INVALID"
	ERR_ADMIN_CONFIRM_EXPIRED         ErrorCode = "ERR_ADMIN_CONFIRM_EXPIRED"
	ERR_ADMIN_CONFIRM_TARGET_MISMATCH ErrorCode = "ERR_ADMIN_CONFIRM_TARGET_MISMATCH"
	ERR_ADMIN_CONFIRM_REPLAY          ErrorCode = "ERR_ADMIN_CONFIRM_REPLAY"
	ERR_ALREADY_INITIALIZED           ErrorCode = "ERR_ALREADY_INITIALIZED"
	ERR_RESET_REQUIRED                ErrorCode = "ERR_RESET_REQUIRED"
	ERR_REINIT_REQUIRED               ErrorCode = "ERR_REINIT_REQUIRED"
)

var errorMessages = map[ErrorCode]string{
	ERR_SCHEMA:                        "control document is not valid for the frozen schema",
	ERR_LIMIT:                         "control document exceeds a frozen resource limit",
	ERR_HISTORY_FULL:                  "local control history is full",
	ERR_STORAGE_BACKPRESSURE:          "control storage cannot accept new durable state",
	ERR_CERT_INVALID:                  "client certificate is not valid",
	ERR_TLS_REVOKED:                   "certificate or binding has been revoked",
	ERR_SIGNATURE_INVALID:             "platform signature verification failed",
	ERR_UNKNOWN_KEY_ID:                "platform signing key id is unknown",
	ERR_KEY_RETIRED:                   "platform signing key is retired",
	ERR_KEY_REVOKED:                   "platform signing key is revoked",
	ERR_VERIFICATION_KEY_UNAVAILABLE:  "verification key is unavailable for this object",
	ERR_PROBE_MISMATCH:                "probe identity does not match local binding",
	ERR_IFACE_MISMATCH:                "interface does not match local binding",
	ERR_PROBE_NOT_REGISTERED:          "probe registration is not active",
	ERR_REGISTRATION_REQUIRED:         "probe registration is required",
	ERR_COMMAND_TYPE_UNSUPPORTED:      "command type or unit is unsupported",
	ERR_ACTOR_NOT_ADMIN:               "command actor is not an administrator",
	ERR_REASON_INVALID:                "reason code is invalid for this operation",
	ERR_CLOCK_SKEW:                    "command issued time is ahead of the allowed clock window",
	ERR_TIME_WINDOW:                   "control object is outside its acceptance time window",
	ERR_REVISION_ROLLBACK:             "control revision would move backwards",
	ERR_REVISION_SAME_DIFF_CONTENT:    "the same revision has different content",
	ERR_RECORD_DISAPPEARED:            "a known record disappeared without an allowed clear",
	ERR_TOMBSTONE_RESURRECTION:        "a tombstoned record was reactivated",
	ERR_COMMAND_ID_REUSE:              "a cleared command id was reused",
	ERR_DUPLICATE_CONFLICT:            "duplicate identity conflicts with existing state",
	ERR_RELEASE_TARGET_MISMATCH:       "release target does not match a stop record",
	ERR_NONCE_REPLAY:                  "command nonce was reused",
	ERR_HISTORY_MISMATCH:              "record does not match anchored history",
	ERR_CONTENT_SHA256_MISMATCH:       "command content SHA-256 does not match canonical content",
	ERR_CONTENT_MD5_MISMATCH:          "command content MD5 does not match canonical content",
	ERR_AUDIT_ACK_SIGNATURE:           "audit acknowledgement signature or schema is invalid",
	ERR_AUDIT_ACK_MISMATCH:            "audit acknowledgement does not match durable state",
	ERR_AUDIT_ACK_REPLAY:              "audit acknowledgement sequence is behind durable state",
	ERR_AUDIT_QUARANTINED:             "audit batch is permanently quarantined",
	ERR_APPLY_FAILED:                  "component did not apply the persisted state",
	ERR_DISK_WRITE:                    "durable control write failed",
	ERR_DISK_INTEGRITY:                "durable control integrity check failed",
	ERR_STATE_LOST:                    "initialized durable state is missing",
	ERR_STATE_ROLLBACK_DETECTED:       "durable state moved to an older anchored version",
	ERR_APPLIED_AUDIT_MISSING:         "applied state has no matching durable state-applied audit",
	ERR_AUDIT_TRUNCATED:               "durable audit chain is truncated or invalid",
	ERR_INTEGRITY_KEY_UNAVAILABLE:     "local integrity key is unavailable",
	ERR_INCOMPLETE_INITIALIZATION:     "initialization is incomplete",
	ERR_RESET_INCOMPLETE:              "reset and rekey prerequisites are incomplete",
	ERR_KEYRING_INVALID:               "signing keyring is invalid",
	ERR_KEYRING_INTEGRITY_FAILURE:     "signing keyring integrity check failed",
	ERR_KEYRING_ROLLBACK:              "signing keyring would move below the durable revision floor",
	ERR_REDIS:                         "discardable Redis mirror is unavailable or inconsistent",
	ERR_PLATFORM_UNREACHABLE:          "platform is unreachable",
	ERR_AUDIT_TIMEOUT:                 "audit delivery timed out",
	ERR_AUDIT_NACK:                    "platform rejected the audit acknowledgement",
	ERR_RATE_LIMITED:                  "request was rate limited",
	ERR_ADMIN_LOCKED:                  "local administrator authentication is temporarily locked",
	ERR_ADMIN_UNAUTHORIZED:            "local administrator peer is not authorized",
	ERR_ADMIN_CONFIRM_INVALID:         "administrator confirmation is missing or invalid",
	ERR_ADMIN_CONFIRM_EXPIRED:         "administrator confirmation has expired",
	ERR_ADMIN_CONFIRM_TARGET_MISMATCH: "administrator confirmation target changed",
	ERR_ADMIN_CONFIRM_REPLAY:          "administrator confirmation was already consumed",
	ERR_ALREADY_INITIALIZED:           "probe control is already initialized",
	ERR_RESET_REQUIRED:                "probe control requires reset",
	ERR_REINIT_REQUIRED:               "probe control requires root reinitialization",
}

// ValidationError preserves machine-readable code and a non-sensitive field path.
type ValidationError struct {
	Code        ErrorCode
	Message     string
	Retryable   bool
	Field       string
	DetailCode  string
	Correlation string
}

func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	if e.Field != "" {
		return fmt.Sprintf("%s: %s (%s)", e.Code, e.Message, e.Field)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func fail(code ErrorCode, field string) *ValidationError {
	msg := errorMessages[code]
	if msg == "" {
		msg = string(code)
	}
	return &ValidationError{Code: code, Message: msg, Field: field}
}

func failDetail(code ErrorCode, field, detail string) *ValidationError {
	e := fail(code, field)
	e.DetailCode = detail
	return e
}

// NewError builds a contract error carrying the frozen code and its canonical
// message. It delegates to the internal fail helper so sibling packages (for
// example internal/store) never need a private copy of the message table.
// Unknown codes keep the frozen fallback: the message is the code itself.
func NewError(code ErrorCode, field string) *ValidationError {
	return fail(code, field)
}

// NewErrorDetail is NewError plus a machine-readable detail code.
func NewErrorDetail(code ErrorCode, field, detail string) *ValidationError {
	return failDetail(code, field, detail)
}

// ErrorCodeOf reports the frozen code carried by err, unwrapping wrapped
// errors (fmt.Errorf %w, custom Unwrap). It returns "" when err is nil or
// carries no contract code. CodeOf remains the strict direct-type check used by
// the frozen wire path; ErrorCodeOf is the boundary helper for other packages.
func ErrorCodeOf(err error) ErrorCode {
	if err == nil {
		return ""
	}
	var validation *ValidationError
	if errors.As(err, &validation) && validation != nil {
		return validation.Code
	}
	return ""
}

// CodeOf extracts a frozen code from an error.
func CodeOf(err error) ErrorCode {
	if err == nil {
		return ""
	}
	if e, ok := err.(*ValidationError); ok {
		return e.Code
	}
	return ""
}

// ErrorResponse is the frozen wire error object.
type ErrorResponse struct {
	Code          ErrorCode
	Message       string
	Retryable     bool
	CorrelationID string
}

func WireError(err error, correlationID string) ErrorResponse {
	if e, ok := err.(*ValidationError); ok {
		return ErrorResponse{Code: e.Code, Message: e.Message, Retryable: e.Retryable, CorrelationID: correlationID}
	}
	return ErrorResponse{Code: ERR_SCHEMA, Message: errorMessages[ERR_SCHEMA], CorrelationID: correlationID}
}

// Frozen reason codes.
const (
	R_FALSE_POSITIVE_WEB_SCANNER = "R_FALSE_POSITIVE_WEB_SCANNER"
	R_FALSE_POSITIVE_BUSINESS    = "R_FALSE_POSITIVE_BUSINESS"
	R_ANALYST_CONFIRMED_FP       = "R_ANALYST_CONFIRMED_FP"
	R_S1_ADMIN_STOP              = "R_S1_ADMIN_STOP"
	R_S1_TEST_VERIFICATION       = "R_S1_TEST_VERIFICATION"
	R_S1_ADMIN_RELEASE           = "R_S1_ADMIN_RELEASE"
	R_S1_ADMIN_TOMBSTONE         = "R_S1_ADMIN_TOMBSTONE"
	R_S1_CONTROL_SYNC            = "R_S1_CONTROL_SYNC"
	R_S1_TOMBSTONE_SYNC          = "R_S1_TOMBSTONE_SYNC"
	R_S1_RECOVERY_SYNC           = "R_S1_RECOVERY_SYNC"
	R_S1_ADMIN_CLEAR             = "R_S1_ADMIN_CLEAR"
)

var stopReasonCodes = map[string]struct{}{
	R_FALSE_POSITIVE_WEB_SCANNER: {},
	R_FALSE_POSITIVE_BUSINESS:    {},
	R_ANALYST_CONFIRMED_FP:       {},
	R_S1_ADMIN_STOP:              {},
	R_S1_TEST_VERIFICATION:       {},
}

var releaseReasonCodes = map[string]struct{}{
	R_S1_ADMIN_RELEASE:     {},
	R_S1_TEST_VERIFICATION: {},
}

var tombstoneReasonCodes = map[string]struct{}{
	R_S1_ADMIN_TOMBSTONE:   {},
	R_S1_TEST_VERIFICATION: {},
}

var envelopeReasonCodes = map[string]struct{}{
	R_S1_CONTROL_SYNC:   {},
	R_S1_TOMBSTONE_SYNC: {},
	R_S1_RECOVERY_SYNC:  {},
	R_S1_ADMIN_CLEAR:    {},
}
