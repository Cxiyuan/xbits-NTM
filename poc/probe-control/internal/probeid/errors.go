// Package probeid implements the S1 probe control identity: a locally
// generated Ed25519 key, enrollment-token binding, per-request signatures,
// durable request-sequence high-water, TLS pinning, key rotation and
// revocation.
//
// The package is deliberately independent of HTTP transports above net/http:
// it builds and verifies the frozen request shape, but it never opens an
// inbound listener and never falls back to plaintext or a shared secret.
package probeid

import (
	"errors"
	"fmt"
	"time"
)

// Code is a stable machine-readable probe identity failure code. It is kept
// separate from the frozen control-document ErrorCode table because these are
// transport/identity failures, not document-schema failures.
type Code string

const (
	CodeConfig             Code = "probe_identity_config"
	CodeKeyGenerate        Code = "probe_key_generate"
	CodeKeyLoad            Code = "probe_key_load"
	CodeKeyPermission      Code = "probe_key_permission"
	CodeKeyMismatch        Code = "probe_key_mismatch"
	CodeSeqPersist         Code = "probe_seq_persist"
	CodeSeqReplay          Code = "probe_seq_replay"
	CodeSeqCorrupt         Code = "probe_seq_corrupt"
	CodeSeqConflict        Code = "probe_seq_conflict"
	CodeResultUnknown      Code = "probe_result_unknown"
	CodeCloneConflict      Code = "probe_clone_conflict"
	CodeInProgress         Code = "probe_in_progress"
	CodeClockSkew          Code = "probe_clock_skew"
	CodeTimestampInvalid   Code = "probe_timestamp_invalid"
	CodeTLSRequired        Code = "probe_tls_required"
	CodeTLSPinInvalid      Code = "probe_tls_pin_invalid"
	CodeTLSPinMismatch     Code = "probe_tls_pin_mismatch"
	CodeSignatureInvalid   Code = "probe_signature_invalid"
	CodeUnknownKey         Code = "probe_unknown_key"
	CodeCredentialPending  Code = "probe_credential_pending"
	CodeCredentialRejected Code = "probe_credential_rejected"
	CodeCredentialRevoked  Code = "probe_credential_revoked"
	CodeProbeMismatch      Code = "probe_probe_mismatch"
	CodeKeyIDMismatch      Code = "probe_key_id_mismatch"
	CodeRateLimited        Code = "probe_rate_limited"
	CodeBodyTooLarge       Code = "probe_body_too_large"
	CodeEndpointForbidden  Code = "probe_endpoint_forbidden"
	CodeSourceForbidden    Code = "probe_source_forbidden"
	CodeStrictParse        Code = "probe_strict_parse"
	CodeTokenInvalid       Code = "probe_enrollment_token_invalid"
	CodeTokenExpired       Code = "probe_enrollment_token_expired"
	CodeTokenUsed          Code = "probe_enrollment_token_used"
	CodeBindingEpoch       Code = "probe_binding_epoch_mismatch"
	CodeEnrollPending      Code = "probe_enrollment_pending"
	CodeEnrollRejected     Code = "probe_enrollment_rejected"
	CodeRotationInvalid    Code = "probe_rotation_invalid"
	CodeRevocationInvalid  Code = "probe_revocation_invalid"
	CodeDowngradeForbidden Code = "probe_downgrade_forbidden"
	CodeAuditFailed        Code = "probe_audit_failed"
	CodeStateCorrupt       Code = "probe_state_corrupt"
	CodeAuthSignal         Code = "probe_auth_signal"
	CodePlatformError      Code = "probe_platform_error"
)

// Error is the typed probe identity error. Messages never contain private key
// bytes, enrollment token plaintext or request signature bytes.
type Error struct {
	Code      Code
	Field     string
	Detail    string
	Retryable bool
	Err       error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Field != "" && e.Detail != "" {
		return fmt.Sprintf("%s: %s: %s", e.Code, e.Field, e.Detail)
	}
	if e.Field != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Field)
	}
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Detail)
	}
	return string(e.Code)
}

func (e *Error) Unwrap() error { return e.Err }

func fail(code Code, field string) *Error {
	return &Error{Code: code, Field: field}
}

func failDetail(code Code, field, detail string) *Error {
	return &Error{Code: code, Field: field, Detail: detail}
}

func failWrap(code Code, field string, err error) *Error {
	return &Error{Code: code, Field: field, Err: err}
}

// CodeOf extracts a probe identity Code, unwrapping wrapped errors.
func CodeOf(err error) Code {
	if err == nil {
		return ""
	}
	var target *Error
	if errors.As(err, &target) && target != nil {
		return target.Code
	}
	return ""
}

// HTTPRetryAfter returns the server Retry-After for a busy in-flight request,
// or zero when the error is not a busy signal.
func HTTPRetryAfter(err error) time.Duration {
	var busy *InProgressError
	if errors.As(err, &busy) {
		return busy.RetryAfter
	}
	return 0
}

// SeqConflictError is the N16 conflict: the same sequence was already used for
// a different signed request. The server returns 409 and tells the client the
// next durable sequence so it can resynchronise and retry once.
type SeqConflictError struct {
	NextRequestSeq uint64
}

func (e *SeqConflictError) Error() string {
	return "probe_seq_conflict: request_seq: next_request_seq"
}

func (e *SeqConflictError) Unwrap() error {
	return &Error{Code: CodeSeqConflict, Field: "request_seq"}
}
