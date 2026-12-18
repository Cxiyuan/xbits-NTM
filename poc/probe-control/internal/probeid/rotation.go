package probeid

import (
	"crypto/ed25519"
	"strings"
	"time"
)

const (
	// MinRotationOverlap is the minimum period the previous key stays usable
	// after a new key is enrolled.
	MinRotationOverlap = 30 * 24 * time.Hour

	SchemaRevocation = "xbits.probe-control.key-revocation.v1"
)

// RotationPlan is the overlap decision between two approved bindings.
type RotationPlan struct {
	Previous    Binding
	Next        Binding
	OverlapEnd  time.Time
	FirstUseEnd time.Time
}

// NewRotationPlan validates that next is a new key and starts a 30-day hard
// overlap from the rotation time. The overlap ends at the new key's first
// successful signed request or at that hard cap, whichever is earlier; it is
// never shortened to now just because the old key was approved long ago.
func NewRotationPlan(previous, next Binding, now time.Time) (RotationPlan, error) {
	if !previous.Approved() || !next.Approved() {
		return RotationPlan{}, fail(CodeRotationInvalid, "binding")
	}
	if previous.KeyID == next.KeyID {
		return RotationPlan{}, fail(CodeRotationInvalid, "key_id")
	}
	if next.BindingEpoch <= previous.BindingEpoch {
		return RotationPlan{}, fail(CodeRotationInvalid, "binding_epoch")
	}
	overlapEnd := now.Add(MinRotationOverlap)
	return RotationPlan{Previous: previous, Next: next, OverlapEnd: overlapEnd}, nil
}

// EndRotationEarly records that the new key's first successful signed request
// may end the old key's overlap early, or the 30-day overlap, whichever comes
// first.
func (p RotationPlan) EndRotationEarly(firstSuccess time.Time) time.Time {
	if firstSuccess.IsZero() {
		return p.OverlapEnd
	}
	if firstSuccess.Before(p.OverlapEnd) {
		return firstSuccess
	}
	return p.OverlapEnd
}

// RotationOutcome is the settled state after a rotation window. ReEnrollRequired
// means the new key never signed successfully before the 30-day hard cap; the
// old key retires at the cap (never at now) and the new key returns to pending
// so the console must re-enroll it.
type RotationOutcome struct {
	Previous         Binding
	Next             Binding
	ReEnrollRequired bool
}

// Settle applies the rotation window at now. A first success inside the
// window retires the old key immediately; no success by the cap retires the old
// key at the cap and returns the new key to re-enroll; before the cap the old
// key's planned retire_after is the cap. It never writes retire_after=now just
// because the old key was approved long ago.
func (p RotationPlan) Settle(now, firstSuccess time.Time) (RotationOutcome, error) {
	if p.Previous.KeyID == p.Next.KeyID {
		return RotationOutcome{}, fail(CodeRotationInvalid, "key_id")
	}
	end := p.OverlapEnd
	success := !firstSuccess.IsZero() && !firstSuccess.After(end)
	if success {
		end = firstSuccess
	}
	previous := p.Previous
	previous.RetireAfter = formatTimestamp(end)
	next := p.Next
	reEnroll := false
	if !success && !now.Before(p.OverlapEnd) {
		reEnroll = true
		next.Status = BindingPending
		next.ApprovedAt = ""
		next.ExpiresAt = ""
	}
	if err := previous.Validate(); err != nil {
		return RotationOutcome{}, err
	}
	if err := next.Validate(); err != nil {
		return RotationOutcome{}, err
	}
	return RotationOutcome{Previous: previous, Next: next, ReEnrollRequired: reEnroll}, nil
}

// ApplyRotation writes retire_after on the previous binding. It leaves the new
// binding approved. Settle is the full expiry/re-enroll-aware path.
func ApplyRotation(p RotationPlan, firstSuccess time.Time) (Binding, error) {
	previous := p.Previous
	end := p.EndRotationEarly(firstSuccess)
	previous.RetireAfter = formatTimestamp(end)
	if previous.KeyID == p.Next.KeyID {
		return Binding{}, fail(CodeRotationInvalid, "key_id")
	}
	if err := previous.Validate(); err != nil {
		return Binding{}, err
	}
	return previous, nil
}

// CanUse reports whether the binding may sign a control request at now.
func (b Binding) CanUse(now time.Time) bool {
	if !b.Approved() {
		return false
	}
	if b.RevokedAt != "" {
		return false
	}
	if b.ExpiresAt != "" {
		if exp, err := parseTimestamp(b.ExpiresAt); err == nil && !now.Before(exp) {
			return false
		}
	}
	if b.RetireAfter != "" {
		if end, err := parseTimestamp(b.RetireAfter); err == nil && !now.Before(end) {
			return false
		}
	}
	return true
}

// RevocationRequest is a signed dual-approval emergency revocation payload.
type RevocationRequest struct {
	Schema           string `json:"schema"`
	ProbeID          string `json:"probe_id"`
	KeyID            string `json:"key_id"`
	ReasonCode       string `json:"reason_code"`
	RequestedBy      string `json:"requested_by"`
	ApprovedBy       string `json:"approved_by"`
	RequestedAt      string `json:"requested_at"`
	ApprovedAt       string `json:"approved_at"`
	EndRotationEarly bool   `json:"end_rotation_early"`
}

// SignedRevocation is the platform-signed object that is the only authorized
// driver for a key revocation.
type SignedRevocation struct {
	Payload    RevocationRequest `json:"payload"`
	KeyID      string            `json:"key_id"`
	Signature  string            `json:"signature"`
	SignedTime string            `json:"signed_time"`
}

var revocationReasons = map[string]struct{}{
	"key_compromise": {}, "device_lost": {}, "device_stolen": {},
	"operator_request": {}, "rotation_complete": {}, "decommission": {},
}

// Validate checks dual approval, time order and the reason whitelist.
func (r RevocationRequest) Validate(now time.Time, skew time.Duration) error {
	if r.Schema != SchemaRevocation {
		return fail(CodeRevocationInvalid, "schema")
	}
	if r.ProbeID == "" || r.KeyID == "" {
		return fail(CodeRevocationInvalid, "identity")
	}
	if _, ok := revocationReasons[r.ReasonCode]; !ok {
		return fail(CodeRevocationInvalid, "reason_code")
	}
	if r.RequestedBy == "" || r.ApprovedBy == "" || r.RequestedBy == r.ApprovedBy {
		return failDetail(CodeRevocationInvalid, "approval", "two_distinct_approvers_required")
	}
	requested, err := parseTimestamp(r.RequestedAt)
	if err != nil {
		return fail(CodeRevocationInvalid, "requested_at")
	}
	approved, err := parseTimestamp(r.ApprovedAt)
	if err != nil {
		return fail(CodeRevocationInvalid, "approved_at")
	}
	if approved.Before(requested) {
		return fail(CodeRevocationInvalid, "approved_at")
	}
	if skew <= 0 {
		skew = 300 * time.Second
	}
	if requested.After(now.Add(skew)) || approved.After(now.Add(skew)) || requested.Before(now.Add(-skew)) {
		return fail(CodeClockSkew, "revocation")
	}
	return nil
}

func revocationCanonical(payload RevocationRequest, signedTime string) string {
	return strings.Join([]string{
		"v1",
		"key-revocation",
		payload.ProbeID,
		payload.KeyID,
		payload.ReasonCode,
		payload.RequestedBy,
		payload.ApprovedBy,
		payload.RequestedAt,
		payload.ApprovedAt,
		formatBool(payload.EndRotationEarly),
		signedTime,
	}, "\n")
}

func formatBool(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// SignRevocation builds the platform-signed revocation object.
func SignRevocation(privateKey ed25519.PrivateKey, payload RevocationRequest, signedTime time.Time) (SignedRevocation, error) {
	ts := formatTimestamp(signedTime)
	canonical := revocationCanonical(payload, ts)
	return SignedRevocation{
		Payload:    payload,
		KeyID:      KeyIDForPublicKey(privateKey.Public().(ed25519.PublicKey)),
		Signature:  SignCanonical(privateKey, canonical),
		SignedTime: ts,
	}, nil
}

// ParseSignedRevocation strictly decodes a signed revocation object. Unknown
// fields, trailing bytes and oversized bodies are rejected before verification.
func ParseSignedRevocation(data []byte, max int) (SignedRevocation, error) {
	var signed SignedRevocation
	if err := decodeStrictJSON(data, max, &signed); err != nil {
		return SignedRevocation{}, err
	}
	if signed.Payload.Schema != SchemaRevocation || signed.Signature == "" || signed.SignedTime == "" || signed.KeyID == "" {
		return SignedRevocation{}, fail(CodeRevocationInvalid, "revocation")
	}
	return signed, nil
}

// VerifySignedRevocation verifies the platform signature and the dual-approval
// payload. A 401/403 from the transport must never call this function or infer
// revocation from it.
func VerifySignedRevocation(signed SignedRevocation, platformKey ed25519.PublicKey, now time.Time, skew time.Duration) (RevocationRequest, error) {
	if !VerifyCanonicalSignature(platformKey, revocationCanonical(signed.Payload, signed.SignedTime), signed.Signature) {
		return RevocationRequest{}, fail(CodeSignatureInvalid, "revocation.signature")
	}
	if signed.KeyID != KeyIDForPublicKey(platformKey) {
		return RevocationRequest{}, fail(CodeKeyIDMismatch, "revocation.key_id")
	}
	signedAt, err := parseTimestamp(signed.SignedTime)
	if err != nil {
		return RevocationRequest{}, fail(CodeRevocationInvalid, "signed_time")
	}
	if skew <= 0 {
		skew = 300 * time.Second
	}
	if signedAt.After(now.Add(skew)) || signedAt.Before(now.Add(-skew)) {
		return RevocationRequest{}, fail(CodeClockSkew, "revocation.signed_time")
	}
	if err := signed.Payload.Validate(now, skew); err != nil {
		return RevocationRequest{}, err
	}
	return signed.Payload, nil
}

// ApplyRevocation marks only the control-plane key revoked. Capture continues
// and the local audit ledger is retained; the function does not touch either.
func ApplyRevocation(binding Binding, req RevocationRequest, now time.Time) (Binding, error) {
	if binding.ProbeID != req.ProbeID || binding.KeyID != req.KeyID {
		return Binding{}, fail(CodeProbeMismatch, "revocation")
	}
	if binding.Status != BindingApproved {
		return Binding{}, fail(CodeCredentialPending, "revocation")
	}
	binding.Status = BindingRevoked
	binding.RevokedAt = formatTimestamp(now)
	if err := binding.Validate(); err != nil {
		return Binding{}, err
	}
	return binding, nil
}
