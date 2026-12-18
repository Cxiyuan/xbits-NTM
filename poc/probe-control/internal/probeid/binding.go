package probeid

import "time"

const (
	SchemaBinding            = "xbits.probe-control.probe-binding.v1"
	SchemaEnrollmentRequest  = "xbits.probe-control.enrollment-request.v1"
	SchemaEnrollmentResponse = "xbits.probe-control.enrollment-response.v1"
)

const (
	BindingPending  = "pending"
	BindingApproved = "approved"
	BindingRejected = "rejected"
	BindingRevoked  = "revoked"
)

// Binding is the root-only local record of the probe->platform key binding.
// It contains only public material: the private key is a separate 0600 file.
type Binding struct {
	Schema          string `json:"schema"`
	ProbeID         string `json:"probe_id"`
	KeyID           string `json:"key_id"`
	PublicKey       string `json:"public_key"`
	PublicKeySHA256 string `json:"public_key_sha256"`
	Status          string `json:"status"`
	BindingEpoch    int64  `json:"binding_epoch"`
	EnrolledAt      string `json:"enrolled_at"`
	ApprovedAt      string `json:"approved_at,omitempty"`
	ExpiresAt       string `json:"expires_at,omitempty"`
	RetireAfter     string `json:"retire_after,omitempty"`
	RevokedAt       string `json:"revoked_at,omitempty"`
}

// NewBinding builds an unapproved binding for a locally generated key.
func NewBinding(probeID string, kp KeyPair, epoch int64, now time.Time) (Binding, error) {
	if probeID == "" || epoch < 1 {
		return Binding{}, fail(CodeConfig, "binding")
	}
	pub := kp.PublicKey()
	keyID := KeyIDForPublicKey(pub)
	return Binding{
		Schema:          SchemaBinding,
		ProbeID:         probeID,
		KeyID:           keyID,
		PublicKey:       EncodePublicKey(pub),
		PublicKeySHA256: keyID,
		Status:          BindingPending,
		BindingEpoch:    epoch,
		EnrolledAt:      formatTimestamp(now),
	}, nil
}

// Validate checks the binding's public-key binding and status invariants.
func (b Binding) Validate() error {
	if b.Schema != SchemaBinding {
		return fail(CodeStateCorrupt, "binding.schema")
	}
	if b.ProbeID == "" || b.KeyID == "" || b.PublicKey == "" {
		return fail(CodeStateCorrupt, "binding.identity")
	}
	pub, err := ParsePublicKey(b.PublicKey)
	if err != nil {
		return err
	}
	fp := KeyIDForPublicKey(pub)
	if b.KeyID != fp {
		return fail(CodeKeyIDMismatch, "binding.key_id")
	}
	if b.PublicKeySHA256 != fp {
		return fail(CodeKeyIDMismatch, "binding.public_key_sha256")
	}
	if b.BindingEpoch < 1 {
		return fail(CodeStateCorrupt, "binding.binding_epoch")
	}
	if _, err := parseTimestamp(b.EnrolledAt); err != nil {
		return fail(CodeStateCorrupt, "binding.enrolled_at")
	}
	switch b.Status {
	case BindingPending, BindingRejected:
		if b.ApprovedAt != "" {
			return fail(CodeStateCorrupt, "binding.approved_at")
		}
	case BindingApproved, BindingRevoked:
		if b.ApprovedAt == "" {
			return fail(CodeStateCorrupt, "binding.approved_at")
		}
		if _, err := parseTimestamp(b.ApprovedAt); err != nil {
			return fail(CodeStateCorrupt, "binding.approved_at")
		}
	default:
		return fail(CodeStateCorrupt, "binding.status")
	}
	if b.ExpiresAt != "" {
		if _, err := parseTimestamp(b.ExpiresAt); err != nil {
			return fail(CodeStateCorrupt, "binding.expires_at")
		}
	}
	if b.RevokedAt != "" {
		if _, err := parseTimestamp(b.RevokedAt); err != nil {
			return fail(CodeStateCorrupt, "binding.revoked_at")
		}
	}
	if b.RetireAfter != "" {
		if _, err := parseTimestamp(b.RetireAfter); err != nil {
			return fail(CodeStateCorrupt, "binding.retire_after")
		}
	}
	if b.Status == BindingRevoked && b.RevokedAt == "" {
		return fail(CodeStateCorrupt, "binding.revoked_at")
	}
	if b.Status != BindingRevoked && b.RevokedAt != "" {
		return fail(CodeStateCorrupt, "binding.revoked_at")
	}
	return nil
}

// PublicKeyRaw returns the validated public key.
func (b Binding) PublicKeyRaw() ([]byte, error) {
	pub, err := ParsePublicKey(b.PublicKey)
	if err != nil {
		return nil, err
	}
	return []byte(pub), nil
}

// Approved reports whether control requests may be sent.
func (b Binding) Approved() bool { return b.Status == BindingApproved }

// SaveBinding writes the binding atomically with mode 0600.
func SaveBinding(path string, b Binding) error {
	if err := b.Validate(); err != nil {
		return err
	}
	raw, err := marshalCanonical(b)
	if err != nil {
		return failWrap(CodeStateCorrupt, "binding.marshal", err)
	}
	return atomicWriteProtected(path, raw)
}

// LoadBinding reads and validates a root-only binding document.
func LoadBinding(path string) (Binding, error) {
	raw, err := readProtectedFile(path)
	if err != nil {
		return Binding{}, err
	}
	var b Binding
	if err := decodeStrictJSON(raw, 16*1024, &b); err != nil {
		return Binding{}, err
	}
	if err := b.Validate(); err != nil {
		return Binding{}, err
	}
	return b, nil
}

// canTransitionBinding is the only allowed local status transition table. An
// approved binding is never downgraded by an unsigned enrollment response; a
// revoked binding is terminal.
func canTransitionBinding(from, to string) bool {
	switch from {
	case BindingPending:
		return to == BindingPending || to == BindingApproved || to == BindingRejected
	case BindingApproved:
		return to == BindingApproved
	case BindingRejected:
		return to == BindingRejected || to == BindingApproved
	default:
		return false
	}
}

// TransitionBinding applies a platform enrollment response only when the
// transition is contract-allowed. Unsigned approved->pending/rejected is
// rejected and leaves the approved binding untouched.
func TransitionBinding(current Binding, response EnrollmentResponse) (Binding, error) {
	if response.ProbeID != current.ProbeID || response.KeyID != current.KeyID {
		return Binding{}, fail(CodeProbeMismatch, "enrollment")
	}
	if !canTransitionBinding(current.Status, response.Status) {
		return Binding{}, failDetail(CodeEnrollRejected, "enrollment.transition", current.Status+"_to_"+response.Status)
	}
	switch response.Status {
	case BindingApproved:
		current.Status = BindingApproved
		current.ApprovedAt = response.ApprovedAt
		current.ExpiresAt = response.ExpiresAt
	case BindingPending:
		current.Status = BindingPending
		current.ApprovedAt = ""
		current.ExpiresAt = ""
	case BindingRejected:
		current.Status = BindingRejected
		current.ApprovedAt = ""
		current.ExpiresAt = ""
	default:
		return Binding{}, fail(CodeEnrollRejected, "enrollment.status")
	}
	if err := current.Validate(); err != nil {
		return Binding{}, err
	}
	return current, nil
}
