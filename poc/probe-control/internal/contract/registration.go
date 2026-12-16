package contract

import "time"

type RegistrationStatusValue string

const (
	RegistrationRegistered RegistrationStatusValue = "registered"
	RegistrationPending    RegistrationStatusValue = "pending"
	RegistrationRevoked    RegistrationStatusValue = "revoked"
	RegistrationRejected   RegistrationStatusValue = "rejected"
)

type RegistrationStatus struct {
	Schema                string
	ProbeID               string
	IdentityEpoch         string
	Status                RegistrationStatusValue
	CertFingerprintSHA256 string
	RegisteredAt          *time.Time
	GeneratedAt           time.Time
	ExpiresAt             time.Time
	SigningKeyIDs         []string
	Signature             Signature
	raw                   Value
}

func (r RegistrationStatus) Value() Value            { return r.raw.Clone() }
func (r RegistrationStatus) WithoutSignature() Value { return r.raw.WithoutKeys("signature") }

func ParseRegistrationStatusValue(v Value) (RegistrationStatus, *ValidationError) {
	fields, err := exactObject(v, "registration_status", []string{
		"schema", "probe_id", "identity_epoch", "status", "cert_fingerprint_sha256",
		"registered_at", "generated_at", "expires_at", "signing_key_ids", "signature",
	})
	if err != nil {
		return RegistrationStatus{}, err
	}
	if err := requireSchema(fields, SchemaRegistrationStatus, "registration_status"); err != nil {
		return RegistrationStatus{}, err
	}
	probeID, err := stringField(fields, "probe_id", "registration_status")
	if err != nil || !isProbeID(probeID) {
		return RegistrationStatus{}, fail(ERR_SCHEMA, "registration_status.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "registration_status")
	if err != nil || !isUUIDv4(epoch) {
		return RegistrationStatus{}, fail(ERR_SCHEMA, "registration_status.identity_epoch")
	}
	statusText, err := stringField(fields, "status", "registration_status")
	if err != nil {
		return RegistrationStatus{}, err
	}
	status := RegistrationStatusValue(statusText)
	switch status {
	case RegistrationRegistered, RegistrationPending, RegistrationRevoked, RegistrationRejected:
	default:
		return RegistrationStatus{}, fail(ERR_SCHEMA, "registration_status.status")
	}
	fp, err := stringField(fields, "cert_fingerprint_sha256", "registration_status")
	if err != nil || !isHex64(fp) {
		return RegistrationStatus{}, fail(ERR_SCHEMA, "registration_status.cert_fingerprint_sha256")
	}
	registeredText, err := nullableStringField(fields, "registered_at", "registration_status")
	if err != nil {
		return RegistrationStatus{}, err
	}
	var registeredAt *time.Time
	if registeredText != nil {
		t, err := parseUTC(*registeredText, "registration_status.registered_at")
		if err != nil {
			return RegistrationStatus{}, err
		}
		registeredAt = &t
	}
	if status == RegistrationRegistered && registeredAt == nil {
		return RegistrationStatus{}, fail(ERR_SCHEMA, "registration_status.registered_at")
	}
	if status != RegistrationRegistered && registeredAt != nil {
		return RegistrationStatus{}, fail(ERR_SCHEMA, "registration_status.registered_at")
	}
	generatedText, err := stringField(fields, "generated_at", "registration_status")
	if err != nil {
		return RegistrationStatus{}, err
	}
	generated, err := parseUTC(generatedText, "registration_status.generated_at")
	if err != nil {
		return RegistrationStatus{}, err
	}
	expiresText, err := stringField(fields, "expires_at", "registration_status")
	if err != nil {
		return RegistrationStatus{}, err
	}
	expires, err := parseUTC(expiresText, "registration_status.expires_at")
	if err != nil {
		return RegistrationStatus{}, err
	}
	window := expires.Sub(generated)
	if window < time.Second || window > 300*time.Second {
		return RegistrationStatus{}, fail(ERR_TIME_WINDOW, "registration_status.expires_at")
	}
	idsVal, err := arrayField(fields, "signing_key_ids", "registration_status")
	if err != nil {
		return RegistrationStatus{}, err
	}
	if len(idsVal) < 1 || len(idsVal) > 4 {
		return RegistrationStatus{}, fail(ERR_SCHEMA, "registration_status.signing_key_ids")
	}
	ids := make([]string, 0, len(idsVal))
	seen := make(map[string]struct{}, len(idsVal))
	for _, idVal := range idsVal {
		id, ok := idVal.String()
		if !ok || !isKeyID(id) {
			return RegistrationStatus{}, fail(ERR_SCHEMA, "registration_status.signing_key_ids")
		}
		if _, dup := seen[id]; dup {
			return RegistrationStatus{}, fail(ERR_SCHEMA, "registration_status.signing_key_ids")
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sig, err := parseSignatureValue(fields["signature"], "registration_status.signature")
	if err != nil {
		return RegistrationStatus{}, err
	}
	return RegistrationStatus{
		Schema: SchemaRegistrationStatus, ProbeID: probeID, IdentityEpoch: epoch,
		Status: status, CertFingerprintSHA256: fp, RegisteredAt: registeredAt,
		GeneratedAt: generated, ExpiresAt: expires, SigningKeyIDs: ids,
		Signature: sig, raw: v.Clone(),
	}, nil
}

func ValidateRegistrationStatus(raw []byte, keys Keyring, now time.Time) (RegistrationStatus, *ValidationError) {
	v, err := ParseStrictJSON(raw, SmallParseLimits)
	if err != nil {
		return RegistrationStatus{}, err
	}
	sig, generated, err := extractEnvelopeSignature(v)
	if err != nil {
		return RegistrationStatus{}, err
	}
	if err := keys.VerifySignature(sig, DOMAIN_REGISTRATION_STATUS_SIGN, v.WithoutKeys("signature"), generated, now, true); err != nil {
		return RegistrationStatus{}, err
	}
	status, err := ParseRegistrationStatusValue(v)
	if err != nil {
		return RegistrationStatus{}, err
	}
	if now.After(status.ExpiresAt.Add(5 * time.Second)) {
		return RegistrationStatus{}, fail(ERR_TIME_WINDOW, "registration_status.expires_at")
	}
	allowed := make(map[string]struct{}, len(status.SigningKeyIDs))
	for _, id := range status.SigningKeyIDs {
		entry, ok := keys.PublicKey(id)
		if !ok {
			return RegistrationStatus{}, fail(ERR_VERIFICATION_KEY_UNAVAILABLE, "registration_status.signing_key_ids")
		}
		if entry.Status != KeyActive && entry.Status != KeyRetiring {
			return RegistrationStatus{}, fail(ERR_VERIFICATION_KEY_UNAVAILABLE, "registration_status.signing_key_ids")
		}
		if generated.Before(entry.NotBefore) {
			return RegistrationStatus{}, fail(ERR_VERIFICATION_KEY_UNAVAILABLE, "registration_status.signing_key_ids")
		}
		if entry.RetireAfter != nil && !now.Before(*entry.RetireAfter) {
			return RegistrationStatus{}, fail(ERR_VERIFICATION_KEY_UNAVAILABLE, "registration_status.signing_key_ids")
		}
		allowed[id] = struct{}{}
	}
	if _, ok := allowed[status.Signature.KeyID]; !ok {
		return RegistrationStatus{}, fail(ERR_VERIFICATION_KEY_UNAVAILABLE, "registration_status.signature.key_id")
	}
	return status, nil
}
