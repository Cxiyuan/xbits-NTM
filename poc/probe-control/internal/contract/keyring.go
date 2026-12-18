package contract

import (
	"time"
)

type KeyStatus string

const (
	KeyActive   KeyStatus = "active"
	KeyRetiring KeyStatus = "retiring"
	KeyRetired  KeyStatus = "retired"
	KeyRevoked  KeyStatus = "revoked"
)

type KeyEntry struct {
	KeyID             string
	Alg               string
	PublicKey         string
	PublicKeyRaw      []byte
	Status            KeyStatus
	NotBefore         time.Time
	RetireAfter       *time.Time
	FingerprintSHA256 string
	raw               Value
}

type KeyringInput struct {
	Schema          string
	KeyringRevision int64
	Keys            []KeyEntry
	raw             Value
}

type Keyring struct {
	Schema          string
	ProbeID         string
	IdentityEpoch   string
	KeyringRevision int64
	Keys            []KeyEntry
	AnchorMAC       string
	raw             Value
}

func (k KeyEntry) Value() Value { return k.raw.Clone() }

func (in KeyringInput) Value() Value { return in.raw.Clone() }

func (k Keyring) Value() Value { return k.raw.Clone() }

func (k Keyring) WithoutAnchorMAC() Value {
	return k.raw.WithoutKeys("anchor_mac")
}

func (k Keyring) SHA256() (string, *ValidationError) {
	return DomainSHA256Hex("", k.WithoutAnchorMAC())
}

func (in KeyringInput) SHA256() (string, *ValidationError) {
	return DomainSHA256Hex("", in.raw)
}

func parseKeyStatus(s, field string) (KeyStatus, *ValidationError) {
	switch KeyStatus(s) {
	case KeyActive, KeyRetiring, KeyRetired, KeyRevoked:
		return KeyStatus(s), nil
	default:
		return "", fail(ERR_SCHEMA, field)
	}
}

func parseKeyEntries(v Value, field string) ([]KeyEntry, *ValidationError) {
	arr, ok := v.Array()
	if !ok {
		return nil, fail(ERR_SCHEMA, field)
	}
	if len(arr) < 1 || len(arr) > 64 {
		if len(arr) > 64 {
			return nil, fail(ERR_LIMIT, field)
		}
		return nil, fail(ERR_SCHEMA, field)
	}
	out := make([]KeyEntry, 0, len(arr))
	ids := make(map[string]struct{}, len(arr))
	pubs := make(map[string]struct{}, len(arr))
	fps := make(map[string]struct{}, len(arr))
	for i, item := range arr {
		f := field + "." + itoa(i)
		fields, err := exactObject(item, f, []string{
			"key_id", "alg", "public_key", "status", "not_before", "retire_after", "fingerprint_sha256",
		})
		if err != nil {
			return nil, err
		}
		keyID, err := stringField(fields, "key_id", f)
		if err != nil {
			return nil, err
		}
		if !isKeyID(keyID) {
			return nil, fail(ERR_SCHEMA, f+".key_id")
		}
		if _, dup := ids[keyID]; dup {
			return nil, fail(ERR_KEYRING_INVALID, f+".key_id")
		}
		ids[keyID] = struct{}{}
		alg, err := stringField(fields, "alg", f)
		if err != nil {
			return nil, err
		}
		if alg != "ed25519" {
			return nil, fail(ERR_KEYRING_INVALID, f+".alg")
		}
		pub, err := stringField(fields, "public_key", f)
		if err != nil {
			return nil, err
		}
		pubRaw, ok := decodeBase64Std(pub, 32)
		if !ok {
			return nil, fail(ERR_KEYRING_INVALID, f+".public_key")
		}
		if _, dup := pubs[pub]; dup {
			return nil, fail(ERR_KEYRING_INVALID, f+".public_key")
		}
		pubs[pub] = struct{}{}
		fp, err := stringField(fields, "fingerprint_sha256", f)
		if err != nil {
			return nil, err
		}
		if !isHex64(fp) || !constantHexEqual(fp, sha256HexBytes(pubRaw)) {
			return nil, fail(ERR_KEYRING_INVALID, f+".fingerprint_sha256")
		}
		if _, dup := fps[fp]; dup {
			return nil, fail(ERR_KEYRING_INVALID, f+".fingerprint_sha256")
		}
		fps[fp] = struct{}{}
		statusText, err := stringField(fields, "status", f)
		if err != nil {
			return nil, err
		}
		status, err := parseKeyStatus(statusText, f+".status")
		if err != nil {
			return nil, err
		}
		notBeforeText, err := stringField(fields, "not_before", f)
		if err != nil {
			return nil, err
		}
		notBefore, err := parseUTC(notBeforeText, f+".not_before")
		if err != nil {
			return nil, err
		}
		retireText, err := nullableStringField(fields, "retire_after", f)
		if err != nil {
			return nil, err
		}
		var retireAfter *time.Time
		if retireText != nil {
			t, err := parseUTC(*retireText, f+".retire_after")
			if err != nil {
				return nil, err
			}
			if !t.After(notBefore) {
				return nil, fail(ERR_KEYRING_INVALID, f+".retire_after")
			}
			retireAfter = &t
		}
		if status != KeyActive && retireAfter == nil {
			return nil, fail(ERR_KEYRING_INVALID, f+".retire_after")
		}
		out = append(out, KeyEntry{
			KeyID: keyID, Alg: alg, PublicKey: pub, PublicKeyRaw: pubRaw, Status: status,
			NotBefore: notBefore, RetireAfter: retireAfter, FingerprintSHA256: fp, raw: item.Clone(),
		})
	}
	return out, nil
}

func ParseKeyringInput(data []byte) (KeyringInput, *ValidationError) {
	v, err := ParseStrictJSON(data, SmallParseLimits)
	if err != nil {
		return KeyringInput{}, err
	}
	return ParseKeyringInputValue(v)
}

func ParseKeyringInputValue(v Value) (KeyringInput, *ValidationError) {
	fields, err := exactObject(v, "keyring_input", []string{"schema", "keyring_revision", "keys"})
	if err != nil {
		return KeyringInput{}, err
	}
	if err := requireSchema(fields, SchemaKeyringBootstrap, "keyring_input"); err != nil {
		return KeyringInput{}, err
	}
	rev, err := intField(fields, "keyring_revision", "keyring_input")
	if err != nil {
		return KeyringInput{}, err
	}
	if rev < 1 {
		return KeyringInput{}, fail(ERR_SCHEMA, "keyring_input.keyring_revision")
	}
	keys, err := parseKeyEntries(fields["keys"], "keyring_input.keys")
	if err != nil {
		return KeyringInput{}, err
	}
	return KeyringInput{Schema: SchemaKeyringBootstrap, KeyringRevision: rev, Keys: keys, raw: v.Clone()}, nil
}

func ParseKeyring(data []byte, integrityKey []byte) (Keyring, *ValidationError) {
	v, err := ParseStrictJSON(data, SmallParseLimits)
	if err != nil {
		return Keyring{}, err
	}
	return ParseKeyringValue(v, integrityKey)
}

func ParseKeyringValue(v Value, integrityKey []byte) (Keyring, *ValidationError) {
	fields, err := exactObject(v, "keyring", []string{
		"schema", "probe_id", "identity_epoch", "keyring_revision", "keys", "anchor_mac",
	})
	if err != nil {
		return Keyring{}, err
	}
	if err := requireSchema(fields, SchemaKeyring, "keyring"); err != nil {
		return Keyring{}, err
	}
	probeID, err := stringField(fields, "probe_id", "keyring")
	if err != nil || !isProbeID(probeID) {
		return Keyring{}, fail(ERR_SCHEMA, "keyring.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "keyring")
	if err != nil || !isUUIDv4(epoch) {
		return Keyring{}, fail(ERR_SCHEMA, "keyring.identity_epoch")
	}
	rev, err := intField(fields, "keyring_revision", "keyring")
	if err != nil || rev < 1 {
		return Keyring{}, fail(ERR_SCHEMA, "keyring.keyring_revision")
	}
	keys, err := parseKeyEntries(fields["keys"], "keyring.keys")
	if err != nil {
		return Keyring{}, err
	}
	mac, err := stringField(fields, "anchor_mac", "keyring")
	if err != nil || !isHex64(mac) {
		return Keyring{}, fail(ERR_SCHEMA, "keyring.anchor_mac")
	}
	want, macErr := DomainHMACHex(integrityKey, DOMAIN_LOCAL_FILE_MAC, v.WithoutKeys("anchor_mac"))
	if macErr != nil {
		return Keyring{}, macErr
	}
	if !constantHexEqual(mac, want) {
		return Keyring{}, fail(ERR_DISK_INTEGRITY, "keyring.anchor_mac")
	}
	return Keyring{
		Schema: SchemaKeyring, ProbeID: probeID, IdentityEpoch: epoch, KeyringRevision: rev,
		Keys: keys, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

func WrapKeyring(input KeyringInput, probeID, identityEpoch string, integrityKey []byte) (Keyring, Value, *ValidationError) {
	if !isProbeID(probeID) || !isUUIDv4(identityEpoch) {
		return Keyring{}, Value{}, fail(ERR_SCHEMA, "keyring.identity")
	}
	keys := make([]Value, 0, len(input.Keys))
	for _, k := range input.Keys {
		keys = append(keys, k.raw.Clone())
	}
	withoutMAC := ObjectValue(map[string]Value{
		"schema":           StringValue(SchemaKeyring),
		"probe_id":         StringValue(probeID),
		"identity_epoch":   StringValue(identityEpoch),
		"keyring_revision": IntValue(input.KeyringRevision),
		"keys":             ArrayValue(keys),
	})
	mac, err := DomainHMACHex(integrityKey, DOMAIN_LOCAL_FILE_MAC, withoutMAC)
	if err != nil {
		return Keyring{}, Value{}, err
	}
	raw := withoutMAC.WithField("anchor_mac", StringValue(mac))
	wrapped, err := ParseKeyringValue(raw, integrityKey)
	if err != nil {
		return Keyring{}, Value{}, err
	}
	return wrapped, raw, nil
}

func (k Keyring) PublicKey(keyID string) (KeyEntry, bool) {
	for _, e := range k.Keys {
		if e.KeyID == keyID {
			return e, true
		}
	}
	return KeyEntry{}, false
}

// ValidateNetworkKey applies the frozen key-status and key-time rules used by
// new network objects. enforceSignedClockSkew is false only for command
// records: their acceptance window has the dedicated ERR_CLOCK_SKEW priority
// and is checked separately by Command.CheckNewAcceptanceWindow.
func (k Keyring) ValidateNetworkKey(keyID string, signedAt, now time.Time, enforceSignedClockSkew bool) (KeyEntry, *ValidationError) {
	entry, ok := k.PublicKey(keyID)
	if !ok {
		return KeyEntry{}, fail(ERR_UNKNOWN_KEY_ID, "signature.key_id")
	}
	switch entry.Status {
	case KeyRetired:
		return KeyEntry{}, fail(ERR_KEY_RETIRED, "signature.key_id")
	case KeyRevoked:
		return KeyEntry{}, fail(ERR_KEY_REVOKED, "signature.key_id")
	case KeyActive, KeyRetiring:
	default:
		return KeyEntry{}, fail(ERR_VERIFICATION_KEY_UNAVAILABLE, "signature.key_id")
	}
	if signedAt.Before(entry.NotBefore) {
		return KeyEntry{}, fail(ERR_VERIFICATION_KEY_UNAVAILABLE, "signature.key_id")
	}
	if enforceSignedClockSkew && signedAt.After(now.Add(5*time.Second)) {
		return KeyEntry{}, fail(ERR_TIME_WINDOW, "signed_at")
	}
	if entry.RetireAfter != nil && !now.Before(*entry.RetireAfter) {
		return KeyEntry{}, fail(ERR_KEY_RETIRED, "signature.key_id")
	}
	return entry, nil
}

func (k Keyring) VerifySignature(sig Signature, domain string, withoutSignature Value, signedAt, now time.Time, network bool) *ValidationError {
	entry, ok := k.PublicKey(sig.KeyID)
	if !ok {
		return fail(ERR_UNKNOWN_KEY_ID, "signature.key_id")
	}
	if network {
		var keyErr *ValidationError
		entry, keyErr = k.ValidateNetworkKey(sig.KeyID, signedAt, now, true)
		if keyErr != nil {
			return keyErr
		}
	}
	preimage, err := signPreimage(domain, withoutSignature)
	if err != nil {
		return err
	}
	if !verifyEd25519(entry.PublicKeyRaw, preimage, sig.Raw) {
		return fail(ERR_SIGNATURE_INVALID, domain)
	}
	return nil
}

func (k Keyring) VerifyCurrentEnvelope(sig Signature, withoutSignature Value, signedAt, now time.Time) *ValidationError {
	return k.VerifySignature(sig, DOMAIN_ENVELOPE_SIGN, withoutSignature, signedAt, now, true)
}

func (k Keyring) VerifyHistoricalRecord(sig Signature, withoutSignature Value) *ValidationError {
	return k.VerifySignature(sig, DOMAIN_COMMAND_SIGN, withoutSignature, time.Time{}, time.Time{}, false)
}

// ValidateKeyringTransition enforces the monotonic protected-keyring rules:
// revision must increase and existing keys may only move toward retirement or
// revocation. Public key material and key identifiers are immutable.
func ValidateKeyringTransition(previous Keyring, next KeyringInput) *ValidationError {
	if next.KeyringRevision <= previous.KeyringRevision {
		return fail(ERR_KEYRING_ROLLBACK, "keyring_input.keyring_revision")
	}
	previousByID := make(map[string]KeyEntry, len(previous.Keys))
	for _, key := range previous.Keys {
		previousByID[key.KeyID] = key
	}
	for _, key := range next.Keys {
		old, existed := previousByID[key.KeyID]
		if !existed {
			continue
		}
		if old.Alg != key.Alg || old.PublicKey != key.PublicKey || old.FingerprintSHA256 != key.FingerprintSHA256 || !old.NotBefore.Equal(key.NotBefore) {
			return fail(ERR_KEYRING_INVALID, "keyring_input.keys")
		}
		if !validKeyStatusTransition(old.Status, key.Status) {
			return fail(ERR_KEYRING_INVALID, "keyring_input.keys.status")
		}
		delete(previousByID, key.KeyID)
	}
	if len(previousByID) != 0 {
		return fail(ERR_KEYRING_INVALID, "keyring_input.keys")
	}
	return nil
}

func validKeyStatusTransition(from, to KeyStatus) bool {
	switch from {
	case KeyActive:
		return to == KeyActive || to == KeyRetiring || to == KeyRetired || to == KeyRevoked
	case KeyRetiring:
		return to == KeyRetiring || to == KeyRetired || to == KeyRevoked
	case KeyRetired, KeyRevoked:
		return from == to
	default:
		return false
	}
}

// ValidateKeyringRevisionFloor checks a candidate keyring against the durable
// revision/hash anchor. A lower revision is rollback; the same revision with a
// different hash is an integrity failure.
func ValidateKeyringRevisionFloor(revision int64, sha256Hex string, anchoredRevision int64, anchoredSHA256 string) *ValidationError {
	if revision < anchoredRevision {
		return fail(ERR_KEYRING_ROLLBACK, "keyring.keyring_revision")
	}
	if revision == anchoredRevision && anchoredSHA256 != "" && !constantHexEqual(sha256Hex, anchoredSHA256) {
		return fail(ERR_KEYRING_INTEGRITY_FAILURE, "keyring.keyring_sha256")
	}
	return nil
}
