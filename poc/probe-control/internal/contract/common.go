package contract

import (
	"encoding/base64"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SchemaCommand            = "xbits.probe-control.command.v1"
	SchemaEnvelope           = "xbits.probe-control.desired-state.v1"
	SchemaSummary            = "xbits.probe-control.summary.v1"
	SchemaRegistrationStatus = "xbits.probe-control.registration-status.v1"
	SchemaAuditEvent         = "xbits.probe-control.audit-event.v1"
	SchemaAuditBatch         = "xbits.probe-control.audit-batch.v1"
	SchemaAuditAck           = "xbits.probe-control.audit-ack.v1"
	SchemaAdminRequest       = "xbits.probe-control.admin-request.v1"
	SchemaAdminBinding       = "xbits.probe-control.admin-challenge-binding.v1"
	SchemaKeyringBootstrap   = "xbits.probe-control.signing-keyring-input.v1"
	SchemaKeyring            = "xbits.probe-control.signing-keyring.v1"
	SchemaIdentity           = "xbits.probe-control.identity.v1"
	SchemaProgress           = "xbits.probe-control.progress.v1"
	SchemaStateFile          = "xbits.probe-control.state-file.v1"
	SchemaHistory            = "xbits.probe-control.history.v1"
	SchemaApplied            = "xbits.probe-control.applied.v1"
	SchemaOutbox             = "xbits.probe-control.outbox.v1"
	SchemaQuarantine         = "xbits.probe-control.quarantine.v1"
	SchemaAlerts             = "xbits.probe-control.alerts.v1"
	SchemaTxn                = "xbits.probe-control.txn.v1"
	SchemaResetMarker        = "xbits.probe-control.reset-marker.v1"
	SchemaAckTxn             = "xbits.probe-control.ack-txn.v1"
	SchemaKeyringTxn         = "xbits.probe-control.keyring-txn.v1"
	SchemaInitSwap           = "xbits.probe-control.init-swap.v1"
	SchemaRecoveryReceipt    = "xbits.probe-control.recovery-receipt.v1"
	SchemaEvidenceManifest   = "xbits.probe-control.evidence-manifest.v1"
	SchemaRecoveryTxn        = "xbits.probe-control.recovery-txn.v1"
	SchemaStatus             = "xbits.probe-control.status.v1"
	SchemaGatewayRequest     = "xbits.probe-control.gateway-request.v1"
	SchemaGatewayReply       = "xbits.probe-control.gateway-reply.v1"
	SchemaTTLPolicy          = "xbits.probe-control.ttl-policy.v1"
)

var (
	uuidV4Re      = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
	commandHexRe  = regexp.MustCompile("^cmd-[0-9a-f]{32}$")
	hex32Re       = regexp.MustCompile("^[0-9a-f]{32}$")
	hex64Re       = regexp.MustCompile("^[0-9a-f]{64}$")
	keyIDRe       = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,64}$")
	probeIDRe     = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,128}$")
	ifaceRe       = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,64}$")
	analysisRefRe = regexp.MustCompile("^[A-Za-z0-9._:/#-]{1,256}$")
	detailCodeRe  = regexp.MustCompile("^[A-Z0-9_]{1,64}$")
	protocolRe    = regexp.MustCompile("^[a-z0-9_-]+$")
)

type Actor struct {
	Subject string
	Role    string
}

type Signature struct {
	Alg   string
	KeyID string
	Value string
	Raw   []byte
}

func actorValue(a Actor) Value {
	return ObjectValue(map[string]Value{
		"role":    StringValue(a.Role),
		"subject": StringValue(a.Subject),
	})
}

func signatureValue(s Signature) Value {
	return ObjectValue(map[string]Value{
		"alg":    StringValue(s.Alg),
		"key_id": StringValue(s.KeyID),
		"value":  StringValue(s.Value),
	})
}

func exactObject(v Value, field string, required []string, optional ...string) (map[string]Value, *ValidationError) {
	fields, ok := v.Fields()
	if !ok {
		return nil, fail(ERR_SCHEMA, field)
	}
	allowed := make(map[string]struct{}, len(required)+len(optional))
	for _, k := range required {
		allowed[k] = struct{}{}
		if _, present := fields[k]; !present {
			return nil, fail(ERR_SCHEMA, field+"."+k)
		}
	}
	for _, k := range optional {
		allowed[k] = struct{}{}
	}
	for k := range fields {
		if _, ok := allowed[k]; !ok {
			return nil, fail(ERR_SCHEMA, field+"."+k)
		}
	}
	return fields, nil
}

func stringField(fields map[string]Value, key, field string) (string, *ValidationError) {
	v, ok := fields[key]
	if !ok {
		return "", fail(ERR_SCHEMA, field+"."+key)
	}
	s, ok := v.String()
	if !ok {
		return "", fail(ERR_SCHEMA, field+"."+key)
	}
	return s, nil
}

func intField(fields map[string]Value, key, field string) (int64, *ValidationError) {
	v, ok := fields[key]
	if !ok {
		return 0, fail(ERR_SCHEMA, field+"."+key)
	}
	n, ok := v.Int()
	if !ok {
		return 0, fail(ERR_SCHEMA, field+"."+key)
	}
	return n, nil
}

func boolField(fields map[string]Value, key, field string) (bool, *ValidationError) {
	v, ok := fields[key]
	if !ok {
		return false, fail(ERR_SCHEMA, field+"."+key)
	}
	b, ok := v.Bool()
	if !ok {
		return false, fail(ERR_SCHEMA, field+"."+key)
	}
	return b, nil
}

func nullableStringField(fields map[string]Value, key, field string) (*string, *ValidationError) {
	v, ok := fields[key]
	if !ok {
		return nil, fail(ERR_SCHEMA, field+"."+key)
	}
	if v.IsNull() {
		return nil, nil
	}
	s, ok := v.String()
	if !ok {
		return nil, fail(ERR_SCHEMA, field+"."+key)
	}
	return &s, nil
}

func nullableIntField(fields map[string]Value, key, field string) (*int64, *ValidationError) {
	v, ok := fields[key]
	if !ok {
		return nil, fail(ERR_SCHEMA, field+"."+key)
	}
	if v.IsNull() {
		return nil, nil
	}
	n, ok := v.Int()
	if !ok {
		return nil, fail(ERR_SCHEMA, field+"."+key)
	}
	return &n, nil
}

func arrayField(fields map[string]Value, key, field string) ([]Value, *ValidationError) {
	v, ok := fields[key]
	if !ok {
		return nil, fail(ERR_SCHEMA, field+"."+key)
	}
	a, ok := v.Array()
	if !ok {
		return nil, fail(ERR_SCHEMA, field+"."+key)
	}
	return a, nil
}

func objectField(fields map[string]Value, key, field string) (Value, *ValidationError) {
	v, ok := fields[key]
	if !ok || v.Kind() != KindObject {
		return Value{}, fail(ERR_SCHEMA, field+"."+key)
	}
	return v, nil
}

func requireSchema(fields map[string]Value, want, field string) *ValidationError {
	got, err := stringField(fields, "schema", field)
	if err != nil {
		return err
	}
	if got != want {
		return fail(ERR_SCHEMA, field+".schema")
	}
	return nil
}

func isUUIDv4(s string) bool { return uuidV4Re.MatchString(s) }
func isCommandID(s string) bool {
	return uuidV4Re.MatchString(s) || commandHexRe.MatchString(s)
}
func isHex64(s string) bool   { return hex64Re.MatchString(s) }
func isHex32(s string) bool   { return hex32Re.MatchString(s) }
func isProbeID(s string) bool { return probeIDRe.MatchString(s) }
func isIface(s string) bool   { return ifaceRe.MatchString(s) }
func isKeyID(s string) bool   { return keyIDRe.MatchString(s) }

func isNonce(s string) bool {
	if len(s) < 16 || len(s) > 64 {
		return false
	}
	if hex32Re.MatchString(s) || isLowerHex(s) {
		return true
	}
	for _, c := range s {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '=' {
			continue
		}
		return false
	}
	trimmed := strings.TrimRight(s, "=")
	if len(trimmed) == 0 {
		return false
	}
	if _, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil {
		return true
	}
	_, err := base64.URLEncoding.DecodeString(s)
	return err == nil
}

func isLowerHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

const utcSecondLayout = "2006-01-02T15:04:05Z"

func parseUTC(s, field string) (time.Time, *ValidationError) {
	t, err := time.Parse(utcSecondLayout, s)
	if err != nil || t.Format(utcSecondLayout) != s {
		return time.Time{}, fail(ERR_SCHEMA, field)
	}
	return t.UTC(), nil
}

func formatUTC(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(utcSecondLayout)
}

// validateReasonText enforces the frozen free-text baseline (1..256 runes, no
// NUL/DEL/C0 controls).
//
// Registered limitation (P2): reason text is operator-supplied free text and is
// deliberately not scanned for secret-looking patterns (tokens, private keys,
// passwords) by the P1 contract layer. P2 must reject such material before it
// is persisted or audited, so a reason can never leak a credential into durable
// state; that write-path check is tracked as a P2 blocker and is not silently
// assumed to exist here.
func validateReasonText(s, field string) *ValidationError {
	if n := utf8.RuneCountInString(s); n < 1 || n > 256 {
		return fail(ERR_SCHEMA, field)
	}
	for _, r := range s {
		if r == 0 || r == 0x7f || (r >= 0x00 && r <= 0x1f) {
			return fail(ERR_SCHEMA, field)
		}
	}
	return nil
}

func validateDetailCode(s *string, field string) *ValidationError {
	if s == nil {
		return nil
	}
	if !detailCodeRe.MatchString(*s) {
		return fail(ERR_SCHEMA, field)
	}
	return nil
}

func parseActorValue(v Value, field string) (Actor, *ValidationError) {
	fields, err := exactObject(v, field, []string{"role", "subject"})
	if err != nil {
		return Actor{}, err
	}
	role, err := stringField(fields, "role", field)
	if err != nil {
		return Actor{}, err
	}
	if role != "admin" {
		return Actor{}, fail(ERR_ACTOR_NOT_ADMIN, field+".role")
	}
	subject, err := stringField(fields, "subject", field)
	if err != nil {
		return Actor{}, err
	}
	if !strings.HasPrefix(subject, "admin:") && !strings.HasPrefix(subject, "user:") {
		return Actor{}, fail(ERR_SCHEMA, field+".subject")
	}
	rest := subject[strings.IndexByte(subject, ':')+1:]
	if len([]rune(rest)) < 1 || len([]rune(rest)) > 120 || utf8.RuneCountInString(subject) > 128 {
		return Actor{}, fail(ERR_SCHEMA, field+".subject")
	}
	for _, r := range rest {
		if r == 0 || r == 0x7f || (r >= 0x00 && r <= 0x1f) {
			return Actor{}, fail(ERR_SCHEMA, field+".subject")
		}
	}
	return Actor{Subject: subject, Role: role}, nil
}

func parseSignatureValue(v Value, field string) (Signature, *ValidationError) {
	fields, err := exactObject(v, field, []string{"alg", "key_id", "value"})
	if err != nil {
		return Signature{}, err
	}
	alg, err := stringField(fields, "alg", field)
	if err != nil {
		return Signature{}, err
	}
	if alg != "ed25519" {
		return Signature{}, fail(ERR_SCHEMA, field+".alg")
	}
	keyID, err := stringField(fields, "key_id", field)
	if err != nil {
		return Signature{}, err
	}
	if !isKeyID(keyID) {
		return Signature{}, fail(ERR_SCHEMA, field+".key_id")
	}
	val, err := stringField(fields, "value", field)
	if err != nil {
		return Signature{}, err
	}
	raw, ok := decodeBase64Std(val, 64)
	if !ok {
		return Signature{}, fail(ERR_SCHEMA, field+".value")
	}
	return Signature{Alg: alg, KeyID: keyID, Value: val, Raw: raw}, nil
}

func sortedKeys(m map[string]Value) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func recordDigestValue(records []Command) Value {
	arr := make([]Value, 0, len(records))
	for _, r := range records {
		arr = append(arr, ObjectValue(map[string]Value{
			"command_id":     StringValue(r.CommandID),
			"content_sha256": StringValue(r.ContentSHA256),
			"revision":       IntValue(r.Revision),
			"tombstone":      BoolValue(r.Tombstone),
		}))
	}
	return ArrayValue(arr)
}

func removeFields(v Value, keys ...string) Value {
	return v.WithoutKeys(keys...)
}

func needStringNonEmpty(s, field string) *ValidationError {
	if s == "" {
		return fail(ERR_SCHEMA, field)
	}
	return nil
}

func protocolOK(s string) bool { return protocolRe.MatchString(s) }

func itoa(n int) string { return strconv.Itoa(n) }
