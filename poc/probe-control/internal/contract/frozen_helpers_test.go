package contract_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// This file holds test helpers shared by the frozen-vector consumers. The
// consumers are written as error-returning functions (not t.Fatalf helpers) so
// the "deleted/tampered vector section must fail" regression can assert that
// they reject a mutated clone of the frozen JSON.

func decodeAny(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func cloneAny(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return decodeAny(raw)
}

func cloneGolden(g map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	v, err := decodeAny(raw)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("clone: golden is not an object")
	}
	return m, nil
}

func goldenGet(root any, path ...any) (any, error) {
	cur := root
	for _, p := range path {
		switch key := p.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("path %v: %q is not inside an object", path, key)
			}
			v, ok := m[key]
			if !ok {
				return nil, fmt.Errorf("path %v: missing key %q", path, key)
			}
			cur = v
		case int:
			a, ok := cur.([]any)
			if !ok || key < 0 || key >= len(a) {
				return nil, fmt.Errorf("path %v: invalid array index %d", path, key)
			}
			cur = a[key]
		default:
			return nil, fmt.Errorf("path %v: unsupported key %T", path, p)
		}
	}
	return cur, nil
}

func goldenObject(root any, path ...any) (map[string]any, error) {
	v, err := goldenGet(root, path...)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("path %v: not an object (%T)", path, v)
	}
	return m, nil
}

func goldenArray(root any, path ...any) ([]any, error) {
	v, err := goldenGet(root, path...)
	if err != nil {
		return nil, err
	}
	a, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("path %v: not an array (%T)", path, v)
	}
	return a, nil
}

func goldenString(root any, path ...any) (string, error) {
	v, err := goldenGet(root, path...)
	if err != nil {
		return "", err
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("path %v: not a string (%T)", path, v)
	}
	return s, nil
}

func goldenStringList(root any, path ...any) ([]string, error) {
	a, err := goldenArray(root, path...)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(a))
	for i, raw := range a {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("path %v[%d]: not a string", path, i)
		}
		out = append(out, s)
	}
	return out, nil
}

func goldenInt64(root any, path ...any) (int64, error) {
	v, err := goldenGet(root, path...)
	if err != nil {
		return 0, err
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("path %v: not a number (%T)", path, v)
	}
	i, err := n.Int64()
	if err != nil {
		return 0, fmt.Errorf("path %v: %w", path, err)
	}
	return i, nil
}

func goldenBool(root any, path ...any) (bool, error) {
	v, err := goldenGet(root, path...)
	if err != nil {
		return false, err
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("path %v: not a bool (%T)", path, v)
	}
	return b, nil
}

func goldenNull(root any, path ...any) error {
	v, err := goldenGet(root, path...)
	if err != nil {
		return err
	}
	if v != nil {
		return fmt.Errorf("path %v: want null, got %T", path, v)
	}
	return nil
}

func parseGoldenValue(v any) (contract.Value, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return contract.Value{}, err
	}
	parsed, verr := contract.ParseStrictJSON(raw, contract.DefaultParseLimits)
	if verr != nil {
		return contract.Value{}, verr
	}
	return parsed, nil
}

func parseGoldenObjectValue(obj map[string]any) (contract.Value, error) {
	return parseGoldenValue(obj)
}

func setGoldenPath(root any, path []string, value any) (any, error) {
	clone, err := cloneGoldenLike(root)
	if err != nil {
		return nil, err
	}
	cur := clone
	for i, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("set path %v: %q is not inside an object", path, key)
		}
		if i == len(path)-1 {
			m[key] = value
			return clone, nil
		}
		next, ok := m[key]
		if !ok {
			return nil, fmt.Errorf("set path %v: missing key %q", path, key)
		}
		cur = next
	}
	return nil, fmt.Errorf("set path %v: empty path", path)
}

func cloneGoldenLike(v any) (any, error) {
	return cloneAny(v)
}

// applyInputMutation applies a frozen negative-vector "input_mutation".
func applyInputMutation(g map[string]any, vector map[string]any) (map[string]any, error) {
	base, err := goldenString(vector, "base")
	if err != nil {
		return nil, err
	}
	path := strings.Split(base, ".")
	mutation, err := goldenObject(vector, "mutation")
	if err != nil {
		return nil, err
	}
	if len(mutation) == 1 {
		if value, ok := mutation["value"]; ok {
			mutated, err := setGoldenPath(g, path, value)
			if err != nil {
				return nil, err
			}
			return mutated.(map[string]any), nil
		}
	}
	if field, ok := mutation["field"].(string); ok {
		mutated, err := setGoldenPath(g, append(append([]string{}, path...), field), mutation["replace_with"])
		if err != nil {
			return nil, err
		}
		return mutated.(map[string]any), nil
	}
	target, err := goldenObject(g, toAnyPath(path)...)
	if err != nil {
		return nil, err
	}
	replacement, err := cloneGolden(target)
	if err != nil {
		return nil, err
	}
	for field, value := range mutation {
		replacement[field] = value
	}
	mutated, err := setGoldenPath(g, path, replacement)
	if err != nil {
		return nil, err
	}
	return mutated.(map[string]any), nil
}

func toAnyPath(path []string) []any {
	out := make([]any, len(path))
	for i, p := range path {
		out[i] = p
	}
	return out
}

func codeOf(err *contract.ValidationError) contract.ErrorCode {
	if err == nil {
		return ""
	}
	return err.Code
}

func dummySignatureObject() map[string]any {
	return map[string]any{
		"alg":    "ed25519",
		"key_id": "platform-s1-2026a",
		"value":  base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
}

func expectErrorCode(err *contract.ValidationError, want string, what string) error {
	if got := string(codeOf(err)); got != want {
		return fmt.Errorf("%s: error = %q (%v), want %q", what, got, err, want)
	}
	return nil
}

// testSigner mints an in-memory ed25519 platform key so coverage tests can
// exercise real signature verification paths without private key material in
// the frozen fixture.
type testSigner struct {
	KeyID      string
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
	Keyring    contract.Keyring
}

func newTestSigner() (*testSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pub)
	entry := contract.KeyEntry{
		KeyID:             "test-platform-2026a",
		Alg:               "ed25519",
		PublicKey:         base64.StdEncoding.EncodeToString(pub),
		PublicKeyRaw:      pub,
		Status:            contract.KeyActive,
		NotBefore:         time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		FingerprintSHA256: hex.EncodeToString(sum[:]),
	}
	return &testSigner{
		KeyID:      entry.KeyID,
		PrivateKey: priv,
		PublicKey:  pub,
		Keyring: contract.Keyring{
			Schema:          contract.SchemaKeyring,
			ProbeID:         "probe-19644-01",
			IdentityEpoch:   "33333333-3333-4333-8333-333333333333",
			KeyringRevision: 1,
			Keys:            []contract.KeyEntry{entry},
		},
	}, nil
}

func (s *testSigner) signature(domain string, withoutSignature contract.Value) (map[string]any, error) {
	canon, err := contract.Canonicalize(unlessSignature(withoutSignature))
	if err != nil {
		return nil, err
	}
	message := make([]byte, 0, len(domain)+len(canon))
	message = append(message, []byte(domain)...)
	message = append(message, canon...)
	sig := ed25519.Sign(s.PrivateKey, message)
	return map[string]any{
		"alg":    "ed25519",
		"key_id": s.KeyID,
		"value":  base64.StdEncoding.EncodeToString(sig),
	}, nil
}

func unlessSignature(v contract.Value) contract.Value {
	return v.WithoutKeys("signature")
}

// signCommand recomputes content_sha256/md5 and a valid Ed25519 signature.
func (s *testSigner) signCommand(obj map[string]any) (map[string]any, error) {
	work, err := cloneGolden(obj)
	if err != nil {
		return nil, err
	}
	delete(work, "signature")
	delete(work, "content_sha256")
	delete(work, "md5")
	body, err := parseGoldenObjectValue(work)
	if err != nil {
		return nil, err
	}
	sha, verr := contract.DomainSHA256Hex(contract.DOMAIN_CONTENT_SHA256, body)
	if verr != nil {
		return nil, verr
	}
	md5Text, verr := contract.DomainMD5Hex(contract.DOMAIN_CONTENT_MD5, body)
	if verr != nil {
		return nil, verr
	}
	work["content_sha256"] = sha
	work["md5"] = md5Text
	withoutSignature, err := parseGoldenObjectValue(work)
	if err != nil {
		return nil, err
	}
	sig, err := s.signature(contract.DOMAIN_COMMAND_SIGN, withoutSignature)
	if err != nil {
		return nil, err
	}
	work["signature"] = sig
	return work, nil
}

// signEnvelope recomputes the records digest fields and the envelope signature.
func (s *testSigner) signEnvelope(obj map[string]any) (map[string]any, error) {
	work, err := cloneGolden(obj)
	if err != nil {
		return nil, err
	}
	rawRecords, ok := work["records"].([]any)
	if !ok {
		return nil, fmt.Errorf("envelope records must be an array")
	}
	records := make([]contract.Command, 0, len(rawRecords))
	normalized := make([]any, 0, len(rawRecords))
	for _, raw := range rawRecords {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("envelope record is not an object")
		}
		value, err := parseGoldenObjectValue(m)
		if err != nil {
			return nil, err
		}
		cmd, verr := contract.ParseCommandValue(value)
		if verr != nil {
			return nil, verr
		}
		records = append(records, cmd)
		normalized = append(normalized, m)
	}
	sha, md5Text, _, verr := contract.ComputeRecordsDigest(records)
	if verr != nil {
		return nil, verr
	}
	work["records"] = normalized
	work["record_count"] = len(records)
	work["records_digest_sha256"] = sha
	work["records_change_md5"] = md5Text
	delete(work, "signature")
	withoutSignature, err := parseGoldenObjectValue(work)
	if err != nil {
		return nil, err
	}
	sig, err := s.signature(contract.DOMAIN_ENVELOPE_SIGN, withoutSignature)
	if err != nil {
		return nil, err
	}
	work["signature"] = sig
	return work, nil
}

// signAuditAck signs the frozen ACK body with the test platform key.
func (s *testSigner) signAuditAck(obj map[string]any) (map[string]any, error) {
	work, err := cloneGolden(obj)
	if err != nil {
		return nil, err
	}
	delete(work, "signature")
	withoutSignature, err := parseGoldenObjectValue(work)
	if err != nil {
		return nil, err
	}
	sig, err := s.signature(contract.DOMAIN_AUDIT_ACK, withoutSignature)
	if err != nil {
		return nil, err
	}
	work["signature"] = sig
	return work, nil
}

func goldenIdentity(g map[string]any, key []byte) (contract.Identity, error) {
	obj, err := goldenObject(g, "local_files", "identity_input_without_anchor_mac")
	if err != nil {
		return contract.Identity{}, err
	}
	mac, err := goldenString(g, "local_files", "identity_mac_test_only")
	if err != nil {
		return contract.Identity{}, err
	}
	obj, err = cloneGolden(obj)
	if err != nil {
		return contract.Identity{}, err
	}
	obj["anchor_mac"] = mac
	value, err := parseGoldenObjectValue(obj)
	if err != nil {
		return contract.Identity{}, err
	}
	identity, verr := contract.ParseIdentityValue(value, key)
	if verr != nil {
		return contract.Identity{}, verr
	}
	return identity, nil
}

func canonicalMapOfValue(v contract.Value) (map[string]any, error) {
	raw := contract.MustCanonicalize(v)
	decoded, err := decodeAny(raw)
	if err != nil {
		return nil, err
	}
	m, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("value is not an object")
	}
	return m, nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sortStrings(keys)
	return keys
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func equalStringSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	left := append([]string(nil), a...)
	right := append([]string(nil), b...)
	sortStrings(left)
	sortStrings(right)
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func utcText(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
}
