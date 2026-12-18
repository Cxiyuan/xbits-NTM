package contract_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

const frozenGoldenSHA256 = "f8068b83e3f5170efcbaa3bbb820e9c90d4626204d74194dfa17befdc5b31bf6"

func decodeJSON(t *testing.T, raw []byte) any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	return v
}

func loadGolden(t *testing.T) map[string]any {
	t.Helper()
	raw := contracttest.GoldenVectors()
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != frozenGoldenSHA256 {
		t.Fatalf("golden sha256 = %s, want %s", got, frozenGoldenSHA256)
	}
	v, ok := decodeJSON(t, raw).(map[string]any)
	if !ok {
		t.Fatal("golden root is not an object")
	}
	return v
}

func at(t *testing.T, root any, path ...any) any {
	t.Helper()
	cur := root
	for _, p := range path {
		switch x := p.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				t.Fatalf("path %v: %.40s is not an object", path, fmt.Sprint(cur))
			}
			cur, ok = m[x]
			if !ok {
				t.Fatalf("path %v: missing %q", path, x)
			}
		case int:
			a, ok := cur.([]any)
			if !ok || x < 0 || x >= len(a) {
				t.Fatalf("path %v: invalid array index %d", path, x)
			}
			cur = a[x]
		default:
			t.Fatalf("path %v: unsupported key %T", path, p)
		}
	}
	return cur
}

func valueFromAny(t *testing.T, v any) contract.Value {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal test value: %v", err)
	}
	parsed, verr := contract.ParseStrictJSON(raw, contract.DefaultParseLimits)
	if verr != nil {
		t.Fatalf("parse test value: %v", verr)
	}
	return parsed
}

func valueAt(t *testing.T, root any, path ...any) contract.Value {
	t.Helper()
	return valueFromAny(t, at(t, root, path...))
}

func cloneMap(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out, ok := decodeJSON(t, b).(map[string]any)
	if !ok {
		t.Fatalf("clone: not object")
	}
	return out
}

func stringAt(t *testing.T, root any, path ...any) string {
	t.Helper()
	s, ok := at(t, root, path...).(string)
	if !ok {
		t.Fatalf("path %v is not string", path)
	}
	return s
}

func intAt(t *testing.T, root any, path ...any) int64 {
	t.Helper()
	n, ok := at(t, root, path...).(json.Number)
	if !ok {
		t.Fatalf("path %v is not number", path)
	}
	v, err := n.Int64()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func requireCode(t *testing.T, got *contract.ValidationError, want contract.ErrorCode) {
	t.Helper()
	if got == nil {
		t.Fatalf("validation succeeded, want %s", want)
	}
	if got.Code != want {
		t.Fatalf("error code = %s, want %s (%v)", got.Code, want, got)
	}
}

func requireOK(t *testing.T, err *contract.ValidationError) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func preimageSHA(t *testing.T, domain string, withoutSignature contract.Value) string {
	t.Helper()
	canon, err := contract.Canonicalize(withoutSignature)
	if err != nil {
		t.Fatal(err)
	}
	return sha256Hex(append([]byte(domain), canon...))
}

func dummySignature(keyID string) contract.Value {
	return contract.ObjectValue(map[string]contract.Value{
		"alg":    contract.StringValue("ed25519"),
		"key_id": contract.StringValue(keyID),
		"value":  contract.StringValue(base64.StdEncoding.EncodeToString(make([]byte, 64))),
	})
}

func TestFrozenGoldenAndDomains(t *testing.T) {
	g := loadGolden(t)
	domains, ok := at(t, g, "domains").(map[string]any)
	if !ok || len(domains) != 16 {
		t.Fatalf("domains: got %T with %d entries", at(t, g, "domains"), len(domains))
	}
	for name, raw := range domains {
		want, _ := raw.(string)
		got, ok := contract.Domain(name)
		if !ok || got != want {
			t.Errorf("domain %q = %q/%v, want %q", name, got, ok, want)
		}
		if !strings.HasSuffix(got, "\n") {
			t.Errorf("domain %q lacks trailing LF", name)
		}
	}
}

func TestFrozenCommands(t *testing.T) {
	g := loadGolden(t)
	cmds := at(t, g, "commands").(map[string]any)
	for name := range cmds {
		t.Run(name, func(t *testing.T) {
			unsigned := cloneMap(t, at(t, g, "commands", name, "input"))
			unsigned["signature"] = map[string]any{
				"alg": "ed25519", "key_id": "platform-s1-2026a",
				"value": base64.StdEncoding.EncodeToString(make([]byte, 64)),
			}
			cmd, err := contract.ParseCommandValue(valueFromAny(t, unsigned))
			requireOK(t, err)
			bodyCanon := contract.MustCanonicalize(cmd.BodyValue())
			if got, want := sha256Hex(bodyCanon), stringAt(t, g, "commands", name, "signed_without_signature", "canonical_body_sha256"); got != want {
				t.Fatalf("canonical body sha = %s, want %s", got, want)
			}
			if got, want := stringAt(t, g, "commands", name, "signed_without_signature", "content_sha256"), cmd.ContentSHA256; got != want {
				t.Fatalf("content sha = %s, want %s", cmd.ContentSHA256, want)
			}
			if got, want := stringAt(t, g, "commands", name, "signed_without_signature", "md5"), cmd.MD5; got != want {
				t.Fatalf("md5 = %s, want %s", cmd.MD5, want)
			}
			preimage := append([]byte(contract.DOMAIN_COMMAND_SIGN), contract.MustCanonicalize(cmd.WithoutSignature())...)
			if got, want := sha256Hex(preimage), stringAt(t, g, "commands", name, "signed_without_signature", "canonical_without_signature_sha256"); got != want {
				t.Fatalf("signed preimage sha = %s, want %s", got, want)
			}
			if got, want := int64(len(preimage)), intAt(t, g, "commands", name, "signed_without_signature", "signed_preimage_length"); got != want {
				t.Fatalf("signed preimage length = %d, want %d", got, want)
			}
		})
	}
}

func TestFrozenRecordsDigest(t *testing.T) {
	g := loadGolden(t)
	cases := at(t, g, "records_digest").(map[string]any)
	for name := range cases {
		t.Run(name, func(t *testing.T) {
			digest := valueAt(t, g, "records_digest", name, "records")
			sha, err := contract.DomainSHA256Hex(contract.DOMAIN_RECORDS_DIGEST, digest)
			requireOK(t, err)
			md5Text, err := contract.DomainMD5Hex(contract.DOMAIN_RECORDS_CHANGE_MD5, digest)
			requireOK(t, err)
			if sha != stringAt(t, g, "records_digest", name, "records_digest_sha256") {
				t.Fatalf("sha = %s", sha)
			}
			if md5Text != stringAt(t, g, "records_digest", name, "records_change_md5") {
				t.Fatalf("md5 = %s", md5Text)
			}
			if got := contract.MustCanonicalize(digest); sha256Hex(got) != stringAt(t, g, "records_digest", name, "canonical_records_sha256") {
				t.Fatalf("canonical digest array hash = %s", sha256Hex(got))
			}
		})
	}
}

func TestFrozenEnvelopeSummaryRegistrationPreimages(t *testing.T) {
	g := loadGolden(t)
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	keyring := parseGoldenKeyring(t, g, "keyring")
	for _, name := range []string{"multi", "empty_clear"} {
		t.Run("envelope_"+name, func(t *testing.T) {
			env := valueAt(t, g, "envelopes", name, "input_without_signature")
			got := preimageSHA(t, contract.DOMAIN_ENVELOPE_SIGN, env)
			if want := stringAt(t, g, "envelopes", name, "signed_preimage_sha256"); got != want {
				t.Fatalf("preimage sha = %s, want %s", got, want)
			}
			// Golden preimage objects intentionally omit nested command
			// signatures. Add syntactically valid placeholders to exercise the
			// strict envelope/command schemas; cryptographic verification is
			// covered by the key-lifecycle vectors.
			rawEnv := cloneMap(t, at(t, g, "envelopes", name, "input_without_signature"))
			for _, rec := range rawEnv["records"].([]any) {
				rec.(map[string]any)["signature"] = map[string]any{
					"alg": "ed25519", "key_id": "platform-s1-2026a",
					"value": base64.StdEncoding.EncodeToString(make([]byte, 64)),
				}
			}
			rawEnv["signature"] = map[string]any{
				"alg": "ed25519", "key_id": "platform-s1-2026a",
				"value": base64.StdEncoding.EncodeToString(make([]byte, 64)),
			}
			parsed, err := contract.ParseDesiredStateValue(valueFromAny(t, rawEnv))
			requireOK(t, err)
			if got := len(parsed.Records); got != int(intAt(t, g, "envelopes", name, "input_without_signature", "record_count")) {
				t.Fatalf("record count = %d", got)
			}
		})
	}
	t.Run("summary", func(t *testing.T) {
		input := valueAt(t, g, "summary", "input")
		preimage := append([]byte(contract.DOMAIN_SUMMARY_SIGN), contract.MustCanonicalize(input)...)
		if got, want := len(preimage), int(intAt(t, g, "summary", "signed_preimage_length")); got != want {
			t.Fatalf("summary preimage length = %d, want %d", got, want)
		}
		if got, want := sha256Hex(preimage), stringAt(t, g, "summary", "signed_preimage_sha256"); got != want {
			t.Fatalf("summary preimage sha = %s, want %s", got, want)
		}
		signed := input.WithField("signature", dummySignature("platform-s1-2026a"))
		_, err := contract.ParseSummaryValue(signed)
		requireOK(t, err)
	})
	t.Run("registration_status", func(t *testing.T) {
		input := valueAt(t, g, "registration_status", "input_without_signature")
		preimage := append([]byte(contract.DOMAIN_REGISTRATION_STATUS_SIGN), contract.MustCanonicalize(input)...)
		if got, want := len(preimage), int(intAt(t, g, "registration_status", "signed_preimage_length")); got != want {
			t.Fatalf("registration preimage length = %d, want %d", got, want)
		}
		if got, want := sha256Hex(preimage), stringAt(t, g, "registration_status", "signed_preimage_sha256"); got != want {
			t.Fatalf("registration preimage sha = %s, want %s", got, want)
		}
		signed := input.WithField("signature", dummySignature("platform-s1-2026a"))
		_, err := contract.ParseRegistrationStatusValue(signed)
		requireOK(t, err)
		_ = keyring
		_ = now
	})
}

func parseGoldenKeyring(t *testing.T, g map[string]any, path string) contract.Keyring {
	t.Helper()
	input := valueAt(t, g, path, "protected_input_without_anchor_mac")
	raw := input.WithField("anchor_mac", contract.StringValue(stringAt(t, g, path, "anchor_mac_test_only")))
	k, err := contract.ParseKeyringValue(raw, contracttest.PublicTestOnlyIntegrityKey())
	requireOK(t, err)
	return k
}

func TestFrozenKeyringAndLocalMACFiles(t *testing.T) {
	g := loadGolden(t)
	k := parseGoldenKeyring(t, g, "keyring")
	if _, err := contract.ParseKeyringInputValue(valueAt(t, g, "keyring", "bootstrap_input")); err != nil {
		t.Fatalf("bootstrap keyring: %v", err)
	}
	if got, want := k.KeyringRevision, int64(1); got != want {
		t.Fatalf("keyring revision = %d", got)
	}
	if got, want := k.AnchorMAC, stringAt(t, g, "keyring", "anchor_mac_test_only"); got != want {
		t.Fatalf("anchor mac = %s, want %s", got, want)
	}
	key := contracttest.PublicTestOnlyIntegrityKey()
	checks := []struct {
		name     string
		parse    func(contract.Value) *contract.ValidationError
		shaField string
	}{
		{"identity", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseIdentityValue(v, key)
			return e
		}, ""},
		{"progress", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseProgressValue(v, key)
			return e
		}, ""},
		{"history", func(v contract.Value) *contract.ValidationError { _, e := contract.ParseHistoryValue(v, key); return e }, "history_sha256"},
		{"ack_txn", func(v contract.Value) *contract.ValidationError { _, e := contract.ParseAckTxnValue(v, key); return e }, ""},
		{"reset_marker", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseResetMarkerValue(v, key)
			return e
		}, ""},
		{"keyring_txn", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseKeyringTxnValue(v, key)
			return e
		}, ""},
		{"init_swap", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseInitSwapValue(v, key)
			return e
		}, ""},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			base := valueAt(t, g, "local_files", tc.name+"_input_without_anchor_mac")
			mac := stringAt(t, g, "local_files", tc.name+"_mac_test_only")
			v := base.WithField("anchor_mac", contract.StringValue(mac))
			requireOK(t, tc.parse(v))
			if tc.shaField != "" {
				got := sha256Hex(contract.MustCanonicalize(base))
				if want := stringAt(t, g, "local_files", tc.shaField); got != want {
					t.Fatalf("sha = %s, want %s", got, want)
				}
			}
		})
	}
	for _, name := range []string{"history_after_apply", "progress_after_ack"} {
		t.Run(name, func(t *testing.T) {
			base := valueAt(t, g, "local_files", name+"_input_without_anchor_mac")
			mac := stringAt(t, g, "local_files", name+"_mac_test_only")
			v := base.WithField("anchor_mac", contract.StringValue(mac))
			if name == "history_after_apply" {
				_, err := contract.ParseHistoryValue(v, key)
				requireOK(t, err)
				if got, want := sha256Hex(contract.MustCanonicalize(base)), stringAt(t, g, "local_files", name+"_sha256"); got != want {
					t.Fatalf("history sha = %s, want %s", got, want)
				}
			} else {
				_, err := contract.ParseProgressValue(v, key)
				requireOK(t, err)
			}
		})
	}
}

func TestFrozenAuditEventsBatchAndACKDigest(t *testing.T) {
	g := loadGolden(t)
	key := contracttest.PublicTestOnlyIntegrityKey()
	var events []contract.AuditEvent
	for name, raw := range at(t, g, "audit_events").(map[string]any) {
		t.Run(name, func(t *testing.T) {
			obj := cloneMap(t, at(t, raw, "input_without_hash_mac"))
			obj["event_hash"] = stringAt(t, g, "audit_events", name, "event_hash")
			obj["event_mac"] = stringAt(t, g, "audit_events", name, "event_mac_test_only")
			e, err := contract.ParseAuditEventValue(valueFromAny(t, obj), true)
			requireOK(t, err)
			requireOK(t, contract.VerifyAuditEventMAC(e, key))
			if got, want := e.EventHash, stringAt(t, g, "audit_events", name, "event_hash"); got != want {
				t.Fatalf("event hash = %s, want %s", got, want)
			}
			events = append(events, e)
		})
	}
	if len(events) != 3 {
		t.Fatalf("events = %d", len(events))
	}
	// Map iteration is random; validate the known golden chain through explicit event names instead.
	var chain []contract.AuditEvent
	for _, name := range []string{"genesis_admin_init", "second_applied", "third_ack"} {
		obj := cloneMap(t, at(t, g, "audit_events", name, "input_without_hash_mac"))
		obj["event_hash"] = stringAt(t, g, "audit_events", name, "event_hash")
		obj["event_mac"] = stringAt(t, g, "audit_events", name, "event_mac_test_only")
		e, err := contract.ParseAuditEventValue(valueFromAny(t, obj), true)
		requireOK(t, err)
		chain = append(chain, e)
	}
	head, err := contract.ValidateAuditChain(chain, key, stringAt(t, g, "audit_events", "genesis_admin_init", "input_without_hash_mac", "probe_id"), stringAt(t, g, "audit_events", "genesis_admin_init", "input_without_hash_mac", "identity_epoch"), 3)
	requireOK(t, err)
	if head.LastSeq != 3 || head.LastEventHash != chain[2].EventHash {
		t.Fatalf("bad chain head: %+v", head)
	}
	batch := cloneMap(t, at(t, g, "audit_batch", "input_without_batch_digest"))
	batch["batch_digest_sha256"] = stringAt(t, g, "audit_batch", "batch_digest_sha256")
	parsedBatch, err := contract.ParseAuditBatchValue(valueFromAny(t, batch))
	requireOK(t, err)
	if parsedBatch.BatchDigestSHA256 != stringAt(t, g, "audit_batch", "batch_digest_sha256") {
		t.Fatal("batch digest mismatch")
	}
	ackInput := valueAt(t, g, "audit_ack", "input_without_signature")
	ackPreimage := append([]byte(contract.DOMAIN_AUDIT_ACK), contract.MustCanonicalize(ackInput)...)
	if got, want := len(ackPreimage), int(intAt(t, g, "audit_ack", "signed_preimage_length")); got != want {
		t.Fatalf("ack preimage len = %d, want %d", got, want)
	}
	if got, want := sha256Hex(ackPreimage), stringAt(t, g, "audit_ack", "signed_preimage_sha256"); got != want {
		t.Fatalf("ack preimage sha = %s, want %s", got, want)
	}
	digest, err := contract.AckFieldsDigest(ackInput)
	requireOK(t, err)
	if want := stringAt(t, g, "audit_ack", "ack_fields_digest_sha256"); digest != want {
		t.Fatalf("ack fields digest = %s, want %s", digest, want)
	}
}

func TestFrozenRecoveryStructures(t *testing.T) {
	g := loadGolden(t)
	rec := struct {
		receipt  any
		manifest any
		txn      any
		swap     any
	}{
		receipt:  at(t, g, "recovery", "receipt"),
		manifest: at(t, g, "recovery", "manifest"),
		txn:      at(t, g, "recovery", "recovery_txn"),
		swap:     at(t, g, "recovery", "init_swap"),
	}
	r, err := contract.ParseRecoveryReceiptValue(valueFromAny(t, rec.receipt))
	requireOK(t, err)
	manifestRaw := append([]byte(stringAt(t, g, "recovery", "manifest_raw_jcs_lf")), 0)
	manifestRaw = manifestRaw[:len(manifestRaw)-1]
	manifest, rawSHA, err := contract.ParseEvidenceManifestBytes([]byte(stringAt(t, g, "recovery", "manifest_raw_jcs_lf")))
	requireOK(t, err)
	if rawSHA != stringAt(t, g, "recovery", "manifest_raw_bytes_sha256") {
		t.Fatalf("manifest raw sha = %s", rawSHA)
	}
	if rawSHA != sha256Hex(manifestRaw) {
		t.Fatal("manifest bytes differ")
	}
	requireOK(t, contract.ValidateRecoveryReceiptBinding(r, &manifest, rawSHA))
	_, err = contract.ParseRecoveryTxnValue(valueFromAny(t, rec.txn))
	requireOK(t, err)
	key := contracttest.PublicTestOnlyIntegrityKey()
	swapObj := cloneMap(t, at(t, g, "recovery", "init_swap", "input_without_anchor_mac"))
	swapObj["anchor_mac"] = stringAt(t, g, "recovery", "init_swap", "anchor_mac_test_only")
	_, err = contract.ParseInitSwapValue(valueFromAny(t, swapObj), key)
	requireOK(t, err)
}

func TestStrictJSONAndJCS(t *testing.T) {
	good := []byte(`{"\ue000":1,"😀":2,"\u00e9":3}`)
	v, err := contract.ParseStrictJSON(good, contract.DefaultParseLimits)
	requireOK(t, err)
	canon, err := contract.Canonicalize(v)
	requireOK(t, err)
	if got, want := string(canon), "{\"é\":3,\"😀\":2,\"\ue000\":1}"; got != want {
		t.Fatalf("UTF-16 key order: got %s, want %s", got, want)
	}
	for name, raw := range map[string]string{
		"duplicate": `{"a":1,"a":2}`,
		"unsafe":    `{"n":9007199254740992}`,
		"fraction":  `{"n":1.0}`,
		"negzero":   `{"n":-0}`,
		"badutf8":   string([]byte{'"', 0xff, '"'}),
		"trailing":  `{} {}`,
		"surrogate": `{"s":"\ud800"}`,
		"depth":     `{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":1}}}}}}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := contract.ParseStrictJSON([]byte(raw), contract.DefaultParseLimits)
			if err == nil {
				t.Fatal("accepted invalid input")
			}
			if name == "depth" {
				requireCode(t, err, contract.ERR_LIMIT)
			} else {
				requireCode(t, err, contract.ERR_SCHEMA)
			}
		})
	}
}

func TestPublicFixtureContainsNoPrivateKeyMaterial(t *testing.T) {
	raw := contracttest.GoldenVectors()
	for _, marker := range []string{"BEGIN PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY", "X-Xbits-Probe-Token"} {
		if bytes.Contains(raw, []byte(marker)) {
			t.Fatalf("frozen fixture contains forbidden marker %q", marker)
		}
	}
	if len(raw) != 135387 {
		t.Fatalf("embedded golden file length = %d, want 135387", len(raw))
	}
}

func parseLifecycleKeyring(t *testing.T, g map[string]any, ref string) contract.Keyring {
	t.Helper()
	base := valueAt(t, g, "key_lifecycle", "keyrings", ref, "protected_input_without_anchor_mac")
	mac := stringAt(t, g, "key_lifecycle", "keyrings", ref, "anchor_mac_test_only")
	k, err := contract.ParseKeyringValue(base.WithField("anchor_mac", contract.StringValue(mac)), contracttest.PublicTestOnlyIntegrityKey())
	requireOK(t, err)
	return k
}

func TestFrozenKeyLifecyclePolicy(t *testing.T) {
	g := loadGolden(t)
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	cases := at(t, g, "key_lifecycle", "cases").([]any)
	if len(cases) != 10 {
		t.Fatalf("key lifecycle cases = %d, want 10", len(cases))
	}
	for _, raw := range cases {
		tc := raw.(map[string]any)
		id := stringAt(t, tc, "id")
		t.Run(id, func(t *testing.T) {
			keys := parseLifecycleKeyring(t, g, stringAt(t, tc, "keyring_ref"))
			modeName := stringAt(t, tc, "expected", "record_mode")
			if modeName == "envelope" {
				obj := cloneMap(t, at(t, tc, "input_without_signature"))
				obj["signature"] = at(t, tc, "signature")
				env, err := contract.ParseDesiredStateValue(valueFromAny(t, obj))
				requireOK(t, err)
				err = keys.VerifyCurrentEnvelope(env.Signature, env.WithoutSignature(), env.GeneratedAt, now)
				if want, ok := at(t, tc, "expected", "error_code").(string); ok {
					requireCode(t, err, contract.ErrorCode(want))
				} else {
					requireOK(t, err)
				}
				return
			}

			recordObj := at(t, tc, "input_without_signature", "records", 0)
			record, err := contract.ParseCommandValue(valueFromAny(t, recordObj))
			requireOK(t, err)
			prior := at(t, tc, "prior_history").(map[string]any)
			priorRecord, err := contract.ParseCommandValue(valueFromAny(t, at(t, prior, "record")))
			requireOK(t, err)
			entry := contract.HistoryEntryForCommand(priorRecord, contract.TerminalActive)
			history, _, err := contract.BuildHistory(
				stringAt(t, prior, "record", "probe_id"),
				"33333333-3333-4333-8333-333333333333",
				time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
				[]contract.HistoryEntry{entry}, contracttest.PublicTestOnlyIntegrityKey(),
			)
			requireOK(t, err)
			localRev := intAt(t, prior, "local_state_revision")
			mode, verr := contract.ValidateRecordSignaturePolicy(record, history, localRev, keys, now)
			if want, ok := at(t, tc, "expected", "error_code").(string); ok {
				requireCode(t, verr, contract.ErrorCode(want))
			} else {
				requireOK(t, verr)
				if got, want := string(mode), modeName; got != want {
					t.Fatalf("record mode = %q, want %q", got, want)
				}
			}
		})
	}
}
