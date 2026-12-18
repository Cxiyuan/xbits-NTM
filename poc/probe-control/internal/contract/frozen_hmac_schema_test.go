package contract_test

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

type frozenMACCase struct {
	vector    string
	section   []any
	domain    string
	auditName string
}

// TestFrozenHMACVectors recomputes every frozen test-only HMAC from the frozen
// input objects. A MAC is consumed only if recomputation with the published
// 32-byte test key reproduces the exact vector.
func TestFrozenHMACVectors(t *testing.T) {
	g := loadGolden(t)
	if err := consumeHMACVectors(g); err != nil {
		t.Fatal(err)
	}
}

func consumeHMACVectors(g map[string]any) error {
	keyHex, err := goldenString(g, "hmac_vectors", "key_hex")
	if err != nil {
		return err
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return err
	}
	if len(key) != contract.IntegrityKeySize {
		return fmt.Errorf("hmac_vectors.key_hex decodes to %d bytes, want %d", len(key), contract.IntegrityKeySize)
	}
	if !bytes.Equal(key, contracttest.PublicTestOnlyIntegrityKey()) {
		return fmt.Errorf("hmac_vectors.key_hex differs from the published test-only key")
	}
	properties, err := goldenString(g, "hmac_vectors", "key_properties")
	if err != nil {
		return err
	}
	if properties != "public-test-only; not a production credential; 32 bytes 00..1f" {
		return fmt.Errorf("hmac_vectors.key_properties = %q", properties)
	}

	local := contract.DOMAIN_LOCAL_FILE_MAC
	cases := []frozenMACCase{
		{vector: "identity_mac", section: []any{"local_files", "identity_input_without_anchor_mac"}, domain: contract.DOMAIN_IDENTITY_MAC},
		{vector: "progress_mac", section: []any{"local_files", "progress_input_without_anchor_mac"}, domain: contract.DOMAIN_PROGRESS_MAC},
		{vector: "progress_after_ack_mac", section: []any{"local_files", "progress_after_ack_input_without_anchor_mac"}, domain: contract.DOMAIN_PROGRESS_MAC},
		{vector: "history_mac", section: []any{"local_files", "history_input_without_anchor_mac"}, domain: local},
		{vector: "history_after_apply_mac", section: []any{"local_files", "history_after_apply_input_without_anchor_mac"}, domain: local},
		{vector: "ack_txn_mac", section: []any{"local_files", "ack_txn_input_without_anchor_mac"}, domain: local},
		{vector: "reset_marker_mac", section: []any{"local_files", "reset_marker_input_without_anchor_mac"}, domain: local},
		{vector: "keyring_txn_mac", section: []any{"local_files", "keyring_txn_input_without_anchor_mac"}, domain: local},
		{vector: "init_swap_mac", section: []any{"local_files", "init_swap_input_without_anchor_mac"}, domain: local},
		{vector: "keyring_mac", section: []any{"keyring", "protected_input_without_anchor_mac"}, domain: local},
	}
	for _, tc := range cases {
		obj, err := goldenGet(g, tc.section...)
		if err != nil {
			return err
		}
		value, err := parseGoldenValue(obj)
		if err != nil {
			return err
		}
		want, err := goldenString(g, "hmac_vectors", tc.vector)
		if err != nil {
			return err
		}
		got, verr := contract.DomainHMACHex(key, tc.domain, value)
		if verr != nil {
			return fmt.Errorf("%s: %v", tc.vector, verr)
		}
		if got != want {
			return fmt.Errorf("%s = %s, want %s", tc.vector, got, want)
		}
		// Distinguishing power: a wrong 32-byte key must never reproduce it.
		wrongKey := append([]byte(nil), key...)
		wrongKey[0] ^= 0xff
		mismatch, verr := contract.DomainHMACHex(wrongKey, tc.domain, value)
		if verr != nil {
			return fmt.Errorf("%s wrong-key: %v", tc.vector, verr)
		}
		if mismatch == want {
			return fmt.Errorf("%s: wrong key reproduced the frozen MAC", tc.vector)
		}
	}

	// recovery.init_swap pins its own published MAC to the same vector.
	recoveryMAC, err := goldenString(g, "recovery", "init_swap", "anchor_mac_test_only")
	if err != nil {
		return err
	}
	if want, err := goldenString(g, "hmac_vectors", "init_swap_mac"); err != nil {
		return err
	} else if recoveryMAC != want {
		return fmt.Errorf("recovery.init_swap.anchor_mac_test_only = %s, want %s", recoveryMAC, want)
	}
	recoveryInput := []any{"recovery", "init_swap", "input_without_anchor_mac"}
	value, err := goldenGet(g, recoveryInput...)
	if err != nil {
		return err
	}
	recoveryValue, err := parseGoldenValue(value)
	if err != nil {
		return err
	}
	recoveryGot, verr := contract.DomainHMACHex(key, contract.DOMAIN_LOCAL_FILE_MAC, recoveryValue)
	if verr != nil {
		return verr
	}
	if want, _ := goldenString(g, "hmac_vectors", "init_swap_mac"); recoveryGot != want {
		return fmt.Errorf("recovery init_swap MAC = %s, want %s", recoveryGot, want)
	}

	for _, tc := range []struct{ vector, name string }{
		{"audit_event_genesis_mac", "genesis_admin_init"},
		{"audit_event_second_mac", "second_applied"},
		{"audit_event_ack_mac", "third_ack"},
	} {
		event, err := parseGoldenAuditEvent(g, tc.name)
		if err != nil {
			return err
		}
		rebuilt, verr := contract.BuildAuditEventValue(event, key)
		if verr != nil {
			return verr
		}
		fields, ok := rebuilt.Fields()
		if !ok {
			return fmt.Errorf("%s: rebuilt event is not an object", tc.vector)
		}
		macText, ok := fields["event_mac"].String()
		if !ok {
			return fmt.Errorf("%s: rebuilt event_mac is not a string", tc.vector)
		}
		want, err := goldenString(g, "hmac_vectors", tc.vector)
		if err != nil {
			return err
		}
		if macText != want {
			return fmt.Errorf("%s = %s, want %s", tc.vector, macText, want)
		}
		hashText, ok := fields["event_hash"].String()
		if !ok {
			return fmt.Errorf("%s: rebuilt event_hash is not a string", tc.vector)
		}
		wantHash, err := goldenString(g, "audit_events", tc.name, "event_hash")
		if err != nil {
			return err
		}
		if hashText != wantHash {
			return fmt.Errorf("%s event_hash = %s, want %s", tc.name, hashText, wantHash)
		}
	}
	return nil
}

type frozenSchemaCase struct {
	name     string
	fields   []string
	full     map[string]any
	parse    func(contract.Value) *contract.ValidationError
	objectAt []any
}

// TestFrozenLocalSchemaFields consumes local_schema_fields by re-parsing each
// frozen local file and asserting the exact field set, then mutating it.
func TestFrozenLocalSchemaFields(t *testing.T) {
	g := loadGolden(t)
	if err := consumeLocalSchemaFields(g); err != nil {
		t.Fatal(err)
	}
}

func consumeLocalSchemaFields(g map[string]any) error {
	key := contracttest.PublicTestOnlyIntegrityKey()
	sectionNames, err := goldenObject(g, "local_schema_fields")
	if err != nil {
		return err
	}
	if len(sectionNames) != 10 {
		return fmt.Errorf("local_schema_fields has %d sections, want 10", len(sectionNames))
	}

	localCases := []struct {
		name   string
		parse  func(contract.Value) *contract.ValidationError
		source []any
	}{
		{"identity", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseIdentityValue(v, key)
			return e
		}, []any{"local_files", "identity_input_without_anchor_mac"}},
		{"progress", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseProgressValue(v, key)
			return e
		}, []any{"local_files", "progress_input_without_anchor_mac"}},
		{"history", func(v contract.Value) *contract.ValidationError { _, e := contract.ParseHistoryValue(v, key); return e }, []any{"local_files", "history_input_without_anchor_mac"}},
		{"ack_txn", func(v contract.Value) *contract.ValidationError { _, e := contract.ParseAckTxnValue(v, key); return e }, []any{"local_files", "ack_txn_input_without_anchor_mac"}},
		{"reset_marker", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseResetMarkerValue(v, key)
			return e
		}, []any{"local_files", "reset_marker_input_without_anchor_mac"}},
		{"keyring_txn", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseKeyringTxnValue(v, key)
			return e
		}, []any{"local_files", "keyring_txn_input_without_anchor_mac"}},
		{"init_swap", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseInitSwapValue(v, key)
			return e
		}, []any{"local_files", "init_swap_input_without_anchor_mac"}},
	}
	recoveryCases := []struct {
		name   string
		parse  func(contract.Value) *contract.ValidationError
		source []any
	}{
		{"recovery_receipt", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseRecoveryReceiptValue(v)
			return e
		}, []any{"recovery", "receipt"}},
		{"recovery_manifest", func(v contract.Value) *contract.ValidationError {
			_, e := contract.ParseEvidenceManifestValue(v)
			return e
		}, []any{"recovery", "manifest"}},
		{"recovery_txn", func(v contract.Value) *contract.ValidationError { _, e := contract.ParseRecoveryTxnValue(v); return e }, []any{"recovery", "recovery_txn"}},
	}

	checkSection := func(name string, fields []string, full map[string]any, parse func(contract.Value) *contract.ValidationError) error {
		if len(fields) == 0 {
			return fmt.Errorf("local_schema_fields.%s is empty", name)
		}
		if got := sortedKeys(full); !equalStringSets(got, fields) {
			return fmt.Errorf("local_schema_fields.%s = %v, object has %v", name, fields, got)
		}
		value, err := parseGoldenObjectValue(full)
		if err != nil {
			return err
		}
		if verr := parse(value); verr != nil {
			return fmt.Errorf("%s: frozen object rejected: %v", name, verr)
		}
		extra, err := cloneGolden(full)
		if err != nil {
			return err
		}
		extra["unexpected_contract_field"] = "x"
		extraValue, err := parseGoldenObjectValue(extra)
		if err != nil {
			return err
		}
		if verr := parse(extraValue); codeOf(verr) != contract.ERR_SCHEMA {
			return fmt.Errorf("%s: extra field = %v, want %s", name, verr, contract.ERR_SCHEMA)
		}
		for _, field := range fields {
			missing, err := cloneGolden(full)
			if err != nil {
				return err
			}
			delete(missing, field)
			missingValue, err := parseGoldenObjectValue(missing)
			if err != nil {
				return err
			}
			if verr := parse(missingValue); verr == nil {
				return fmt.Errorf("%s: missing field %q was accepted", name, field)
			}
		}
		return nil
	}

	local := make(map[string]frozenSchemaCase, len(localCases))
	for _, tc := range localCases {
		expected, err := goldenStringList(g, "local_schema_fields", tc.name)
		if err != nil {
			return err
		}
		obj, err := goldenObject(g, tc.source...)
		if err != nil {
			return err
		}
		full, err := cloneGolden(obj)
		if err != nil {
			return err
		}
		mac, err := goldenString(g, "local_files", tc.name+"_mac_test_only")
		if err != nil {
			return err
		}
		full["anchor_mac"] = mac
		if err := checkSection(tc.name, expected, full, tc.parse); err != nil {
			return err
		}
		local[tc.name] = frozenSchemaCase{name: tc.name, fields: expected, full: full, parse: tc.parse, objectAt: tc.source}
	}
	for _, tc := range recoveryCases {
		expected, err := goldenStringList(g, "local_schema_fields", tc.name)
		if err != nil {
			return err
		}
		full, err := goldenObject(g, tc.source...)
		if err != nil {
			return err
		}
		full, err = cloneGolden(full)
		if err != nil {
			return err
		}
		if err := checkSection(tc.name, expected, full, tc.parse); err != nil {
			return err
		}
	}
	if len(local)+len(recoveryCases) != len(sectionNames) {
		return fmt.Errorf("local_schema_fields sections = %d, consumed %d", len(sectionNames), len(local)+len(recoveryCases))
	}
	for name := range sectionNames {
		if _, ok := local[name]; ok {
			continue
		}
		found := false
		for _, tc := range recoveryCases {
			if tc.name == name {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("local_schema_fields: unknown section %q", name)
		}
	}
	return nil
}
