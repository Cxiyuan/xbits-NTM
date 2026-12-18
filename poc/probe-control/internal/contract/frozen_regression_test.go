package contract_test

import (
	"encoding/json"
	"fmt"
	"testing"
)

// consumeAllFrozenSections runs every frozen-vector consumer. It is the
// regression hook that proves deleting or tampering with a section is caught
// by semantics, not only by the whole-file SHA-256 in loadGolden.
func consumeAllFrozenSections(g map[string]any) error {
	consumers := []struct {
		name string
		run  func(map[string]any) error
	}{
		{"negative_vectors", consumeNegativeVectors},
		{"recovery_vectors", consumeRecoveryVectors},
		{"rekey_install_gate", consumeRekeyInstallGate},
		{"hmac_vectors", consumeHMACVectors},
		{"local_schema_fields", consumeLocalSchemaFields},
		{"ttl_policy", consumeTTLPolicy},
		{"recovery_crash_windows", consumeRecoveryCrashWindows},
	}
	for _, consumer := range consumers {
		if err := consumer.run(g); err != nil {
			return fmt.Errorf("%s: %w", consumer.name, err)
		}
	}
	return nil
}

func deleteGoldenPath(g map[string]any, path []any) (map[string]any, error) {
	clone, err := cloneGolden(g)
	if err != nil {
		return nil, err
	}
	cur := any(clone)
	for i, step := range path {
		last := i == len(path)-1
		switch key := step.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("delete %v: %q is not inside an object", path, key)
			}
			next, ok := m[key]
			if !ok {
				return nil, fmt.Errorf("delete %v: missing %q", path, key)
			}
			if last {
				delete(m, key)
				return clone, nil
			}
			cur = next
		case int:
			a, ok := cur.([]any)
			if !ok || key < 0 || key >= len(a) {
				return nil, fmt.Errorf("delete %v: invalid index %d", path, key)
			}
			if last {
				return nil, fmt.Errorf("delete %v: cannot delete array elements in place", path)
			}
			cur = a[key]
		default:
			return nil, fmt.Errorf("delete %v: unsupported step %T", path, step)
		}
	}
	return nil, fmt.Errorf("delete %v: empty path", path)
}

func setGoldenValue(g map[string]any, path []any, value any) (map[string]any, error) {
	clone, err := cloneGolden(g)
	if err != nil {
		return nil, err
	}
	cur := any(clone)
	for i, step := range path {
		last := i == len(path)-1
		switch key := step.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("set %v: %q is not inside an object", path, key)
			}
			if last {
				m[key] = value
				return clone, nil
			}
			next, ok := m[key]
			if !ok {
				return nil, fmt.Errorf("set %v: missing %q", path, key)
			}
			cur = next
		case int:
			a, ok := cur.([]any)
			if !ok || key < 0 || key >= len(a) {
				return nil, fmt.Errorf("set %v: invalid index %d", path, key)
			}
			if last {
				a[key] = value
				return clone, nil
			}
			cur = a[key]
		default:
			return nil, fmt.Errorf("set %v: unsupported step %T", path, step)
		}
	}
	return nil, fmt.Errorf("set %v: empty path", path)
}

func TestFrozenVectorSectionsCannotBeDeleted(t *testing.T) {
	g := loadGolden(t)
	if err := consumeAllFrozenSections(g); err != nil {
		t.Fatalf("frozen vectors do not pass their own consumers: %v", err)
	}
	requiredPaths := [][]any{
		{"negative_vectors"},
		{"recovery_vectors"},
		{"rekey_install_gate"},
		{"hmac_vectors"},
		{"local_schema_fields"},
		{"ttl_policy"},
		{"recovery", "bad_receipt_mutations"},
		{"recovery", "init_binding"},
		{"recovery", "txn_phase_recovery"},
		{"recovery", "init_swap"},
		{"recovery", "receipt"},
	}
	for _, path := range requiredPaths {
		t.Run(fmt.Sprint(path), func(t *testing.T) {
			mutated, err := deleteGoldenPath(g, path)
			if err != nil {
				t.Fatal(err)
			}
			if err := consumeAllFrozenSections(mutated); err == nil {
				t.Fatalf("deleting %v was not detected by the semantic consumers", path)
			}
		})
	}
}

func TestFrozenVectorTamperedExpectationsAreRejected(t *testing.T) {
	g := loadGolden(t)
	cases := []struct {
		name   string
		path   []any
		value  any
		expect func(map[string]any) error
	}{
		{
			name:  "negative_expected_error",
			path:  []any{"negative_vectors", 0, "expected_error"},
			value: "ERR_SCHEMA",
			expect: func(g map[string]any) error {
				return consumeNegativeVectors(g)
			},
		},
		{
			name:  "ttl_case_removed",
			path:  []any{"ttl_policy", "cases", 0, "expected", "active_rule_count"},
			value: json.Number("0"),
			expect: func(g map[string]any) error {
				return consumeTTLPolicy(g)
			},
		},
		{
			name:  "hmac_value",
			path:  []any{"hmac_vectors", "identity_mac"},
			value: "0000000000000000000000000000000000000000000000000000000000000000",
			expect: func(g map[string]any) error {
				return consumeHMACVectors(g)
			},
		},
		{
			name:  "schema_field_removed",
			path:  []any{"local_schema_fields", "identity"},
			value: []any{"schema", "probe_id"},
			expect: func(g map[string]any) error {
				return consumeLocalSchemaFields(g)
			},
		},
		{
			name:  "rekey_expected_outcome",
			path:  []any{"rekey_install_gate", "cases", 0, "expected", "outcome"},
			value: "REJECT",
			expect: func(g map[string]any) error {
				return consumeRekeyInstallGate(g)
			},
		},
		{
			name:  "recovery_vector_removed",
			path:  []any{"recovery_vectors", 0, "id"},
			value: "tampered",
			expect: func(g map[string]any) error {
				return consumeRecoveryVectors(g)
			},
		},
		{
			name:  "bad_receipt_expected_code",
			path:  []any{"recovery", "bad_receipt_mutations", 0, "expected", "error_code"},
			value: "ERR_SCHEMA",
			expect: func(g map[string]any) error {
				return consumeRecoveryVectors(g)
			},
		},
		{
			name:  "txn_phase_action_auto_init",
			path:  []any{"recovery", "txn_phase_recovery", 0, "action"},
			value: "init on startup",
			expect: func(g map[string]any) error {
				return consumeRecoveryCrashWindows(g)
			},
		},
		{
			name:  "init_binding_seq",
			path:  []any{"recovery", "init_binding", "admin_init_seq"},
			value: json.Number("2"),
			expect: func(g map[string]any) error {
				return consumeRecoveryCrashWindows(g)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated, err := setGoldenValue(g, tc.path, tc.value)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.expect(mutated); err == nil {
				t.Fatalf("tampering %v was not detected", tc.path)
			}
		})
	}
}
