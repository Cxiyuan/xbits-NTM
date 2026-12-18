package probeid

import "testing"

func TestStrictJSONRejectsDuplicateKeys(t *testing.T) {
	cases := []string{
		`{"a":1,"a":2}`,
		`{"outer":{"a":1,"a":2}}`,
		`{"outer":[{"a":1,"a":2}]}`,
	}
	for _, raw := range cases {
		var dst map[string]any
		if err := decodeStrictJSON([]byte(raw), 4096, &dst); CodeOf(err) != CodeStrictParse {
			t.Fatalf("%s: code = %q", raw, CodeOf(err))
		}
	}
	var dst map[string]any
	if err := decodeStrictJSON([]byte(`{"a":1,"b":{"c":2}}`), 4096, &dst); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
}
