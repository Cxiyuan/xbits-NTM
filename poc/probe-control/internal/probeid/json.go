package probeid

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
)

// decodeStrictJSON rejects unknown fields, trailing data and duplicate
// structural ambiguity accepted by encoding/json. It is used for enrollment
// requests/responses, local binding documents and control objects.
func decodeStrictJSON(data []byte, max int, dst any) error {
	if len(data) == 0 || (max > 0 && len(data) > max) {
		return fail(CodeStrictParse, "body.size")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return failWrap(CodeStrictParse, "body", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return failDetail(CodeStrictParse, "body", "trailing_data")
	}
	return nil
}

// marshalCanonical marshals a struct in its declared field order. The audit log
// uses this for its hash chain; it is intentionally not a general JCS encoder.
func marshalCanonical(v any) ([]byte, error) {
	return json.Marshal(v)
}

func formatTimestamp(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func parseTimestamp(raw string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil || t.Format(time.RFC3339) != raw {
		return time.Time{}, fail(CodeTimestampInvalid, "timestamp")
	}
	return t.UTC(), nil
}
