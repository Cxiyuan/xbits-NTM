package probeid

import (
	"bytes"
	"encoding/json"
	"errors"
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
	if err := rejectDuplicateKeys(data); err != nil {
		if CodeOf(err) == CodeStrictParse {
			return err
		}
		return failWrap(CodeStrictParse, "body", err)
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

// rejectDuplicateKeys walks the JSON token stream and rejects a repeated
// object key at any depth. encoding/json otherwise keeps the last value.
func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return errors.New("object key is not a string")
				}
				if _, dup := seen[key]; dup {
					return failDetail(CodeStrictParse, "body", "duplicate_key")
				}
				seen[key] = struct{}{}
				if err := walk(); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return errors.New("object is not closed")
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return errors.New("array is not closed")
			}
		default:
			return errors.New("unexpected delimiter")
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}
