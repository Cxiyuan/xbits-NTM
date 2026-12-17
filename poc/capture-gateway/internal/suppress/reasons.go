package suppress

// Reason-code registry aligned to r3:
//   base item105-v0.7-dataplane/reason-codes-v0.7.json
//   + reason-codes-batch1-delta-v0.7.json (r3: add R_FIELD_ENUM_UNKNOWN,
//     add R_FALSE_POSITIVE_WEB_SCANNER, retire R_HEADER_REDACTION_FAILED;
//     R_FILE_CONTENT_DECISION_PENDING is retired).
// r3 requires S1 reason_code to resolve to an active registered R_* code;
// retired/unknown codes are business rejections preserving entries/ledger.

type ReasonStatus string

const (
	ReasonActive  ReasonStatus = "active"
	ReasonRetired ReasonStatus = "retired"
	ReasonUnknown ReasonStatus = "unknown"
)

// R3ActiveReasonCodes is the frozen r3 active registry snapshot (base active
// minus retired + r3 additions). Keep in sync with the r3 package.
var R3ActiveReasonCodes = map[string]struct{}{
	"R_PROTOCOL_OUT_OF_SCOPE":                   {},
	"R_PROTOCOL_DEFERRED":                       {},
	"R_ANALYZER_UNAVAILABLE":                    {},
	"R_ANALYZER_RECORD_MISSING":                 {},
	"R_ENCRYPTED_CONTENT":                       {},
	"R_REASSEMBLY_INCOMPLETE":                   {},
	"R_CAPTURE_LOSS":                            {},
	"R_MALFORMED_RECORD":                        {},
	"R_FIELD_STRUCTURALLY_ABSENT":               {},
	"R_FIELD_NOT_APPLICABLE":                    {},
	"R_OBJECT_PENDING":                          {},
	"R_OBJECT_UPLOAD_FAILED":                    {},
	"R_OBJECT_MISSING":                          {},
	"R_OBJECT_TRUNCATED":                        {},
	"R_OBJECT_BACKPRESSURE":                     {},
	"R_MATCH_SPAN_UNAVAILABLE":                  {},
	"R_MATCH_SPAN_AMBIGUOUS":                    {},
	"R_RAW_CREDENTIAL_ACCESS":                   {},
	"R_C20_TRUNCATED_NOT_APPLICABLE":            {},
	"R_C20_MALFORMED_NOT_APPLICABLE":            {},
	"R_C20_ENCRYPTED_NOT_APPLICABLE":            {},
	"R_C20_ANALYZER_UNAVAILABLE_NOT_APPLICABLE": {},
	"R_FIELD_ENUM_UNKNOWN":                      {},
	"R_FALSE_POSITIVE_WEB_SCANNER":              {},
}

// V07R4AdditiveReasonCodes is the DB coverage overlay registration delta.
var V07R4AdditiveReasonCodes = map[string]struct{}{
	"R_FIELD_DECODE_UNSUPPORTED": {},
}

// DefaultActiveReasonCodes is the effective active registry (frozen r3 plus
// additive v0.7-r4 registrations).
var DefaultActiveReasonCodes = mergeActiveReasonCodes(
	R3ActiveReasonCodes,
	V07R4AdditiveReasonCodes,
)

func mergeActiveReasonCodes(groups ...map[string]struct{}) map[string]struct{} {
	merged := map[string]struct{}{}
	for _, group := range groups {
		for code := range group {
			merged[code] = struct{}{}
		}
	}
	return merged
}

// RetiredReasonCodes is the r3 retired set (rejected as business rejection).
var RetiredReasonCodes = map[string]struct{}{
	"R_HEADER_REDACTION_FAILED":       {},
	"R_FILE_CONTENT_DECISION_PENDING": {},
}

// CaptureFailedAllowedReasonCodes is the fixed r3 capture_failed allowlist.
var CaptureFailedAllowedReasonCodes = map[string]struct{}{
	"R_CAPTURE_LOSS":         {},
	"R_OBJECT_BACKPRESSURE":  {},
	"R_OBJECT_UPLOAD_FAILED": {},
	"R_OBJECT_MISSING":       {},
	"R_OBJECT_TRUNCATED":     {},
}

// ReasonRegistry validates S1/capture reason codes against the r3 registry.
type ReasonRegistry struct {
	Active  map[string]struct{}
	Retired map[string]struct{}
}

// DefaultReasonRegistry returns the r3 registry snapshot.
func DefaultReasonRegistry() *ReasonRegistry {
	active := make(map[string]struct{}, len(DefaultActiveReasonCodes))
	for code := range DefaultActiveReasonCodes {
		active[code] = struct{}{}
	}
	retired := make(map[string]struct{}, len(RetiredReasonCodes))
	for code := range RetiredReasonCodes {
		retired[code] = struct{}{}
	}
	return &ReasonRegistry{Active: active, Retired: retired}
}

// Check returns active/retired/unknown for code.
func (r *ReasonRegistry) Check(code string) ReasonStatus {
	if r == nil {
		r = DefaultReasonRegistry()
	}
	if _, ok := r.Retired[code]; ok {
		return ReasonRetired
	}
	if _, ok := r.Active[code]; ok {
		return ReasonActive
	}
	return ReasonUnknown
}

// CaptureFailedAllowed reports whether code is in the r3 capture_failed set.
func CaptureFailedAllowed(code string) bool {
	_, ok := CaptureFailedAllowedReasonCodes[code]
	return ok
}
