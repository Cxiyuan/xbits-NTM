package contract

import "time"

type Summary struct {
	Schema              string
	ProbeID             string
	StateRevision       int64
	RecordCount         int64
	RecordsDigestSHA256 string
	RecordsChangeMD5    string
	GeneratedAt         time.Time
	Signature           Signature
	raw                 Value
}

func (s Summary) Value() Value            { return s.raw.Clone() }
func (s Summary) WithoutSignature() Value { return s.raw.WithoutKeys("signature") }

func (s Summary) VerifySignature(keys Keyring, now time.Time) *ValidationError {
	return keys.VerifySignature(s.Signature, DOMAIN_SUMMARY_SIGN, s.WithoutSignature(), s.GeneratedAt, now, true)
}

func ParseSummaryValue(v Value) (Summary, *ValidationError) {
	fields, err := exactObject(v, "summary", []string{
		"schema", "probe_id", "state_revision", "record_count", "records_digest_sha256",
		"records_change_md5", "generated_at", "signature",
	})
	if err != nil {
		return Summary{}, err
	}
	if err := requireSchema(fields, SchemaSummary, "summary"); err != nil {
		return Summary{}, err
	}
	probeID, err := stringField(fields, "probe_id", "summary")
	if err != nil || !isProbeID(probeID) {
		return Summary{}, fail(ERR_SCHEMA, "summary.probe_id")
	}
	stateRevision, err := intField(fields, "state_revision", "summary")
	if err != nil || stateRevision < 0 {
		return Summary{}, fail(ERR_SCHEMA, "summary.state_revision")
	}
	recordCount, err := intField(fields, "record_count", "summary")
	if err != nil || recordCount < 0 || recordCount > 1024 {
		if err != nil {
			return Summary{}, err
		}
		return Summary{}, fail(ERR_LIMIT, "summary.record_count")
	}
	digest, err := stringField(fields, "records_digest_sha256", "summary")
	if err != nil || !isHex64(digest) {
		return Summary{}, fail(ERR_SCHEMA, "summary.records_digest_sha256")
	}
	md5Text, err := stringField(fields, "records_change_md5", "summary")
	if err != nil || !isHex32(md5Text) {
		return Summary{}, fail(ERR_SCHEMA, "summary.records_change_md5")
	}
	generatedText, err := stringField(fields, "generated_at", "summary")
	if err != nil {
		return Summary{}, err
	}
	generated, err := parseUTC(generatedText, "summary.generated_at")
	if err != nil {
		return Summary{}, err
	}
	sig, err := parseSignatureValue(fields["signature"], "summary.signature")
	if err != nil {
		return Summary{}, err
	}
	return Summary{
		Schema: SchemaSummary, ProbeID: probeID, StateRevision: stateRevision,
		RecordCount: recordCount, RecordsDigestSHA256: digest, RecordsChangeMD5: md5Text,
		GeneratedAt: generated, Signature: sig, raw: v.Clone(),
	}, nil
}

func ValidateSummary(raw []byte, keys Keyring, now time.Time) (Summary, *ValidationError) {
	v, err := ParseStrictJSON(raw, SmallParseLimits)
	if err != nil {
		return Summary{}, err
	}
	sig, generated, err := extractEnvelopeSignature(v)
	if err != nil {
		return Summary{}, err
	}
	if err := keys.VerifySignature(sig, DOMAIN_SUMMARY_SIGN, v.WithoutKeys("signature"), generated, now, true); err != nil {
		return Summary{}, err
	}
	return ParseSummaryValue(v)
}
