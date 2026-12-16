package contract

import (
	"encoding/hex"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type CommandType string

const (
	StopRecording    CommandType = "stop_recording"
	ReleaseRecording CommandType = "release_recording"
)

type Tuple struct {
	SrcIP    string
	SrcPort  *int64
	DstIP    string
	DstPort  *int64
	Protocol string
}

type StopParams struct {
	SuppressionID string
	Unit          string
	SID           int64
	Rev           int64
	RuleGroupID   *string
	RuleGroupSHA  *string
	Tuple         Tuple
	raw           Value
}

type ReleaseParams struct {
	TargetCommandID string
	SuppressionID   string
	raw             Value
}

type CommandParams struct {
	Stop    *StopParams
	Release *ReleaseParams
	raw     Value
}

type Command struct {
	Schema                string
	Version               int64
	CommandID             string
	Revision              int64
	Tombstone             bool
	Type                  CommandType
	ProbeID               string
	Iface                 string
	IssuedAt              time.Time
	NotBefore             time.Time
	ExpiresAt             time.Time
	Nonce                 string
	Actor                 Actor
	ReasonCode            string
	AnalysisConclusionRef *string
	Params                CommandParams
	ContentSHA256         string
	MD5                   string
	Signature             Signature
	raw                   Value
}

func (c Command) Value() Value { return c.raw.Clone() }

func (c Command) BodyValue() Value {
	return c.raw.WithoutKeys("content_sha256", "md5", "signature")
}

func (c Command) WithoutSignature() Value {
	return c.raw.WithoutKeys("signature")
}

func (c Command) ParamsValue() Value { return c.Params.raw.Clone() }

func (c Command) RecordSHA256() (string, *ValidationError) {
	b, err := Canonicalize(c.raw)
	if err != nil {
		return "", err
	}
	return sha256HexBytes(b), nil
}

func (c Command) SignatureSHA256() string {
	return sha256HexBytes(c.Signature.Raw)
}

func (c Command) NonceSHA256() string {
	return sha256HexBytes([]byte(c.Nonce))
}

func (c Command) IsActiveAt(now time.Time) bool {
	return !now.Add(5 * time.Second).Before(c.NotBefore)
}

func (c Command) CheckNewAcceptanceWindow(now time.Time) *ValidationError {
	if c.IssuedAt.After(now.Add(5 * time.Second)) {
		return fail(ERR_CLOCK_SKEW, "issued_at")
	}
	if c.NotBefore.After(now.Add(5 * time.Second)) {
		return fail(ERR_TIME_WINDOW, "not_before")
	}
	if c.ExpiresAt.Before(now.Add(-5 * time.Second)) {
		return fail(ERR_TIME_WINDOW, "expires_at")
	}
	return nil
}

func (c Command) VerifyCurrentSignature(keys Keyring, now time.Time) *ValidationError {
	if err := c.VerifyNewRecordSignature(keys, now); err != nil {
		return err
	}
	return c.CheckNewAcceptanceWindow(now)
}

// VerifyNewRecordSignature verifies key eligibility and the Ed25519 signature
// for a new or updated record without applying the record's acceptance time
// window. Callers must also call CheckNewAcceptanceWindow for new/updated
// records. Key status is intentionally checked before the acceptance window:
// a retired or revoked key is never eligible, even if the command is stale.
func (c Command) VerifyNewRecordSignature(keys Keyring, now time.Time) *ValidationError {
	if _, err := keys.ValidateNetworkKey(c.Signature.KeyID, c.IssuedAt, now, false); err != nil {
		return err
	}
	return keys.VerifySignature(c.Signature, DOMAIN_COMMAND_SIGN, c.WithoutSignature(), time.Time{}, time.Time{}, false)
}

func (c Command) VerifyHistoricalSignature(keys Keyring) *ValidationError {
	return keys.VerifySignature(c.Signature, DOMAIN_COMMAND_SIGN, c.WithoutSignature(), time.Time{}, time.Time{}, false)
}

func ParseCommand(data []byte) (Command, *ValidationError) {
	v, err := ParseStrictJSON(data, CommandParseLimits)
	if err != nil {
		return Command{}, err
	}
	return ParseCommandValue(v)
}

func ParseCommandValue(v Value) (Command, *ValidationError) {
	fields, err := exactObject(v, "command", []string{
		"schema", "version", "command_id", "revision", "tombstone", "type", "probe_id", "iface",
		"issued_at", "not_before", "expires_at", "nonce", "actor", "reason_code", "params",
		"content_sha256", "md5", "signature",
	}, "analysis_conclusion_ref")
	if err != nil {
		return Command{}, err
	}
	if err := requireSchema(fields, SchemaCommand, "command"); err != nil {
		return Command{}, err
	}
	version, err := intField(fields, "version", "command")
	if err != nil || version != 1 {
		return Command{}, fail(ERR_SCHEMA, "command.version")
	}
	cmdID, err := stringField(fields, "command_id", "command")
	if err != nil || !isCommandID(cmdID) {
		return Command{}, fail(ERR_SCHEMA, "command.command_id")
	}
	revision, err := intField(fields, "revision", "command")
	if err != nil || revision < 1 {
		return Command{}, fail(ERR_SCHEMA, "command.revision")
	}
	tombstone, err := boolField(fields, "tombstone", "command")
	if err != nil {
		return Command{}, err
	}
	typeText, err := stringField(fields, "type", "command")
	if err != nil {
		return Command{}, err
	}
	ct := CommandType(typeText)
	if ct != StopRecording && ct != ReleaseRecording {
		return Command{}, fail(ERR_COMMAND_TYPE_UNSUPPORTED, "command.type")
	}
	probeID, err := stringField(fields, "probe_id", "command")
	if err != nil || !isProbeID(probeID) {
		return Command{}, fail(ERR_SCHEMA, "command.probe_id")
	}
	iface, err := stringField(fields, "iface", "command")
	if err != nil || !isIface(iface) {
		return Command{}, fail(ERR_SCHEMA, "command.iface")
	}
	issuedText, err := stringField(fields, "issued_at", "command")
	if err != nil {
		return Command{}, err
	}
	issued, err := parseUTC(issuedText, "command.issued_at")
	if err != nil {
		return Command{}, err
	}
	notBeforeText, err := stringField(fields, "not_before", "command")
	if err != nil {
		return Command{}, err
	}
	notBefore, err := parseUTC(notBeforeText, "command.not_before")
	if err != nil {
		return Command{}, err
	}
	expiresText, err := stringField(fields, "expires_at", "command")
	if err != nil {
		return Command{}, err
	}
	expires, err := parseUTC(expiresText, "command.expires_at")
	if err != nil {
		return Command{}, err
	}
	if issued.After(notBefore) || !notBefore.Before(expires) || expires.Sub(issued) > 7*24*time.Hour {
		return Command{}, fail(ERR_TIME_WINDOW, "command.time_window")
	}
	nonce, err := stringField(fields, "nonce", "command")
	if err != nil || !isNonce(nonce) {
		return Command{}, fail(ERR_SCHEMA, "command.nonce")
	}
	actor, err := parseActorValue(fields["actor"], "command.actor")
	if err != nil {
		return Command{}, err
	}
	reason, err := stringField(fields, "reason_code", "command")
	if err != nil {
		return Command{}, err
	}
	if tombstone {
		if _, ok := tombstoneReasonCodes[reason]; !ok {
			return Command{}, fail(ERR_REASON_INVALID, "command.reason_code")
		}
	} else if ct == StopRecording {
		if _, ok := stopReasonCodes[reason]; !ok {
			return Command{}, fail(ERR_REASON_INVALID, "command.reason_code")
		}
	} else {
		if _, ok := releaseReasonCodes[reason]; !ok {
			return Command{}, fail(ERR_REASON_INVALID, "command.reason_code")
		}
	}
	var analysisRef *string
	if refVal, present := fields["analysis_conclusion_ref"]; present {
		if !refVal.IsNull() {
			s, ok := refVal.String()
			if !ok || !analysisRefRe.MatchString(s) {
				return Command{}, fail(ERR_SCHEMA, "command.analysis_conclusion_ref")
			}
			analysisRef = &s
		}
	}
	params, err := parseCommandParams(fields["params"], ct)
	if err != nil {
		return Command{}, err
	}
	contentSHA, err := stringField(fields, "content_sha256", "command")
	if err != nil {
		return Command{}, err
	}
	md5Text, err := stringField(fields, "md5", "command")
	if err != nil {
		return Command{}, err
	}
	body := v.WithoutKeys("content_sha256", "md5", "signature")
	wantSHA, hashErr := DomainSHA256Hex(DOMAIN_CONTENT_SHA256, body)
	if hashErr != nil {
		return Command{}, hashErr
	}
	if !constantHexEqual(contentSHA, wantSHA) {
		return Command{}, fail(ERR_CONTENT_SHA256_MISMATCH, "command.content_sha256")
	}
	wantMD5, hashErr := DomainMD5Hex(DOMAIN_CONTENT_MD5, body)
	if hashErr != nil {
		return Command{}, hashErr
	}
	if !constantHexEqual(md5Text, wantMD5) {
		return Command{}, fail(ERR_CONTENT_MD5_MISMATCH, "command.md5")
	}
	sig, err := parseSignatureValue(fields["signature"], "command.signature")
	if err != nil {
		return Command{}, err
	}
	return Command{
		Schema: SchemaCommand, Version: version, CommandID: cmdID, Revision: revision,
		Tombstone: tombstone, Type: ct, ProbeID: probeID, Iface: iface,
		IssuedAt: issued, NotBefore: notBefore, ExpiresAt: expires, Nonce: nonce,
		Actor: actor, ReasonCode: reason, AnalysisConclusionRef: analysisRef, Params: params,
		ContentSHA256: contentSHA, MD5: md5Text, Signature: sig, raw: v.Clone(),
	}, nil
}

func parseCommandParams(v Value, ct CommandType) (CommandParams, *ValidationError) {
	switch ct {
	case StopRecording:
		p, err := parseStopParams(v)
		if err != nil {
			return CommandParams{}, err
		}
		return CommandParams{Stop: p, raw: v.Clone()}, nil
	case ReleaseRecording:
		p, err := parseReleaseParams(v)
		if err != nil {
			return CommandParams{}, err
		}
		return CommandParams{Release: p, raw: v.Clone()}, nil
	default:
		return CommandParams{}, fail(ERR_COMMAND_TYPE_UNSUPPORTED, "command.type")
	}
}

func parseStopParams(v Value) (*StopParams, *ValidationError) {
	fields, err := exactObject(v, "command.params", []string{
		"suppression_id", "unit", "sid", "rev", "tuple",
	}, "rule_group_id", "rule_group_sha256")
	if err != nil {
		return nil, err
	}
	for _, optional := range []string{"rule_group_id", "rule_group_sha256"} {
		if x, ok := fields[optional]; ok && !x.IsNull() {
			return nil, fail(ERR_SCHEMA, "command.params."+optional)
		}
	}
	unit, err := stringField(fields, "unit", "command.params")
	if err != nil {
		return nil, err
	}
	if unit != "rule_tuple" {
		return nil, fail(ERR_COMMAND_TYPE_UNSUPPORTED, "command.params.unit")
	}
	suppressionID, err := stringField(fields, "suppression_id", "command.params")
	if err != nil || !isUUIDv4(suppressionID) {
		return nil, fail(ERR_SCHEMA, "command.params.suppression_id")
	}
	sid, err := intField(fields, "sid", "command.params")
	if err != nil || sid < 1 || sid > 4294967295 {
		return nil, fail(ERR_SCHEMA, "command.params.sid")
	}
	rev, err := intField(fields, "rev", "command.params")
	if err != nil || rev < 1 || rev > 4294967295 {
		return nil, fail(ERR_SCHEMA, "command.params.rev")
	}
	tuple, err := parseTuple(fields["tuple"], "command.params.tuple")
	if err != nil {
		return nil, err
	}
	var rgID, rgSHA *string
	if x, ok := fields["rule_group_id"]; ok && !x.IsNull() {
		s, _ := x.String()
		rgID = &s
	}
	if x, ok := fields["rule_group_sha256"]; ok && !x.IsNull() {
		s, _ := x.String()
		rgSHA = &s
	}
	return &StopParams{
		SuppressionID: suppressionID, Unit: unit, SID: sid, Rev: rev,
		RuleGroupID: rgID, RuleGroupSHA: rgSHA, Tuple: tuple, raw: v.Clone(),
	}, nil
}

func parseReleaseParams(v Value) (*ReleaseParams, *ValidationError) {
	fields, err := exactObject(v, "command.params", []string{"target_command_id", "suppression_id"})
	if err != nil {
		return nil, err
	}
	target, err := stringField(fields, "target_command_id", "command.params")
	if err != nil || !isCommandID(target) {
		return nil, fail(ERR_SCHEMA, "command.params.target_command_id")
	}
	suppressionID, err := stringField(fields, "suppression_id", "command.params")
	if err != nil || !isUUIDv4(suppressionID) {
		return nil, fail(ERR_SCHEMA, "command.params.suppression_id")
	}
	return &ReleaseParams{TargetCommandID: target, SuppressionID: suppressionID, raw: v.Clone()}, nil
}

func parseTuple(v Value, field string) (Tuple, *ValidationError) {
	fields, err := exactObject(v, field, []string{"src_ip", "src_port", "dst_ip", "dst_port", "protocol"})
	if err != nil {
		return Tuple{}, err
	}
	srcIP, err := stringField(fields, "src_ip", field)
	if err != nil {
		return Tuple{}, err
	}
	dstIP, err := stringField(fields, "dst_ip", field)
	if err != nil {
		return Tuple{}, err
	}
	srcAddr, ok := parseCanonicalAddr(srcIP)
	if !ok {
		return Tuple{}, fail(ERR_SCHEMA, field+".src_ip")
	}
	dstAddr, ok := parseCanonicalAddr(dstIP)
	if !ok {
		return Tuple{}, fail(ERR_SCHEMA, field+".dst_ip")
	}
	if srcAddr.Is4() != dstAddr.Is4() || srcAddr.Is6() != dstAddr.Is6() {
		return Tuple{}, fail(ERR_SCHEMA, field)
	}
	srcPort, err := nullableIntField(fields, "src_port", field)
	if err != nil {
		return Tuple{}, err
	}
	dstPort, err := nullableIntField(fields, "dst_port", field)
	if err != nil {
		return Tuple{}, err
	}
	proto, err := stringField(fields, "protocol", field)
	if err != nil {
		return Tuple{}, err
	}
	canonical, ok := NormalizeProtocol(proto)
	if !ok || canonical != proto {
		return Tuple{}, fail(ERR_SCHEMA, field+".protocol")
	}
	switch canonical {
	case "tcp", "udp", "sctp":
		if srcPort == nil || dstPort == nil || *srcPort < 0 || *srcPort > 65535 || *dstPort < 0 || *dstPort > 65535 {
			return Tuple{}, fail(ERR_SCHEMA, field)
		}
	case "icmp", "other":
		if srcPort != nil || dstPort != nil {
			return Tuple{}, fail(ERR_SCHEMA, field)
		}
	default:
		return Tuple{}, fail(ERR_SCHEMA, field+".protocol")
	}
	return Tuple{SrcIP: srcIP, SrcPort: srcPort, DstIP: dstIP, DstPort: dstPort, Protocol: canonical}, nil
}

func parseCanonicalAddr(s string) (netip.Addr, bool) {
	if strings.Contains(s, "%") || strings.Contains(s, "/") {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.String() != s {
		return netip.Addr{}, false
	}
	if !addr.Is4() && !addr.Is6() {
		return netip.Addr{}, false
	}
	return addr, true
}

// NormalizeProtocol maps platform and frame labels to the canonical v1 tuple
// protocol. Command tuple fields must already contain the returned canonical
// value; non-canonical labels are rejected before signing.
func NormalizeProtocol(raw string) (string, bool) {
	switch strings.ToLower(raw) {
	case "tcp", "6":
		return "tcp", true
	case "udp", "17":
		return "udp", true
	case "icmp", "icmpv6", "ipv6-icmp", "1", "58":
		return "icmp", true
	case "sctp", "132":
		return "sctp", true
	case "other":
		return "other", true
	default:
		return "", false
	}
}

func ComputeRecordsDigest(records []Command) (string, string, Value, *ValidationError) {
	ordered := append([]Command(nil), records...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Revision < ordered[j].Revision
	})
	digestValue := recordDigestValue(ordered)
	sha, err := DomainSHA256Hex(DOMAIN_RECORDS_DIGEST, digestValue)
	if err != nil {
		return "", "", Value{}, err
	}
	md5Text, err := DomainMD5Hex(DOMAIN_RECORDS_CHANGE_MD5, digestValue)
	if err != nil {
		return "", "", Value{}, err
	}
	return sha, md5Text, digestValue, nil
}

func (t Tuple) ActiveAt(_ time.Time) bool { return true }

func (p *StopParams) SameRuleParams(other *StopParams) bool {
	if p == nil || other == nil {
		return p == other
	}
	return canonicalString(p.raw) == canonicalString(other.raw)
}

func (c Command) ParamsEqual(other Command) bool {
	return canonicalString(c.Params.raw) == canonicalString(other.Params.raw)
}

func (c Command) ParamsSHA256() string {
	b := MustCanonicalize(c.Params.raw)
	return sha256HexBytes(b)
}

func rawSignatureDigestHex(c Command) string {
	return hex.EncodeToString([]byte(c.SignatureSHA256()))
}
