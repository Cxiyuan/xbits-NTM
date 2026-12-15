// Package timeline implements the r3 timeline-unified-contract-v0.7 record
// layer helpers: authoritative capture_ts UTC+ns, timestamp_source enum and
// tp_status bit mapping, precision structured metadata, event timestamp
// normalization and nDPI ms floor candidate-set handling.
//
// The gateway itself does NOT parse payload or hold/synthesize capture_ts;
// these fields belong to timeline/evidence record helpers built from pcap
// frames plus engine raw records (r3/PM decision).
package timeline

import (
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const ContractSchema = "xbits.unified-timeline-contract/v0.7"

type TimestampSource string

const (
	TimestampSourceSW       TimestampSource = "SW"
	TimestampSourceHW       TimestampSource = "HW"
	TimestampSourceFallback TimestampSource = "fallback"
)

const (
	tpStatusTSSoftware    uint32 = 0x20000000
	tpStatusTSRawHardware uint32 = 0x80000000
	tpStatusTSSysHardware uint32 = 0x40000000
	tpStatusTSHCDrift     uint32 = 0x10000000
)

// TimestampSourceFromTPStatus maps TPACKET_V3 tp_status source bits to the r3
// timestamp_source enum:
//
//	0x20000000 -> SW
//	0x80000000 / 0x10000000 -> HW
//	0x40000000 (TP_STATUS_TS_SYS_HARDWARE) -> fallback
//
// No source bits -> fallback; conflicting source classes are rejected.
// Request flags (e.g. SO_TIMESTAMPING) never make a sample HW by themselves.
func TimestampSourceFromTPStatus(tpStatus uint32) (TimestampSource, error) {
	hw := tpStatus&(tpStatusTSRawHardware|tpStatusTSHCDrift) != 0
	sysHW := tpStatus&tpStatusTSSysHardware != 0
	sw := tpStatus&tpStatusTSSoftware != 0
	classes := 0
	if hw {
		classes++
	}
	if sysHW {
		classes++
	}
	if sw {
		classes++
	}
	if classes > 1 {
		return "", fmt.Errorf("conflicting tp_status source bits 0x%x", tpStatus)
	}
	if hw {
		return TimestampSourceHW, nil
	}
	if sysHW {
		return TimestampSourceFallback, nil
	}
	if sw {
		return TimestampSourceSW, nil
	}
	return TimestampSourceFallback, nil
}

// Precision names and r3 structured step/fraction maps.
var (
	precisionStepNS = map[string]int64{"ns": 1, "us": 1000, "ms": 1000000}
	precisionDigits = map[string]int{"ns": 9, "us": 6, "ms": 3}
)

// PrecisionMeta is the structured precision evidence; free-text
// precision_evidence is explanatory only and never used for decisions.
type PrecisionMeta struct {
	Precision         string `json:"precision"`
	PrecisionStepNS   int64  `json:"precision_step_ns"`
	PrecisionFraction int    `json:"precision_fraction_digits"`
	PrecisionTailZero int    `json:"precision_tail_zero_digits"`
	PrecisionEvidence string `json:"precision_evidence,omitempty"`
}

func ValidatePrecision(meta PrecisionMeta) error {
	step, ok := precisionStepNS[meta.Precision]
	if !ok {
		return fmt.Errorf("precision enum invalid: %q", meta.Precision)
	}
	if meta.PrecisionStepNS != step {
		return fmt.Errorf("precision_step_ns=%d want %d for %s", meta.PrecisionStepNS, step, meta.Precision)
	}
	digits := precisionDigits[meta.Precision]
	if meta.PrecisionFraction != digits {
		return fmt.Errorf("precision_fraction_digits=%d want %d for %s", meta.PrecisionFraction, digits, meta.Precision)
	}
	if meta.PrecisionTailZero < 0 || meta.PrecisionTailZero > digits {
		return fmt.Errorf("precision_tail_zero_digits out of range: %d", meta.PrecisionTailZero)
	}
	return nil
}

var (
	utcNSPattern  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$`)
	offsetPattern = regexp.MustCompile(`^[+-]\d{4}$`)
)

// Record is one timeline/evidence template record from r3
// ac-k-28-timeline-scenarios.json template_records.
type Record struct {
	Engine             string `json:"engine"`
	EngineField        string `json:"engine_field"`
	FlowKey            string `json:"flow_key"`
	CaptureTSUTCNs     string `json:"capture_ts_utc_ns"`
	TimestampSource    string `json:"timestamp_source"`
	Precision          string `json:"precision"`
	PrecisionStepNS    int64  `json:"precision_step_ns"`
	PrecisionFraction  int    `json:"precision_fraction_digits"`
	PrecisionTailZero  int    `json:"precision_tail_zero_digits"`
	PrecisionEvidence  string `json:"precision_evidence,omitempty"`
	Timezone           string `json:"timezone"`
	RawOffset          string `json:"raw_offset"`
	NormalizationBasis string `json:"normalization_basis"`
	EventTSUTCNs       string `json:"event_ts_utc_ns"`
	EventRawValue      string `json:"event_raw_value"`
	EventSourceFile    string `json:"event_source_file"`
}

var expectedEngineFields = map[string]map[string]bool{
	"suricata": {"flow.start": true, "flow.end": true},
	"zeek":     {"conn.ts": true},
	"ndpi":     {"first_seen": true, "last_seen": true},
}

// ValidateRecordPath enforces r3 evidence path policy: relative only, no
// absolute/.. traversal, production under raw/<engine>/**; synthetic inputs
// only under helpers/fixtures/synthetic/** and require the explicit flag.
func ValidateRecordPath(engine, sourceFile string, allowSynthetic bool) error {
	if sourceFile == "" {
		return errors.New("event_source_file is required")
	}
	if strings.HasPrefix(sourceFile, "/") || path.IsAbs(sourceFile) {
		return errors.New("event_source_file must be relative")
	}
	cleaned := path.Clean(sourceFile)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(sourceFile, "\\") {
		return errors.New("event_source_file path traversal rejected")
	}
	syntheticRoot := "helpers/fixtures/synthetic/"
	if strings.HasPrefix(cleaned, syntheticRoot) {
		if !allowSynthetic {
			return errors.New("synthetic source requires --allow-synthetic")
		}
		return nil
	}
	if strings.HasPrefix(cleaned, "raw/") {
		return nil
	}
	return fmt.Errorf("event_source_file outside production raw root or synthetic root: %s", sourceFile)
}

// ValidateRecord validates one r3 timeline record (structured precision columns
// only; free-text precision_evidence is explanatory only).
func ValidateRecord(rec Record, allowSynthetic bool) error {
	fields, ok := expectedEngineFields[rec.Engine]
	if !ok {
		return fmt.Errorf("engine invalid: %q", rec.Engine)
	}
	if !fields[rec.EngineField] {
		return fmt.Errorf("engine_field %q not allowed for engine %q", rec.EngineField, rec.Engine)
	}
	if rec.FlowKey == "" {
		return errors.New("flow_key is required")
	}
	if !utcNSPattern.MatchString(rec.CaptureTSUTCNs) {
		return fmt.Errorf("capture_ts_utc_ns must be UTC+ns: %q", rec.CaptureTSUTCNs)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000000000Z", rec.CaptureTSUTCNs); err != nil {
		return fmt.Errorf("capture_ts_utc_ns invalid: %v", err)
	}
	switch TimestampSource(rec.TimestampSource) {
	case TimestampSourceSW, TimestampSourceHW, TimestampSourceFallback:
	default:
		return fmt.Errorf("timestamp_source invalid: %q", rec.TimestampSource)
	}
	if err := ValidatePrecision(PrecisionMeta{
		Precision: rec.Precision, PrecisionStepNS: rec.PrecisionStepNS,
		PrecisionFraction: rec.PrecisionFraction, PrecisionTailZero: rec.PrecisionTailZero,
		PrecisionEvidence: rec.PrecisionEvidence,
	}); err != nil {
		return err
	}
	if rec.Timezone != "UTC" && !offsetPattern.MatchString(rec.Timezone) {
		return fmt.Errorf("timezone invalid: %q", rec.Timezone)
	}
	if rec.RawOffset != "" && !offsetPattern.MatchString(rec.RawOffset) {
		return fmt.Errorf("raw_offset invalid: %q", rec.RawOffset)
	}
	if rec.EventTSUTCNs != "" && !utcNSPattern.MatchString(rec.EventTSUTCNs) {
		return fmt.Errorf("event_ts_utc_ns must be UTC+ns: %q", rec.EventTSUTCNs)
	}
	if rec.NormalizationBasis == "" {
		return errors.New("normalization_basis is required")
	}
	return ValidateRecordPath(rec.Engine, rec.EventSourceFile, allowSynthetic)
}

func formatUTCNanos(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// NormalizeSuricataEVE parses each line's actual ISO8601 offset (e.g. +0000 or
// +0800), normalizes to UTC, and preserves the raw offset. It never assumes
// +0800 or constant +0000.
func NormalizeSuricataEVE(raw string) (utc string, rawOffset string, err error) {
	if len(raw) >= 5 {
		candidate := raw[len(raw)-5:]
		if offsetPattern.MatchString(candidate) {
			rawOffset = candidate
		}
	}
	layouts := []string{
		"2006-01-02T15:04:05.999999999-0700",
		time.RFC3339Nano,
		"2006-01-02T15:04:05.999999999Z07:00",
	}
	for _, layout := range layouts {
		parsed, parseErr := time.Parse(layout, raw)
		if parseErr == nil {
			if rawOffset == "" {
				_, zone := parsed.Zone()
				sign := "+"
				if zone < 0 {
					sign = "-"
					zone = -zone
				}
				rawOffset = fmt.Sprintf("%s%02d%02d", sign, zone/3600, (zone%3600)/60)
			}
			return formatUTCNanos(parsed), rawOffset, nil
		}
	}
	return "", "", fmt.Errorf("invalid Suricata EVE timestamp %q", raw)
}

// NormalizeZeekEpoch converts Zeek epoch seconds (microsecond fractional value)
// to canonical UTC ns without substituting processing wall clock.
func NormalizeZeekEpoch(raw string) (string, error) {
	value, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return "", fmt.Errorf("invalid Zeek epoch timestamp %q", raw)
	}
	seconds := int64(value)
	nanos := int64(math.Round((value - float64(seconds)) * 1e9))
	t := time.Unix(seconds, nanos).UTC()
	// Zeek log precision is microseconds; canonicalize trailing ns zeros.
	us := t.Truncate(time.Microsecond)
	return formatUTCNanos(us), nil
}

// FloorToMillisecond floors a Unix-ns timestamp to its ms half-open bucket.
func FloorToMillisecond(tsNS int64) int64 {
	if tsNS < 0 {
		return (tsNS - 999999) / 1000000
	}
	return tsNS / 1000000
}

// FrameTime is one pcap frame candidate for nDPI ms bucket matching.
type FrameTime struct {
	Frame int         `json:"frame"`
	TSNS  int64       `json:"ts_ns"`
	Flow  string      `json:"flow"`
	Tuple interface{} `json:"tuple,omitempty"`
}

// CandidateFramesForMS returns every frame in the same flow whose ts_ns falls
// in the half-open bucket [ms*1e6, ms*1e6+1e6). All same-ms candidates are
// preserved for disambiguation; never pretend they are unique.
func CandidateFramesForMS(frames []FrameTime, ms int64, flowKey string) []FrameTime {
	start := ms * 1000000
	end := start + 1000000
	var candidates []FrameTime
	for _, frame := range frames {
		if frame.Flow != flowKey {
			continue
		}
		if frame.TSNS >= start && frame.TSNS < end {
			candidates = append(candidates, frame)
		}
	}
	return candidates
}

// NormalizeEventTS converts an engine event timestamp to UTC ns for comparison
// only; it never replaces authoritative capture_ts.
func NormalizeEventTS(engine, raw string) (string, error) {
	switch engine {
	case "suricata":
		utc, _, err := NormalizeSuricataEVE(raw)
		return utc, err
	case "zeek":
		return NormalizeZeekEpoch(raw)
	case "ndpi":
		value, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return "", err
		}
		return formatUTCNanos(time.Unix(0, value*1000000).UTC()), nil
	default:
		return "", fmt.Errorf("unknown engine %q", engine)
	}
}
