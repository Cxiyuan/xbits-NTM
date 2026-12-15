package timeline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func r3Dir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_R3_PACKAGE")
	if dir == "" {
		dir = "/root/xbits-NTM/local-docs/research/item105-v0.7-dataplane-batch1-review-r3"
	}
	if _, err := os.Stat(filepath.Join(dir, "timeline-unified-contract-v0.7.json")); err != nil {
		t.Skipf("r3 package not available at %s: %v", dir, err)
	}
	return dir
}

func TestR3TimelineContractAndTPStatusMapping(t *testing.T) {
	r3 := r3Dir(t)
	var doc struct {
		Schema                 string `json:"schema"`
		AuthoritativeCaptureTS struct {
			TimestampSource struct {
				Enum       []string `json:"enum"`
				Required   bool     `json:"required"`
				BitMapping []struct {
					Bit             string `json:"bit"`
					TimestampSource string `json:"timestamp_source"`
				} `json:"tp_status_bit_mapping"`
			} `json:"timestamp_source"`
		} `json:"authoritative_capture_ts"`
		PrecisionEvidence struct {
			Enum   []string         `json:"enum"`
			StepNS map[string]int64 `json:"step_ns_by_precision"`
			Digits map[string]int   `json:"fraction_digits_by_precision"`
		} `json:"precision_evidence"`
		CrossReplay struct {
			LogicalFrameKey []string `json:"logical_frame_key"`
		} `json:"cross_replay"`
	}
	data, err := os.ReadFile(filepath.Join(r3, "timeline-unified-contract-v0.7.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != ContractSchema {
		t.Fatalf("contract schema=%q want %q", doc.Schema, ContractSchema)
	}
	if !reflect.DeepEqual(doc.AuthoritativeCaptureTS.TimestampSource.Enum, []string{"SW", "HW", "fallback"}) {
		t.Fatalf("timestamp_source enum mismatch: %v", doc.AuthoritativeCaptureTS.TimestampSource.Enum)
	}
	if !doc.AuthoritativeCaptureTS.TimestampSource.Required {
		t.Fatal("timestamp_source must be required")
	}
	// r3 bit mapping: 0x20000000 SW; 0x80000000/0x10000000 HW; 0x40000000 fallback.
	cases := []struct {
		status uint32
		want   TimestampSource
	}{
		{0x20000001, TimestampSourceSW},
		{0x80000001, TimestampSourceHW},
		{0x10000001, TimestampSourceHW},
		{0x40000001, TimestampSourceFallback},
		{0x00000001, TimestampSourceFallback},
	}
	for _, tc := range cases {
		got, err := TimestampSourceFromTPStatus(tc.status)
		if err != nil || got != tc.want {
			t.Fatalf("tp_status=0x%x got=%q err=%v want=%q", tc.status, got, err, tc.want)
		}
	}
	if _, err := TimestampSourceFromTPStatus(0x20000000 | 0x80000000); err == nil {
		t.Fatal("conflicting SW+HW bits must reject")
	}
	if _, err := TimestampSourceFromTPStatus(0x20000000 | 0x40000000); err == nil {
		t.Fatal("conflicting SW+fallback bits must reject")
	}
	if !reflect.DeepEqual(doc.PrecisionEvidence.StepNS, precisionStepNS) || !reflect.DeepEqual(doc.PrecisionEvidence.Digits, precisionDigits) {
		t.Fatalf("precision maps drift: step=%v digits=%v", doc.PrecisionEvidence.StepNS, doc.PrecisionEvidence.Digits)
	}
	if !reflect.DeepEqual(doc.CrossReplay.LogicalFrameKey, []string{"replay_id", "frame_seq", "frame_fingerprint_sha256"}) {
		t.Fatalf("cross replay key mismatch: %v", doc.CrossReplay.LogicalFrameKey)
	}
}

func TestR3TimelineTemplateRecordsValidate(t *testing.T) {
	r3 := r3Dir(t)
	var scenarios struct {
		TemplateRecords []Record `json:"template_records"`
	}
	data, err := os.ReadFile(filepath.Join(r3, "fixtures", "policy", "ac-k-28-timeline-scenarios.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &scenarios); err != nil {
		t.Fatal(err)
	}
	if len(scenarios.TemplateRecords) != 5 {
		t.Fatalf("template_records count=%d want 5", len(scenarios.TemplateRecords))
	}
	for index, record := range scenarios.TemplateRecords {
		if err := ValidateRecord(record, false); err != nil {
			t.Fatalf("template record %d invalid: %v (%+v)", index, err, record)
		}
	}
	// Negative: structured precision columns are authoritative; free-text
	// containing "us" must not substitute for precision metadata.
	bad := scenarios.TemplateRecords[0]
	bad.Precision = "ns"
	bad.PrecisionStepNS = 1000
	bad.PrecisionEvidence = "business text us misleading"
	if err := ValidateRecord(bad, false); err == nil {
		t.Fatal("mismatched structured precision must fail")
	}
	// Negative: path escape / synthetic without --allow-synthetic.
	bad = scenarios.TemplateRecords[0]
	bad.EventSourceFile = "../escape.json"
	if err := ValidateRecord(bad, false); err == nil {
		t.Fatal("path traversal must fail")
	}
	bad.EventSourceFile = "helpers/fixtures/synthetic/synthetic_eve_plus0800.jsonl"
	if err := ValidateRecord(bad, false); err == nil {
		t.Fatal("synthetic path without allowSynthetic must fail")
	}
	if err := ValidateRecord(bad, true); err != nil {
		t.Fatalf("synthetic with allowSynthetic should pass: %v", err)
	}
}

func TestTimelineTimestampNormalizationAndNDPICandidates(t *testing.T) {
	utc, offset, err := NormalizeSuricataEVE("2026-12-13T19:00:00.000000+0800")
	if err != nil || utc != "2026-12-13T11:00:00.000000000Z" || offset != "+0800" {
		t.Fatalf("+0800 normalize utc=%q offset=%q err=%v", utc, offset, err)
	}
	utc, offset, err = NormalizeSuricataEVE("2026-12-13T11:00:00.000000+0000")
	if err != nil || utc != "2026-12-13T11:00:00.000000000Z" || offset != "+0000" {
		t.Fatalf("+0000 normalize utc=%q offset=%q err=%v", utc, offset, err)
	}
	zeek, err := NormalizeZeekEpoch("1797159600.123456")
	if err != nil || zeek != formatUTCNanos(mustTime(t, "2026-12-13T11:00:00.123456Z")) {
		t.Fatalf("zeek epoch normalize=%q err=%v", zeek, err)
	}
	ms := FloorToMillisecond(1797159600000400000)
	if ms != 1797159600000 {
		t.Fatalf("floor ms=%d", ms)
	}
	frames := []FrameTime{
		{Frame: 1, TSNS: 1797159600000100000, Flow: "flowA"},
		{Frame: 2, TSNS: 1797159600000400000, Flow: "flowA"},
		{Frame: 3, TSNS: 1797159600000900000, Flow: "flowA"},
		{Frame: 4, TSNS: 1797159600000500000, Flow: "flowB"},
		{Frame: 5, TSNS: 1797159600001000000, Flow: "flowA"},
	}
	candidates := CandidateFramesForMS(frames, ms, "flowA")
	if len(candidates) != 3 || candidates[0].Frame != 1 || candidates[1].Frame != 2 || candidates[2].Frame != 3 {
		t.Fatalf("same-ms flow candidates=%+v", candidates)
	}
}

func mustTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
