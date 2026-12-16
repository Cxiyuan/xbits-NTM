package settings

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestNormalizePlatformBrokersCanonicalForms(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"ipv4 default port", "10.0.0.5", "10.0.0.5:9092"},
		{"ipv4 explicit port", "10.0.0.5:19092", "10.0.0.5:19092"},
		{"hostname default port and case", "KAFKA-1.Example.COM", "kafka-1.example.com:9092"},
		{"hostname explicit port and case", "Kafka-1.Example.COM:19092", "kafka-1.example.com:19092"},
		{"bare ipv6 default port", "2001:0DB8:0:0::1", "[2001:db8::1]:9092"},
		{"bracketed ipv6 explicit port", "[2001:0DB8::0001]:9093", "[2001:db8::1]:9093"},
		{"single label hostname", "broker", "broker:9092"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := NormalizePlatformBrokers([]string{test.input})
			if err != nil {
				t.Fatalf("NormalizePlatformBrokers(%q): %v", test.input, err)
			}
			if !reflect.DeepEqual(got, []string{test.want}) {
				t.Fatalf("got %v, want [%s]", got, test.want)
			}
		})
	}
}

func TestNormalizePlatformBrokersRejectsForbiddenAndMalformedInputs(t *testing.T) {
	invalid := []string{
		"",
		"http://10.0.0.1",
		"user:secret-pass@10.0.0.1",
		"10.0.0.1/path",
		"10.0.0.1?query=1",
		"10.0.0.1#fragment",
		"fe80::1%eth0",
		"[fe80::1%25eth0]:9092",
		"[2001:db8::1]",
		"10.0.0.1:0",
		"10.0.0.1:65536",
		"10.0.0.1:09092",
		"10.0.0.1:abc",
		"10.0.0.1:",
		"2001:db8::1:65536",
		":9092",
		"999.1.1.1",
		"host..example",
		"-bad.example",
		"bad-.example",
		"broker example",
		"broker\n.example",
		"[10.0.0.1]:9092",
		"broker:9092:extra",
	}
	for _, input := range invalid {
		t.Run(input, func(t *testing.T) {
			_, err := NormalizePlatformBrokers([]string{input})
			if err == nil {
				t.Fatalf("NormalizePlatformBrokers(%q) unexpectedly succeeded", input)
			}
			var inputErr *InputError
			if !errors.As(err, &inputErr) {
				t.Fatalf("error type = %T, want *InputError", err)
			}
			if inputErr.Status != 422 || inputErr.Code != "invalid_settings" || inputErr.Category != CategoryPlatform || inputErr.Field != "kafka_brokers[0]" {
				t.Fatalf("unexpected input error: %+v", inputErr)
			}
			if strings.Contains(inputErr.Message, "secret-pass") {
				t.Fatalf("error leaked credentials: %q", inputErr.Message)
			}
		})
	}
}

func TestNormalizePlatformBrokersRejectsDuplicatesAndCount(t *testing.T) {
	_, err := NormalizePlatformBrokers([]string{"10.0.0.1", "10.0.0.1:9092"})
	var inputErr *InputError
	if !errors.As(err, &inputErr) || inputErr.Field != "kafka_brokers[1]" || inputErr.Status != 422 {
		t.Fatalf("duplicate normalized endpoint error = %#v", err)
	}

	_, err = NormalizePlatformBrokers([]string{"KAFKA.Example", "kafka.example:9092"})
	if !errors.As(err, &inputErr) || inputErr.Field != "kafka_brokers[1]" {
		t.Fatalf("case-normalized duplicate error = %#v", err)
	}

	_, err = NormalizePlatformBrokers([]string{"2001:db8::1", "[2001:0db8:0:0::1]:9092"})
	if !errors.As(err, &inputErr) || inputErr.Field != "kafka_brokers[1]" {
		t.Fatalf("ipv6-normalized duplicate error = %#v", err)
	}

	_, err = NormalizePlatformBrokers(nil)
	if !errors.As(err, &inputErr) || inputErr.Field != "kafka_brokers" {
		t.Fatalf("empty broker list error = %#v", err)
	}

	tooMany := make([]string, 17)
	for index := range tooMany {
		tooMany[index] = fmt.Sprintf("10.0.0.%d", index+1)
	}
	_, err = NormalizePlatformBrokers(tooMany)
	if !errors.As(err, &inputErr) || inputErr.Field != "kafka_brokers" || !strings.Contains(inputErr.Message, "between 1 and 16") {
		t.Fatalf("too many brokers error = %#v", err)
	}
}

func TestParsePlatformInputStrictShape(t *testing.T) {
	parsed, inputErr := ParsePlatformInput([]byte(`{"kafka_brokers":["10.0.0.1","host:19092"]}`))
	if inputErr != nil {
		t.Fatalf("valid platform input failed: %+v", inputErr)
	}
	want := []any{"10.0.0.1:9092", "host:19092"}
	if parsed.Category != CategoryPlatform || !reflect.DeepEqual(parsed.Values["kafka_brokers"], want) {
		t.Fatalf("parsed = %+v", parsed)
	}

	structural := []string{
		``,
		`null`,
		`[]`,
		`{`,
		`{}`,
		`{"kafka_brokers":[]} trailing`,
		`{"kafka_brokers":null}`,
		`{"kafka_brokers":"10.0.0.1"}`,
		`{"kafka_brokers":[1]}`,
		`{"kafka_brokers":["10.0.0.1"]}{"kafka_brokers":["10.0.0.2"]}`,
		`{"kafka_brokers":["10.0.0.1"],"kafka_brokers":["10.0.0.2"]}`,
		`{"kafka_brokers":["10.0.0.1"],"extra":true}`,
	}
	for _, body := range structural {
		t.Run("structural "+body, func(t *testing.T) {
			_, err := ParsePlatformInput([]byte(body))
			if err == nil {
				t.Fatalf("ParsePlatformInput(%q) unexpectedly succeeded", body)
			}
			if err.Status != 400 || (err.Code != "invalid_json" && err.Code != "invalid_request") {
				t.Fatalf("error = %+v, want 400 structural error", err)
			}
		})
	}

	_, err := ParsePlatformInput([]byte(`{"kafka_brokers":["10.0.0.1","user:secret@10.0.0.2"]}`))
	if err == nil || err.Status != 422 || err.Code != "invalid_settings" || err.Field != "kafka_brokers[1]" {
		t.Fatalf("broker semantic error = %+v", err)
	}
	if strings.Contains(err.Message, "secret") {
		t.Fatalf("semantic error leaked credentials: %q", err.Message)
	}
}

func TestParseProbeConfigInputValidationMatrix(t *testing.T) {
	// Accept an explicit zero clock skew, which is within the contract.
	parsed, err := ParseProbeConfigInput(CategorySuppression, []byte(`{"max_entries":4096,"clock_skew_seconds":0,"command_rate_per_second":20,"command_rate_burst":100}`))
	if err != nil || parsed.Values["clock_skew_seconds"] != int64(0) {
		t.Fatalf("valid zero clock skew rejected: parsed=%+v err=%+v", parsed, err)
	}

	semantic := []struct {
		name     string
		category Category
		body     string
		field    string
		contains string
	}{
		{"capture ring", CategoryCapture, `{"ring_mib":127,"warn_percent":80,"degrade_percent":90}`, "ring_mib", "between 128 and 512"},
		{"capture cross-field", CategoryCapture, `{"ring_mib":128,"warn_percent":90,"degrade_percent":90}`, "degrade_percent", "greater than warn_percent"},
		{"capture first canonical", CategoryCapture, `{"ring_mib":600,"warn_percent":90,"degrade_percent":80}`, "ring_mib", "between 128 and 512"},
		{"recording ttl cross-field", CategoryRecording, `{"default_ttl_seconds":100,"max_ttl_seconds":10,"default_snaplen":262144,"max_artifact_bytes":1024}`, "default_ttl_seconds", "less than or equal to max_ttl_seconds"},
		{"recording canonical first", CategoryRecording, `{"default_ttl_seconds":700000,"max_ttl_seconds":800000,"default_snaplen":63,"max_artifact_bytes":1024}`, "default_ttl_seconds", "between 1 and 604800"},
		{"recording snaplen", CategoryRecording, `{"default_ttl_seconds":1,"max_ttl_seconds":10,"default_snaplen":63,"max_artifact_bytes":1024}`, "default_snaplen", "between 64 and 262144"},
		{"recording max artifact", CategoryRecording, `{"default_ttl_seconds":1,"max_ttl_seconds":10,"default_snaplen":64,"max_artifact_bytes":2147483649}`, "max_artifact_bytes", "between 1 and 2147483648"},
		{"filters low", CategoryFilters, `{"max_active_sets":0}`, "max_active_sets", "between 1 and 256"},
		{"filters high", CategoryFilters, `{"max_active_sets":257}`, "max_active_sets", "between 1 and 256"},
		{"suppression negative skew", CategorySuppression, `{"max_entries":1,"clock_skew_seconds":-1,"command_rate_per_second":1,"command_rate_burst":1}`, "clock_skew_seconds", "between 0 and 5"},
		{"suppression burst", CategorySuppression, `{"max_entries":1,"clock_skew_seconds":0,"command_rate_per_second":1,"command_rate_burst":100001}`, "command_rate_burst", "between 1 and 100000"},
		{"normalization nested", CategoryNormalization, `{"ndpi":{"ja3s_fingerprint_enabled":true,"ja4c_fingerprint_enabled":false,"tls_max_blocks":257}}`, "ndpi.tls_max_blocks", "between 0 and 256"},
	}
	for _, test := range semantic {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseProbeConfigInput(test.category, []byte(test.body))
			if err == nil {
				t.Fatal("expected semantic validation failure")
			}
			if err.Status != 422 || err.Code != "invalid_settings" || err.Category != test.category || err.Field != test.field {
				t.Fatalf("error = %+v, want 422 category=%s field=%s", err, test.category, test.field)
			}
			if !strings.Contains(err.Message, test.contains) {
				t.Fatalf("message = %q, want substring %q", err.Message, test.contains)
			}
		})
	}

	structural := []struct {
		name     string
		category Category
		body     string
	}{
		{"capture extra", CategoryCapture, `{"ring_mib":128,"warn_percent":80,"degrade_percent":90,"extra":1}`},
		{"capture missing", CategoryCapture, `{"ring_mib":128,"warn_percent":80}`},
		{"capture wrong type", CategoryCapture, `{"ring_mib":"128","warn_percent":80,"degrade_percent":90}`},
		{"capture float", CategoryCapture, `{"ring_mib":128.0,"warn_percent":80,"degrade_percent":90}`},
		{"recording null", CategoryRecording, `{"default_ttl_seconds":null,"max_ttl_seconds":10,"default_snaplen":64,"max_artifact_bytes":1024}`},
		{"normalization nested duplicate", CategoryNormalization, `{"ndpi":{"ja3s_fingerprint_enabled":true,"ja3s_fingerprint_enabled":false,"ja4c_fingerprint_enabled":false,"tls_max_blocks":0}}`},
		{"normalization nested missing", CategoryNormalization, `{"ndpi":{"ja3s_fingerprint_enabled":true,"ja4c_fingerprint_enabled":false}}`},
		{"normalization nested extra", CategoryNormalization, `{"ndpi":{"ja3s_fingerprint_enabled":true,"ja4c_fingerprint_enabled":false,"tls_max_blocks":0,"extra":true}}`},
		{"normalization bool type", CategoryNormalization, `{"ndpi":{"ja3s_fingerprint_enabled":1,"ja4c_fingerprint_enabled":false,"tls_max_blocks":0}}`},
	}
	for _, test := range structural {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseProbeConfigInput(test.category, []byte(test.body))
			if err == nil || err.Status != 400 {
				t.Fatalf("error = %+v, want 400 structural error", err)
			}
		})
	}

	if _, err := ParseProbeConfigInput(CategoryPlatform, []byte(`{}`)); err == nil || err.Status != 400 || err.Code != "invalid_category" {
		t.Fatalf("platform via probe-config error = %+v", err)
	}
}

func TestTypedRuntimeValidatorsReuseContract(t *testing.T) {
	if err := ValidateCaptureSettings(CaptureSettings{RingMiB: 128, WarnPercent: 80, DegradePercent: 90}); err != nil {
		t.Fatalf("valid capture settings rejected: %v", err)
	}
	if err := ValidateCaptureSettings(CaptureSettings{RingMiB: 128, WarnPercent: 90, DegradePercent: 90}); err == nil {
		t.Fatal("invalid capture settings accepted")
	}
	if err := ValidateRecordingSettings(RecordingSettings{DefaultTTLSeconds: 60, MaxTTLSeconds: 120, DefaultSnaplen: 262144, MaxArtifactBytes: 1024}); err != nil {
		t.Fatalf("valid recording settings rejected: %v", err)
	}
	if err := ValidateRecordingSettings(RecordingSettings{DefaultTTLSeconds: 121, MaxTTLSeconds: 120, DefaultSnaplen: 262144, MaxArtifactBytes: 1024}); err == nil {
		t.Fatal("invalid recording settings accepted")
	}
	if err := ValidateSuppressionSettings(SuppressionSettings{MaxEntries: 1, ClockSkewSeconds: 0, CommandRatePerSecond: 1, CommandRateBurst: 1}); err != nil {
		t.Fatalf("valid suppression settings rejected: %v", err)
	}
	if err := ValidateSuppressionSettings(SuppressionSettings{MaxEntries: 0, ClockSkewSeconds: 0, CommandRatePerSecond: 1, CommandRateBurst: 1}); err == nil {
		t.Fatal("invalid suppression settings accepted")
	}
}

func TestSettingsIdentifierValidation(t *testing.T) {
	if !ValidIdempotencyKey("key-1") || !ValidIdempotencyKey(strings.Repeat("界", 128)) {
		t.Fatal("valid idempotency keys rejected")
	}
	for _, value := range []string{"", "   ", strings.Repeat("a", 129), "line\nbreak", "tab\tkey"} {
		if ValidIdempotencyKey(value) {
			t.Fatalf("invalid idempotency key %q accepted", value)
		}
	}
	if !ValidOperationID("op-AZ09._:-") || ValidOperationID("") || ValidOperationID("op/slash") || ValidOperationID("op space") || ValidOperationID(strings.Repeat("a", 129)) {
		t.Fatal("operation ID validation drifted")
	}
}
