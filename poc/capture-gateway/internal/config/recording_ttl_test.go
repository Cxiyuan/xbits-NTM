package config

import (
	"strings"
	"testing"
)

func TestRecordingTTLValidation(t *testing.T) {
	for _, tc := range []struct {
		defaultTTL string
		maxTTL     string
	}{
		{defaultTTL: "1s", maxTTL: "1s"},
		{defaultTTL: "1h", maxTTL: "24h"},
		{defaultTTL: "1m30s", maxTTL: "90s"},
		{defaultTTL: "168h", maxTTL: "168h"},
	} {
		cfg := Default()
		cfg.Recording.DefaultTTL = tc.defaultTTL
		cfg.Recording.MaxTTL = tc.maxTTL
		if err := cfg.Validate(); err != nil {
			t.Fatalf("valid recording TTL %s/%s rejected: %v", tc.defaultTTL, tc.maxTTL, err)
		}
	}

	for _, tc := range []struct {
		name       string
		defaultTTL string
		maxTTL     string
		wantField  string
	}{
		{name: "zero default", defaultTTL: "0s", maxTTL: "1h", wantField: "recording.default_ttl"},
		{name: "subsecond default", defaultTTL: "500ms", maxTTL: "1h", wantField: "recording.default_ttl"},
		{name: "fractional default", defaultTTL: "1500ms", maxTTL: "1h", wantField: "recording.default_ttl"},
		{name: "negative default", defaultTTL: "-1s", maxTTL: "1h", wantField: "recording.default_ttl"},
		{name: "default above contract max", defaultTTL: "604801s", maxTTL: "604801s", wantField: "recording.default_ttl"},
		{name: "max above contract max", defaultTTL: "1h", maxTTL: "604801s", wantField: "recording.max_ttl"},
		{name: "zero max", defaultTTL: "1h", maxTTL: "0s", wantField: "recording.max_ttl"},
		{name: "default exceeds max", defaultTTL: "2h", maxTTL: "1h", wantField: "recording.default_ttl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Recording.DefaultTTL = tc.defaultTTL
			cfg.Recording.MaxTTL = tc.maxTTL
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantField) {
				t.Fatalf("Validate error = %v, want error mentioning %s", err, tc.wantField)
			}
		})
	}
}
