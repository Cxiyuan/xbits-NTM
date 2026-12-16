package suppress

import (
	"errors"
	"testing"
	"time"
)

func TestTableApplySettingsHotUpdatesPolicyAndCapsExistingBuckets(t *testing.T) {
	table := NewTable(Options{
		Scope:                Scope{Engine: "recorder", ProbeID: "probe-1", Iface: "eth0"},
		MaxEntries:           64,
		CurrentEpoch:         3,
		ClockSkew:            2 * time.Second,
		CommandRatePerSecond: 20,
		CommandRateBurst:     100,
	})
	last := time.Unix(100, 0)
	table.rateBuckets["high"] = &rateBucket{tokens: 75, last: last}
	table.rateBuckets["low"] = &rateBucket{tokens: 12, last: last}

	if err := table.ApplySettingsHot(0, 50, 30); err != nil {
		t.Fatalf("apply settings hot: %v", err)
	}

	table.mu.Lock()
	defer table.mu.Unlock()
	if table.clockSkew != 0 || table.ratePerSecond != 50 || table.rateBurst != 30 {
		t.Fatalf("hot policy = skew:%s rate:%v burst:%v, want 0/50/30", table.clockSkew, table.ratePerSecond, table.rateBurst)
	}
	if table.maxEntries != 64 {
		t.Fatalf("maxEntries = %d, want restart-only value 64 unchanged", table.maxEntries)
	}
	if got := table.rateBuckets["high"].tokens; got != 30 {
		t.Fatalf("high bucket tokens = %v, want capped to new burst 30", got)
	}
	if got := table.rateBuckets["low"].tokens; got != 12 {
		t.Fatalf("low bucket tokens = %v, want unchanged 12", got)
	}
	for key, bucket := range table.rateBuckets {
		if bucket.last != last {
			t.Fatalf("bucket %q last timestamp changed to %s", key, bucket.last)
		}
	}
}

func TestTableApplySettingsHotRejectsInvalidValuesWithoutMutation(t *testing.T) {
	cases := []struct {
		name  string
		skew  int
		rate  int
		burst int
	}{
		{name: "negative skew", skew: -1, rate: 20, burst: 100},
		{name: "skew above maximum", skew: 6, rate: 20, burst: 100},
		{name: "zero rate", skew: 1, rate: 0, burst: 100},
		{name: "rate above maximum", skew: 1, rate: 10001, burst: 100},
		{name: "zero burst", skew: 1, rate: 20, burst: 0},
		{name: "burst above maximum", skew: 1, rate: 20, burst: 100001},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(Options{
				Scope:                Scope{Engine: "recorder"},
				MaxEntries:           64,
				CurrentEpoch:         1,
				ClockSkew:            4 * time.Second,
				CommandRatePerSecond: 10,
				CommandRateBurst:     25,
			})
			table.rateBuckets["subject"] = &rateBucket{tokens: 20, last: time.Unix(200, 0)}

			if err := table.ApplySettingsHot(tc.skew, tc.rate, tc.burst); !errors.Is(err, errInvalidSettingsHotPolicy) {
				t.Fatalf("error = %v, want errInvalidSettingsHotPolicy", err)
			}
			table.mu.Lock()
			defer table.mu.Unlock()
			if table.clockSkew != 4*time.Second || table.ratePerSecond != 10 || table.rateBurst != 25 {
				t.Fatalf("invalid update mutated policy: skew=%s rate=%v burst=%v", table.clockSkew, table.ratePerSecond, table.rateBurst)
			}
			if table.rateBuckets["subject"].tokens != 20 {
				t.Fatalf("invalid update mutated bucket tokens: %v", table.rateBuckets["subject"].tokens)
			}
		})
	}

	var nilTable *Table
	if err := nilTable.ApplySettingsHot(1, 20, 100); !errors.Is(err, errInvalidSettingsHotPolicy) {
		t.Fatalf("nil table error = %v, want errInvalidSettingsHotPolicy", err)
	}
}
