package suppress

import (
	"errors"
	"time"
)

var errInvalidSettingsHotPolicy = errors.New("invalid suppression settings")

// ApplySettingsHot atomically updates the clock-skew and command token-bucket
// policy for future commands. Existing buckets keep their consumed credit but
// are capped at the new burst size. max_entries is RESTART-only and is not
// changed here.
func (t *Table) ApplySettingsHot(clockSkewSeconds, ratePerSecond, rateBurst int) error {
	if t == nil || clockSkewSeconds < 0 || clockSkewSeconds > 5 ||
		ratePerSecond < 1 || ratePerSecond > 10000 ||
		rateBurst < 1 || rateBurst > 100000 {
		return errInvalidSettingsHotPolicy
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clockSkew = time.Duration(clockSkewSeconds) * time.Second
	t.ratePerSecond = float64(ratePerSecond)
	t.rateBurst = float64(rateBurst)
	for _, bucket := range t.rateBuckets {
		if bucket != nil && bucket.tokens > t.rateBurst {
			bucket.tokens = t.rateBurst
		}
	}
	return nil
}
