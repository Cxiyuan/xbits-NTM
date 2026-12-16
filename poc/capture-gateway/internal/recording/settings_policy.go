package recording

import "errors"

const (
	DefaultRecordingTTLSeconds    uint64 = 3600
	DefaultMaxRecordingTTLSeconds uint64 = 86400
	MaxRecordingTTLSeconds        uint64 = 604800
)

var (
	errInvalidDefaultLimits = errors.New("invalid recording default limits")
	errInvalidDefaultTTL    = errors.New("invalid recording default TTL policy")
)

// SetTTLPolicy updates the default and maximum TTL used by future triggered
// recordings. Already active recordings retain the limits captured at start.
func (m *Recorder) SetTTLPolicy(defaultTTL, maxTTL uint64) error {
	if m == nil || defaultTTL < 1 || maxTTL < 1 || defaultTTL > MaxRecordingTTLSeconds ||
		maxTTL > MaxRecordingTTLSeconds || defaultTTL > maxTTL {
		return errInvalidDefaultTTL
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.defaultTTL = defaultTTL
	m.maxTTL = maxTTL
	return nil
}

// SetDefaultLimits updates the policy used by future triggered recordings.
// Already active recordings keep the limits captured when they started.
func (m *Recorder) SetDefaultLimits(snaplen uint32, maxBytes uint64) error {
	if m == nil || snaplen < 64 || snaplen > 262144 || maxBytes < 1 || maxBytes > uint64(MaxRecordingBytes) {
		return errInvalidDefaultLimits
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.defaultSnaplen = snaplen
	m.defaultMaxBytes = maxBytes
	return nil
}

// SetDefaultLimits updates the snap length and byte cap used by future
// evidence captures. Existing artifacts and manifests are untouched.
func (r *EvidenceRecorder) SetDefaultLimits(snaplen uint32, maxBytes uint64) error {
	if r == nil || snaplen < 64 || snaplen > 262144 || maxBytes < 1 || maxBytes > uint64(MaxRecordingBytes) {
		return errInvalidDefaultLimits
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.snaplen = snaplen
	r.maxBytes = maxBytes
	return nil
}
