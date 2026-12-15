package recording

import "errors"

var errInvalidDefaultLimits = errors.New("invalid recording default limits")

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
