package platformtrust

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// SettingsIPDir and SettingsIPFile hold the single authoritative saved
// settings.platform_ip document. It carries the tri-state, the canonical IP and
// the last update metadata; the data-plane verifier reads this same file, so
// there is no second projection that can diverge.
const (
	SettingsIPDir  = "/var/lib/xbits-ntm/platform-trust-settings"
	SettingsIPFile = SettingsIPDir + "/platform-ip"
)

// PendingResultAudit is a persisted audit record waiting to be appended after a
// successful save. It is stored in the same single file so a restart retries it.
type PendingResultAudit struct {
	Seq       string    `json:"seq"`
	OldIP     string    `json:"old_ip"`
	NewIP     string    `json:"new_ip"`
	Actor     string    `json:"actor"`
	Requested time.Time `json:"requested_at"`
	// AuditedAt is set once the result event has been appended; a retry then
	// only clears the marker and never appends the same seq again.
	AuditedAt *time.Time `json:"audited_at,omitempty"`
}

// SettingsIPDocument is the on-disk saved-platform-IP state.
type SettingsIPDocument struct {
	State              string              `json:"state"` // unset | set | cleared
	IP                 string              `json:"ip,omitempty"`
	UpdatedAt          time.Time           `json:"updated_at,omitempty"`
	UpdatedBy          string              `json:"updated_by,omitempty"`
	PendingResultAudit *PendingResultAudit `json:"pending_result_audit,omitempty"`
}

// ReadSettingsIPDocument parses the single state document. A missing file is
// unset; malformed content is an error.
func ReadSettingsIPDocument(path string) (SettingsIPDocument, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SettingsIPDocument{State: "unset"}, nil
		}
		return SettingsIPDocument{}, fmt.Errorf("read settings platform_ip: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var document SettingsIPDocument
	if err := decoder.Decode(&document); err != nil {
		return SettingsIPDocument{}, fmt.Errorf("decode settings platform_ip: %w", err)
	}
	if decoder.More() {
		return SettingsIPDocument{}, errors.New("settings platform_ip has trailing data")
	}
	switch document.State {
	case "unset", "set", "cleared":
	default:
		return SettingsIPDocument{}, errors.New("settings platform_ip state is invalid")
	}
	return document, nil
}

// ReadSettingsPlatformIP returns the canonical saved IP only for state=set.
// Unset/cleared/missing files are errors so the verifier fails closed.
func ReadSettingsPlatformIP(path string) (string, error) {
	document, err := ReadSettingsIPDocument(path)
	if err != nil {
		return "", err
	}
	if document.State != "set" || strings.TrimSpace(document.IP) == "" {
		return "", errors.New("settings platform_ip is not set")
	}
	return NormalizePlatformIP(document.IP)
}

// WriteSettingsPlatformIPAtomic is the test/helper writer for a set document.
func WriteSettingsPlatformIPAtomic(path, platformIP string, opts WriteOptions) error {
	normalized, err := NormalizePlatformIP(platformIP)
	if err != nil {
		return err
	}
	data, err := json.Marshal(SettingsIPDocument{State: "set", IP: normalized, UpdatedAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	return writeAtomicBytes(path, data, opts)
}

// RemoveSettingsPlatformIP removes the document for tests/clearing helpers.
func RemoveSettingsPlatformIP(path string) error {
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
