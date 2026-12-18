package platformtrust

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// SettingsIPDir and SettingsIPFile hold the gateway-published projection of the
// saved settings.platform_ip. The data-plane verifier reads it for every
// connection; a missing, empty or mismatched value is ErrNoTrust. The file is
// written by the gateway only after the settings commit, so a new IP makes
// outbound fail closed even when the revoke intent or root apply is delayed.
const (
	SettingsIPDir  = "/var/lib/xbits-ntm/platform-trust-settings"
	SettingsIPFile = SettingsIPDir + "/platform-ip"
)

// ReadSettingsPlatformIP reads and canonicalizes the published settings IP.
func ReadSettingsPlatformIP(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read settings platform_ip: %w", err)
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", errors.New("settings platform_ip is empty")
	}
	return NormalizePlatformIP(value)
}

// WriteSettingsPlatformIPAtomic publishes the saved settings IP for the
// verifier. The caller must ensure the value already passed the settings
// validation; this function re-validates and writes atomically.
func WriteSettingsPlatformIPAtomic(path, platformIP string, opts WriteOptions) error {
	normalized, err := NormalizePlatformIP(platformIP)
	if err != nil {
		return err
	}
	return writeAtomicBytes(path, []byte(normalized+"\n"), opts)
}

// RemoveSettingsPlatformIP removes the projection, making verifier egress fail
// closed (used for an explicit clear).
func RemoveSettingsPlatformIP(path string) error {
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
