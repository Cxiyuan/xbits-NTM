package platformtrust

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ApplyOutcome describes what the root helper did with one intent.
type ApplyOutcome string

const (
	// OutcomeBound installed or rotated the trust record.
	OutcomeBound ApplyOutcome = "bound"
	// OutcomeRevoked removed the trust record.
	OutcomeRevoked ApplyOutcome = "revoked"
	// OutcomeUnchanged means the intent was already satisfied; no trust byte
	// changed.
	OutcomeUnchanged ApplyOutcome = "unchanged"
)

// ApplyOptions configures the root apply step. The trusted input is the
// gateway-written intent; the trusted output is the root-owned trust record.
type ApplyOptions struct {
	IntentPath string
	TrustPath  string
	// Mode is the trust record mode; 0640 is the shipped mode.
	Mode os.FileMode
	// UID/GID own the trust record; production uses 0 and the xbits-sideband GID.
	UID int
	GID int
	// DryRun validates and plans without touching the filesystem.
	DryRun bool
	// IntentBytes is the root-side secure reader (dirfd + openat O_NOFOLLOW).
	// When set it replaces the plain path read.
	IntentBytes func() ([]byte, error)
	// Now is injectable for tests. Production defaults to time.Now: the stale
	// intent and certificate-window checks are never optional.
	Now func() time.Time
}

// ApplyIntent validates the intent and, for bind, installs the trust record
// atomically. When the platform IP changes, the old record is removed and the
// directory fsynced before the new record is written, so there is no moment in
// which egress is authorised for both the old and the new platform endpoint.
// Every failure leaves no trust record for the rejected intent.
func ApplyIntent(options ApplyOptions) (ApplyOutcome, error) {
	if options.IntentPath == "" || options.TrustPath == "" {
		return "", errors.New("intent and trust paths are required")
	}
	if options.Mode == 0 {
		options.Mode = 0o640
	}
	if err := validateIntentFile(options.IntentPath); err != nil {
		return "", err
	}
	var data []byte
	if options.IntentBytes != nil {
		secure, secureErr := options.IntentBytes()
		if secureErr != nil {
			return "", secureErr
		}
		data = secure
	} else {
		plain, readErr := os.ReadFile(options.IntentPath)
		if readErr != nil {
			return "", fmt.Errorf("read platform trust intent: %w", readErr)
		}
		data = plain
	}
	intent, err := DecodeIntent(data)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if options.Now != nil {
		now = options.Now().UTC()
	}
	if now.After(intent.RequestedAt.Add(24 * time.Hour)) {
		return "", errors.New("platform trust intent is older than 24 hours; request a fresh probe")
	}
	if intent.Trust != nil && !intent.Trust.ValidNow(now) {
		return "", ErrTrustExpired
	}
	writeOptions := WriteOptions{Mode: options.Mode, UID: options.UID, GID: options.GID}

	switch intent.Action {
	case ActionRevoke:
		if options.DryRun {
			return OutcomeRevoked, nil
		}
		return OutcomeRevoked, removeTrust(options.TrustPath)
	case ActionBind:
		if intent.Trust == nil {
			return "", errors.New("bind intent is missing the trust record")
		}
		existing, loadErr := Load(options.TrustPath)
		switch {
		case loadErr == nil && existing.SamePeer(*intent.Trust):
			return OutcomeUnchanged, nil
		case loadErr == nil && existing.PlatformIP == intent.Trust.PlatformIP:
			// Same platform IP, rotated leaf: replace the record atomically.
			if options.DryRun {
				return OutcomeBound, nil
			}
			return OutcomeBound, WriteAtomic(options.TrustPath, *intent.Trust, writeOptions)
		default:
			if loadErr != nil && !errors.Is(loadErr, ErrNoTrust) && !errors.Is(loadErr, os.ErrNotExist) {
				// A corrupt existing record is not a reason to keep it: remove it
				// before the new binding so egress cannot trust an unknown file.
				if !options.DryRun {
					if err := removeTrust(options.TrustPath); err != nil {
						return "", err
					}
				}
			} else if loadErr == nil {
				// IP change: invalidate the old trust first.
				if !options.DryRun {
					if err := removeTrust(options.TrustPath); err != nil {
						return "", err
					}
				}
			}
			if options.DryRun {
				return OutcomeBound, nil
			}
			return OutcomeBound, WriteAtomic(options.TrustPath, *intent.Trust, writeOptions)
		}
	default:
		return "", fmt.Errorf("unsupported intent action %q", intent.Action)
	}
}

func removeTrust(path string) error {
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove platform trust: %w", err)
	}
	if err == nil {
		if directory, openErr := os.Open(filepath.Dir(path)); openErr == nil {
			_ = directory.Sync()
			_ = directory.Close()
		}
	}
	return nil
}

// validateIntentFile refuses a symlink, a non-regular file, a world-writable
// intent, or an unreasonably large document. The gateway group may write it;
// any other user must not.
func validateIntentFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat platform trust intent: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("platform trust intent must be a regular file")
	}
	if info.Mode().Perm()&0o002 != 0 {
		return errors.New("platform trust intent must not be world-writable")
	}
	if info.Size() > 1<<20 {
		return errors.New("platform trust intent is too large")
	}
	return nil
}
