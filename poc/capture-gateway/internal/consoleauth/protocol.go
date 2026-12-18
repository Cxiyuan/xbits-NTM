package consoleauth

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	// HelperProtocolVersion is the frozen wire version. A single JSON frame per
	// connection is at most 4096 bytes and must carry version 1.
	HelperProtocolVersion = 1
	// MaxHelperFrame bounds a single length-prefixed helper message.
	MaxHelperFrame = 4096
	// HelperTimeout bounds one helper exchange, including the privileged action.
	HelperTimeout = 5 * time.Second
)

// Fixed helper verbs. The helper accepts no shell, no arbitrary command and no
// path argument.
const (
	VerbStatus                  = "status"
	VerbAuthVerify              = "auth-verify"
	VerbChangePassword          = "change-password"
	VerbBootstrapChangePassword = "bootstrap-change-password"
	VerbSSHEnable               = "ssh-enable"
	VerbDisable                 = "disable"
	VerbRotateRootPassword      = "rotate-root-password"
	VerbOfflineReconcile        = "offline-reconcile"
	VerbSSHBootGuard            = "ssh-boot-guard"
	// Offline/root-only verbs.
	VerbAuthSeed  = "auth-seed"
	VerbAuthReset = "auth-reset"
)

// Stable helper result codes (ISO frozen E_* mapping).
const (
	CodeOK         = "OK"
	CodeProtocol   = "E_PROTOCOL"
	CodePeer       = "E_PEER"
	CodeOperation  = "E_OPERATION"
	CodeValidation = "E_VALIDATION"
	CodeAuth       = "E_AUTH"
	// CodeInvalidCurrentPassword and CodeInvalidAdminPassword are dedicated
	// codes so the Web UI can branch on a form error instead of treating every
	// credential rejection as a dead session (B-1).
	CodeInvalidCurrentPassword = "E_INVALID_CURRENT_PASSWORD"
	CodeInvalidAdminPassword   = "E_INVALID_ADMIN_PASSWORD"
	CodeMustChange             = "E_MUST_CHANGE"
	CodeState                  = "E_STATE"
	CodeSSH                    = "E_SSH"
	// CodeRootRotation is the 503 root_password_rotation_failed mapping: the
	// helper rolled root and the admin hash back, and re-read both, so the
	// password is provably unchanged.
	CodeRootRotation = "E_ROOT_ROTATION"
	// CodeRootRotationIndeterminate is the 503 root_rotation_indeterminate
	// mapping: the change failed but the rollback could not be proven, so the
	// new admin hash and/or root password may already be in effect.
	CodeRootRotationIndeterminate = "E_ROOT_ROTATION_INDETERMINATE"
	// CodeAccountState is the password-change state failure: nothing was
	// committed (or a concurrent change won), so the password is unchanged and
	// the retry re-executes.
	CodeAccountState = "E_ACCOUNT_STATE"
	// CodeStateRevisionMismatch was the pre-binding audit name; the committed
	// name is CodeAdminHashBindingMismatch below. It is the audit reason code for
	// a state document whose admin hash binding is missing, malformed or not the
	// digest of the stored credential. The same value is the dedicated helper wire
	// code so the answer is 503 console_auth_unavailable with wording that never
	// claims the password is unchanged.
	CodeAdminHashBindingMismatch = "E_ADMIN_HASH_BINDING_MISMATCH"
	// CodeInvalidHours rejects an out-of-range ssh window length instead of
	// silently replacing it with a different window the caller never asked for.
	CodeInvalidHours = "E_INVALID_HOURS"
	CodeInternal     = "E_INTERNAL"
)

// Request is one helper call.
type Request struct {
	Version   int             `json:"version"`
	Verb      string          `json:"verb"`
	RequestID string          `json:"request_id,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// Response is one helper result.
type Response struct {
	Version           int             `json:"version"`
	OK                bool            `json:"ok"`
	Code              string          `json:"code"`
	Message           string          `json:"message,omitempty"`
	RequestID         string          `json:"request_id,omitempty"`
	Receipt           string          `json:"receipt,omitempty"`
	RetryAfterSeconds int             `json:"retry_after_seconds,omitempty"`
	Data              json.RawMessage `json:"data,omitempty"`
}

// VerifyPayload is the auth-verify request payload.
type VerifyPayload struct {
	Username string `json:"username"`
	Password string `json:"password"`
	SourceIP string `json:"source_ip,omitempty"`
}

// ChangePasswordPayload is the change-password request payload. In must_change
// state BootstrapToken is mandatory; the token is verified against its stored
// hash and consumed exactly once.
type ChangePasswordPayload struct {
	Username         string `json:"username"`
	CurrentPassword  string `json:"current_password"`
	NewPassword      string `json:"new_password"`
	BootstrapToken   string `json:"bootstrap_token,omitempty"`
	ExpectedRevision int64  `json:"expected_revision,omitempty"`
	RequestID        string `json:"request_id,omitempty"`
}

// SSHEnablePayload is the ssh-enable request payload. Opening root SSH always
// requires the admin password so the helper re-authenticates the caller; the
// window is fixed to 1..24 hours.
type SSHEnablePayload struct {
	AdminPassword string `json:"admin_password"`
	// Hours is the requested window length. It is a pointer so an explicitly
	// sent 0 is distinguishable from an omitted field: the contract range is
	// 1..24, an omitted value means the 24h default, and an explicit
	// out-of-range value is refused instead of silently replaced.
	Hours     *int   `json:"hours,omitempty"`
	Actor     string `json:"actor,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// SSHDisablePayload is the disable payload. Closing never needs a password.
type SSHDisablePayload struct {
	Actor     string `json:"actor,omitempty"`
	Reason    string `json:"reason,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// SeedPayload is the root/offline auth-seed, auth-reset and rotate payload.
type SeedPayload struct {
	Principal string `json:"principal,omitempty"`
	Password  string `json:"password"`
	Source    string `json:"source,omitempty"`
}

// WriteFrame writes a u32be length prefix plus payload.
func WriteFrame(writer io.Writer, payload []byte) error {
	if len(payload) > MaxHelperFrame {
		return fmt.Errorf("helper frame is %d bytes, limit is %d", len(payload), MaxHelperFrame)
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := writer.Write(header[:]); err != nil {
		return err
	}
	_, err := writer.Write(payload)
	return err
}

// ReadFrame reads one length-prefixed payload, rejecting oversize frames.
func ReadFrame(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > MaxHelperFrame {
		return nil, fmt.Errorf("helper frame size %d is invalid", size)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// DecodeRequest strictly decodes a helper request: version 1, no unknown
// fields, no trailing data and no duplicate top-level keys.
func DecodeRequest(payload []byte) (Request, error) {
	if err := rejectDuplicateTopLevelKeys(payload); err != nil {
		return Request{}, err
	}
	var request Request
	decoder := json.NewDecoder(bytesReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return Request{}, err
	}
	if err := ensureNoTrailing(decoder); err != nil {
		return Request{}, err
	}
	if request.Version != HelperProtocolVersion {
		return Request{}, errors.New("unsupported helper protocol version")
	}
	if request.RequestID != "" && !ValidRequestID(request.RequestID) {
		return Request{}, errors.New("request_id is invalid")
	}
	return request, nil
}

// EncodeResponse marshals a helper response.
func EncodeResponse(response Response) ([]byte, error) {
	response.Version = HelperProtocolVersion
	if response.Code == "" {
		if response.OK {
			response.Code = CodeOK
		} else {
			response.Code = CodeProtocol
		}
	}
	return json.Marshal(response)
}

// ErrorFromResponse maps a helper failure code onto the frozen HTTP API error.
func ErrorFromResponse(response Response) *Error {
	switch response.Code {
	case CodeOK:
		return nil
	case CodeProtocol, CodeOperation:
		return newError(http.StatusBadRequest, "invalid_request", "console helper rejected the request")
	case CodePeer:
		return newError(http.StatusForbidden, "forbidden", "console helper rejected the caller")
	case CodeValidation:
		return ErrWeakPassword("rejected by the console policy")
	case CodeAuth:
		return newError(http.StatusUnauthorized, "invalid_credentials", "username or password is incorrect")
	case CodeInvalidCurrentPassword:
		return ErrInvalidCurrentPassword()
	case CodeInvalidAdminPassword:
		return ErrInvalidAdminPassword()
	case CodeMustChange:
		return newError(http.StatusForbidden, "password_change_required", "the bootstrap password must be changed before using this endpoint")
	case CodeInvalidHours:
		return ErrInvalidHours()
	case CodeState:
		return ErrSSHControlUnavailable("console state could not be written; a half-applied transition stays recorded as pending and is settled closed by the reconciler")
	case CodeSSH:
		return ErrSSHControlUnavailable("ssh maintenance control is unavailable; a half-applied transition is recorded as pending and settled closed")
	case CodeRootRotation:
		return newError(http.StatusServiceUnavailable, "root_password_rotation_failed", "the root password could not be rotated; the admin password is unchanged and any started root rotation was rolled back and verified")
	case CodeRootRotationIndeterminate:
		return ErrRootRotationIndeterminate()
	case CodeAccountState:
		return newError(http.StatusServiceUnavailable, "console_auth_unavailable", "the console account state could not be written; the password is unchanged")
	case CodeAdminHashBindingMismatch:
		return newError(http.StatusServiceUnavailable, "console_auth_unavailable", "the console account state and the stored credential do not come from the same commit; sign-in, password changes and SSH re-authentication are refused until the console account is recovered")
	case CodeInternal:
		return newError(http.StatusInternalServerError, "internal_error", "console helper failed")
	default:
		return newError(http.StatusBadRequest, "invalid_request", "console helper rejected the request")
	}
}

// rejectDuplicateTopLevelKeys rejects a JSON object that repeats a top-level
// key. encoding/json silently keeps the last value otherwise, which is unsafe
// for an authorization protocol.
func rejectDuplicateTopLevelKeys(payload []byte) error {
	decoder := json.NewDecoder(bytesReader(payload))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return errors.New("helper frame must be a JSON object")
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := keyToken.(string)
		if !ok {
			return errors.New("helper frame has a non-string key")
		}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("helper frame repeats key %q", key)
		}
		seen[key] = struct{}{}
		var skipped json.RawMessage
		if err := decoder.Decode(&skipped); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}
