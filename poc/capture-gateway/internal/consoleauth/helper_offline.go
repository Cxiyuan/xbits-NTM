package consoleauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Offline mode is the root-owned entry point used by ISO firstboot, the 24h
// timer and the sshd boot guard. It needs no socket and is restricted to UID 0.
const (
	OfflineAuthSeed     = VerbAuthSeed
	OfflineAuthReset    = VerbAuthReset
	OfflineSSHReconcile = VerbOfflineReconcile
	OfflineSSHBootGuard = VerbSSHBootGuard
	OfflineRotateRoot   = VerbRotateRootPassword
)

// ParseOfflineVerb accepts the offline verb names plus the documented aliases
// (--expire/--enable/--disable/--status).
func ParseOfflineVerb(raw string) (string, bool) {
	switch strings.TrimSpace(raw) {
	case VerbAuthSeed, "seed":
		return VerbAuthSeed, true
	case VerbAuthReset, "reset":
		return VerbAuthReset, true
	case VerbOfflineReconcile, "expire", "--expire", "reconcile":
		return VerbOfflineReconcile, true
	case VerbSSHBootGuard, "boot-guard":
		return VerbSSHBootGuard, true
	case VerbRotateRootPassword, "rotate":
		return VerbRotateRootPassword, true
	case VerbStatus:
		return VerbStatus, true
	default:
		return "", false
	}
}

// OfflineRequest is the decoded offline invocation.
type OfflineRequest struct {
	Verb      string
	Principal string
	Source    string
}

// RunOffline executes one root-only offline action. Passwords are read from
// stdin, never from argv or the environment.
func (s *HelperServer) RunOffline(ctx context.Context, req OfflineRequest, stdin io.Reader) Response {
	switch req.Verb {
	case VerbAuthSeed, VerbAuthReset, VerbRotateRootPassword:
		password, err := readSecret(stdin)
		if err != nil {
			return s.failure(CodeProtocol, "offline password could not be read from stdin", nil, 0)
		}
		defer zero(password)
		principal := req.Principal
		if principal == "" {
			principal = PrincipalAdminID
		}
		payload := SeedPayload{Principal: principal, Password: string(password), Source: req.Source}
		raw, marshalErr := json.Marshal(payload)
		if marshalErr != nil {
			return s.failure(CodeProtocol, "offline payload could not be encoded", nil, 0)
		}
		request := Request{Version: HelperProtocolVersion, Verb: req.Verb, Payload: raw}
		switch req.Verb {
		case VerbAuthSeed:
			return s.authSeed(request, 0)
		case VerbAuthReset:
			return s.authReset(request, 0)
		default:
			return s.rotateRootPassword(ctx, request, 0)
		}
	case VerbOfflineReconcile:
		return s.reconcile(ctx, Request{Version: HelperProtocolVersion, Verb: VerbOfflineReconcile}, 0)
	case VerbSSHBootGuard:
		return s.bootGuard(ctx, Request{Version: HelperProtocolVersion, Verb: VerbSSHBootGuard}, 0)
	case VerbStatus:
		return s.status(&Request{Version: HelperProtocolVersion, Verb: VerbStatus}, 0)
	default:
		return s.failure(CodeOperation, "unknown offline verb", nil, 0)
	}
}

// readSecret reads one stdin credential line with a hard size bound.
func readSecret(stdin io.Reader) ([]byte, error) {
	if stdin == nil {
		return nil, errors.New("stdin is not available")
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, MaxPasswordBytes+2))
	if err != nil {
		return nil, err
	}
	raw = trimLineEnding(raw)
	if len(raw) == 0 {
		return nil, errors.New("empty stdin credential")
	}
	if len(raw) > MaxPasswordBytes {
		return nil, errors.New("stdin credential is too long")
	}
	return raw, nil
}

func trimLineEnding(raw []byte) []byte {
	for len(raw) > 0 && (raw[len(raw)-1] == '\n' || raw[len(raw)-1] == '\r') {
		raw = raw[:len(raw)-1]
	}
	return raw
}
