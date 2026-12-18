package consoleauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Backend is the gateway-side seam over the root helper. Tests substitute a
// fake; production uses HelperClient over the systemd-activated AF_UNIX socket.
type Backend interface {
	Status(ctx context.Context) (HelperStatus, error)
	Verify(ctx context.Context, payload VerifyPayload) (VerifyOutcome, error)
	ChangePassword(ctx context.Context, payload ChangePasswordPayload) (ChangeResult, error)
	SetSSH(ctx context.Context, enabled bool, payload any) (SSHStatus, error)
}

// VerifyOutcome is the auth-verify result without any password material.
type VerifyOutcome struct {
	Match             bool          `json:"ok"`
	Status            AccountStatus `json:"status"`
	RetryAfterSeconds int           `json:"retry_after_seconds,omitempty"`
	Receipt           string        `json:"receipt,omitempty"`
}

// HelperClient talks to the systemd socket-activated root helper.
type HelperClient struct {
	SocketPath string
	Timeout    time.Duration
}

// NewHelperClient returns a client for the fixed console helper socket.
func NewHelperClient(socketPath string) *HelperClient {
	return &HelperClient{SocketPath: socketPath, Timeout: HelperTimeout}
}

func (c *HelperClient) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return HelperTimeout
}

// Call performs one request/response exchange on a fresh connection.
func (c *HelperClient) Call(ctx context.Context, verb, requestID string, payload any) (Response, error) {
	if c.SocketPath == "" {
		return Response{}, errors.New("console helper socket is not configured")
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return Response{}, err
	}
	request := Request{Version: HelperProtocolVersion, Verb: verb, RequestID: requestID, Payload: rawPayload}
	body, err := json.Marshal(request)
	if err != nil {
		return Response{}, err
	}
	dialer := net.Dialer{Timeout: c.timeout()}
	conn, err := dialer.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return Response{}, fmt.Errorf("console helper is unavailable: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(c.timeout()))
	if err := WriteFrame(conn, body); err != nil {
		return Response{}, err
	}
	raw, err := ReadFrame(conn)
	if err != nil {
		return Response{}, fmt.Errorf("read console helper reply: %w", err)
	}
	var response Response
	decoder := json.NewDecoder(bytesReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		return Response{}, fmt.Errorf("decode console helper reply: %w", err)
	}
	// B9: the reply is exactly one JSON value; trailing bytes are a protocol
	// violation, never something to ignore.
	if err := ensureNoTrailing(decoder); err != nil {
		return Response{}, fmt.Errorf("decode console helper reply: %w", err)
	}
	if response.Version != HelperProtocolVersion {
		return Response{}, errors.New("console helper reply protocol version is invalid")
	}
	return response, nil
}

func (c *HelperClient) callOK(ctx context.Context, verb, requestID string, payload any, out any) error {
	response, err := c.Call(ctx, verb, requestID, payload)
	if err != nil {
		return &Error{Status: http.StatusServiceUnavailable, Code: "console_auth_unavailable", Message: "console helper is unavailable"}
	}
	if !response.OK {
		return ErrorFromResponse(response)
	}
	if out != nil && len(response.Data) > 0 {
		if err := json.Unmarshal(response.Data, out); err != nil {
			return &Error{Status: http.StatusServiceUnavailable, Code: "console_auth_unavailable", Message: "console helper returned an unreadable payload"}
		}
	}
	return nil
}

// Status implements Backend.
func (c *HelperClient) Status(ctx context.Context) (HelperStatus, error) {
	var status HelperStatus
	if err := c.callOK(ctx, VerbStatus, "", struct{}{}, &status); err != nil {
		return HelperStatus{}, err
	}
	return status, nil
}

// Verify implements Backend.
func (c *HelperClient) Verify(ctx context.Context, payload VerifyPayload) (VerifyOutcome, error) {
	var outcome VerifyOutcome
	if err := c.callOK(ctx, VerbAuthVerify, "", payload, &outcome); err != nil {
		return VerifyOutcome{}, err
	}
	return outcome, nil
}

// ChangePassword implements Backend.
func (c *HelperClient) ChangePassword(ctx context.Context, payload ChangePasswordPayload) (ChangeResult, error) {
	var result ChangeResult
	if err := c.callOK(ctx, VerbChangePassword, payload.RequestID, payload, &result); err != nil {
		return ChangeResult{}, err
	}
	return result, nil
}

// SetSSH implements Backend.
func (c *HelperClient) SetSSH(ctx context.Context, enabled bool, payload any) (SSHStatus, error) {
	verb := VerbDisable
	if enabled {
		verb = VerbSSHEnable
	}
	var status SSHStatus
	response, err := c.Call(ctx, verb, "", payload)
	if err != nil {
		return SSHStatus{}, ErrSSHControlUnavailable("console helper is unavailable")
	}
	if !response.OK {
		return SSHStatus{}, ErrorFromResponse(response)
	}
	if err := json.Unmarshal(response.Data, &status); err != nil {
		return SSHStatus{}, ErrSSHControlUnavailable("console helper returned an unreadable payload")
	}
	return status, nil
}
