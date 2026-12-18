package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/platformtrust"
)

// platformTrustService is the API boundary over the platform trust lifecycle.
// It never exposes a way to submit a pin: a bind request names a probe that the
// gateway captured itself.
type platformTrustService interface {
	Probe(ctx context.Context, rawIP string, port int, actor, requestID string) (platformtrust.SanitizedProbe, error)
	Bind(ctx context.Context, probeID, platformIP, actor, requestID string) (platformtrust.Status, error)
	Revoke(ctx context.Context, actor, requestID string) error
}

type platformTrustProbeRequest struct {
	PlatformIP string `json:"platform_ip"`
	Port       int    `json:"port,omitempty"`
}

type platformTrustBindRequest struct {
	ProbeID    string `json:"probe_id"`
	PlatformIP string `json:"platform_ip"`
}

type platformTrustAccepted struct {
	State      string `json:"state"`
	PlatformIP string `json:"platform_ip,omitempty"`
}

const platformTrustPendingApply = "PENDING_APPLY"

func (s *Server) platformTrustRuntime() platformTrustService {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.platformTrust
}

// ConfigurePlatformTrust wires the trust lifecycle service.
func (s *Server) ConfigurePlatformTrust(service platformTrustService) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	s.platformTrust = service
}

func (s *Server) platformTrustProbe(writer http.ResponseWriter, request *http.Request) {
	service, authenticator := s.settingsRuntime()
	identity, ok := s.authorizeSettingsWrite(writer, request, authenticator)
	if !ok {
		return
	}
	_ = service
	trust := s.platformTrustRuntime()
	if trust == nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "platform_trust_unavailable", "platform trust service is unavailable")
		return
	}
	body, ok := readSettingsBody(writer, request)
	if !ok {
		return
	}
	var payload platformTrustProbeRequest
	if err := decodeStrictPlatformTrustBody(body, &payload); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if strings.TrimSpace(payload.PlatformIP) == "" {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "platform_ip is required")
		return
	}
	probe, err := trust.Probe(request.Context(), payload.PlatformIP, payload.Port, identity.principal.ID, request.Header.Get("X-Request-ID"))
	if err != nil {
		writePlatformTrustError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, probe)
}

func (s *Server) platformTrustBind(writer http.ResponseWriter, request *http.Request) {
	_, authenticator := s.settingsRuntime()
	identity, ok := s.authorizeSettingsWrite(writer, request, authenticator)
	if !ok {
		return
	}
	trust := s.platformTrustRuntime()
	if trust == nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "platform_trust_unavailable", "platform trust service is unavailable")
		return
	}
	body, ok := readSettingsBody(writer, request)
	if !ok {
		return
	}
	var payload platformTrustBindRequest
	if err := decodeStrictPlatformTrustBody(body, &payload); err != nil {
		// Unknown fields include any attempted client-supplied pin.
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if strings.TrimSpace(payload.ProbeID) == "" || strings.TrimSpace(payload.PlatformIP) == "" {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "probe_id and platform_ip are required")
		return
	}
	status, err := trust.Bind(request.Context(), payload.ProbeID, payload.PlatformIP, identity.principal.ID, request.Header.Get("X-Request-ID"))
	if err != nil {
		writePlatformTrustError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusAccepted, platformTrustAccepted{State: platformTrustPendingApply, PlatformIP: status.PlatformIP})
}

func (s *Server) platformTrustRevoke(writer http.ResponseWriter, request *http.Request) {
	_, authenticator := s.settingsRuntime()
	identity, ok := s.authorizeSettingsWrite(writer, request, authenticator)
	if !ok {
		return
	}
	trust := s.platformTrustRuntime()
	if trust == nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "platform_trust_unavailable", "platform trust service is unavailable")
		return
	}
	if err := trust.Revoke(request.Context(), identity.principal.ID, request.Header.Get("X-Request-ID")); err != nil {
		writePlatformTrustError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusAccepted, platformTrustAccepted{State: platformTrustPendingApply})
}

func decodeStrictPlatformTrustBody(body []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("request body has trailing data")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("request body has trailing data")
	}
	return nil
}

func writePlatformTrustError(writer http.ResponseWriter, request *http.Request, err error) {
	requestID := request.Header.Get("X-Request-ID")
	switch {
	case errors.Is(err, platformtrust.ErrProbeNotFound):
		writeError(writer, request, requestID, http.StatusNotFound, "platform_trust_probe_not_found", "the probe is unknown or expired; capture the certificate again")
	case errors.Is(err, platformtrust.ErrProbeMismatch):
		writeError(writer, request, requestID, http.StatusConflict, "platform_trust_probe_mismatch", "the confirmed platform_ip does not match the captured certificate")
	case errors.Is(err, platformtrust.ErrIntentRejected):
		writeError(writer, request, requestID, http.StatusServiceUnavailable, "platform_trust_intent_rejected", "the binding intent could not be written")
	default:
		if strings.Contains(err.Error(), "platform_ip") || strings.Contains(err.Error(), "platform probe port") {
			writeError(writer, request, requestID, http.StatusUnprocessableEntity, "invalid_platform_ip", err.Error())
			return
		}
		if strings.Contains(err.Error(), "platform trust audit unavailable") {
			writeError(writer, request, requestID, http.StatusServiceUnavailable, "platform_trust_audit_unavailable", "the console audit ledger is unavailable; the action was refused")
			return
		}
		writeError(writer, request, requestID, http.StatusServiceUnavailable, "platform_trust_unavailable", err.Error())
	}
}
