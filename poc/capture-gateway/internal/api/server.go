// Package api exposes the P0 management boundary. It validates transport-level
// concerns (authentication, idempotency, JSON shape) and delegates state to the
// gateway backend.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/gateway"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/logring"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
)

const maxFilterBody = 1 << 20

type Backend interface {
	Status() gateway.Status
	Capabilities() gateway.Capabilities
	DesiredConfig() config.DesiredConfig
	Metrics() gateway.MetricsView
	ApplyFilter(context.Context, string, filter.Spec) (gateway.FilterStatus, error)
	GetFilter(string) (gateway.FilterStatus, bool)
	GetFilterDetail(string) (gateway.FilterStatus, filter.Spec, bool)
	ListFilters() []gateway.FilterStatus
	ListRecordings() []gateway.RecordingStatus
	StartRecording(context.Context, string, *filter.Spec, recording.Limits) (gateway.RecordingStatus, error)
	StopRecording(string) (gateway.RecordingStatus, error)
	RecordingArtifact(string) (path string, sha256 string, ok bool)
	Logs(sinceSeq uint64, severity, component string, limit int) ([]logring.Entry, *uint64)
}

type Server struct {
	backend Backend
	token   []byte
	mux     *http.ServeMux

	idempotencyMu sync.Mutex
	idempotency   map[string]idempotentResponse

	ticketMu sync.Mutex
	tickets  map[string]downloadTicket

	settingsMu    sync.RWMutex
	settingsSvc   SettingsService
	settingsAuth  SettingsSessionAuthenticator
	platformTrust platformTrustService

	consoleMu  sync.RWMutex
	consoleSvc ConsoleService

	// passwordReplays stores the rotated session token of a successful
	// POST /v1/ui/password keyed by its Idempotency-Key, so a replay can re-issue
	// the same cookie without rotating root a second time.
	passwordReplays map[string]string
}

// downloadTicket is a single-use, short-lived authorization to read one
// recording artifact. It never appears in a URL or a log line.
type downloadTicket struct {
	recordingID string
	expiresAt   time.Time
	used        bool
}

type idempotentResponse struct {
	bodyHash string
	status   int
	body     []byte
}

type errorDetails struct {
	RuleIndex int               `json:"-"`
	Category  settings.Category `json:"-"`
	Field     string            `json:"-"`
	// FieldOnly renders the {field} shape used by password-policy 422 errors.
	FieldOnly bool `json:"-"`
	// Indeterminate renders the audit_indeterminate locator:
	// {state_may_have_changed, reconcile}. It is only emitted for a 503 whose
	// privileged action may already be committed.
	Indeterminate bool   `json:"-"`
	Reconcile     string `json:"-"`
}

func (d errorDetails) MarshalJSON() ([]byte, error) {
	if d.Indeterminate {
		return json.Marshal(struct {
			StateMayHaveChanged bool   `json:"state_may_have_changed"`
			Reconcile           string `json:"reconcile"`
		}{StateMayHaveChanged: true, Reconcile: d.Reconcile})
	}
	if d.FieldOnly {
		return json.Marshal(struct {
			Field string `json:"field"`
		}{Field: d.Field})
	}
	if d.Category != "" {
		return json.Marshal(struct {
			Category settings.Category `json:"category"`
			Field    string            `json:"field"`
		}{Category: d.Category, Field: d.Field})
	}
	return json.Marshal(struct {
		RuleIndex int    `json:"rule_index"`
		Field     string `json:"field"`
	}{RuleIndex: d.RuleIndex, Field: d.Field})
}

func (d *errorDetails) UnmarshalJSON(data []byte) error {
	if d == nil {
		return errors.New("cannot decode error details into nil receiver")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil || object == nil {
		return errors.New("error details must be a JSON object")
	}
	rawField, hasField := object["field"]
	rawRule, hasRule := object["rule_index"]
	rawCategory, hasCategory := object["category"]
	rawChanged, hasChanged := object["state_may_have_changed"]
	rawReconcile, hasReconcile := object["reconcile"]
	if len(object) == 2 && hasChanged && hasReconcile && !hasField && !hasRule && !hasCategory {
		var changed bool
		var reconcile string
		if err := json.Unmarshal(rawChanged, &changed); err != nil || !changed {
			return errors.New("error details state_may_have_changed must be true")
		}
		if err := json.Unmarshal(rawReconcile, &reconcile); err != nil || reconcile == "" {
			return errors.New("error details reconcile must be a non-empty string")
		}
		*d = errorDetails{Indeterminate: true, Reconcile: reconcile}
		return nil
	}
	if len(object) == 1 && hasField {
		var field string
		if err := json.Unmarshal(rawField, &field); err != nil || field == "" {
			return errors.New("error details field must be a non-empty string")
		}
		*d = errorDetails{Field: field, FieldOnly: true}
		return nil
	}
	if len(object) != 2 || !hasField || hasRule == hasCategory {
		return errors.New("error details must contain exactly one locator shape")
	}
	var field string
	if err := json.Unmarshal(rawField, &field); err != nil {
		return errors.New("error details field must be a string")
	}
	if hasRule {
		var ruleIndex int
		if err := json.Unmarshal(rawRule, &ruleIndex); err != nil || ruleIndex < 0 {
			return errors.New("error details rule_index must be a non-negative integer")
		}
		*d = errorDetails{RuleIndex: ruleIndex, Field: field}
		return nil
	}
	var category settings.Category
	if err := json.Unmarshal(rawCategory, &category); err != nil {
		return errors.New("error details category must be a string")
	}
	validCategory := false
	for _, item := range settings.CategoryOrder {
		if category == item {
			validCategory = true
			break
		}
	}
	if !validCategory {
		return errors.New("error details category is invalid")
	}
	*d = errorDetails{Category: category, Field: field}
	return nil
}

type errorBody struct {
	Code      string        `json:"code"`
	Message   string        `json:"message"`
	RequestID string        `json:"request_id"`
	Timestamp string        `json:"timestamp"`
	Details   *errorDetails `json:"details,omitempty"`
	// RetryAfterSeconds is only present on 429 rate-limit responses.
	RetryAfterSeconds int `json:"retry_after_seconds,omitempty"`
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type itemsResponse[T any] struct {
	Items []T `json:"items"`
}

func New(backend Backend, authToken string) *Server {
	server := &Server{
		backend:         backend,
		token:           []byte(authToken),
		mux:             http.NewServeMux(),
		idempotency:     make(map[string]idempotentResponse),
		tickets:         make(map[string]downloadTicket),
		passwordReplays: make(map[string]string),
	}
	server.routes()
	return server
}

// ConfigureSettings wires the OpenAPI 0.4.0 settings service and the optional
// cookie-session authenticator. Bearer authentication uses the server token.
func (s *Server) ConfigureSettings(service SettingsService, authenticator SettingsSessionAuthenticator) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	s.settingsSvc = service
	s.settingsAuth = authenticator
}

func (s *Server) settingsRuntime() (SettingsService, SettingsSessionAuthenticator) {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.settingsSvc, s.settingsAuth
}

func (s *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	requestID := request.Header.Get("X-Request-ID")
	if requestID == "" || len(requestID) > 128 {
		requestID = newRequestID()
	}
	request.Header.Set("X-Request-ID", requestID)
	writer.Header().Set("X-Request-ID", requestID)
	writer.Header().Set("Cache-Control", "no-store")

	if !s.authorizeV1Request(writer, request, requestID) {
		return
	}
	s.mux.ServeHTTP(writer, request)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.health)
	s.mux.HandleFunc("GET /readyz", s.ready)
	s.mux.HandleFunc("GET /v1/capture", s.capture)
	s.mux.HandleFunc("GET /v1/capture/capabilities", s.capabilities)
	s.mux.HandleFunc("GET /v1/config/applied", s.appliedConfig)
	s.mux.HandleFunc("GET /v1/config/desired", s.desiredConfig)
	s.mux.HandleFunc("GET /v1/feeds", s.feeds)
	s.mux.HandleFunc("GET /v1/feeds/{id}", s.feed)
	s.mux.HandleFunc("POST /v1/feeds/{id}/restart", s.restartFeed)
	s.mux.HandleFunc("GET /v1/filters", s.filters)
	s.mux.HandleFunc("GET /v1/filters/{id}", s.filter)
	s.mux.HandleFunc("PUT /v1/filters/{id}", s.putFilter)
	s.mux.HandleFunc("GET /v1/recordings", s.recordings)
	s.mux.HandleFunc("POST /v1/recordings", s.startRecording)
	s.mux.HandleFunc("GET /v1/recordings/{id}", s.recording)
	s.mux.HandleFunc("POST /v1/recordings/{id}/stop", s.stopRecording)
	s.mux.HandleFunc("POST /v1/recordings/{id}/download-ticket", s.downloadTicket)
	s.mux.HandleFunc("GET /v1/recordings/{id}/artifact", s.downloadArtifact)
	s.mux.HandleFunc("GET /v1/logs", s.logs)
	s.mux.HandleFunc("GET /v1/metrics", s.metrics)
	s.mux.HandleFunc("GET /v1/settings", s.settingsSnapshot)
	s.mux.HandleFunc("GET /v1/settings/summary", s.settingsSummary)
	s.mux.HandleFunc("PUT /v1/settings/platform", s.putPlatformSettings)
	s.mux.HandleFunc("POST /v1/settings/platform/connectivity-test", s.settingsConnectivityTest)
	s.mux.HandleFunc("POST /v1/settings/platform/trust/probe", s.platformTrustProbe)
	s.mux.HandleFunc("POST /v1/settings/platform/trust/bind", s.platformTrustBind)
	s.mux.HandleFunc("DELETE /v1/settings/platform/trust", s.platformTrustRevoke)
	s.mux.HandleFunc("PUT /v1/settings/probe-config/{category}", s.putProbeConfig)
	s.mux.HandleFunc("GET /v1/settings/operations/{operation_id}", s.settingsOperation)
	s.mux.HandleFunc("POST /v1/ui/session", s.createUiSession)
	s.mux.HandleFunc("DELETE /v1/ui/session", s.deleteUiSession)
	s.mux.HandleFunc("POST /v1/ui/session/renew", s.renewUiSession)
	s.mux.HandleFunc("POST /v1/ui/password", s.changeUiPassword)
	s.mux.HandleFunc("GET /v1/system/ssh-maintenance", s.getSSHMaintenance)
	s.mux.HandleFunc("PUT /v1/system/ssh-maintenance", s.putSSHMaintenance)
}

func (s *Server) health(writer http.ResponseWriter, request *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]any{
		"status":    "ok",
		"timestamp": time.Now().UTC(),
	})
}

func (s *Server) ready(writer http.ResponseWriter, request *http.Request) {
	if !s.backend.Status().Ready {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "not_ready", "management control plane is not ready")
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"status":    "ready",
		"timestamp": time.Now().UTC(),
	})
}

func (s *Server) capture(writer http.ResponseWriter, request *http.Request) {
	status := s.backend.Status()
	writeJSON(writer, http.StatusOK, map[string]any{
		"schema_version": status.SchemaVersion,
		"service": map[string]any{
			"version": status.Version,
			"commit":  status.Commit,
			"state":   status.State,
			"ready":   status.Ready,
		},
		"capture":         status.Capture,
		"config_revision": status.ConfigRevision,
		"generated_at":    time.Now().UTC(),
	})
}

func (s *Server) capabilities(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, s.backend.Capabilities())
}

func (s *Server) appliedConfig(writer http.ResponseWriter, _ *http.Request) {
	status := s.backend.Status()
	writeJSON(writer, http.StatusOK, status.AppliedConfig)
}

func (s *Server) desiredConfig(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, s.backend.DesiredConfig())
}

func (s *Server) feeds(writer http.ResponseWriter, _ *http.Request) {
	status := s.backend.Status()
	writeJSON(writer, http.StatusOK, itemsResponse[gateway.FeedStatus]{Items: status.Feeds})
}

func (s *Server) feed(writer http.ResponseWriter, request *http.Request) {
	id := request.PathValue("id")
	status := s.backend.Status()
	for _, item := range status.Feeds {
		if item.FeedID == id {
			writeJSON(writer, http.StatusOK, item)
			return
		}
	}
	writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotFound, "feed_not_found", "feed does not exist")
}

func (s *Server) restartFeed(writer http.ResponseWriter, request *http.Request) {
	if !s.requireIdempotency(writer, request) {
		return
	}
	writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotImplemented, "not_implemented", "feed restart is not implemented in P0")
}

func (s *Server) filters(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, itemsResponse[gateway.FilterStatus]{Items: s.backend.ListFilters()})
}

// filterDetail is the GET shape: FilterStatus plus the structured spec, matching
// the contract's FilterDetail. PUT keeps returning FilterStatus without spec.
type filterDetail struct {
	gateway.FilterStatus
	Spec filter.Spec `json:"spec"`
}

func (s *Server) filter(writer http.ResponseWriter, request *http.Request) {
	id := request.PathValue("id")
	item, spec, exists := s.backend.GetFilterDetail(id)
	if !exists {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotFound, "filter_not_found", "filter does not exist")
		return
	}
	writeJSON(writer, http.StatusOK, filterDetail{FilterStatus: item, Spec: spec})
}

func (s *Server) putFilter(writer http.ResponseWriter, request *http.Request) {
	if !s.requireIdempotency(writer, request) {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxFilterBody))
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	id := request.PathValue("id")
	cacheKey := request.Method + " " + request.URL.Path + " " + request.Header.Get("Idempotency-Key")
	bodyHash := hashBytes(body)
	if cached, ok, conflict := s.cachedResponse(cacheKey, bodyHash); ok {
		writeRawJSON(writer, cached.status, cached.body)
		return
	} else if conflict {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusConflict, "idempotency_conflict", "Idempotency-Key was already used with a different request body")
		return
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var spec filter.Spec
	if err := decoder.Decode(&spec); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := ensureNoTrailingJSON(decoder); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	status, err := s.backend.ApplyFilter(request.Context(), id, spec)
	if err != nil {
		var details *errorDetails
		var validation *filter.ValidationError
		if errors.As(err, &validation) && validation.RuleIndex != nil && validation.Field != "" {
			details = &errorDetails{RuleIndex: *validation.RuleIndex, Field: validation.Field}
		}
		writeErrorWithDetails(writer, request, request.Header.Get("X-Request-ID"), http.StatusUnprocessableEntity, "invalid_filter", err.Error(), details)
		return
	}
	payload, err := json.Marshal(status)
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusInternalServerError, "internal_error", "could not encode response")
		return
	}
	s.rememberResponse(cacheKey, bodyHash, http.StatusOK, payload)
	writeRawJSON(writer, http.StatusOK, payload)
}

func (s *Server) recordings(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, itemsResponse[gateway.RecordingStatus]{Items: s.backend.ListRecordings()})
}

// recordingRequest mirrors the frozen RecordingRequest contract: a structured
// filter plus triggered-recording limits.
type recordingRequest struct {
	Filter *filter.Spec      `json:"filter"`
	Limits *recording.Limits `json:"limits"`
}

func (s *Server) startRecording(writer http.ResponseWriter, request *http.Request) {
	if !s.requireIdempotency(writer, request) {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxFilterBody))
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var payload recordingRequest
	if err := decoder.Decode(&payload); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := ensureNoTrailingJSON(decoder); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if payload.Limits == nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_body", "limits is required")
		return
	}
	if payload.Limits.Mode == recording.ModeContinuous {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusUnprocessableEntity, "continuous_not_supported", recording.ErrContinuousNotSupported.Error())
		return
	}
	if err := payload.Limits.Validate(); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusUnprocessableEntity, "invalid_recording", err.Error())
		return
	}
	id := newRecordingID()
	status, err := s.backend.StartRecording(request.Context(), id, payload.Filter, *payload.Limits)
	if err != nil {
		code := "invalid_recording"
		if errors.Is(err, recording.ErrConcurrencyLimit) {
			code = "recording_limit_reached"
		}
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusUnprocessableEntity, code, err.Error())
		return
	}
	writeJSON(writer, http.StatusAccepted, status)
}

func (s *Server) recording(writer http.ResponseWriter, request *http.Request) {
	id := request.PathValue("id")
	for _, item := range s.backend.ListRecordings() {
		if item.ID != id {
			continue
		}
		writeJSON(writer, http.StatusOK, item)
		return
	}
	writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotFound, "recording_not_found", "recording does not exist")
}

func (s *Server) stopRecording(writer http.ResponseWriter, request *http.Request) {
	if !s.requireIdempotency(writer, request) {
		return
	}
	id := request.PathValue("id")
	status, err := s.backend.StopRecording(id)
	if err != nil {
		if errors.Is(err, recording.ErrRecordingNotFound) {
			writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotFound, "recording_not_found", "recording does not exist")
			return
		}
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusUnprocessableEntity, "recording_stop_failed", err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, status)
}

func (s *Server) downloadTicket(writer http.ResponseWriter, request *http.Request) {
	if !s.requireIdempotency(writer, request) {
		return
	}
	id := request.PathValue("id")
	path, _, ok := s.backend.RecordingArtifact(id)
	if !ok || path == "" {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotFound, "recording_not_found", "recording has no completed artifact")
		return
	}
	ticket := newTicketID()
	expires := time.Now().UTC().Add(60 * time.Second)
	s.ticketMu.Lock()
	s.tickets[ticket] = downloadTicket{recordingID: id, expiresAt: expires}
	s.ticketMu.Unlock()
	writeJSON(writer, http.StatusCreated, map[string]any{
		"ticket":     ticket,
		"expires_at": expires.Format("2006-01-02T15:04:05.000000Z07:00"),
		"single_use": true,
		"max_ranges": 1,
	})
}

func (s *Server) downloadArtifact(writer http.ResponseWriter, request *http.Request) {
	id := request.PathValue("id")
	ticket := strings.TrimSpace(request.Header.Get("Artifact-Ticket"))
	if ticket == "" {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusForbidden, "artifact_ticket_required", "Artifact-Ticket header is required")
		return
	}
	s.ticketMu.Lock()
	entry, exists := s.tickets[ticket]
	switch {
	case !exists, entry.recordingID != id:
		s.ticketMu.Unlock()
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusForbidden, "artifact_ticket_invalid", "ticket is not valid for this recording")
		return
	case entry.used:
		s.ticketMu.Unlock()
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusGone, "artifact_ticket_used", "ticket was already used")
		return
	case time.Now().UTC().After(entry.expiresAt):
		delete(s.tickets, ticket)
		s.ticketMu.Unlock()
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusGone, "artifact_ticket_expired", "ticket expired")
		return
	}
	entry.used = true
	s.tickets[ticket] = entry
	s.ticketMu.Unlock()

	path, sha, ok := s.backend.RecordingArtifact(id)
	if !ok || path == "" {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotFound, "recording_not_found", "recording has no completed artifact")
		return
	}
	file, err := os.Open(path)
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotFound, "artifact_not_found", "artifact file is gone")
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusInternalServerError, "internal_error", "artifact is unreadable")
		return
	}
	writer.Header().Set("Accept-Ranges", "bytes")
	writer.Header().Set("X-Artifact-SHA256", sha)
	writer.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(writer, request, info.Name(), info.ModTime(), file)
}

func (s *Server) logs(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	sinceSeq := uint64(0)
	if raw := strings.TrimSpace(query.Get("since_seq")); raw != "" {
		value, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_since_seq", "since_seq must be an unsigned integer")
			return
		}
		sinceSeq = value
	}
	limit := 200
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 500 {
			writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 500")
			return
		}
		limit = value
	}
	severity := strings.ToUpper(strings.TrimSpace(query.Get("severity")))
	switch severity {
	case "", "DEBUG", "INFO", "WARN", "ERROR", "CRITICAL":
	default:
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_severity", "severity must be DEBUG, INFO, WARN, ERROR or CRITICAL")
		return
	}
	component := query.Get("component")
	if len(component) > 64 {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_component", "component must be at most 64 characters")
		return
	}
	items, next := s.backend.Logs(sinceSeq, severity, component, limit)
	writeJSON(writer, http.StatusOK, map[string]any{"items": items, "next_since_seq": next})
}

func (s *Server) metrics(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, s.backend.Metrics())
}

func (s *Server) requireIdempotency(writer http.ResponseWriter, request *http.Request) bool {
	key := strings.TrimSpace(request.Header.Get("Idempotency-Key"))
	if key == "" {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "idempotency_key_required", "Idempotency-Key is required for this mutation")
		return false
	}
	if len(key) > 128 {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "idempotency_key_invalid", "Idempotency-Key must be at most 128 characters")
		return false
	}
	return true
}

func (s *Server) cachedResponse(key, bodyHash string) (idempotentResponse, bool, bool) {
	s.idempotencyMu.Lock()
	defer s.idempotencyMu.Unlock()
	response, ok := s.idempotency[key]
	if !ok {
		return idempotentResponse{}, false, false
	}
	if response.bodyHash != bodyHash {
		return idempotentResponse{}, false, true
	}
	return response, true, false
}

func (s *Server) rememberResponse(key, bodyHash string, status int, body []byte) {
	s.idempotencyMu.Lock()
	defer s.idempotencyMu.Unlock()
	s.idempotency[key] = idempotentResponse{bodyHash: bodyHash, status: status, body: append([]byte(nil), body...)}
}

func hashBytes(body []byte) string {
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}

func ensureNoTrailingJSON(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("request body contains more than one JSON value")
		}
		return fmt.Errorf("decode trailing JSON: %w", err)
	}
	return nil
}

func writeError(writer http.ResponseWriter, request *http.Request, requestID string, status int, code, message string) {
	writeErrorWithDetails(writer, request, requestID, status, code, message, nil)
}

func writeErrorWithDetails(writer http.ResponseWriter, request *http.Request, requestID string, status int, code, message string, details *errorDetails) {
	if requestID == "" {
		requestID = request.Header.Get("X-Request-ID")
	}
	if requestID == "" {
		requestID = newRequestID()
	}
	writer.Header().Set("X-Request-ID", requestID)
	writeJSON(writer, status, errorEnvelope{Error: errorBody{
		Code:      code,
		Message:   message,
		RequestID: requestID,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Details:   details,
	}})
}

func writeJSON(writer http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		slog.Error("management API response JSON marshal failed", "error", err)
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusInternalServerError)
		_, _ = writer.Write([]byte(`{"error":{"code":"response_marshal_failed","message":"response encoding failed"}}` + "\n"))
		return
	}
	writeRawJSON(writer, status, body)
}

func writeRawJSON(writer http.ResponseWriter, status int, body []byte) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(append(body, '\n'))
}

func newRequestID() string {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buffer)
}

func newTicketID() string {
	buffer := make([]byte, 24)
	if _, err := rand.Read(buffer); err != nil {
		return fmt.Sprintf("ticket-%d-%d", time.Now().UnixNano(), os.Getpid())
	}
	return hex.EncodeToString(buffer)
}

func newRecordingID() string {
	buffer := make([]byte, 6)
	if _, err := rand.Read(buffer); err != nil {
		return fmt.Sprintf("rec-%d", time.Now().UnixNano())
	}
	return "rec-" + hex.EncodeToString(buffer)
}
