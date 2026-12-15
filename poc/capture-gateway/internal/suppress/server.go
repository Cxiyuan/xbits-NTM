package suppress

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// KeyBinding binds an active command key_id to the authenticated mTLS client
// certificate (SHA-256 fingerprint of leaf DER and/or exact CommonName).
type KeyBinding struct {
	KeyID            string
	ClientCertSHA256 string
	ClientSubject    string
}

func (b KeyBinding) matches(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if b.ClientCertSHA256 != "" {
		sum := sha256.Sum256(cert.Raw)
		return strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(b.ClientCertSHA256))
	}
	if b.ClientSubject != "" {
		return cert.Subject.CommonName == b.ClientSubject
	}
	return false
}

// ServerOptions configures the r3 S1 independent mTLS control server.
type ServerOptions struct {
	Table        *Table
	Listen       string
	CertFile     string
	KeyFile      string
	ClientCAFile string
	KeyBindings  []KeyBinding
	AuditSink    AuditSink

	Now     func() time.Time
	MonoNow func() int64

	LocalOverrideFile      string
	LocalOverrideHeartbeat time.Duration
	OverridePollInterval   time.Duration
	ExpireInterval         time.Duration
	MaxBodyBytes           int64

	// EvidenceMetrics optionally exposes recorder evidence conservation counts in
	// the status endpoint.
	EvidenceMetrics func() map[string]any
}

// Server hosts POST /v1/suppressions and GET /v1/suppressions/status over an
// independent mutual-TLS listener.
type Server struct {
	opts      ServerOptions
	table     *Table
	bindings  map[string]KeyBinding
	tlsConfig *tls.Config
	nowFn     func() time.Time
	monoFn    func() int64

	mu             sync.Mutex
	listener       net.Listener
	httpServer     *http.Server
	ctx            context.Context
	cancel         context.CancelFunc
	started        bool
	overrideActive bool
	overrideMu     sync.Mutex

	auditMu        sync.Mutex
	auditCursor    int
	auditPublished uint64
	auditFailed    uint64
	auditLastError string
}

// NewServer validates options, loads TLS material and creates the mTLS server.
// It does not bind the listener until Start.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Table == nil {
		return nil, errors.New("suppression server requires a Table")
	}
	if strings.TrimSpace(opts.Listen) == "" {
		return nil, errors.New("suppression server listen address is required")
	}
	if opts.AuditSink == nil {
		// Async mirror is optional; the synchronous local control-plane audit
		// ledger is the durability boundary. Production main always wires the
		// GatewayAuditSink or explicit discard sink, never an in-memory queue.
		opts.AuditSink = NewDiscardAuditSink()
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = MaxCommandBytes
	}
	if opts.ExpireInterval <= 0 {
		opts.ExpireInterval = 100 * time.Millisecond
	}
	if opts.OverridePollInterval <= 0 {
		opts.OverridePollInterval = 200 * time.Millisecond
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	opts.Table.SetClock(nowFn, opts.MonoNow)
	monoBase := time.Now()
	monoFn := opts.MonoNow
	if monoFn == nil {
		monoFn = func() int64 { return int64(time.Since(monoBase)) }
	}
	bindings := make(map[string]KeyBinding, len(opts.KeyBindings))
	for _, binding := range opts.KeyBindings {
		if strings.TrimSpace(binding.KeyID) == "" {
			return nil, errors.New("key binding key_id is required")
		}
		if binding.ClientCertSHA256 == "" && binding.ClientSubject == "" {
			return nil, fmt.Errorf("key binding %q requires client certificate fingerprint or subject", binding.KeyID)
		}
		if _, exists := bindings[binding.KeyID]; exists {
			return nil, fmt.Errorf("duplicate key binding %q", binding.KeyID)
		}
		bindings[binding.KeyID] = binding
	}

	certificate, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load suppression server certificate: %w", err)
	}
	caPEM, err := os.ReadFile(opts.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read suppression client CA: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("suppression client CA file has no certificates")
	}
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
	}
	return &Server{
		opts: opts, table: opts.Table, bindings: bindings,
		tlsConfig: tlsConfig, nowFn: nowFn, monoFn: monoFn,
	}, nil
}

// Handler returns the mTLS HTTP handler. The TLS listener enforces client
// certificate verification; the handler re-checks VerifiedChains defensively.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/suppressions", s.handleSuppressions)
	mux.HandleFunc("GET /v1/suppressions/status", s.handleStatus)
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		if _, err := verifiedClientCert(request); err != nil {
			s.failAuthentication(writer, request, err)
			return
		}
		mux.ServeHTTP(writer, request)
	})
}

func verifiedClientCert(request *http.Request) (*x509.Certificate, error) {
	if request.TLS == nil || len(request.TLS.VerifiedChains) == 0 || len(request.TLS.VerifiedChains[0]) == 0 {
		return nil, errors.New("verified mTLS client certificate is required")
	}
	leaf := request.TLS.VerifiedChains[0][0]
	if leaf == nil {
		return nil, errors.New("verified mTLS client certificate is missing")
	}
	return leaf, nil
}

func (s *Server) failAuthentication(writer http.ResponseWriter, request *http.Request, err error) {
	// mTLS/auth identity failure is a control-plane security failure: clear
	// entries + applied_requests, preserve epoch/last_seq, record audit.
	s.table.FailOpen("SUP_AUTH_INVALID", "auth_invalid", err.Error())
	s.flushAudit()
	writeJSON(writer, http.StatusForbidden, map[string]any{
		"code": "SUP_AUTH_INVALID", "message": err.Error(),
	})
}

func (s *Server) handleSuppressions(writer http.ResponseWriter, request *http.Request) {
	cert, err := verifiedClientCert(request)
	if err != nil {
		s.failAuthentication(writer, request, err)
		return
	}
	limited := http.MaxBytesReader(writer, request.Body, s.opts.MaxBodyBytes)
	raw, readErr := io.ReadAll(limited)
	opts := ProcessOptions{Now: s.nowFn(), MonoNow: s.monoFn()}
	if readErr != nil {
		if len(raw) == 0 {
			raw = []byte("{")
		}
		opts.MalformedFrame = true
	}

	// key_id is looked up by the Table verifier before signature verification;
	// an active key must also be bound to the authenticated client certificate.
	matches := true
	if cmd, parseErr := ParseCommand(raw); parseErr == nil {
		if status, lookupErr := s.table.Verifier().LookupKey(cmd.KeyID); lookupErr == nil && status == KeyActive {
			binding, exists := s.bindings[cmd.KeyID]
			if !exists || !binding.matches(cert) {
				matches = false
			}
		}
	}
	opts.MTLSIdentityMatches = &matches

	ack := s.table.ProcessCommand(raw, opts)
	s.flushAudit()
	status := ackHTTPStatus(ack)
	if err := ValidateAck(ack); err != nil {
		slog.Error("suppress ack schema violation", "error", err, "ack", ack)
		writeJSON(writer, http.StatusInternalServerError, map[string]any{
			"code": "internal_ack_invalid", "message": err.Error(),
		})
		return
	}
	writeJSON(writer, status, ack)
}

func ackHTTPStatus(ack Ack) int {
	if ack.Disposition != "rejected" {
		return http.StatusOK
	}
	switch ack.OutcomeCode {
	case "SUP_MALFORMED_FRAME":
		return http.StatusBadRequest
	case "SUP_SIGNATURE_INVALID", "SUP_KEY_UNKNOWN", "SUP_KEY_REVOKED":
		return http.StatusUnauthorized
	case "SUP_SCOPE_MISMATCH", "SUP_IDENTITY_MISMATCH", "SUP_AUTH_INVALID", "SUP_DISCONNECTED", "SUP_RULESET_RELOAD_FAILED":
		return http.StatusForbidden
	case "SUP_AUDIT_UNAVAILABLE", "SUP_LEDGER_UNAVAILABLE":
		return http.StatusServiceUnavailable
	case "SUP_TTL_WINDOW_MISMATCH", "SUP_TIME_ORDER_INVALID", "SUP_TIME_PARSE_INVALID", "SUP_NOT_YET_VALID", "SUP_EXPIRED", "SUP_REASON_CODE_UNKNOWN", "SUP_REASON_CODE_RETIRED":
		return http.StatusUnprocessableEntity
	case "SUP_CAPACITY_FULL":
		return http.StatusTooManyRequests
	default:
		return http.StatusConflict
	}
}

type auditStatsProvider interface {
	Stats() AuditQueueStats
}

func (s *Server) handleStatus(writer http.ResponseWriter, _ *http.Request) {
	snapshot := s.table.StatusSnapshot()
	health := map[string]any{
		"forwarded_total":     s.auditPublished,
		"failed_total":        s.auditFailed,
		"audit_mirror_cursor": s.auditCursor,
	}
	if s.auditLastError != "" {
		health["last_error"] = s.auditLastError
	}
	if provider, ok := s.opts.AuditSink.(auditStatsProvider); ok {
		stats := provider.Stats()
		health["sink_capacity"] = stats.Capacity
		health["sink_depth"] = stats.Depth
		health["published_total"] = stats.Published
		health["dropped_total"] = stats.Dropped
		if stats.SendFailed != 0 {
			health["send_failed_total"] = stats.SendFailed
		}
		if stats.AckFailed != 0 {
			health["ack_failed_total"] = stats.AckFailed
		}
		if stats.AckTimeouts != 0 {
			health["ack_timeouts_total"] = stats.AckTimeouts
		}
		if stats.Rejected != 0 {
			health["rejected_total"] = stats.Rejected
		}
		if stats.LastError != "" {
			health["sink_last_error"] = stats.LastError
		}
	}
	response := map[string]any{
		"schema":               "xbits.suppress_status.v1",
		"current_epoch":        snapshot.CurrentEpoch,
		"last_applied_seq":     snapshot.LastAppliedSeq,
		"active_entries":       snapshot.ActiveEntries,
		"max_entries":          snapshot.MaxEntries,
		"capture_all_override": snapshot.CaptureAllOverride,
		"audit_events":         snapshot.AuditEvents,
		"audit_health":         health,
		"ledger_health": map[string]any{
			"path":       snapshot.LedgerPath,
			"entries":    snapshot.LedgerEntries,
			"bytes":      snapshot.LedgerBytes,
			"pending":    snapshot.PendingAudit,
			"last_error": snapshot.LedgerLastError,
		},
		"alerts_total": snapshot.Alerts,
		"counters":     snapshot.Counters,
		"alerts":       s.table.Alerts(),
	}
	if s.opts.EvidenceMetrics != nil {
		response["evidence"] = s.opts.EvidenceMetrics()
	}
	writeJSON(writer, http.StatusOK, response)
}

type handshakeListener struct {
	net.Listener
	server *Server
}

func (l *handshakeListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			return conn, nil
		}
		if err := tlsConn.Handshake(); err != nil {
			l.server.recordHandshakeFailure(err)
			_ = conn.Close()
			continue
		}
		return tlsConn, nil
	}
}

func (s *Server) recordHandshakeFailure(err error) {
	code, failureClass := "SUP_AUTH_INVALID", "auth_invalid"
	lowered := strings.ToLower(err.Error())
	if errors.Is(err, io.EOF) || strings.Contains(lowered, "eof") || strings.Contains(lowered, "closed") {
		code, failureClass = "SUP_DISCONNECTED", "disconnect"
	}
	s.table.FailOpen(code, failureClass, err.Error())
	s.flushAudit()
}

// Start binds the mTLS listener, starts HTTP serving and background TTL expiry
// / local override safety checks. The returned address is the bound listener.
func (s *Server) Start(ctx context.Context) (net.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil, errors.New("suppression server already started")
	}
	tlsListener, err := tls.Listen("tcp", s.opts.Listen, s.tlsConfig)
	if err != nil {
		return nil, err
	}
	// Perform the mTLS handshake in Accept so failed client authentication is
	// observed as a control-plane security failure (fail-open clear) instead of
	// being hidden inside net/http's per-connection handshake.
	listener := &handshakeListener{Listener: tlsListener, server: s}
	serverCtx, cancel := context.WithCancel(ctx)
	s.listener = listener
	s.ctx = serverCtx
	s.cancel = cancel
	s.httpServer = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	s.started = true
	go func() {
		if err := s.httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("suppression mTLS server stopped", "error", err)
		}
	}()
	go s.background(serverCtx)
	go func() {
		<-serverCtx.Done()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = s.httpServer.Shutdown(shutdownCtx)
	}()
	s.syncOnce()
	return listener.Addr(), nil
}

// Shutdown gracefully stops the server and background safety loops.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return nil
	}
	s.started = false
	cancel := s.cancel
	httpServer := s.httpServer
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if httpServer != nil {
		return httpServer.Shutdown(ctx)
	}
	return nil
}

func (s *Server) background(ctx context.Context) {
	expireTicker := time.NewTicker(s.opts.ExpireInterval)
	defer expireTicker.Stop()
	overrideTicker := time.NewTicker(s.opts.OverridePollInterval)
	defer overrideTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-expireTicker.C:
			s.table.ExpireDue(s.monoFn(), s.nowFn())
			s.flushAudit()
		case <-overrideTicker.C:
			s.checkLocalOverride()
			s.flushAudit()
		}
	}
}

// syncOnce runs one deterministic expiry + override + audit pass (test/admin).
func (s *Server) syncOnce() {
	s.table.ExpireDue(s.monoFn(), s.nowFn())
	s.checkLocalOverride()
	s.flushAudit()
}

// SyncOnce is exported for deterministic integration tests with injected clocks.
func (s *Server) SyncOnce() { s.syncOnce() }

func (s *Server) checkLocalOverride() {
	active := false
	if s.opts.LocalOverrideFile != "" {
		active = protectedOverrideActive(s.opts.LocalOverrideFile, s.nowFn(), s.opts.LocalOverrideHeartbeat)
	}
	s.overrideMu.Lock()
	changed := active != s.overrideActive
	s.overrideActive = active
	s.overrideMu.Unlock()
	if changed {
		if err := s.table.SetCaptureAllOverrideAt(active, s.nowFn(), "local_override_file"); err != nil {
			slog.Error("capture-all override audit unavailable; table fail-open cleared", "error", err)
		}
	}
}

// protectedOverrideActive requires a regular non-symlink file owned by root or
// the current effective UID with no group/other write bits. If a heartbeat
// timeout is configured the file must have been touched within it.
func protectedOverrideActive(path string, now time.Time, heartbeat time.Duration) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false
	}
	if info.Mode().Perm()&0o022 != 0 {
		return false
	}
	if !overrideOwnerAllowed(path) {
		return false
	}
	if heartbeat > 0 && now.Sub(info.ModTime()) > heartbeat {
		return false
	}
	return true
}

func (s *Server) flushAudit() {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	events, _ := s.table.AuditEventsSince(s.auditCursor)
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	for _, event := range events {
		if err := s.opts.AuditSink.Publish(ctx, event); err != nil {
			// audit_mirror_cursor only advances after a successful publish /
			// gateway ACK or durable accept. Leave the failed event and all
			// later events pending for the next retry; never skip evidence.
			s.auditFailed++
			s.auditLastError = err.Error()
			s.table.RecordAuditUplinkFailure(err.Error(), s.nowFn())
			return
		}
		s.auditCursor++
		s.auditPublished++
	}
}

func writeJSON(writer http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		// Never write a 200 with a truncated/invalid JSON body after a partial
		// encode: marshal first and fail closed with a complete JSON error body.
		slog.Error("suppress control response JSON marshal failed", "error", err)
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusInternalServerError)
		_, _ = writer.Write([]byte(`{"error":"response_marshal_failed"}` + "\n"))
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(append(body, '\n'))
}
