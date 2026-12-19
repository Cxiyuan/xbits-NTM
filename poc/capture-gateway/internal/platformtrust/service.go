// Package platformtrust owns the gateway side of the platform egress trust
// lifecycle: the isolated certificate probe, the binding intent written to the
// root apply helper, and the read-only trust status shown in settings.
//
// The probe connection is deliberately isolated from the data path: it only
// reads the leaf certificate and never carries payload. Every data client
// (Kafka, object storage, platform API) uses platformtrust.Verifier from the
// shared module instead.
package platformtrust

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	platform "github.com/Cxiyuan/xbits-NTM/poc/platform-trust"
)

const (
	// DefaultProbePort is the platform TLS endpoint used to capture the
	// certificate. The owner has not finalised the advertised Kafka TLS port;
	// the endpoint is a probe only and never used for data.
	DefaultProbePort = 9094

	// ProbeTTL bounds how long a captured certificate may be confirmed.
	ProbeTTL = 10 * time.Minute

	// ProbeMinInterval is the global probe guard; ProbeSessionMinInterval is
	// the per-actor guard. Both are checked before any network dial.
	ProbeMinInterval        = 2 * time.Second
	ProbeSessionMinInterval = 5 * time.Second
)

var (
	// ErrProbeNotFound means the confirmation refers to an unknown or expired
	// probe observation.
	ErrProbeNotFound = errors.New("platform trust probe not found or expired")
	// ErrProbeRateLimited means probes are arriving faster than the operator
	// confirmation flow allows.
	ErrProbeRateLimited = errors.New("platform trust probe rate limit exceeded")
	// ErrProbeMismatch means the confirmed platform IP differs from the probe.
	ErrProbeMismatch = errors.New("platform trust probe platform_ip mismatch")
	// ErrIntentRejected means the binding intent could not be written.
	ErrIntentRejected = errors.New("platform trust intent rejected")
	// ErrSettingsIPStorage marks a state/projection persistence failure.
	ErrSettingsIPStorage = errors.New("settings platform_ip storage is unavailable")
	// ErrSettingsIPProjection means the verifier projection could not be written.
	ErrSettingsIPProjection = errors.New("settings platform_ip projection could not be written")
	// ErrSettingsIPAudit marks an audit-ledger failure for a saved value.
	ErrSettingsIPAudit = errors.New("settings platform_ip audit is unavailable")
	// ErrInvalidPlatformIP marks a user-supplied literal that failed validation.
	ErrInvalidPlatformIP = errors.New("settings platform_ip is invalid")
)

// AuditEvent is one platform trust audit record. The gateway wiring appends it
// to the root-owned console audit ledger; a failed append fails the action
// closed.
type AuditEvent struct {
	Action     string
	Outcome    string
	ReasonCode string
	Actor      string
	RequestID  string
	Details    map[string]any
}

// Auditor appends one audit record. It must fail closed when the ledger is
// unavailable.
type Auditor func(AuditEvent) error

// SanitizedProbe is the certificate observation shown to the operator. It never
// contains a private key and cannot be fed back as a pin: binding refers to the
// probe id, and the gateway re-uses its own captured certificate.
type SanitizedProbe struct {
	ProbeID       string    `json:"probe_id"`
	PlatformIP    string    `json:"platform_ip"`
	Port          int       `json:"port"`
	Subject       string    `json:"subject"`
	Issuer        string    `json:"issuer"`
	SANs          []string  `json:"sans"`
	LeafSHA256    string    `json:"leaf_der_sha256"`
	SPKISHA256    string    `json:"spki_sha256"`
	SerialNumber  string    `json:"serial_number"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	ExpiresAt     time.Time `json:"probe_expires_at"`
	IsCA          bool      `json:"is_ca"`
	ValidityDays  int       `json:"validity_days"`
	AcceptedRisk  string    `json:"accepted_risk,omitempty"`
	ChainVerified bool      `json:"chain_verified"`
}

// Status is the read-only trust view for settings.
type Status struct {
	Bound        bool
	PlatformIP   string
	LeafSHA256   string
	SPKISHA256   string
	SerialNumber string
	SANs         []string
	NotBefore    time.Time
	NotAfter     time.Time
	BoundAt      time.Time
	Actor        string
	ProbePort    int
	LastError    string
	// ApplyResult is the root-written last-apply result (read-only).
	ApplyOutcome                string
	ApplyReason                 string
	ApplyAt                     time.Time
	ApplyIntentSHA256           string
	SettingsPlatformIP          string
	SettingsPlatformIPState     string
	SettingsPlatformIPUpdatedAt time.Time
	SettingsPlatformIPUpdatedBy string
}

type observation struct {
	trust   platform.Trust
	probe   SanitizedProbe
	expires time.Time
}

// Options configures the gateway trust service.
type Options struct {
	TrustPath      string
	IntentPath     string
	SettingsIPPath string
	StatePath      string
	LastApplyPath  string
	ProbePort      int
	Probe          func(context.Context, string, int) (*x509.Certificate, error)
	Auditor        Auditor
	Now            func() time.Time
}

// Service manages probe observations and binding intents. It never writes the
// active trust record; only the root apply helper does that.
type Service struct {
	trustPath      string
	intentPath     string
	settingsIPPath string
	statePath      string
	lastApplyPath  string
	probePort      int
	probe          func(context.Context, string, int) (*x509.Certificate, error)
	auditor        Auditor
	now            func() time.Time

	mu               sync.Mutex
	pending          map[string]observation
	lastProbe        time.Time
	lastProbeBy      map[string]time.Time
	lastErr          string
	lastApplied      string
	settingsDirErr   error
	settingsMu       sync.Mutex
	legacyKeyAudited bool
}

// NewService validates the fixed paths and returns the trust service.
func NewService(options Options) (*Service, error) {
	if strings.TrimSpace(options.TrustPath) == "" {
		return nil, errors.New("platform trust path is required")
	}
	if strings.TrimSpace(options.IntentPath) == "" {
		return nil, errors.New("platform trust intent path is required")
	}
	probePort := options.ProbePort
	if probePort == 0 {
		probePort = DefaultProbePort
	}
	if probePort < 1 || probePort > 65535 {
		return nil, errors.New("platform trust probe port must be 1..65535")
	}
	probe := options.Probe
	if probe == nil {
		probe = ProbeCertificate
	}
	now := options.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	settingsIPPath := options.SettingsIPPath
	if settingsIPPath == "" {
		settingsIPPath = platform.SettingsIPFile
	}
	statePath := options.StatePath
	if statePath == "" {
		statePath = platform.SettingsIPFile + ".state"
	}
	lastApplyPath := options.LastApplyPath
	if lastApplyPath == "" {
		lastApplyPath = platform.LastApplyFile
	}
	settingsDir := filepath.Dir(settingsIPPath)
	// The production directory is created by the packaged tmpfiles entry, not
	// by the gateway process (which runs as uid 1000 and cannot write under
	// /var/lib). Startup only validates what tmpfiles installed.
	settingsInfo, statErr := os.Stat(settingsDir)
	var settingsDirErr error
	switch {
	case statErr != nil || !settingsInfo.IsDir():
		settingsDirErr = fmt.Errorf("settings platform_ip directory %s is missing; install the xbits-platform-trust tmpfiles entry: %w", settingsDir, statErr)
	case settingsInfo.Mode().Perm() != 0o750:
		settingsDirErr = fmt.Errorf("settings platform_ip directory %s must be mode 0750", settingsDir)
	default:
		if stat, ok := settingsInfo.Sys().(*syscall.Stat_t); ok && stat.Uid != uint32(os.Getuid()) {
			settingsDirErr = fmt.Errorf("settings platform_ip directory %s must be owned by uid %d", settingsDir, os.Getuid())
		}
	}
	if settingsDirErr != nil || options.SettingsIPPath != "" {
		goto settingsDirReady
	}
	{
		parentDir := filepath.Dir(settingsDir)
		parentInfo, err := os.Lstat(parentDir)
		if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("settings platform_ip parent %s must be a real directory", parentDir)
		}
		if parentStat, ok := parentInfo.Sys().(*syscall.Stat_t); ok {
			if parentStat.Uid != 0 || parentInfo.Mode().Perm() != 0o755 {
				return nil, fmt.Errorf("settings platform_ip parent %s must be root:root 0755", parentDir)
			}
		}
	}
settingsDirReady:
	return &Service{
		trustPath:      options.TrustPath,
		intentPath:     options.IntentPath,
		settingsIPPath: settingsIPPath,
		statePath:      statePath,
		lastApplyPath:  lastApplyPath,
		settingsDirErr: settingsDirErr,
		probePort:      probePort,
		probe:          probe,
		auditor:        options.Auditor,
		now:            now,
		pending:        make(map[string]observation),
		lastProbeBy:    make(map[string]time.Time),
	}, nil
}

// Status reads the active trust record. A missing record is reported as
// unbound rather than as an error so settings can render the fail-closed state.
func (s *Service) Status() Status {
	status := Status{ProbePort: s.probePort}
	if s.settingsDirErr != nil {
		status.LastError = s.settingsDirErr.Error()
	}
	if document, err := s.readStateDocument(); err == nil {
		status.SettingsPlatformIPState = string(document.State)
		if document.State == PlatformIPSet || document.State == PlatformIPCleared {
			status.SettingsPlatformIP = document.IP
			status.SettingsPlatformIPUpdatedAt = document.UpdatedAt
			status.SettingsPlatformIPUpdatedBy = document.UpdatedBy
		}
	}
	if result, ok := s.applyResult(); ok {
		status.ApplyOutcome = result.Outcome
		status.ApplyReason = result.Reason
		status.ApplyAt = result.AppliedAt
		status.ApplyIntentSHA256 = result.IntentSHA256
	}
	trust, err := platform.Load(s.trustPath)
	if err != nil {
		if !errors.Is(err, platform.ErrNoTrust) {
			s.mu.Lock()
			s.lastErr = err.Error()
			s.mu.Unlock()
		}
		s.recordApplyResult(status.ApplyOutcome, status.ApplyIntentSHA256)
		return status
	}
	savedIP := status.SettingsPlatformIP
	savedState := status.SettingsPlatformIPState
	savedAt := status.SettingsPlatformIPUpdatedAt
	savedBy := status.SettingsPlatformIPUpdatedBy
	applyOutcome := status.ApplyOutcome
	applyReason := status.ApplyReason
	applyAt := status.ApplyAt
	applySHA := status.ApplyIntentSHA256
	status = Status{
		Bound:        true,
		PlatformIP:   trust.PlatformIP,
		LeafSHA256:   trust.LeafSHA256,
		SPKISHA256:   trust.SPKISHA256,
		SerialNumber: trust.SerialNumber,
		SANs:         append([]string(nil), trust.SANs...),
		NotBefore:    trust.NotBefore,
		NotAfter:     trust.NotAfter,
		BoundAt:      trust.BoundAt,
		Actor:        trust.Actor,
		ProbePort:    s.probePort,
	}
	if s.settingsDirErr != nil {
		status.LastError = s.settingsDirErr.Error()
	}
	status.SettingsPlatformIP = savedIP
	status.SettingsPlatformIPState = savedState
	status.SettingsPlatformIPUpdatedAt = savedAt
	status.SettingsPlatformIPUpdatedBy = savedBy
	status.ApplyOutcome = applyOutcome
	status.ApplyReason = applyReason
	status.ApplyAt = applyAt
	status.ApplyIntentSHA256 = applySHA
	s.recordApplyResult(status.ApplyOutcome, status.ApplyIntentSHA256)
	return status
}

func (s *Service) applyResult() (platform.ApplyResult, bool) {
	result, err := platform.ReadApplyResult(s.lastApplyPath)
	if err != nil {
		return platform.ApplyResult{}, false
	}
	return result, true
}

// recordApplyResult appends platform_trust_apply_result once per distinct root
// result. The root result is authoritative for the ledger outcome; a missing or
// failed result write is never reported as success.
func (s *Service) recordApplyResult(outcome, intentSHA string) {
	if outcome == "" {
		return
	}
	key := outcome + ":" + intentSHA
	s.mu.Lock()
	if s.lastApplied == key {
		s.mu.Unlock()
		return
	}
	s.lastApplied = key
	s.mu.Unlock()
	_ = s.audit(AuditEvent{Action: "platform_trust_apply_result", Outcome: outcome, Actor: "root-apply", Details: map[string]any{"intent_sha256": intentSHA}})
}

// PlatformIPState is the tri-state of the saved target: unset, set or cleared.
type PlatformIPState string

const (
	PlatformIPUnset   PlatformIPState = "unset"
	PlatformIPSet     PlatformIPState = "set"
	PlatformIPCleared PlatformIPState = "cleared"
)

type platformIPStateDocument struct {
	State     PlatformIPState `json:"state"`
	IP        string          `json:"ip,omitempty"`
	UpdatedAt time.Time       `json:"updated_at,omitempty"`
	UpdatedBy string          `json:"updated_by,omitempty"`
}

func (s *Service) readStateDocument() (platformIPStateDocument, error) {
	data, err := os.ReadFile(s.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return platformIPStateDocument{State: PlatformIPUnset}, nil
		}
		return platformIPStateDocument{}, fmt.Errorf("read settings platform_ip state: %w", err)
	}
	var document platformIPStateDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return platformIPStateDocument{}, fmt.Errorf("decode settings platform_ip state: %w", err)
	}
	switch document.State {
	case PlatformIPUnset, PlatformIPSet, PlatformIPCleared:
	default:
		return platformIPStateDocument{}, errors.New("settings platform_ip state is invalid")
	}
	return document, nil
}

func (s *Service) writeStateDocument(document platformIPStateDocument) error {
	data, err := json.Marshal(document)
	if err != nil {
		return err
	}
	return writeFileSyncAtomic(s.statePath, data, 0o640)
}

func writeFileSyncAtomic(path string, data []byte, mode os.FileMode) error {
	temp := path + ".tmp"
	file, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("open temp %s: %w", filepath.Base(path), err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(temp)
		return fmt.Errorf("write temp %s: %w", filepath.Base(path), err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(temp)
		return fmt.Errorf("fsync temp %s: %w", filepath.Base(path), err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("close temp %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("rename %s: %w", filepath.Base(path), err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open state directory: %w", err)
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("fsync state directory: %w", err)
	}
	return nil
}

type fileSnapshot struct {
	exists bool
	data   []byte
	mode   os.FileMode
}

func readFileSnapshot(path string) (fileSnapshot, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileSnapshot{}, nil
		}
		return fileSnapshot{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileSnapshot{}, err
	}
	return fileSnapshot{exists: true, data: data, mode: info.Mode().Perm()}, nil
}

func restoreFileSnapshot(path string, snapshot fileSnapshot) error {
	if !snapshot.exists {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if directory, err := os.Open(filepath.Dir(path)); err == nil {
			_ = directory.Sync()
			_ = directory.Close()
		}
		return nil
	}
	return writeFileSyncAtomic(path, snapshot.data, snapshot.mode)
}

// writeProjection writes/removes the verifier-visible projection.
func (s *Service) writeProjection(platformIP string) error {
	if s.settingsDirErr != nil {
		return s.settingsDirErr
	}
	if strings.TrimSpace(platformIP) == "" {
		return platform.RemoveSettingsPlatformIP(s.settingsIPPath)
	}
	if err := platform.WriteSettingsPlatformIPAtomic(s.settingsIPPath, platformIP, platform.WriteOptions{
		Mode: 0o640, UID: os.Getuid(), GID: os.Getgid(),
	}); err != nil {
		_ = platform.RemoveSettingsPlatformIP(s.settingsIPPath)
		return err
	}
	return nil
}

// PublishSettingsIP writes only the verifier projection; the authoritative
// saved value lives in the state document.
func (s *Service) PublishSettingsIP(platformIP string) error {
	return s.writeProjection(platformIP)
}

// SyncSettingsIP reconciles the projection to the stored saved value at
// startup. A stale/missing projection is rewritten from storage; storage is
// authoritative.
func (s *Service) SyncSettingsIP(_ string) error {
	document, err := s.readStateDocument()
	if err != nil {
		s.DisableSettingsIP()
		return err
	}
	if document.State != PlatformIPSet || strings.TrimSpace(document.IP) == "" {
		return s.writeProjection("")
	}
	normalized, err := platform.NormalizePlatformIP(document.IP)
	if err != nil {
		s.DisableSettingsIP()
		return err
	}
	return s.writeProjection(normalized)
}

// DisableSettingsIP removes the projection so outbound fails closed.
func (s *Service) DisableSettingsIP() {
	_ = platform.RemoveSettingsPlatformIP(s.settingsIPPath)
}

// BackfillNeeded reports whether the one-time upgrade backfill is allowed: the
// state is unset (never set and never explicitly cleared) and a trust record is
// bound.
func (s *Service) BackfillNeeded(string) (string, bool) {
	document, err := s.readStateDocument()
	if err != nil || document.State != PlatformIPUnset {
		return "", false
	}
	status := s.Status()
	if !status.Bound {
		return "", false
	}
	return status.PlatformIP, true
}

// RecordLegacyKeyIgnored audits the one-time tolerance of a legacy stored
// platform_ip key. The key is ignored; the saved value remains authoritative in
// its separate state document.
func (s *Service) RecordLegacyKeyIgnored(ctx context.Context) {
	s.mu.Lock()
	if s.legacyKeyAudited {
		s.mu.Unlock()
		return
	}
	s.legacyKeyAudited = true
	s.mu.Unlock()
	_ = s.audit(AuditEvent{Action: "platform_trust_ip_legacy_key_ignored", Outcome: "succeeded", Actor: "system", Details: map[string]any{"source": "stored-settings"}})
}

// RecordBackfill audits a one-time backfill from the trust record.
func (s *Service) RecordBackfill(actor, platformIP string) error {
	return s.audit(AuditEvent{Action: "platform_trust_backfill", Outcome: "succeeded", Actor: actor, Details: map[string]any{"platform_ip": platformIP, "source": "trust"}})
}

// SaveSettingsIP stores the pure settings.platform_ip value separately from the
// revisioned desired/applied state: canonical netip value, updated_at/by,
// audit old/new, then the verifier projection. The projection write is part of
// success; on failure the projection is removed (fail-closed) and the state is
// retried from storage at startup.
func (s *Service) SaveSettingsIP(_ context.Context, actor, platformIP string) error {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	normalized := ""
	if strings.TrimSpace(platformIP) != "" {
		var normalizeErr error
		normalized, normalizeErr = platform.NormalizePlatformIP(platformIP)
		if normalizeErr != nil {
			_ = s.audit(AuditEvent{Action: "platform_trust_ip_saved", Outcome: "rejected", ReasonCode: "invalid_platform_ip", Actor: actor, Details: map[string]any{"new_platform_ip": platformIP}})
			return fmt.Errorf("%w: %v", ErrInvalidPlatformIP, normalizeErr)
		}
	}
	stateBefore, err := readFileSnapshot(s.statePath)
	if err != nil {
		_ = s.audit(AuditEvent{Action: "platform_trust_ip_saved", Outcome: "rejected", ReasonCode: "storage_read_failed", Actor: actor})
		return fmt.Errorf("%w: %v", ErrSettingsIPStorage, err)
	}
	projectionBefore, err := readFileSnapshot(s.settingsIPPath)
	if err != nil {
		_ = s.audit(AuditEvent{Action: "platform_trust_ip_saved", Outcome: "rejected", ReasonCode: "storage_read_failed", Actor: actor})
		return fmt.Errorf("%w: %v", ErrSettingsIPStorage, err)
	}
	document, err := s.readStateDocument()
	if err != nil {
		_ = s.audit(AuditEvent{Action: "platform_trust_ip_saved", Outcome: "rejected", ReasonCode: "storage_read_failed", Actor: actor})
		return fmt.Errorf("%w: %v", ErrSettingsIPStorage, err)
	}
	oldIP := document.IP
	now := s.now().UTC()
	next := platformIPStateDocument{State: PlatformIPSet, IP: normalized, UpdatedAt: now, UpdatedBy: actor}
	if normalized == "" {
		next = platformIPStateDocument{State: PlatformIPCleared, UpdatedAt: now, UpdatedBy: actor}
	}
	rollback := func() {
		_ = restoreFileSnapshot(s.settingsIPPath, projectionBefore)
		_ = restoreFileSnapshot(s.statePath, stateBefore)
	}
	// Projection first, then state, then audit: any failure restores the exact
	// pre-save bytes of both files, so a restart cannot publish a rejected value.
	if err := s.writeProjection(normalized); err != nil {
		rollback()
		_ = s.audit(AuditEvent{Action: "platform_trust_ip_saved", Outcome: "rejected", ReasonCode: "projection_write_failed", Actor: actor, Details: map[string]any{"old_platform_ip": oldIP, "new_platform_ip": normalized}})
		return fmt.Errorf("%w: %v", ErrSettingsIPProjection, err)
	}
	if err := s.writeStateDocument(next); err != nil {
		rollback()
		_ = s.audit(AuditEvent{Action: "platform_trust_ip_saved", Outcome: "rejected", ReasonCode: "storage_write_failed", Actor: actor})
		return fmt.Errorf("%w: %v", ErrSettingsIPStorage, err)
	}
	if err := s.audit(AuditEvent{
		Action: "platform_trust_ip_saved", Outcome: "succeeded", Actor: actor,
		Details: map[string]any{"old_platform_ip": oldIP, "new_platform_ip": normalized},
	}); err != nil {
		rollback()
		return fmt.Errorf("%w: %v", ErrSettingsIPAudit, err)
	}
	return nil
}

// Probe captures the platform certificate on the isolated probe connection.
// The client can choose the platform IP and port of the probe, but never a pin:
// the returned pin is derived here and the bind step re-reads this observation
// from memory.
func (s *Service) Probe(ctx context.Context, rawIP string, port int, actor, requestID string) (SanitizedProbe, error) {
	if s.settingsDirErr != nil {
		return SanitizedProbe{}, s.settingsDirErr
	}
	ip, err := platform.NormalizePlatformIP(rawIP)
	if err != nil {
		_ = s.audit(AuditEvent{Action: "platform_trust_probe", Outcome: "rejected", ReasonCode: "invalid_platform_ip", Actor: actor, RequestID: requestID})
		return SanitizedProbe{}, err
	}
	if port == 0 {
		port = s.probePort
	}
	if port < 1 || port > 65535 {
		return SanitizedProbe{}, errors.New("probe port must be 1..65535")
	}
	now := s.now().UTC()
	s.mu.Lock()
	sessionLast := s.lastProbeBy[actor]
	if (!s.lastProbe.IsZero() && now.Sub(s.lastProbe) < ProbeMinInterval) ||
		(!sessionLast.IsZero() && now.Sub(sessionLast) < ProbeSessionMinInterval) {
		s.mu.Unlock()
		_ = s.audit(AuditEvent{Action: "platform_trust_probe", Outcome: "rejected", ReasonCode: "rate_limited", Actor: actor, RequestID: requestID})
		return SanitizedProbe{}, ErrProbeRateLimited
	}
	s.lastProbe = now
	s.lastProbeBy[actor] = now
	s.mu.Unlock()
	cert, err := s.probe(ctx, ip, port)
	if err != nil {
		_ = s.audit(AuditEvent{Action: "platform_trust_probe", Outcome: "rejected", ReasonCode: "probe_failed", Actor: actor, RequestID: requestID, Details: map[string]any{"platform_ip": ip, "port": port}})
		return SanitizedProbe{}, fmt.Errorf("platform certificate probe failed: %w", err)
	}
	trust, err := platform.New(ip, cert, now, actor)
	if err != nil {
		_ = s.audit(AuditEvent{Action: "platform_trust_probe", Outcome: "rejected", ReasonCode: "certificate_rejected", Actor: actor, RequestID: requestID, Details: map[string]any{"platform_ip": ip, "port": port}})
		return SanitizedProbe{}, fmt.Errorf("captured certificate cannot be pinned: %w", err)
	}
	probeID, err := newProbeID()
	if err != nil {
		return SanitizedProbe{}, err
	}
	sans := append([]string(nil), trust.SANs...)
	view := SanitizedProbe{
		ProbeID:       probeID,
		PlatformIP:    ip,
		Port:          port,
		Subject:       cert.Subject.String(),
		Issuer:        cert.Issuer.String(),
		SANs:          sans,
		LeafSHA256:    trust.LeafSHA256,
		SPKISHA256:    trust.SPKISHA256,
		SerialNumber:  trust.SerialNumber,
		NotBefore:     trust.NotBefore,
		NotAfter:      trust.NotAfter,
		ExpiresAt:     now.Add(ProbeTTL),
		IsCA:          cert.IsCA,
		ValidityDays:  int(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24),
		ChainVerified: false, // the probe captures the leaf; confirmation is explicit
	}
	if cert.IsCA {
		view.AcceptedRisk = "owner accepted the CA:TRUE platform certificate; the leaf DER pin is the trust anchor"
	}
	if view.ValidityDays > 366 {
		view.AcceptedRisk = strings.TrimSpace(view.AcceptedRisk + "; owner accepted the long-lived leaf certificate")
	}
	s.mu.Lock()
	for id, item := range s.pending {
		if !now.Before(item.expires) {
			delete(s.pending, id)
		}
	}
	s.pending[probeID] = observation{trust: trust, probe: view, expires: view.ExpiresAt}
	s.mu.Unlock()
	if err := s.audit(AuditEvent{
		Action:  "platform_trust_probe",
		Outcome: "succeeded",
		Actor:   actor, RequestID: requestID,
		Details: map[string]any{"platform_ip": ip, "port": port, "leaf_sha256": trust.LeafSHA256, "spki_sha256": trust.SPKISHA256, "sans": sans, "is_ca": cert.IsCA},
	}); err != nil {
		s.mu.Lock()
		delete(s.pending, probeID)
		s.mu.Unlock()
		return SanitizedProbe{}, fmt.Errorf("platform trust audit unavailable: %w", err)
	}
	return view, nil
}

// Bind confirms an unexpired probe and writes the binding intent for the root
// apply helper. The active trust is not modified here. When the platform IP
// changes, a revoke intent is written first so the old trust is invalidated
// before the new one can become active.
func (s *Service) Bind(ctx context.Context, probeID, platformIP, savedPlatformIP, actor, requestID string) (Status, error) {
	ip, err := platform.NormalizePlatformIP(platformIP)
	if err != nil {
		_ = s.audit(AuditEvent{Action: "bind_requested", Outcome: "rejected", ReasonCode: "invalid_platform_ip", Actor: actor, RequestID: requestID})
		return Status{}, err
	}
	s.mu.Lock()
	item, ok := s.pending[probeID]
	if ok && !s.now().UTC().Before(item.expires) {
		delete(s.pending, probeID)
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		_ = s.audit(AuditEvent{Action: "bind_requested", Outcome: "rejected", ReasonCode: "probe_expired", Actor: actor, RequestID: requestID})
		return Status{}, ErrProbeNotFound
	}
	if item.trust.PlatformIP != ip {
		_ = s.audit(AuditEvent{Action: "bind_requested", Outcome: "rejected", ReasonCode: "probe_mismatch", Actor: actor, RequestID: requestID, Details: map[string]any{"request_platform_ip": ip, "probe_platform_ip": item.trust.PlatformIP, "saved_platform_ip": savedPlatformIP}})
		return Status{}, ErrProbeMismatch
	}
	if normalizedSaved, savedErr := platform.NormalizePlatformIP(savedPlatformIP); savedErr != nil || normalizedSaved != ip {
		_ = s.audit(AuditEvent{Action: "bind_requested", Outcome: "rejected", ReasonCode: "saved_platform_mismatch", Actor: actor, RequestID: requestID, Details: map[string]any{"request_platform_ip": ip, "probe_platform_ip": item.trust.PlatformIP, "saved_platform_ip": savedPlatformIP}})
		return Status{}, ErrProbeMismatch
	}
	existing := s.Status()
	changed := existing.Bound && existing.PlatformIP != ip
	trust := item.trust
	trust.Actor = actor
	// The audit record is written before the intent, so a privileged trust
	// change can never be queued without an fsynced record.
	if err := s.audit(AuditEvent{
		Action: "bind_requested", Outcome: "accepted", Actor: actor, RequestID: requestID,
		Details: map[string]any{"platform_ip": ip, "saved_platform_ip": savedPlatformIP, "previous_platform_ip": existing.PlatformIP, "leaf_sha256": trust.LeafSHA256, "spki_sha256": trust.SPKISHA256},
	}); err != nil {
		return Status{}, fmt.Errorf("platform trust audit unavailable: %w", err)
	}
	if changed {
		if err := s.writeIntent(ctx, platform.Intent{
			SchemaVersion: platform.IntentSchemaVersion,
			Action:        platform.ActionRevoke,
			RequestedAt:   s.now().UTC(),
			Actor:         actor,
		}); err != nil {
			_ = s.audit(AuditEvent{Action: "bind_rejected", Outcome: "failed", ReasonCode: "revoke_intent_failed", Actor: actor, RequestID: requestID})
			return Status{}, err
		}
	}
	if err := platform.WriteIntentAtomic(s.intentPath, platform.Intent{
		SchemaVersion: platform.IntentSchemaVersion,
		Action:        platform.ActionBind,
		Trust:         &trust,
		RequestedAt:   s.now().UTC(),
		Actor:         actor,
	}, platform.WriteOptions{Mode: 0o660, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		_ = s.audit(AuditEvent{Action: "bind_rejected", Outcome: "failed", ReasonCode: "intent_write_failed", Actor: actor, RequestID: requestID})
		return Status{}, fmt.Errorf("%w: %v", ErrIntentRejected, err)
	}
	s.mu.Lock()
	delete(s.pending, probeID)
	s.mu.Unlock()
	status := s.Status()
	status.LastError = "binding intent accepted; waiting for the root apply helper"
	return status, nil
}

// Revoke writes a revoke intent. Every platform egress fails closed as soon as
// the root helper removes the trust record.
func (s *Service) Revoke(ctx context.Context, actor, requestID string) error {
	if err := s.audit(AuditEvent{Action: "revoke_requested", Outcome: "accepted", ReasonCode: "revoked", Actor: actor, RequestID: requestID}); err != nil {
		return fmt.Errorf("platform trust audit unavailable: %w", err)
	}
	if err := s.writeIntent(ctx, platform.Intent{
		SchemaVersion: platform.IntentSchemaVersion,
		Action:        platform.ActionRevoke,
		RequestedAt:   s.now().UTC(),
		Actor:         actor,
	}); err != nil {
		_ = s.audit(AuditEvent{Action: "revoke_rejected", Outcome: "failed", ReasonCode: "revoke_intent_failed", Actor: actor, RequestID: requestID})
		return err
	}
	return nil
}

func (s *Service) writeIntent(_ context.Context, intent platform.Intent) error {
	if err := platform.WriteIntentAtomic(s.intentPath, intent, platform.WriteOptions{Mode: 0o660, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		return fmt.Errorf("%w: %v", ErrIntentRejected, err)
	}
	return nil
}

func (s *Service) audit(event AuditEvent) error {
	if s.auditor == nil {
		return nil
	}
	return s.auditor(event)
}

func newProbeID() (string, error) {
	var buffer [16]byte
	if _, err := rand.Read(buffer[:]); err != nil {
		return "", fmt.Errorf("generate probe id: %w", err)
	}
	return "probe-" + hex.EncodeToString(buffer[:]), nil
}

// TrustPathDefault is the packaged location of the root-owned trust record.
const TrustPathDefault = platform.TrustFile

// IntentPathDefault is the packaged location of the gateway-written intent.
const IntentPathDefault = platform.IntentFile

// ProbePortFromEnv reads the packaged probe port override. The port only selects
// where the certificate is captured; it never selects a data endpoint.
func ProbePortFromEnv(lookup func(string) (string, bool)) int {
	if lookup == nil {
		return DefaultProbePort
	}
	value, ok := lookup("XBITS_PLATFORM_TLS_PROBE_PORT")
	if !ok {
		return DefaultProbePort
	}
	var port int
	if _, err := fmt.Sscanf(strings.TrimSpace(value), "%d", &port); err != nil || port < 1 || port > 65535 {
		return DefaultProbePort
	}
	return port
}
