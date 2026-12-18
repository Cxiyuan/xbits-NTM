// Package config defines the declarative capture-gateway configuration and the
// startup-only fanout identifier allocation rules.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var ErrUnsupportedProfile = errors.New("unsupported_profile")

const (
	SchemaVersion = 1

	EngineSuricata = "suricata"
	EngineZeek     = "zeek"
	EngineNDPI     = "ndpi"
	EngineRecorder = "recorder"

	SourceDisabled = "disabled"
	SourceMock     = "mock"
	SourceAFPacket = "af_packet"
	SourcePCAP     = "pcap"

	ProfileReal = "real"
	ProfileMock = "mock"

	// Deployment8P is retained for the legacy code branch only. Public
	// configuration may not select or report it as an effective profile.
	Deployment8P       = "8p"
	Deployment16P      = "16p"
	DeploymentAuto     = "auto"
	DeploymentDisabled = "disabled"

	MinRingMiB            = 128
	MaxRingMiB            = 512
	DefaultWarnPercent    = 80
	DefaultDegradePercent = 90
	DefaultMaxFeeds       = 32
	DefaultMaxFeedQueue   = 65536

	// r3 S1 suppression release-inventory defaults (see deploy/release-inventory.json).
	DefaultSuppressAuditLogFile         = "/var/lib/xbits-ntm/suppress-audit.jsonl"
	DefaultSuppressCommandRatePerSecond = 20
	DefaultSuppressCommandRateBurst     = 100

	// r3 capture attestation sideband defaults (independent of suppression).
	DefaultCaptureAttestationSocketPath = "/run/xbits/sideband/capture-attest.sock"
)

// Config is the complete external configuration. Queue capacities are hard
// bounded and fanout IDs are never assigned implicitly.
type Config struct {
	SchemaVersion      int                       `json:"schema_version"`
	Revision           int64                     `json:"revision"`
	Capture            CaptureConfig             `json:"capture"`
	Feeds              []FeedConfig              `json:"feeds"`
	FanoutProfiles     map[string]map[string]int `json:"fanout_profiles"`
	Deployment         DeploymentConfig          `json:"deployment"`
	Recording          RecordingConfig           `json:"recording"`
	Limits             LimitsConfig              `json:"limits"`
	Management         ManagementConfig          `json:"management"`
	Suppression        SuppressionConfig         `json:"suppression"`
	CaptureAttestation CaptureAttestationConfig  `json:"capture_attestation"`
}

// CaptureAttestationConfig is the independent r3 recorder capture-attestation
// sideband switch. It is not tied to suppression.enabled; it defaults to
// enabled (fail-closed) and is disabled only by an explicit enabled=false.
type CaptureAttestationConfig struct {
	Enabled            bool   `json:"enabled"`
	SocketPath         string `json:"socket_path,omitempty"`
	UID                int    `json:"uid,omitempty"`
	TrustedUID         *int   `json:"trusted_uid,omitempty"`
	RecorderInstanceID string `json:"recorder_instance_id,omitempty"`
}

func (c CaptureAttestationConfig) configured() bool {
	return strings.TrimSpace(c.SocketPath) != "" || strings.TrimSpace(c.RecorderInstanceID) != "" || c.TrustedUID != nil
}

// CaptureAttestationSocketPath returns the effective sideband socket path.
func (c Config) CaptureAttestationSocketPath() string {
	if value := strings.TrimSpace(c.CaptureAttestation.SocketPath); value != "" {
		return value
	}
	if value := strings.TrimSpace(c.Suppression.SidebandSocket); value != "" {
		return value
	}
	return ""
}

// CaptureAttestationUID returns the explicitly configured trusted recorder
// UID. There is deliberately no fallback to suppression.sideband_uid: a missing
// capture-attestation UID must fail closed in Validate instead of silently
// borrowing a different subsystem's identity.
func (c Config) CaptureAttestationUID() int {
	if c.CaptureAttestation.TrustedUID != nil {
		return *c.CaptureAttestation.TrustedUID
	}
	return c.CaptureAttestation.UID
}

// CaptureAttestationRecorderInstanceID returns the effective recorder id.
func (c Config) CaptureAttestationRecorderInstanceID() string {
	if value := strings.TrimSpace(c.CaptureAttestation.RecorderInstanceID); value != "" {
		return value
	}
	if value := strings.TrimSpace(c.Suppression.RecorderInstanceID); value != "" {
		return value
	}
	return "rec-01"
}

type CaptureConfig struct {
	Profile         string `json:"profile"`
	Backend         string `json:"backend"`
	Interface       string `json:"interface,omitempty"`
	ReplayPath      string `json:"replay_path,omitempty"`
	ReplayPPS       int    `json:"replay_pps,omitempty"`
	MockPPS         int    `json:"mock_pps,omitempty"`
	MockFrameSize   int    `json:"mock_frame_size,omitempty"`
	ConsumerPPS     int    `json:"consumer_pps,omitempty"`
	ConsumerStopped bool   `json:"consumer_stopped,omitempty"`
}

type FeedConfig struct {
	ID            string `json:"id"`
	Engine        string `json:"engine"`
	Interface     string `json:"interface,omitempty"`
	QueueCapacity int    `json:"queue_capacity"`
	RestartMax    int    `json:"restart_max,omitempty"`
}

type DeploymentConfig struct {
	RequestedProfile string `json:"requested_profile"`
	EffectiveProfile string `json:"effective_profile,omitempty"`
}

type RecordingConfig struct {
	Directory        string `json:"directory"`
	DefaultTTL       string `json:"default_ttl"`
	MaxTTL           string `json:"max_ttl"`
	MaxConcurrent    int    `json:"max_concurrent"`
	MaxArtifactBytes int64  `json:"max_artifact_bytes"`
	DefaultSnaplen   int    `json:"default_snaplen"`
}

type LimitsConfig struct {
	MaxFeeds               int `json:"max_feeds"`
	MaxFeedQueue           int `json:"max_feed_queue"`
	RingMiB                int `json:"ring_mib"`
	WarnPercent            int `json:"warn_percent"`
	DegradePercent         int `json:"degrade_percent"`
	MaxFilters             int `json:"max_filters"`
	MaxRecordings          int `json:"max_recordings"`
	MaxConcurrentConsumers int `json:"max_concurrent_consumers"`
}

type ManagementConfig struct {
	Listen       string `json:"listen"`
	AuthTokenEnv string `json:"auth_token_env"`
}

// SuppressionConfig configures the r3 S1 independent mTLS control server
// (POST /v1/suppressions, GET /v1/suppressions/status) and its local safety
// controls. It is disabled by default.
type SuppressionConfig struct {
	Enabled                       bool                   `json:"enabled"`
	Listen                        string                 `json:"listen"`
	CertFile                      string                 `json:"cert_file"`
	KeyFile                       string                 `json:"key_file"`
	ClientCAFile                  string                 `json:"client_ca_file"`
	ProbeID                       string                 `json:"probe_id"`
	Iface                         string                 `json:"iface"`
	RulesetSnapshotFile           string                 `json:"ruleset_snapshot_file"`
	MaxEntries                    int                    `json:"max_entries"`
	ClockSkewSeconds              int                    `json:"clock_skew_seconds"`
	InitialEpoch                  int64                  `json:"initial_epoch"`
	AuditQueueCapacity            int                    `json:"audit_queue_capacity"`
	AuditLogFile                  string                 `json:"audit_log_file"`
	CommandRatePerSecond          int                    `json:"command_rate_per_second"`
	CommandRateBurst              int                    `json:"command_rate_burst"`
	SidebandSocket                string                 `json:"sideband_socket,omitempty"`
	SidebandUID                   int                    `json:"sideband_uid,omitempty"`
	RecorderInstanceID            string                 `json:"recorder_instance_id,omitempty"`
	GatewaySocket                 string                 `json:"gateway_socket,omitempty"`
	LocalOverrideFile             string                 `json:"local_override_file,omitempty"`
	LocalOverrideHeartbeatSeconds int                    `json:"local_override_heartbeat_seconds,omitempty"`
	Keys                          []SuppressionKeyConfig `json:"keys"`
}

// SuppressionKeyConfig binds a signing key_id and its status to a named mTLS
// client certificate (SHA-256 fingerprint or exact CommonName). The command
// key_id must be active and bound to the authenticated client certificate.
type SuppressionKeyConfig struct {
	KeyID            string `json:"key_id"`
	Status           string `json:"status"`
	PublicKeyFile    string `json:"public_key_file"`
	ClientCertSHA256 string `json:"client_cert_sha256,omitempty"`
	ClientSubject    string `json:"client_subject,omitempty"`
}

// Default is the P0 configuration table. The three engine entries are the
// independent mock consumers used by explicit --source=mock mode. The recorder
// is a fourth, distinct feed and is never folded into an engine fanout group.
func Default() Config {
	return Config{
		SchemaVersion: SchemaVersion,
		Revision:      1,
		Capture: CaptureConfig{
			Profile:         ProfileReal,
			Backend:         SourceDisabled,
			MockPPS:         1000,
			MockFrameSize:   64,
			ConsumerPPS:     0,
			ConsumerStopped: false,
		},
		Feeds: []FeedConfig{
			{ID: "suricata", Engine: EngineSuricata, QueueCapacity: 4096, RestartMax: 3},
			{ID: "zeek", Engine: EngineZeek, QueueCapacity: 4096, RestartMax: 3},
			{ID: "ndpi", Engine: EngineNDPI, QueueCapacity: 4096, RestartMax: 3},
			{ID: "recorder", Engine: EngineRecorder, QueueCapacity: 8192, RestartMax: 3},
		},
		FanoutProfiles: map[string]map[string]int{
			ProfileReal: {
				"suricata": 99,
				"zeek":     23,
				"ndpi":     24,
				"recorder": 25,
			},
			ProfileMock: {
				"suricata": 199,
				"zeek":     123,
				"ndpi":     124,
				"recorder": 125,
			},
		},
		Deployment: DeploymentConfig{RequestedProfile: Deployment16P},
		Recording: RecordingConfig{
			Directory:        "/var/lib/xbits-ntm/capture-gateway/recordings",
			DefaultTTL:       "1h",
			MaxTTL:           "24h",
			MaxConcurrent:    2,
			MaxArtifactBytes: 2 << 30,
			DefaultSnaplen:   262144,
		},
		Limits: LimitsConfig{
			MaxFeeds:               DefaultMaxFeeds,
			MaxFeedQueue:           DefaultMaxFeedQueue,
			RingMiB:                MinRingMiB,
			WarnPercent:            DefaultWarnPercent,
			DegradePercent:         DefaultDegradePercent,
			MaxFilters:             64,
			MaxRecordings:          8,
			MaxConcurrentConsumers: 16,
		},
		Management: ManagementConfig{
			Listen:       "127.0.0.1:8081",
			AuthTokenEnv: "CAPTURE_GATEWAY_AUTH_TOKEN",
		},
		Suppression: SuppressionConfig{
			Enabled:              false,
			Listen:               "127.0.0.1:8443",
			MaxEntries:           4096,
			ClockSkewSeconds:     5,
			InitialEpoch:         1,
			AuditQueueCapacity:   1024,
			AuditLogFile:         DefaultSuppressAuditLogFile,
			CommandRatePerSecond: DefaultSuppressCommandRatePerSecond,
			CommandRateBurst:     DefaultSuppressCommandRateBurst,
			SidebandSocket:       DefaultCaptureAttestationSocketPath,
			RecorderInstanceID:   "rec-01",
		},
		CaptureAttestation: CaptureAttestationConfig{
			Enabled: true,
			UID:     1000,
		},
	}
}

// Load decodes a JSON configuration and rejects unknown fields so misspelled
// safety controls cannot silently fall back to defaults.
func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer func() { _ = file.Close() }()

	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	// capture_attestation defaults to enabled/fail-closed; pre-seed its default
	// before decoding so a config that omits the block keeps enabled=true while
	// an explicit enabled=false disables it.
	cfg := Config{CaptureAttestation: Default().CaptureAttestation}
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := ensureEOF(decoder); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("config contains more than one JSON value")
		}
		return fmt.Errorf("decode trailing config data: %w", err)
	}
	return nil
}

// Validate checks global invariants. Fanout preparation is resolved separately
// so a bad individual feed can fail without preventing the control plane from
// starting the remaining feeds.
func (c Config) Validate() error {
	var problems []error
	if c.SchemaVersion != SchemaVersion {
		problems = append(problems, fmt.Errorf("schema_version must be %d", SchemaVersion))
	}
	if c.Revision < 1 {
		problems = append(problems, errors.New("revision must be >= 1"))
	}
	switch c.Capture.Backend {
	case SourceDisabled, SourceMock, SourceAFPacket, SourcePCAP:
	default:
		problems = append(problems, fmt.Errorf("capture.backend %q is not supported", c.Capture.Backend))
	}
	if c.Capture.Profile != ProfileReal && c.Capture.Profile != ProfileMock {
		problems = append(problems, fmt.Errorf("capture.profile %q must be %q or %q", c.Capture.Profile, ProfileReal, ProfileMock))
	}
	for _, profile := range []string{ProfileReal, ProfileMock} {
		if _, exists := c.FanoutProfiles[profile]; !exists {
			problems = append(problems, fmt.Errorf("fanout_profiles.%s is required", profile))
		}
	}
	switch c.Deployment.RequestedProfile {
	case Deployment16P:
	default:
		problems = append(problems, fmt.Errorf("%w: deployment.requested_profile %q must be %q", ErrUnsupportedProfile, c.Deployment.RequestedProfile, Deployment16P))
	}
	if c.Deployment.EffectiveProfile != "" && c.Deployment.EffectiveProfile != Deployment16P {
		problems = append(problems, fmt.Errorf("%w: deployment.effective_profile must be 16p when set", ErrUnsupportedProfile))
	}
	if c.Deployment.EffectiveProfile != "" && c.Deployment.RequestedProfile != c.Deployment.EffectiveProfile {
		problems = append(problems, errors.New("deployment.effective_profile must match an explicit requested_profile"))
	}
	if c.Capture.MockPPS < 0 {
		problems = append(problems, errors.New("capture.mock_pps must be >= 0"))
	}
	if c.Capture.ReplayPPS < 0 {
		problems = append(problems, errors.New("capture.replay_pps must be >= 0"))
	}
	if c.Capture.ConsumerPPS < 0 {
		problems = append(problems, errors.New("capture.consumer_pps must be >= 0"))
	}
	if c.Capture.Backend == SourceAFPacket && strings.TrimSpace(c.Capture.Interface) == "" {
		problems = append(problems, errors.New("capture.interface is required for af_packet"))
	}
	if c.Capture.Backend == SourcePCAP && strings.TrimSpace(c.Capture.ReplayPath) == "" {
		problems = append(problems, errors.New("capture.replay_path is required for pcap"))
	}
	if c.Capture.MockFrameSize != 0 && (c.Capture.MockFrameSize < 64 || c.Capture.MockFrameSize > 262144) {
		problems = append(problems, errors.New("capture.mock_frame_size must be 0 or between 64 and 262144"))
	}
	if len(c.Feeds) == 0 {
		problems = append(problems, errors.New("at least one feed is required"))
	}
	if len(c.Feeds) > c.Limits.MaxFeeds {
		problems = append(problems, fmt.Errorf("feed count %d exceeds limits.max_feeds %d", len(c.Feeds), c.Limits.MaxFeeds))
	}

	seenFeedIDs := make(map[string]struct{}, len(c.Feeds))
	for index, feed := range c.Feeds {
		prefix := fmt.Sprintf("feeds[%d]", index)
		if strings.TrimSpace(feed.ID) == "" {
			problems = append(problems, fmt.Errorf("%s.id is required", prefix))
		} else if _, exists := seenFeedIDs[feed.ID]; exists {
			problems = append(problems, fmt.Errorf("%s.id %q is duplicated", prefix, feed.ID))
		} else {
			seenFeedIDs[feed.ID] = struct{}{}
		}
		switch feed.Engine {
		case EngineSuricata, EngineZeek, EngineNDPI, EngineRecorder:
		default:
			problems = append(problems, fmt.Errorf("%s.engine %q is not supported", prefix, feed.Engine))
		}
		if feed.QueueCapacity < 1 || feed.QueueCapacity > c.Limits.MaxFeedQueue {
			problems = append(problems, fmt.Errorf("%s.queue_capacity must be between 1 and %d", prefix, c.Limits.MaxFeedQueue))
		}
		if feed.RestartMax < 0 {
			problems = append(problems, fmt.Errorf("%s.restart_max must be >= 0", prefix))
		}
	}

	if c.Limits.RingMiB < MinRingMiB || c.Limits.RingMiB > MaxRingMiB {
		problems = append(problems, fmt.Errorf("limits.ring_mib must be between %d and %d", MinRingMiB, MaxRingMiB))
	}
	if c.Limits.WarnPercent < 1 || c.Limits.WarnPercent >= c.Limits.DegradePercent || c.Limits.DegradePercent > 100 {
		problems = append(problems, errors.New("limits warn/degrade percentages must satisfy 0 < warn < degrade <= 100"))
	}
	if c.Limits.MaxFeedQueue < 1 || c.Limits.MaxFeeds < 1 {
		problems = append(problems, errors.New("limits.max_feed_queue and limits.max_feeds must be >= 1"))
	}
	if c.Limits.MaxFilters < 1 || c.Limits.MaxRecordings < 1 || c.Limits.MaxConcurrentConsumers < 1 {
		problems = append(problems, errors.New("limits filter, recording and consumer caps must be >= 1"))
	}

	defaultTTL, defaultTTLErr := time.ParseDuration(c.Recording.DefaultTTL)
	if defaultTTLErr != nil {
		problems = append(problems, fmt.Errorf("recording.default_ttl: %w", defaultTTLErr))
	} else if defaultTTL < time.Second || defaultTTL > 604800*time.Second || defaultTTL%time.Second != 0 {
		problems = append(problems, errors.New("recording.default_ttl must be a whole number of seconds between 1 and 604800"))
	}
	maxTTL, maxTTLErr := time.ParseDuration(c.Recording.MaxTTL)
	if maxTTLErr != nil {
		problems = append(problems, fmt.Errorf("recording.max_ttl: %w", maxTTLErr))
	} else if maxTTL < time.Second || maxTTL > 604800*time.Second || maxTTL%time.Second != 0 {
		problems = append(problems, errors.New("recording.max_ttl must be a whole number of seconds between 1 and 604800"))
	}
	if defaultTTLErr == nil && maxTTLErr == nil && defaultTTL > maxTTL {
		problems = append(problems, errors.New("recording.default_ttl must be less than or equal to recording.max_ttl"))
	}
	if c.Recording.MaxConcurrent < 1 || c.Recording.MaxConcurrent > 2 {
		problems = append(problems, errors.New("recording.max_concurrent must be between 1 and 2"))
	}
	if c.Recording.MaxArtifactBytes < 1 || c.Recording.MaxArtifactBytes > 2<<30 {
		problems = append(problems, errors.New("recording.max_artifact_bytes must be between 1 and 2GiB"))
	}
	if c.Recording.DefaultSnaplen < 64 || c.Recording.DefaultSnaplen > 262144 {
		problems = append(problems, errors.New("recording.default_snaplen must be between 64 and 262144"))
	}
	if strings.TrimSpace(c.Management.Listen) == "" {
		problems = append(problems, errors.New("management.listen is required"))
	}
	if strings.TrimSpace(c.Management.AuthTokenEnv) == "" {
		problems = append(problems, errors.New("management.auth_token_env is required"))
	}
	problems = append(problems, c.Suppression.validate()...)
	if socket := c.CaptureAttestationSocketPath(); len(socket) > 107 {
		problems = append(problems, errors.New("capture_attestation.socket_path exceeds AF_UNIX path length"))
	}
	if c.CaptureAttestation.TrustedUID != nil && *c.CaptureAttestation.TrustedUID <= 0 {
		problems = append(problems, errors.New("capture_attestation.trusted_uid must be a dedicated non-zero UID"))
	}
	if c.CaptureAttestation.UID < 0 {
		problems = append(problems, errors.New("capture_attestation.uid must be >= 0"))
	}
	if c.CaptureAttestation.Enabled && strings.TrimSpace(c.CaptureAttestationSocketPath()) == "" {
		problems = append(problems, errors.New("capture_attestation.socket_path is required when capture_attestation.enabled"))
	}
	if c.CaptureAttestation.Enabled && c.CaptureAttestation.TrustedUID == nil && c.CaptureAttestation.UID == 0 {
		problems = append(problems, errors.New("capture_attestation.uid or trusted_uid is required when capture_attestation.enabled (no suppression.sideband_uid fallback)"))
	}

	return errors.Join(problems...)
}

// SelectedFanoutIDs returns a copy of the selected profile's feed-to-ID table.
func (c Config) SelectedFanoutIDs() map[string]int {
	selected := c.FanoutProfiles[c.Capture.Profile]
	ids := make(map[string]int, len(selected))
	for feedID, fanoutID := range selected {
		ids[feedID] = fanoutID
	}
	return ids
}

// EffectiveDeploymentProfile never derives worker or ring sizing from a bare
// nproc value. Only an explicit 16p request is selectable; legacy or unsupported
// values fail closed with disabled and an explicit source reason.
func (c Config) EffectiveDeploymentProfile() (string, string) {
	if c.Deployment.EffectiveProfile == Deployment16P {
		return c.Deployment.EffectiveProfile, "installer-selection"
	}
	if c.Deployment.EffectiveProfile != "" {
		return DeploymentDisabled, "unsupported-effective-profile"
	}
	if c.Deployment.RequestedProfile == Deployment16P {
		return c.Deployment.RequestedProfile, "explicit-config"
	}
	return DeploymentDisabled, "unsupported-requested-profile"
}

// ManagedSocket describes a fanout ID already owned by a socket that startup
// found on the host. The gateway never reuses or rewrites these IDs.
type ManagedSocket struct {
	FeedID   string `json:"feed_id"`
	FanoutID int    `json:"fanout_id"`
}

type FanoutStatus string

const (
	FanoutFrozen    FanoutStatus = "frozen"
	FanoutMissing   FanoutStatus = "missing"
	FanoutDuplicate FanoutStatus = "duplicate"
	FanoutInvalid   FanoutStatus = "invalid"
	FanoutInUse     FanoutStatus = "in_use"
)

type FanoutError struct {
	Code      string   `json:"code"`
	Message   string   `json:"message"`
	Conflicts []string `json:"conflicts,omitempty"`
}

func (e *FanoutError) Error() string {
	if len(e.Conflicts) == 0 {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Message, strings.Join(e.Conflicts, ", "))
}

type FanoutResolution struct {
	FeedID             string       `json:"feed_id"`
	Engine             string       `json:"engine"`
	ConfiguredFanoutID *int         `json:"configured_fanout_id"`
	FrozenFanoutID     *int         `json:"frozen_fanout_id,omitempty"`
	Status             FanoutStatus `json:"status"`
	Error              *FanoutError `json:"error,omitempty"`
}

// ResolveFanout validates every feed's configured fanout ID. A duplicate,
// missing, invalid, or already-owned ID fails only the affected feed(s); it
// never triggers an automatic renumbering.
func ResolveFanout(feeds []FeedConfig, assignments map[string]int, managed []ManagedSocket) []FanoutResolution {
	configuredCounts := make(map[int]int, len(feeds))
	managedOwners := make(map[int][]string, len(managed))
	for _, socket := range managed {
		managedOwners[socket.FanoutID] = append(managedOwners[socket.FanoutID], socket.FeedID)
	}
	for _, feed := range feeds {
		if fanoutID, exists := assignments[feed.ID]; exists && fanoutID >= 1 && fanoutID <= 65535 {
			configuredCounts[fanoutID]++
		}
	}

	resolved := make([]FanoutResolution, 0, len(feeds))
	for _, feed := range feeds {
		fanoutID, configured := assignments[feed.ID]
		result := FanoutResolution{FeedID: feed.ID, Engine: feed.Engine}
		if configured {
			result.ConfiguredFanoutID = cloneInt(&fanoutID)
		}
		switch {
		case !configured:
			result.Status = FanoutMissing
			result.Error = &FanoutError{Code: "fanout_id_missing", Message: "feed has no configured fanout_id"}
		case fanoutID < 1 || fanoutID > 65535:
			result.Status = FanoutInvalid
			result.Error = &FanoutError{Code: "fanout_id_invalid", Message: "fanout_id must be between 1 and 65535"}
		case configuredCounts[fanoutID] > 1:
			result.Status = FanoutDuplicate
			result.Error = &FanoutError{
				Code:      "fanout_id_duplicate",
				Message:   fmt.Sprintf("fanout_id %d is configured more than once", fanoutID),
				Conflicts: feedsUsing(feeds, assignments, fanoutID),
			}
		case len(managedOwners[fanoutID]) > 0:
			result.Status = FanoutInUse
			result.Error = &FanoutError{
				Code:      "fanout_id_in_use",
				Message:   fmt.Sprintf("fanout_id %d is already owned by a managed socket", fanoutID),
				Conflicts: append([]string(nil), managedOwners[fanoutID]...),
			}
		default:
			value := fanoutID
			result.Status = FanoutFrozen
			result.FrozenFanoutID = &value
		}
		resolved = append(resolved, result)
	}
	return resolved
}

func feedsUsing(feeds []FeedConfig, assignments map[string]int, fanoutID int) []string {
	ids := make([]string, 0, 2)
	for _, feed := range feeds {
		if assignments[feed.ID] == fanoutID {
			ids = append(ids, feed.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

func cloneInt(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

type AppliedFeed struct {
	FeedID             string       `json:"feed_id"`
	Engine             string       `json:"engine"`
	Interface          string       `json:"interface,omitempty"`
	QueueCapacity      int          `json:"queue_capacity"`
	ConfiguredFanoutID *int         `json:"configured_fanout_id"`
	FanoutID           *int         `json:"fanout_id,omitempty"`
	FanoutStatus       FanoutStatus `json:"fanout_status"`
	Failure            *FanoutError `json:"failure,omitempty"`
}

// AppliedConfig is the immutable startup contract persisted by deployments and
// returned by status. Frozen IDs are the configured values that passed startup
// validation; failed feeds intentionally have no frozen fanout_id.
type OperationError struct {
	Code       string    `json:"code"`
	Message    string    `json:"message"`
	Retryable  bool      `json:"retryable"`
	OccurredAt time.Time `json:"occurred_at"`
}

type AppliedConfig struct {
	SchemaVersion          int             `json:"schema_version"`
	ConfigRevision         int64           `json:"config_revision"`
	DesiredRevision        int64           `json:"desired_revision"`
	AppliedRevision        int64           `json:"applied_revision"`
	DesiredHash            string          `json:"desired_hash"`
	AppliedHash            string          `json:"applied_hash"`
	RevisionState          string          `json:"revision_state"`
	RevisionError          *OperationError `json:"revision_error,omitempty"`
	FanoutProfile          string          `json:"fanout_profile"`
	RequestedProfile       string          `json:"requested_profile"`
	EffectiveProfile       string          `json:"effective_profile"`
	EffectiveProfileSource string          `json:"effective_profile_source"`
	AppliedAt              time.Time       `json:"applied_at"`
	Feeds                  []AppliedFeed   `json:"feeds"`
	Filters                []AppliedFilter `json:"filters"`
}

// AppliedFilter is the persisted, data-plane-effective filter contract. The
// capture path only honours filters listed here.
type AppliedFilter struct {
	ID        string    `json:"id"`
	Revision  int64     `json:"revision"`
	Version   string    `json:"version"`
	Hash      string    `json:"hash"`
	Interface string    `json:"interface,omitempty"`
	Rules     int       `json:"rules"`
	UpdatedAt time.Time `json:"updated_at"`
}

type DesiredConfig struct {
	SchemaVersion   int             `json:"schema_version"`
	DesiredRevision int64           `json:"desired_revision"`
	AppliedRevision int64           `json:"applied_revision"`
	DesiredHash     string          `json:"desired_hash"`
	AppliedHash     string          `json:"applied_hash"`
	RevisionState   string          `json:"revision_state"`
	UpdatedAt       time.Time       `json:"updated_at"`
	LastError       *OperationError `json:"last_error,omitempty"`
	Config          Config          `json:"config"`
}

func HashConfig(cfg Config) string {
	payload, err := json.Marshal(cfg)
	if err != nil {
		return "sha256:" + strings.Repeat("0", 64)
	}
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func BuildApplied(cfg Config, resolutions []FanoutResolution, appliedAt time.Time) AppliedConfig {
	feedsByID := make(map[string]FeedConfig, len(cfg.Feeds))
	for _, feed := range cfg.Feeds {
		feedsByID[feed.ID] = feed
	}
	effectiveProfile, effectiveSource := cfg.EffectiveDeploymentProfile()
	hash := HashConfig(cfg)
	applied := AppliedConfig{
		SchemaVersion:          SchemaVersion,
		ConfigRevision:         cfg.Revision,
		DesiredRevision:        cfg.Revision,
		AppliedRevision:        cfg.Revision,
		DesiredHash:            hash,
		AppliedHash:            hash,
		RevisionState:          "APPLIED",
		FanoutProfile:          cfg.Capture.Profile,
		RequestedProfile:       cfg.Deployment.RequestedProfile,
		EffectiveProfile:       effectiveProfile,
		EffectiveProfileSource: effectiveSource,
		AppliedAt:              appliedAt.UTC(),
		Feeds:                  make([]AppliedFeed, 0, len(resolutions)),
		Filters:                []AppliedFilter{},
	}
	for _, resolution := range resolutions {
		feed := feedsByID[resolution.FeedID]
		effectiveInterface := feed.Interface
		if effectiveInterface == "" {
			effectiveInterface = cfg.Capture.Interface
		}
		applied.Feeds = append(applied.Feeds, AppliedFeed{
			FeedID:             resolution.FeedID,
			Engine:             resolution.Engine,
			Interface:          effectiveInterface,
			QueueCapacity:      feed.QueueCapacity,
			ConfiguredFanoutID: cloneInt(resolution.ConfiguredFanoutID),
			FanoutID:           cloneInt(resolution.FrozenFanoutID),
			FanoutStatus:       resolution.Status,
			Failure:            resolution.Error,
		})
	}
	return applied
}

// WriteApplied persists the startup contract atomically. It refuses to create
// parent directories implicitly, keeping deployment paths explicit.
func WriteApplied(stateDir string, applied AppliedConfig) error {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	info, err := os.Stat(stateDir)
	if err != nil {
		return fmt.Errorf("stat state directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("state directory %q is not a directory", stateDir)
	}
	payload, err := json.MarshalIndent(applied, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal applied config: %w", err)
	}
	payload = append(payload, '\n')
	path := filepath.Join(stateDir, "applied-config.json")
	temporary, err := os.CreateTemp(stateDir, ".applied-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create applied config: %w", err)
	}
	temporaryName := temporary.Name()
	defer func() { _ = os.Remove(temporaryName) }()
	if _, err := temporary.Write(payload); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write applied config: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync applied config: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close applied config: %w", err)
	}
	if err := os.Rename(temporaryName, path); err != nil {
		return fmt.Errorf("replace applied config: %w", err)
	}
	return nil
}

func (c SuppressionConfig) validate() []error {
	if !c.Enabled {
		return nil
	}
	var problems []error
	for name, value := range map[string]string{
		"suppression.listen": c.Listen, "suppression.cert_file": c.CertFile,
		"suppression.key_file": c.KeyFile, "suppression.client_ca_file": c.ClientCAFile,
		"suppression.probe_id": c.ProbeID, "suppression.iface": c.Iface,
		"suppression.ruleset_snapshot_file": c.RulesetSnapshotFile,
	} {
		if strings.TrimSpace(value) == "" {
			problems = append(problems, fmt.Errorf("%s is required when suppression.enabled", name))
		}
	}
	if c.MaxEntries < 1 || c.MaxEntries > 4096 {
		problems = append(problems, errors.New("suppression.max_entries must be between 1 and 4096"))
	}
	if c.ClockSkewSeconds < 0 || c.ClockSkewSeconds > 5 {
		problems = append(problems, errors.New("suppression.clock_skew_seconds must be between 0 and 5"))
	}
	if c.InitialEpoch < 1 {
		problems = append(problems, errors.New("suppression.initial_epoch must be >= 1"))
	}
	if c.AuditQueueCapacity < 1 {
		problems = append(problems, errors.New("suppression.audit_queue_capacity must be >= 1"))
	}
	if strings.TrimSpace(c.AuditLogFile) == "" {
		problems = append(problems, errors.New("suppression.audit_log_file is required when suppression.enabled"))
	}
	if c.CommandRatePerSecond < 1 || c.CommandRatePerSecond > 10000 {
		problems = append(problems, errors.New("suppression.command_rate_per_second must be between 1 and 10000"))
	}
	if c.CommandRateBurst < 1 || c.CommandRateBurst > 100000 {
		problems = append(problems, errors.New("suppression.command_rate_burst must be between 1 and 100000"))
	}
	if c.GatewaySocket != "" && len(c.GatewaySocket) > 107 {
		problems = append(problems, errors.New("suppression.gateway_socket exceeds AF_UNIX path length"))
	}
	if c.SidebandSocket != "" && len(c.SidebandSocket) > 107 {
		problems = append(problems, errors.New("suppression.sideband_socket exceeds AF_UNIX path length"))
	}
	if c.SidebandUID < 0 {
		problems = append(problems, errors.New("suppression.sideband_uid must be >= 0"))
	}
	if c.LocalOverrideHeartbeatSeconds < 0 {
		problems = append(problems, errors.New("suppression.local_override_heartbeat_seconds must be >= 0"))
	}
	if len(c.Keys) == 0 {
		problems = append(problems, errors.New("suppression.keys must contain at least one key"))
	}
	seen := make(map[string]struct{}, len(c.Keys))
	activeBound := 0
	for index, key := range c.Keys {
		prefix := fmt.Sprintf("suppression.keys[%d]", index)
		if strings.TrimSpace(key.KeyID) == "" {
			problems = append(problems, fmt.Errorf("%s.key_id is required", prefix))
		} else if _, exists := seen[key.KeyID]; exists {
			problems = append(problems, fmt.Errorf("%s.key_id %q is duplicated", prefix, key.KeyID))
		} else {
			seen[key.KeyID] = struct{}{}
		}
		switch key.Status {
		case "active", "revoked":
		default:
			problems = append(problems, fmt.Errorf("%s.status must be active or revoked", prefix))
		}
		if strings.TrimSpace(key.PublicKeyFile) == "" {
			problems = append(problems, fmt.Errorf("%s.public_key_file is required", prefix))
		}
		if key.Status == "active" {
			if strings.TrimSpace(key.ClientCertSHA256) == "" && strings.TrimSpace(key.ClientSubject) == "" {
				problems = append(problems, fmt.Errorf("%s active key requires client_cert_sha256 or client_subject binding", prefix))
			} else {
				activeBound++
			}
		}
		if key.ClientCertSHA256 != "" && len(key.ClientCertSHA256) != 64 {
			problems = append(problems, fmt.Errorf("%s.client_cert_sha256 must be 64 hex chars", prefix))
		}
	}
	if len(c.Keys) > 0 && activeBound == 0 {
		problems = append(problems, errors.New("suppression.keys must include at least one active client-bound key"))
	}
	return problems
}
