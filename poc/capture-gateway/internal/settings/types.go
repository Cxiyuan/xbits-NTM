// Package settings implements the MySQL-backed probe settings contract from
// OpenAPI 0.4.0. It keeps persisted desired/applied values separate from the
// process startup snapshot and applies only the fields declared for each mode.
package settings

import (
	"context"
	"time"
)

const (
	SettingsSchemaVersion = 1
	DefaultKafkaPort      = 9092
)

type Category string

const (
	CategoryPlatform      Category = "platform"
	CategoryCapture       Category = "capture"
	CategoryRecording     Category = "recording"
	CategoryFilters       Category = "filters"
	CategorySuppression   Category = "suppression"
	CategoryNormalization Category = "normalization"
)

var CategoryOrder = []Category{
	CategoryPlatform,
	CategoryCapture,
	CategoryRecording,
	CategoryFilters,
	CategorySuppression,
	CategoryNormalization,
}

var ProbeCategoryOrder = []Category{
	CategoryCapture,
	CategoryRecording,
	CategoryFilters,
	CategorySuppression,
	CategoryNormalization,
}

type SettingsSource string

const (
	SourceMySQL         SettingsSource = "mysql"
	SourceBootstrapFile SettingsSource = "bootstrap_file"
	SourceEnvironment   SettingsSource = "environment"
	SourceDefault       SettingsSource = "default"
)

type ApplyMode string

const (
	ApplyHot           ApplyMode = "HOT"
	ApplyRestart       ApplyMode = "RESTART"
	ApplyNextRecording ApplyMode = "NEXT_RECORDING"
)

type ApplyState string

const (
	ApplyUnknown  ApplyState = "UNKNOWN"
	ApplyPending  ApplyState = "PENDING"
	ApplyApplying ApplyState = "APPLYING"
	ApplyApplied  ApplyState = "APPLIED"
	ApplyFailed   ApplyState = "FAILED"
)

type OperationState string

const (
	OperationPending         OperationState = "PENDING"
	OperationApplying        OperationState = "APPLYING"
	OperationApplied         OperationState = "APPLIED"
	OperationFailed          OperationState = "FAILED"
	OperationAwaitingRestart OperationState = "AWAITING_RESTART"
	OperationSuperseded      OperationState = "SUPERSEDED"
)

type StoreState string

const (
	StoreReady         StoreState = "READY"
	StoreUninitialized StoreState = "UNINITIALIZED"
)

type ConnectionState string

const (
	ConnectionConnected   ConnectionState = "CONNECTED"
	ConnectionDegraded    ConnectionState = "DEGRADED"
	ConnectionUnavailable ConnectionState = "UNAVAILABLE"
	ConnectionUnknown     ConnectionState = "UNKNOWN"
)

type PlatformHealthState string

const (
	PlatformUnknown      PlatformHealthState = "UNKNOWN"
	PlatformConnected    PlatformHealthState = "CONNECTED"
	PlatformDegraded     PlatformHealthState = "DEGRADED"
	PlatformDisconnected PlatformHealthState = "DISCONNECTED"
)

type ConnectivityState string

const (
	ConnectivityReachable   ConnectivityState = "REACHABLE"
	ConnectivityUnreachable ConnectivityState = "UNREACHABLE"
)

type BootstrapSource string

const (
	BootstrapFile        BootstrapSource = "file"
	BootstrapEnvironment BootstrapSource = "environment"
	BootstrapDefault     BootstrapSource = "default"
	BootstrapMixed       BootstrapSource = "mixed"
)

type Ja4rAvailability string

const (
	Ja4rAvailable   Ja4rAvailability = "AVAILABLE"
	Ja4rUnsupported Ja4rAvailability = "UNSUPPORTED"
)

type OperationError struct {
	Code       string    `json:"code"`
	Message    string    `json:"message"`
	Retryable  bool      `json:"retryable"`
	OccurredAt time.Time `json:"occurred_at"`
}

type SettingsFieldState struct {
	Field      string          `json:"field"`
	ApplyMode  ApplyMode       `json:"apply_mode"`
	ApplyState ApplyState      `json:"apply_state"`
	LastError  *OperationError `json:"last_error"`
}

type SettingsStore struct {
	ConnectionState  ConnectionState `json:"connection_state"`
	State            StoreState      `json:"state"`
	SchemaVersion    *int            `json:"schema_version"`
	MigrationVersion *int            `json:"migration_version"`
	LastError        *OperationError `json:"last_error"`
}

type SettingsSummary struct {
	SchemaVersion          int        `json:"schema_version"`
	GeneratedAt            time.Time  `json:"generated_at"`
	StoreState             StoreState `json:"store_state"`
	ApplyState             ApplyState `json:"apply_state"`
	PendingSections        []Category `json:"pending_sections"`
	PendingRestartSections []Category `json:"pending_restart_sections"`
	FailedSections         []Category `json:"failed_sections"`
}

type PlatformSettings struct {
	KafkaBrokers []string `json:"kafka_brokers"`
}

type CaptureSettings struct {
	RingMiB        int `json:"ring_mib"`
	WarnPercent    int `json:"warn_percent"`
	DegradePercent int `json:"degrade_percent"`
}

type RecordingSettings struct {
	DefaultTTLSeconds int `json:"default_ttl_seconds"`
	MaxTTLSeconds     int `json:"max_ttl_seconds"`
	DefaultSnaplen    int `json:"default_snaplen"`
	MaxArtifactBytes  int `json:"max_artifact_bytes"`
}

type FilterSettings struct {
	MaxActiveSets int `json:"max_active_sets"`
}

type SuppressionSettings struct {
	MaxEntries           int `json:"max_entries"`
	ClockSkewSeconds     int `json:"clock_skew_seconds"`
	CommandRatePerSecond int `json:"command_rate_per_second"`
	CommandRateBurst     int `json:"command_rate_burst"`
}

type NdpiSettings struct {
	JA3SFingerprintEnabled bool `json:"ja3s_fingerprint_enabled"`
	JA4CFingerprintEnabled bool `json:"ja4c_fingerprint_enabled"`
	TLSMaxBlocks           int  `json:"tls_max_blocks"`
}

type NormalizationSettings struct {
	Ndpi NdpiSettings `json:"ndpi"`
}

type NdpiDerivedInfo struct {
	Ja4r                 *string `json:"ja4r"`
	RiskBitmapVersion    *string `json:"risk_bitmap_version"`
	ModelVersion         *string `json:"model_version"`
	ConfigSHA256         *string `json:"config_sha256"`
	ExporterConfigSHA256 *string `json:"exporter_config_sha256"`
}

type NormalizationDerived struct {
	Ndpi NdpiDerivedInfo `json:"ndpi"`
}

type PlatformHealth struct {
	State     PlatformHealthState `json:"state"`
	CheckedAt *time.Time          `json:"checked_at"`
	LatencyMS *float64            `json:"latency_ms"`
	LastError *OperationError     `json:"last_error"`
}

type CategoryState[T any] struct {
	DesiredRevision *int64               `json:"desired_revision"`
	AppliedRevision *int64               `json:"applied_revision"`
	Source          *SettingsSource      `json:"source"`
	ApplyState      ApplyState           `json:"apply_state"`
	Desired         *T                   `json:"desired"`
	Applied         *T                   `json:"applied"`
	FieldStates     []SettingsFieldState `json:"field_states"`
	UpdatedAt       *time.Time           `json:"updated_at"`
	UpdatedBy       *string              `json:"updated_by"`
	AppliedAt       *time.Time           `json:"applied_at"`
	LastError       *OperationError      `json:"last_error"`
}

type PlatformSettingsState struct {
	CategoryState[PlatformSettings]
	DefaultPort int            `json:"default_port"`
	Health      PlatformHealth `json:"health"`
	// PlatformIP is the saved platform egress IP literal. It is stored outside
	// the revisioned apply state machine: saving it only records the new value,
	// its timestamp and one audit event.
	PlatformIP          *string    `json:"platform_ip"`
	PlatformIPUpdatedAt *time.Time `json:"platform_ip_updated_at"`
}

// PlatformIPChange describes one saved platform-IP update for audit and the
// effective_at timestamp of the durable file replacement.
type PlatformIPChange struct {
	OldIP       string
	NewIP       string
	Actor       string
	At          time.Time
	EffectiveAt time.Time
}

// PlatformIPAuditPhase distinguishes the pre-write intent from the post-write
// result. Both records are mandatory.
type PlatformIPAuditPhase string

const (
	PlatformIPAuditIntent PlatformIPAuditPhase = "intent"
	PlatformIPAuditResult PlatformIPAuditPhase = "result"
	PlatformIPAuditAbort  PlatformIPAuditPhase = "abort"
)

type PlatformIPAuditEvent struct {
	Phase PlatformIPAuditPhase
	OldIP string
	NewIP string
	Actor string
	At    time.Time
}

// PlatformIPAuditSink records one phase of a platform-IP change. An intent
// failure aborts before writing; a result failure triggers a byte-for-byte
// rollback.
type PlatformIPAuditSink func(context.Context, PlatformIPAuditEvent) error

// PlatformIPAuditIncompleteError means the new file is already effective (or
// the rollback could not be proven), so the caller must not report "not saved".
type PlatformIPAuditIncompleteError struct {
	Reconcile string
}

func (e *PlatformIPAuditIncompleteError) Error() string {
	if e == nil || e.Reconcile == "" {
		return "platform IP is effective but its result audit is incomplete"
	}
	return "platform IP is effective but its result audit is incomplete; reconcile: " + e.Reconcile
}

type CaptureSettingsState struct {
	CategoryState[CaptureSettings]
}

type RecordingSettingsState struct {
	CategoryState[RecordingSettings]
}

type FilterSettingsState struct {
	CategoryState[FilterSettings]
}

type SuppressionSettingsState struct {
	CategoryState[SuppressionSettings]
}

type NormalizationSettingsState struct {
	CategoryState[NormalizationSettings]
	Derived NormalizationDerived `json:"derived"`
}

type BootstrapInfo struct {
	Source            *BootstrapSource           `json:"source"`
	LoadedAt          *time.Time                 `json:"loaded_at"`
	EffectiveSettings BootstrapEffectiveSettings `json:"effective_settings"`
}

type BootstrapEffectiveSettings struct {
	Platform      *PlatformSettings      `json:"platform"`
	Capture       *CaptureSettings       `json:"capture"`
	Recording     *RecordingSettings     `json:"recording"`
	Filters       *FilterSettings        `json:"filters"`
	Suppression   *SuppressionSettings   `json:"suppression"`
	Normalization *NormalizationSettings `json:"normalization"`
}

type CaptureFeedSystemSummary struct {
	FeedID    string  `json:"feed_id"`
	Engine    string  `json:"engine"`
	Interface *string `json:"interface"`
	FanoutID  *int    `json:"fanout_id"`
}

type CaptureSystemSummary struct {
	Interface     *string                     `json:"interface"`
	ProbeID       *string                     `json:"probe_id"`
	GatewayID     *string                     `json:"gateway_id"`
	FanoutProfile *string                     `json:"fanout_profile"`
	Feeds         *[]CaptureFeedSystemSummary `json:"feeds"`
}

type EngineSystemSummary struct {
	SuricataVersion       *string `json:"suricata_version"`
	ZeekVersion           *string `json:"zeek_version"`
	NdpiVersion           *string `json:"ndpi_version"`
	NdpiRiskBitmapVersion *string `json:"ndpi_risk_bitmap_version"`
	NdpiModelVersion      *string `json:"ndpi_model_version"`
}

type RulesImageSystemSummary struct {
	Image          *string `json:"image"`
	Version        *string `json:"version"`
	Digest         *string `json:"digest"`
	SourceCommit   *string `json:"source_commit"`
	RulesetVersion *string `json:"ruleset_version"`
	RulesetSHA256  *string `json:"ruleset_sha256"`
}

type KafkaTransportSystemSummary struct {
	TLSConfigured  *bool `json:"tls_configured"`
	SASLConfigured *bool `json:"sasl_configured"`
}

type SwitchSystemSummary struct {
	SuppressionEnabled        *bool `json:"suppression_enabled"`
	AuditEnabled              *bool `json:"audit_enabled"`
	CaptureAttestationEnabled *bool `json:"capture_attestation_enabled"`
}

type RetentionSystemSummary struct {
	RecordingDefaultTTLSeconds *int64 `json:"recording_default_ttl_seconds"`
	RecordingMaxTTLSeconds     *int64 `json:"recording_max_ttl_seconds"`
	PcapStagingMaxBytes        *int64 `json:"pcap_staging_max_bytes"`
	LogMaxRetentionSeconds     *int64 `json:"log_max_retention_seconds"`
}

type SystemInfo struct {
	Bootstrap      BootstrapInfo               `json:"bootstrap"`
	Capture        CaptureSystemSummary        `json:"capture"`
	Engines        EngineSystemSummary         `json:"engines"`
	RulesImage     RulesImageSystemSummary     `json:"rules_image"`
	KafkaTransport KafkaTransportSystemSummary `json:"kafka_transport"`
	Switches       SwitchSystemSummary         `json:"switches"`
	Retention      RetentionSystemSummary      `json:"retention"`
}

type SettingsApplyOperation struct {
	SchemaVersion   int             `json:"schema_version"`
	OperationID     string          `json:"operation_id"`
	Category        Category        `json:"category"`
	State           OperationState  `json:"state"`
	RequiresRestart bool            `json:"requires_restart"`
	DesiredRevision int64           `json:"desired_revision"`
	ChangedFields   []string        `json:"changed_fields"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	LastError       *OperationError `json:"last_error"`
}

type EndpointConnectivityResult struct {
	Endpoint  string            `json:"endpoint"`
	State     ConnectivityState `json:"state"`
	LatencyMS *float64          `json:"latency_ms"`
	LastError *OperationError   `json:"last_error"`
}

type PlatformConnectivityTestResult struct {
	SchemaVersion int                          `json:"schema_version"`
	State         ConnectivityState            `json:"state"`
	CheckedAt     time.Time                    `json:"checked_at"`
	LatencyMS     *float64                     `json:"latency_ms"`
	LastError     *OperationError              `json:"last_error"`
	Results       []EndpointConnectivityResult `json:"results"`
}

type SettingsSnapshot struct {
	SchemaVersion int                        `json:"schema_version"`
	GeneratedAt   time.Time                  `json:"generated_at"`
	Store         SettingsStore              `json:"store"`
	Summary       SettingsSummary            `json:"summary"`
	SystemInfo    SystemInfo                 `json:"system_info"`
	Platform      PlatformSettingsState      `json:"platform"`
	Capture       CaptureSettingsState       `json:"capture"`
	Recording     RecordingSettingsState     `json:"recording"`
	Filters       FilterSettingsState        `json:"filters"`
	Suppression   SuppressionSettingsState   `json:"suppression"`
	Normalization NormalizationSettingsState `json:"normalization"`
}
