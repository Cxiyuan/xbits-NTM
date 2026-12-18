package settings

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

var (
	ErrStoreUnavailable         = errors.New("settings store is unavailable")
	ErrStoreUninitialized       = errors.New("settings store is uninitialized")
	ErrIdempotencyConflict      = errors.New("idempotency conflict")
	ErrPreconditionFailed       = errors.New("precondition failed")
	ErrOperationNotFound        = errors.New("settings operation not found")
	ErrConnectivityUnavailable  = errors.New("connectivity tester unavailable")
	ErrRuntimeUnavailable       = errors.New("settings runtime unavailable")
	ErrPlatformConnectorMissing = errors.New("platform Kafka connector is not configured")
)

type Principal struct {
	ID   string
	Role string
}

type UpdateRequest struct {
	Category       Category
	Values         map[string]any
	IdempotencyKey string
	IfMatch        int64
	Principal      Principal
}

type ConnectivityTester interface {
	Test(context.Context, []string) []EndpointConnectivityResult
}

type RuntimeSystemInfo struct {
	Capture        CaptureSystemSummary
	Engines        EngineSystemSummary
	RulesImage     RulesImageSystemSummary
	KafkaTransport KafkaTransportSystemSummary
	Switches       SwitchSystemSummary
	Retention      RetentionSystemSummary
}

type Runtime interface {
	ApplyPlatform(context.Context, []string) error
	PlatformIPChanged(context.Context, Principal, string, string) error
	ApplyCaptureHot(context.Context, CaptureSettings) error
	ApplyRecordingPolicy(context.Context, RecordingSettings) error
	ApplySuppressionHot(context.Context, SuppressionSettings) error
	ApplyNormalization(context.Context, NormalizationSettings) error
	PlatformHealth(context.Context, []string) PlatformHealth
	SystemInfo(context.Context) RuntimeSystemInfo
	NormalizationDerived(context.Context) NormalizationDerived
	PlatformTrust(context.Context) PlatformTrustStatus
	ObserveRestart(context.Context) RestartObservation
}

// RestartObservation is the runtime's read-only view of effective values
// after process startup. Nil pointers mean the value was not observed and
// cannot confirm a pending RESTART setting.
type RestartObservation struct {
	CaptureRingMiB        *int
	FiltersMaxActiveSets  *int
	SuppressionMaxEntries *int
	Normalization         *NormalizationSettings
}

// Hooks is the narrow adapter used by the capture-gateway binary. Missing hooks
// fail closed instead of claiming a value was applied.
type Hooks struct {
	ApplyPlatformFunc         func(context.Context, []string) error
	PlatformIPChangedFunc     func(context.Context, Principal, string, string) error
	ApplyCaptureHotFunc       func(context.Context, CaptureSettings) error
	ApplyRecordingPolicyFunc  func(context.Context, RecordingSettings) error
	ApplySuppressionHotFunc   func(context.Context, SuppressionSettings) error
	ApplyNormalizationFunc    func(context.Context, NormalizationSettings) error
	PlatformHealthFunc        func(context.Context, []string) PlatformHealth
	PlatformTrustFunc         func() PlatformTrustStatus
	ObserveRestartFunc        func(context.Context) RestartObservation
	NormalizationDerivedFunc  func(context.Context) NormalizationDerived
	SystemInfoValue           RuntimeSystemInfo
	NormalizationDerivedValue NormalizationDerived
}

// PlatformIPChanged records the saved platform target change and revokes the
// previous trust before the new target can be probed.
func (h Hooks) PlatformIPChanged(ctx context.Context, principal Principal, oldIP, newIP string) error {
	if h.PlatformIPChangedFunc == nil {
		return ErrRuntimeUnavailable
	}
	return h.PlatformIPChangedFunc(ctx, principal, oldIP, newIP)
}

func (h Hooks) ApplyPlatform(ctx context.Context, brokers []string) error {
	if h.ApplyPlatformFunc == nil {
		return ErrPlatformConnectorMissing
	}
	return h.ApplyPlatformFunc(ctx, brokers)
}

func (h Hooks) ApplyCaptureHot(ctx context.Context, value CaptureSettings) error {
	if h.ApplyCaptureHotFunc == nil {
		return ErrRuntimeUnavailable
	}
	return h.ApplyCaptureHotFunc(ctx, value)
}

func (h Hooks) ApplyRecordingPolicy(ctx context.Context, value RecordingSettings) error {
	if h.ApplyRecordingPolicyFunc == nil {
		return ErrRuntimeUnavailable
	}
	return h.ApplyRecordingPolicyFunc(ctx, value)
}

func (h Hooks) ApplySuppressionHot(ctx context.Context, value SuppressionSettings) error {
	if h.ApplySuppressionHotFunc == nil {
		return ErrRuntimeUnavailable
	}
	return h.ApplySuppressionHotFunc(ctx, value)
}

func (h Hooks) ApplyNormalization(ctx context.Context, value NormalizationSettings) error {
	if h.ApplyNormalizationFunc == nil {
		return ErrRuntimeUnavailable
	}
	return h.ApplyNormalizationFunc(ctx, value)
}

// PlatformTrust reports the read-only binding projection. Missing wiring means
// "not bound": the gateway never invents a trust record.
func (h Hooks) PlatformTrust(context.Context) PlatformTrustStatus {
	if h.PlatformTrustFunc == nil {
		return PlatformTrustStatus{ProbePort: 9094}
	}
	return h.PlatformTrustFunc()
}

func (h Hooks) PlatformHealth(ctx context.Context, brokers []string) PlatformHealth {
	if h.PlatformHealthFunc == nil {
		return unknownPlatformHealth()
	}
	return h.PlatformHealthFunc(ctx, brokers)
}

func (h Hooks) SystemInfo(context.Context) RuntimeSystemInfo {
	return h.SystemInfoValue
}

func (h Hooks) NormalizationDerived(ctx context.Context) NormalizationDerived {
	if h.NormalizationDerivedFunc != nil {
		return h.NormalizationDerivedFunc(ctx)
	}
	return h.NormalizationDerivedValue
}

func (h Hooks) ObserveRestart(ctx context.Context) RestartObservation {
	if h.ObserveRestartFunc == nil {
		return RestartObservation{}
	}
	return h.ObserveRestartFunc(ctx)
}

func unknownPlatformHealth() PlatformHealth {
	return PlatformHealth{State: PlatformUnknown}
}

func unknownNormalizationDerived() NormalizationDerived {
	return NormalizationDerived{Ndpi: NdpiDerivedInfo{}}
}

// RuntimeInfoFromConfig builds the read-only, non-sensitive overview exposed in
// system_info. Unknown values remain null; credentials and paths are never read
// into the result.
func RuntimeInfoFromConfig(cfg config.Config, lookup LookupEnv) RuntimeSystemInfo {
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	info := RuntimeSystemInfo{
		Capture:        captureSystemSummary(cfg, lookup),
		Engines:        engineSystemSummary(lookup),
		RulesImage:     rulesImageSystemSummary(lookup),
		KafkaTransport: kafkaTransportSummary(lookup),
		Switches:       switchSystemSummary(cfg),
		Retention:      retentionSystemSummary(cfg, lookup),
	}
	return info
}

func captureSystemSummary(cfg config.Config, lookup LookupEnv) CaptureSystemSummary {
	summary := CaptureSystemSummary{
		Interface:     nullableString(cfg.Capture.Interface),
		ProbeID:       nullableString(cfg.Suppression.ProbeID),
		GatewayID:     nullableEnvString(lookup, "XBITS_GATEWAY_ID", 128),
		FanoutProfile: nullableString(cfg.Capture.Profile),
	}
	assignments := cfg.SelectedFanoutIDs()
	feeds := make([]CaptureFeedSystemSummary, 0, len(cfg.Feeds))
	for _, feed := range cfg.Feeds {
		interfaceName := feed.Interface
		if strings.TrimSpace(interfaceName) == "" {
			interfaceName = cfg.Capture.Interface
		}
		var fanoutID *int
		if value, ok := assignments[feed.ID]; ok && value >= 1 && value <= 65535 {
			copied := value
			fanoutID = &copied
		}
		feeds = append(feeds, CaptureFeedSystemSummary{
			FeedID:    feed.ID,
			Engine:    feed.Engine,
			Interface: nullableString(interfaceName),
			FanoutID:  fanoutID,
		})
	}
	summary.Feeds = &feeds
	return summary
}

func engineSystemSummary(lookup LookupEnv) EngineSystemSummary {
	return EngineSystemSummary{
		SuricataVersion:       nullableEnvString(lookup, "XBITS_SURICATA_VERSION", 128),
		ZeekVersion:           nullableEnvString(lookup, "XBITS_ZEEK_VERSION", 128),
		NdpiVersion:           nullableEnvString(lookup, "XBITS_NDPI_VERSION", 128),
		NdpiRiskBitmapVersion: nullableEnvFirst(lookup, 128, "XBITS_RISK_BITMAP_VERSION", "XBITS_NDPI_RISK_BITMAP_VERSION"),
		NdpiModelVersion:      nullableEnvFirst(lookup, 128, "XBITS_MODEL_VERSION", "XBITS_NDPI_MODEL_VERSION"),
	}
}

func rulesImageSystemSummary(lookup LookupEnv) RulesImageSystemSummary {
	return RulesImageSystemSummary{
		Image:          nullableImageReference(lookup, "XBITS_RULES_IMAGE", 256),
		Version:        nullableEnvString(lookup, "XBITS_RULES_IMAGE_VERSION", 128),
		Digest:         nullableDigest(lookup, "XBITS_RULES_IMAGE_DIGEST"),
		SourceCommit:   nullableCommit(lookup, "XBITS_RULES_IMAGE_SOURCE_COMMIT"),
		RulesetVersion: nullableEnvString(lookup, "XBITS_RULESET_VERSION", 128),
		RulesetSHA256:  nullableHex(lookup, "XBITS_RULESET_SHA256", 64),
	}
}

func kafkaTransportSummary(lookup LookupEnv) KafkaTransportSystemSummary {
	// The per-service Kafka TLS environment (XBITS_KAFKA_TLS_*) is removed. TLS
	// is now forced by the platform egress trust binding, so this summary no
	// longer guesses from an environment flag: the authoritative state is
	// settings.platform.platform_tls_bound.
	tlsConfigured := (*bool)(nil)
	saslConfigured := nullableEnvBoolFirst(lookup, "XBITS_KAFKA_SASL_CONFIGURED")
	if saslConfigured == nil {
		if mechanism, ok := lookup("XBITS_KAFKA_SASL_MECHANISM"); ok {
			value := strings.TrimSpace(mechanism) != ""
			saslConfigured = &value
		}
	}
	return KafkaTransportSystemSummary{TLSConfigured: tlsConfigured, SASLConfigured: saslConfigured}
}

func switchSystemSummary(cfg config.Config) SwitchSystemSummary {
	suppressionEnabled := cfg.Suppression.Enabled
	auditEnabled := cfg.Suppression.Enabled
	captureAttestationEnabled := cfg.CaptureAttestation.Enabled
	return SwitchSystemSummary{
		SuppressionEnabled:        &suppressionEnabled,
		AuditEnabled:              &auditEnabled,
		CaptureAttestationEnabled: &captureAttestationEnabled,
	}
}

func retentionSystemSummary(cfg config.Config, lookup LookupEnv) RetentionSystemSummary {
	var defaultTTL, maxTTL *int64
	if seconds, ok := durationWholeSeconds(cfg.Recording.DefaultTTL); ok {
		value := int64(seconds)
		defaultTTL = &value
	}
	if seconds, ok := durationWholeSeconds(cfg.Recording.MaxTTL); ok {
		value := int64(seconds)
		maxTTL = &value
	}
	var pcapStaging *int64
	if cfg.Recording.MaxArtifactBytes >= 0 {
		value := cfg.Recording.MaxArtifactBytes
		pcapStaging = &value
	}
	var logRetention *int64
	if raw, ok := lookup("XBITS_LOG_MAX_RETENTION_SECONDS"); ok {
		if value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && value >= 0 {
			logRetention = &value
		}
	}
	return RetentionSystemSummary{
		RecordingDefaultTTLSeconds: defaultTTL,
		RecordingMaxTTLSeconds:     maxTTL,
		PcapStagingMaxBytes:        pcapStaging,
		LogMaxRetentionSeconds:     logRetention,
	}
}

func NormalizationDerivedFromEnv(lookup LookupEnv) NormalizationDerived {
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	derived := NormalizationDerived{}
	if raw, ok := lookup("XBITS_NDPI_JA4R"); ok {
		switch strings.ToUpper(strings.TrimSpace(raw)) {
		case string(Ja4rAvailable), "TRUE":
			value := Ja4rAvailable
			d := string(value)
			derived.Ndpi.Ja4r = &d
		case string(Ja4rUnsupported), "FALSE":
			value := Ja4rUnsupported
			d := string(value)
			derived.Ndpi.Ja4r = &d
		}
	}
	derived.Ndpi.RiskBitmapVersion = nullableEnvFirst(lookup, 128, "XBITS_RISK_BITMAP_VERSION", "XBITS_NDPI_RISK_BITMAP_VERSION")
	derived.Ndpi.ModelVersion = nullableEnvFirst(lookup, 128, "XBITS_MODEL_VERSION", "XBITS_NDPI_MODEL_VERSION")
	derived.Ndpi.ConfigSHA256 = nullableDigest(lookup, "XBITS_NDPI_CONFIG_SHA256")
	derived.Ndpi.ExporterConfigSHA256 = nullableDigest(lookup, "XBITS_EXPORTER_CONFIG_SHA256")
	return derived
}

func nullableString(value string) *string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func nullableEnvString(lookup LookupEnv, key string, maxLength int) *string {
	raw, ok := lookup(key)
	if !ok {
		return nil
	}
	value := strings.TrimSpace(raw)
	if value == "" || maxLength < 1 || !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxLength {
		return nil
	}
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return nil
	}
	return &value
}

func nullableImageReference(lookup LookupEnv, key string, maxLength int) *string {
	raw, ok := lookup(key)
	if !ok {
		return nil
	}
	value := strings.TrimSpace(raw)
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxLength {
		return nil
	}
	if strings.IndexFunc(value, func(character rune) bool {
		return unicode.IsSpace(character) || unicode.IsControl(character)
	}) >= 0 {
		return nil
	}
	if strings.ContainsAny(value, "@?#%") || strings.Contains(value, "://") || strings.Contains(value, "//") {
		return nil
	}
	return &value
}

func nullableEnvFirst(lookup LookupEnv, maxLength int, keys ...string) *string {
	for _, key := range keys {
		if value := nullableEnvString(lookup, key, maxLength); value != nil {
			return value
		}
	}
	return nil
}

func nullableEnvBoolFirst(lookup LookupEnv, keys ...string) *bool {
	for _, key := range keys {
		if raw, ok := lookup(key); ok {
			value, err := strconv.ParseBool(strings.TrimSpace(raw))
			if err == nil {
				return &value
			}
			return nil
		}
	}
	return nil
}

func nullableDigest(lookup LookupEnv, key string) *string {
	raw, ok := lookup(key)
	if !ok {
		return nil
	}
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimPrefix(value, "sha256:")
	if len(value) != 64 {
		return nil
	}
	if _, err := hex.DecodeString(value); err != nil {
		return nil
	}
	formatted := "sha256:" + value
	return &formatted
}

func nullableCommit(lookup LookupEnv, key string) *string {
	return nullableHex(lookup, key, 40)
}

func nullableHex(lookup LookupEnv, key string, length int) *string {
	raw, ok := lookup(key)
	if !ok {
		return nil
	}
	value := strings.ToLower(strings.TrimSpace(raw))
	if len(value) != length {
		return nil
	}
	if _, err := hex.DecodeString(value); err != nil {
		return nil
	}
	return &value
}
