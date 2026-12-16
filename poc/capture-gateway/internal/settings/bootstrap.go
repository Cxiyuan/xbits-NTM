package settings

import (
	"strconv"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

type LookupEnv func(string) (string, bool)

type BootstrapSeed struct {
	LoadedAt        time.Time
	Source          *BootstrapSource
	Effective       BootstrapEffectiveSettings
	CategoryValues  map[Category]map[string]any
	CategorySources map[Category]SettingsSource
}

// ResolveBootstrap resolves the non-sensitive settings once at process start.
// The result is immutable and is never overwritten by API writes.
func ResolveBootstrap(cfg config.Config, configFileLoaded bool, loadedAt time.Time, lookup LookupEnv) BootstrapSeed {
	if loadedAt.IsZero() {
		loadedAt = time.Now().UTC()
	}
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	layers := make(map[BootstrapSource]struct{})
	seed := BootstrapSeed{
		LoadedAt:        loadedAt.UTC(),
		CategoryValues:  make(map[Category]map[string]any),
		CategorySources: make(map[Category]SettingsSource),
	}
	baseLayer := BootstrapDefault
	baseSource := SourceDefault
	if configFileLoaded {
		baseLayer = BootstrapFile
		baseSource = SourceBootstrapFile
	}

	// Platform has no default target; it is configured through the API or an
	// explicit environment bootstrap value.
	if raw, ok := lookup("XBITS_PLATFORM_KAFKA_BROKERS"); ok {
		parts := strings.Split(raw, ",")
		for index := range parts {
			parts[index] = strings.TrimSpace(parts[index])
		}
		if normalized, err := NormalizePlatformBrokers(parts); err == nil {
			layers[BootstrapEnvironment] = struct{}{}
			platform := PlatformSettings{KafkaBrokers: normalized}
			seed.Effective.Platform = &platform
			seed.CategoryValues[CategoryPlatform], _ = mapFromValue(platform)
			seed.CategorySources[CategoryPlatform] = SourceEnvironment
		}
	}

	capture := CaptureSettings{
		RingMiB:        cfg.Limits.RingMiB,
		WarnPercent:    cfg.Limits.WarnPercent,
		DegradePercent: cfg.Limits.DegradePercent,
	}
	if validCapture(capture) {
		layers[baseLayer] = struct{}{}
		seed.Effective.Capture = &capture
		seed.CategoryValues[CategoryCapture], _ = mapFromValue(capture)
		seed.CategorySources[CategoryCapture] = baseSource
	}

	defaultTTL, defaultOK := durationWholeSeconds(cfg.Recording.DefaultTTL)
	maxTTL, maxOK := durationWholeSeconds(cfg.Recording.MaxTTL)
	maxArtifact := 0
	if cfg.Recording.MaxArtifactBytes >= 1 && cfg.Recording.MaxArtifactBytes <= 2147483648 {
		maxArtifact = int(cfg.Recording.MaxArtifactBytes)
	}
	recording := RecordingSettings{
		DefaultTTLSeconds: defaultTTL,
		MaxTTLSeconds:     maxTTL,
		DefaultSnaplen:    cfg.Recording.DefaultSnaplen,
		MaxArtifactBytes:  maxArtifact,
	}
	if defaultOK && maxOK && validRecording(recording) {
		layers[baseLayer] = struct{}{}
		seed.Effective.Recording = &recording
		seed.CategoryValues[CategoryRecording], _ = mapFromValue(recording)
		seed.CategorySources[CategoryRecording] = baseSource
	}

	filters := FilterSettings{MaxActiveSets: cfg.Limits.MaxFilters}
	if validFilters(filters) {
		layers[baseLayer] = struct{}{}
		seed.Effective.Filters = &filters
		seed.CategoryValues[CategoryFilters], _ = mapFromValue(filters)
		seed.CategorySources[CategoryFilters] = baseSource
	}

	suppression := SuppressionSettings{
		MaxEntries:           cfg.Suppression.MaxEntries,
		ClockSkewSeconds:     cfg.Suppression.ClockSkewSeconds,
		CommandRatePerSecond: cfg.Suppression.CommandRatePerSecond,
		CommandRateBurst:     cfg.Suppression.CommandRateBurst,
	}
	if validSuppression(suppression) {
		layers[baseLayer] = struct{}{}
		seed.Effective.Suppression = &suppression
		seed.CategoryValues[CategorySuppression], _ = mapFromValue(suppression)
		seed.CategorySources[CategorySuppression] = baseSource
	}

	// Normalization starts from contract defaults and may be overridden through
	// environment variables shared with the nDPI exporter boundary.
	normalization := DefaultNormalizationSettings()
	normalizationSource := SourceDefault
	envContributed := false
	if raw, ok := lookup("XBITS_NDPI_JA3S_FINGERPRINT_ENABLED"); ok {
		if value, err := strconv.ParseBool(strings.TrimSpace(raw)); err == nil {
			normalization.Ndpi.JA3SFingerprintEnabled = value
			normalizationSource = SourceEnvironment
			envContributed = true
		}
	}
	if raw, ok := lookup("XBITS_NDPI_JA4C_FINGERPRINT_ENABLED"); ok {
		if value, err := strconv.ParseBool(strings.TrimSpace(raw)); err == nil {
			normalization.Ndpi.JA4CFingerprintEnabled = value
			normalizationSource = SourceEnvironment
			envContributed = true
		}
	}
	if raw, ok := lookup("XBITS_NDPI_TLS_MAX_BLOCKS"); ok {
		if value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && value >= 0 && value <= 256 {
			normalization.Ndpi.TLSMaxBlocks = int(value)
			normalizationSource = SourceEnvironment
			envContributed = true
		}
	}
	if validNormalization(normalization) {
		if envContributed {
			layers[BootstrapEnvironment] = struct{}{}
		} else {
			layers[BootstrapDefault] = struct{}{}
		}
		seed.Effective.Normalization = &normalization
		seed.CategoryValues[CategoryNormalization], _ = mapFromValue(normalization)
		seed.CategorySources[CategoryNormalization] = normalizationSource
	}

	if len(layers) == 1 {
		for layer := range layers {
			seed.Source = &layer
		}
	} else if len(layers) > 1 {
		mixed := BootstrapMixed
		seed.Source = &mixed
	}
	return seed
}

func durationWholeSeconds(raw string) (int, bool) {
	duration, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || duration < time.Second || duration%time.Second != 0 {
		return 0, false
	}
	seconds := duration / time.Second
	if seconds < 1 || seconds > 604800 {
		return 0, false
	}
	return int(seconds), true
}

func validCapture(value CaptureSettings) bool {
	return value.RingMiB >= 128 && value.RingMiB <= 512 &&
		value.WarnPercent >= 1 && value.WarnPercent <= 99 &&
		value.DegradePercent >= 2 && value.DegradePercent <= 100 &&
		value.WarnPercent < value.DegradePercent
}

func validRecording(value RecordingSettings) bool {
	return value.DefaultTTLSeconds >= 1 && value.DefaultTTLSeconds <= 604800 &&
		value.MaxTTLSeconds >= 1 && value.MaxTTLSeconds <= 604800 &&
		value.DefaultTTLSeconds <= value.MaxTTLSeconds &&
		value.DefaultSnaplen >= 64 && value.DefaultSnaplen <= 262144 &&
		value.MaxArtifactBytes >= 1 && value.MaxArtifactBytes <= 2147483648
}

func validFilters(value FilterSettings) bool {
	return value.MaxActiveSets >= 1 && value.MaxActiveSets <= 256
}

func validSuppression(value SuppressionSettings) bool {
	return value.MaxEntries >= 1 && value.MaxEntries <= 4096 &&
		value.ClockSkewSeconds >= 0 && value.ClockSkewSeconds <= 5 &&
		value.CommandRatePerSecond >= 1 && value.CommandRatePerSecond <= 10000 &&
		value.CommandRateBurst >= 1 && value.CommandRateBurst <= 100000
}

func validNormalization(value NormalizationSettings) bool {
	return value.Ndpi.TLSMaxBlocks >= 0 && value.Ndpi.TLSMaxBlocks <= 256
}
