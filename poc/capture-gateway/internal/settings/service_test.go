package settings

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

var settingsTestNow = time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

func settingsTestSeed(lookup LookupEnv) BootstrapSeed {
	return ResolveBootstrap(config.Default(), false, settingsTestNow, lookup)
}

func newSeededSettingsService(t *testing.T, hooks Hooks, tester ConnectivityTester) (*Service, *memoryRepository) {
	t.Helper()
	seed := settingsTestSeed(nil)
	repo := NewMemoryRepository()
	if err := repo.MigrateAndSeed(context.Background(), seed); err != nil {
		t.Fatalf("migrate memory settings store: %v", err)
	}
	svc := NewService(repo, seed, hooks, tester)
	svc.now = func() time.Time { return settingsTestNow }
	return svc, repo
}

func settingsUpdateRequest(t *testing.T, category Category, body, key string, ifMatch int64) UpdateRequest {
	t.Helper()
	var parsed ParsedInput
	var inputErr *InputError
	if category == CategoryPlatform {
		parsed, inputErr = ParsePlatformInput([]byte(body))
	} else {
		parsed, inputErr = ParseProbeConfigInput(category, []byte(body))
	}
	if inputErr != nil {
		t.Fatalf("parse request body %s: %+v", body, inputErr)
	}
	return UpdateRequest{
		Category:       parsed.Category,
		Values:         parsed.Values,
		IdempotencyKey: key,
		IfMatch:        ifMatch,
		Principal:      Principal{ID: "tester", Role: "admin"},
	}
}

func TestUninitializedSnapshotAndWrites(t *testing.T) {
	seed := settingsTestSeed(nil)
	repo := NewMemoryRepository()
	svc := NewService(repo, seed, nil, nil)
	svc.now = func() time.Time { return settingsTestNow }
	ctx := context.Background()

	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatalf("uninitialized snapshot: %v", err)
	}
	if snapshot.Store.State != StoreUninitialized || snapshot.Store.ConnectionState != ConnectionConnected {
		t.Fatalf("store = %+v", snapshot.Store)
	}
	if snapshot.Store.SchemaVersion != nil || snapshot.Store.MigrationVersion != nil || snapshot.Store.LastError != nil {
		t.Fatalf("uninitialized store carried version/error data: %+v", snapshot.Store)
	}
	if snapshot.Summary.StoreState != StoreUninitialized || snapshot.Summary.ApplyState != ApplyUnknown {
		t.Fatalf("summary = %+v", snapshot.Summary)
	}
	if len(snapshot.Summary.PendingSections) != 0 || len(snapshot.Summary.PendingRestartSections) != 0 || len(snapshot.Summary.FailedSections) != 0 {
		t.Fatalf("uninitialized summary lists must be empty: %+v", snapshot.Summary)
	}
	if snapshot.Platform.DefaultPort != 9092 || snapshot.Platform.Health.State != PlatformUnknown {
		t.Fatalf("platform defaults = %+v", snapshot.Platform)
	}
	if snapshot.Platform.Desired != nil || snapshot.Platform.Applied != nil || snapshot.Platform.DesiredRevision != nil || snapshot.Platform.AppliedRevision != nil || snapshot.Platform.Source != nil {
		t.Fatalf("uninitialized platform fields must be null: %+v", snapshot.Platform)
	}
	if len(snapshot.Platform.FieldStates) != 1 || snapshot.Platform.FieldStates[0].ApplyState != ApplyUnknown {
		t.Fatalf("platform field states = %+v", snapshot.Platform.FieldStates)
	}
	if snapshot.Normalization.Derived.Ndpi.Ja4r != nil || snapshot.Normalization.Derived.Ndpi.ConfigSHA256 != nil {
		t.Fatalf("uninitialized normalization derived = %+v", snapshot.Normalization.Derived)
	}
	if snapshot.SystemInfo.Bootstrap.EffectiveSettings.Capture == nil || snapshot.SystemInfo.Bootstrap.EffectiveSettings.Platform != nil {
		t.Fatalf("bootstrap effective settings = %+v", snapshot.SystemInfo.Bootstrap.EffectiveSettings)
	}

	summary, err := svc.Summary(ctx)
	if err != nil || summary.StoreState != StoreUninitialized || summary.ApplyState != ApplyUnknown {
		t.Fatalf("uninitialized summary = %+v err=%v", summary, err)
	}
	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryFilters, `{"max_active_sets":8}`, "uninit", 1)); !errors.Is(err, ErrStoreUninitialized) {
		t.Fatalf("update on uninitialized store error = %v", err)
	}
	if _, err := svc.GetOperation(ctx, "op-missing"); !errors.Is(err, ErrOperationNotFound) {
		t.Fatalf("operation lookup on uninitialized store error = %v", err)
	}
	if err := svc.ConfirmRestart(ctx); !errors.Is(err, ErrStoreUninitialized) {
		t.Fatalf("confirm restart on uninitialized store error = %v", err)
	}
	overlay, err := svc.StartupOverlay(ctx)
	if err != nil || !reflect.DeepEqual(overlay, StartupOverlay{}) {
		t.Fatalf("uninitialized startup overlay = %+v err=%v", overlay, err)
	}
}

func TestSeededSnapshotAndBootstrapEnvironment(t *testing.T) {
	lookup := func(key string) (string, bool) {
		switch key {
		case "XBITS_PLATFORM_KAFKA_BROKERS":
			return "10.1.0.1,KAFKA.Example", true
		case "XBITS_NDPI_JA4R":
			return "available", true
		case "XBITS_NDPI_CONFIG_SHA256":
			return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", true
		case "XBITS_KAFKA_TLS_CONFIGURED":
			return "true", true
		default:
			return "", false
		}
	}
	seed := settingsTestSeed(lookup)
	repo := NewMemoryRepository()
	if err := repo.MigrateAndSeed(context.Background(), seed); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var healthBrokers []string
	svc := NewService(repo, seed, Hooks{
		PlatformHealthFunc: func(_ context.Context, brokers []string) PlatformHealth {
			healthBrokers = append([]string(nil), brokers...)
			checked := settingsTestNow
			latency := 4.5
			return PlatformHealth{State: PlatformConnected, CheckedAt: &checked, LatencyMS: &latency}
		},
		NormalizationDerivedValue: NormalizationDerivedFromEnv(lookup),
		SystemInfoValue:           RuntimeInfoFromConfig(config.Default(), lookup),
	}, nil)
	svc.now = func() time.Time { return settingsTestNow }

	snapshot, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.Store.State != StoreReady || *snapshot.Store.SchemaVersion != 1 || *snapshot.Store.MigrationVersion != 1 {
		t.Fatalf("store = %+v", snapshot.Store)
	}
	if snapshot.Platform.Desired == nil || !reflect.DeepEqual(snapshot.Platform.Desired.KafkaBrokers, []string{"10.1.0.1:9092", "kafka.example:9092"}) {
		t.Fatalf("platform desired = %+v", snapshot.Platform.Desired)
	}
	if snapshot.Platform.Source == nil || *snapshot.Platform.Source != SourceEnvironment {
		t.Fatalf("platform source = %v", snapshot.Platform.Source)
	}
	if !reflect.DeepEqual(healthBrokers, []string{"10.1.0.1:9092", "kafka.example:9092"}) {
		t.Fatalf("health brokers = %v", healthBrokers)
	}
	if snapshot.Platform.Health.State != PlatformConnected || snapshot.Platform.Health.LatencyMS == nil || *snapshot.Platform.Health.LatencyMS != 4.5 {
		t.Fatalf("platform health = %+v", snapshot.Platform.Health)
	}
	if snapshot.SystemInfo.Bootstrap.Source == nil || *snapshot.SystemInfo.Bootstrap.Source != BootstrapMixed {
		t.Fatalf("bootstrap source = %v", snapshot.SystemInfo.Bootstrap.Source)
	}
	if snapshot.SystemInfo.Bootstrap.EffectiveSettings.Platform == nil {
		t.Fatal("bootstrap platform should be populated from environment")
	}
	if snapshot.SystemInfo.KafkaTransport.TLSConfigured != nil {
		t.Fatalf("legacy XBITS_KAFKA_TLS_* must be ignored; kafka TLS summary = %+v", snapshot.SystemInfo.KafkaTransport)
	}
	if snapshot.Normalization.Derived.Ndpi.Ja4r == nil || *snapshot.Normalization.Derived.Ndpi.Ja4r != string(Ja4rAvailable) {
		t.Fatalf("normalization derived = %+v", snapshot.Normalization.Derived)
	}
	if snapshot.Normalization.Derived.Ndpi.ConfigSHA256 == nil || *snapshot.Normalization.Derived.Ndpi.ConfigSHA256 != "sha256:"+stringsOf('a', 64) {
		t.Fatalf("config sha = %v", snapshot.Normalization.Derived.Ndpi.ConfigSHA256)
	}
	if snapshot.Capture.Applied == nil || *snapshot.Capture.Applied != (CaptureSettings{RingMiB: 128, WarnPercent: 80, DegradePercent: 90}) {
		t.Fatalf("capture applied = %+v", snapshot.Capture.Applied)
	}
}

func stringsOf(character byte, count int) string {
	buffer := make([]byte, count)
	for index := range buffer {
		buffer[index] = character
	}
	return string(buffer)
}

func TestPlatformWriteReplayConflictNoOpAndStale(t *testing.T) {
	ctx := context.Background()
	applyCalls := 0
	var applied []string
	seed := settingsTestSeed(nil)
	repo := NewMemoryRepository()
	if err := repo.MigrateAndSeed(ctx, seed); err != nil {
		t.Fatal(err)
	}
	repo.attachOperation(operationRecord{
		OperationID:     "op-old-pending",
		IdempotencyKey:  "old-pending-key",
		Category:        CategoryPlatform,
		RequestHash:     requestDigest(CategoryPlatform, map[string]any{"kafka_brokers": []any{"10.9.9.9:9092"}}),
		State:           OperationPending,
		RequiresRestart: false,
		DesiredRevision: 1,
		ChangedFields:   []string{"kafka_brokers"},
		CreatedAt:       settingsTestNow,
		UpdatedAt:       settingsTestNow,
	})
	svc := NewService(repo, seed, Hooks{
		ApplyPlatformFunc: func(_ context.Context, brokers []string) error {
			applyCalls++
			applied = append([]string(nil), brokers...)
			return nil
		},
	}, nil)
	svc.now = func() time.Time { return settingsTestNow }

	first, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1"]}`, "platform-key-1", 1))
	if err != nil {
		t.Fatalf("first platform update: %v", err)
	}
	if first.State != OperationAccepted || first.RequiresRestart || first.DesiredRevision != 2 || !reflect.DeepEqual(first.ChangedFields, []string{"kafka_brokers"}) {
		t.Fatalf("first operation = %+v", first)
	}
	if applyCalls != 1 || !reflect.DeepEqual(applied, []string{"10.0.0.1:9092"}) {
		t.Fatalf("apply calls=%d brokers=%v", applyCalls, applied)
	}
	old, err := svc.GetOperation(ctx, "op-old-pending")
	if err != nil || old.State != OperationSuperseded {
		t.Fatalf("superseded operation = %+v err=%v", old, err)
	}

	replay, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1:9092"]}`, "platform-key-1", 1))
	if err != nil {
		t.Fatalf("idempotent replay: %v", err)
	}
	if replay.OperationID != first.OperationID || replay.State != OperationAccepted || applyCalls != 1 {
		t.Fatalf("replay = %+v applyCalls=%d", replay, applyCalls)
	}
	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.2"]}`, "platform-key-1", 1)); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("different request with same key error = %v", err)
	}
	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.2"]}`, "platform-key-2", 1)); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale If-Match error = %v", err)
	}

	noop, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1"]}`, "platform-key-3", 2))
	if err != nil {
		t.Fatalf("no-op update: %v", err)
	}
	// kafka_brokers stays ACCEPTED (never APPLIED), so a repeated write is a
	// new ACCEPTED operation rather than an APPLIED no-op.
	if noop.State != OperationAccepted || noop.DesiredRevision != 3 || !reflect.DeepEqual(noop.ChangedFields, []string{"kafka_brokers"}) || applyCalls != 2 {
		t.Fatalf("repeated accepted operation = %+v applyCalls=%d", noop, applyCalls)
	}

	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.Platform.Desired == nil || !reflect.DeepEqual(snapshot.Platform.Desired.KafkaBrokers, []string{"10.0.0.1:9092"}) {
		t.Fatalf("platform state = %+v", snapshot.Platform)
	}
	if *snapshot.Platform.DesiredRevision != 3 || *snapshot.Platform.AppliedRevision != 1 || snapshot.Platform.ApplyState != ApplyAccepted {
		t.Fatalf("platform revisions/states = %+v", snapshot.Platform)
	}
	if snapshot.Platform.UpdatedBy == nil || *snapshot.Platform.UpdatedBy != "tester" || snapshot.Platform.Source == nil || *snapshot.Platform.Source != SourceMySQL {
		t.Fatalf("platform audit/source = %+v", snapshot.Platform)
	}
}

func TestCaptureMixedHotRestartAndStartupOverlay(t *testing.T) {
	ctx := context.Background()
	applyCalls := 0
	var hooked CaptureSettings
	observedRing := 128
	svc, _ := newSeededSettingsService(t, Hooks{
		ApplyCaptureHotFunc: func(_ context.Context, value CaptureSettings) error {
			applyCalls++
			hooked = value
			return nil
		},
		ObserveRestartFunc: func(context.Context) RestartObservation {
			return RestartObservation{CaptureRingMiB: cloneIntValue(&observedRing)}
		},
	}, nil)

	op, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":256,"warn_percent":75,"degrade_percent":85}`, "capture-1", 1))
	if err != nil {
		t.Fatalf("capture update: %v", err)
	}
	if op.State != OperationAwaitingRestart || !op.RequiresRestart || op.DesiredRevision != 2 {
		t.Fatalf("operation = %+v", op)
	}
	if !reflect.DeepEqual(op.ChangedFields, []string{"ring_mib", "warn_percent", "degrade_percent"}) {
		t.Fatalf("changed fields = %v", op.ChangedFields)
	}
	if applyCalls != 1 || hooked.RingMiB != 256 || hooked.WarnPercent != 75 || hooked.DegradePercent != 85 {
		t.Fatalf("capture hook calls=%d value=%+v", applyCalls, hooked)
	}

	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Capture.Desired == nil || snapshot.Capture.Applied == nil {
		t.Fatal("capture desired/applied missing")
	}
	if *snapshot.Capture.Desired != (CaptureSettings{RingMiB: 256, WarnPercent: 75, DegradePercent: 85}) {
		t.Fatalf("capture desired = %+v", *snapshot.Capture.Desired)
	}
	if *snapshot.Capture.Applied != (CaptureSettings{RingMiB: 128, WarnPercent: 75, DegradePercent: 85}) {
		t.Fatalf("capture applied = %+v", *snapshot.Capture.Applied)
	}
	if *snapshot.Capture.DesiredRevision != 2 || *snapshot.Capture.AppliedRevision != 1 || snapshot.Capture.ApplyState != ApplyPending {
		t.Fatalf("capture revisions = %+v", snapshot.Capture)
	}
	if snapshot.Capture.FieldStates[0].ApplyState != ApplyPending || snapshot.Capture.FieldStates[1].ApplyState != ApplyApplied || snapshot.Capture.FieldStates[2].ApplyState != ApplyApplied {
		t.Fatalf("field states = %+v", snapshot.Capture.FieldStates)
	}
	if !reflect.DeepEqual(snapshot.Summary.PendingSections, []Category{CategoryCapture}) || !reflect.DeepEqual(snapshot.Summary.PendingRestartSections, []Category{CategoryCapture}) {
		t.Fatalf("summary = %+v", snapshot.Summary)
	}

	overlay, err := svc.StartupOverlay(ctx)
	if err != nil {
		t.Fatalf("startup overlay: %v", err)
	}
	if overlay.Capture == nil || *overlay.Capture != (CaptureSettings{RingMiB: 256, WarnPercent: 75, DegradePercent: 85}) {
		t.Fatalf("overlay = %+v", overlay.Capture)
	}

	retry, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":256,"warn_percent":75,"degrade_percent":85}`, "capture-retry", 2))
	if err != nil {
		t.Fatalf("retry pending restart: %v", err)
	}
	if retry.State != OperationAwaitingRestart || retry.DesiredRevision != 2 || applyCalls != 1 {
		t.Fatalf("restart retry = %+v applyCalls=%d", retry, applyCalls)
	}

	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatalf("confirm restart: %v", err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *snapshot.Capture.AppliedRevision != 1 || snapshot.Capture.ApplyState != ApplyPending || snapshot.Capture.FieldStates[0].ApplyState != ApplyPending {
		t.Fatalf("unobserved restart must stay pending: %+v", snapshot.Capture)
	}

	observedRing = 256
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatalf("confirm observed restart: %v", err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *snapshot.Capture.AppliedRevision != 2 || snapshot.Capture.ApplyState != ApplyApplied || snapshot.Capture.FieldStates[0].ApplyState != ApplyApplied {
		t.Fatalf("capture after restart = %+v", snapshot.Capture)
	}
	if len(snapshot.Summary.PendingSections) != 0 || len(snapshot.Summary.PendingRestartSections) != 0 {
		t.Fatalf("summary after restart = %+v", snapshot.Summary)
	}

	hotOnly, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":256,"warn_percent":75,"degrade_percent":88}`, "capture-hot", 2))
	if err != nil {
		t.Fatalf("hot-only update: %v", err)
	}
	if hotOnly.State != OperationApplied || hotOnly.RequiresRestart || hotOnly.DesiredRevision != 3 || !reflect.DeepEqual(hotOnly.ChangedFields, []string{"degrade_percent"}) {
		t.Fatalf("hot-only operation = %+v", hotOnly)
	}
}

func TestRecordingNextRecordingUpdatesImmediately(t *testing.T) {
	ctx := context.Background()
	var hooked RecordingSettings
	svc, _ := newSeededSettingsService(t, Hooks{
		ApplyRecordingPolicyFunc: func(_ context.Context, value RecordingSettings) error {
			hooked = value
			return nil
		},
	}, nil)

	op, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryRecording, `{"default_ttl_seconds":1800,"max_ttl_seconds":7200,"default_snaplen":128,"max_artifact_bytes":4096}`, "recording-1", 1))
	if err != nil {
		t.Fatalf("recording update: %v", err)
	}
	if op.State != OperationApplied || op.RequiresRestart || op.DesiredRevision != 2 {
		t.Fatalf("operation = %+v", op)
	}
	if !reflect.DeepEqual(op.ChangedFields, []string{"default_ttl_seconds", "max_ttl_seconds", "default_snaplen", "max_artifact_bytes"}) {
		t.Fatalf("changed fields = %v", op.ChangedFields)
	}
	if hooked.DefaultTTLSeconds != 1800 || hooked.MaxTTLSeconds != 7200 || hooked.DefaultSnaplen != 128 || hooked.MaxArtifactBytes != 4096 {
		t.Fatalf("recording hook = %+v", hooked)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Recording.Desired == nil || snapshot.Recording.Applied == nil || *snapshot.Recording.Applied != *snapshot.Recording.Desired {
		t.Fatalf("recording desired/applied = %+v", snapshot.Recording)
	}
	for index, field := range snapshot.Recording.FieldStates {
		if field.ApplyMode != ApplyNextRecording || field.ApplyState != ApplyApplied {
			t.Fatalf("recording field state %d = %+v", index, field)
		}
	}
	if snapshot.SystemInfo.Retention.RecordingDefaultTTLSeconds == nil || *snapshot.SystemInfo.Retention.RecordingDefaultTTLSeconds != 1800 ||
		snapshot.SystemInfo.Retention.RecordingMaxTTLSeconds == nil || *snapshot.SystemInfo.Retention.RecordingMaxTTLSeconds != 7200 {
		t.Fatalf("retention TTL summary = %+v", snapshot.SystemInfo.Retention)
	}
	if snapshot.SystemInfo.Retention.PcapStagingMaxBytes == nil || *snapshot.SystemInfo.Retention.PcapStagingMaxBytes != 4096 {
		t.Fatalf("retention summary = %+v", snapshot.SystemInfo.Retention)
	}
}

func TestRecordingPolicyFailureRetainsDesiredAndRetrySucceeds(t *testing.T) {
	ctx := context.Background()
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	body := `{"default_ttl_seconds":1800,"max_ttl_seconds":7200,"default_snaplen":262144,"max_artifact_bytes":2147483648}`

	failed, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryRecording, body, "recording-fail", 1))
	if err != nil {
		t.Fatalf("recording update without runtime hook: %v", err)
	}
	if failed.State != OperationFailed || failed.RequiresRestart || failed.DesiredRevision != 2 || failed.LastError == nil {
		t.Fatalf("failed recording operation = %+v", failed)
	}
	if !reflect.DeepEqual(failed.ChangedFields, []string{"default_ttl_seconds", "max_ttl_seconds"}) {
		t.Fatalf("failed recording changed fields = %v", failed.ChangedFields)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Recording.Desired == nil || snapshot.Recording.Applied == nil ||
		snapshot.Recording.Desired.DefaultTTLSeconds != 1800 || snapshot.Recording.Applied.DefaultTTLSeconds != 3600 {
		t.Fatalf("recording desired/applied after failure = %+v", snapshot.Recording)
	}
	if *snapshot.Recording.DesiredRevision != 2 || *snapshot.Recording.AppliedRevision != 1 || snapshot.Recording.ApplyState != ApplyFailed {
		t.Fatalf("recording revisions after failure = %+v", snapshot.Recording)
	}
	for index := 0; index < 2; index++ {
		if field := snapshot.Recording.FieldStates[index]; field.ApplyState != ApplyFailed || field.LastError == nil {
			t.Fatalf("failed recording field %d = %+v", index, field)
		}
	}
	for index := 2; index < len(snapshot.Recording.FieldStates); index++ {
		if field := snapshot.Recording.FieldStates[index]; field.ApplyState != ApplyApplied {
			t.Fatalf("unchanged recording field %d = %+v", index, field)
		}
	}

	var hooked RecordingSettings
	svc.ConfigureRuntime(Hooks{
		ApplyRecordingPolicyFunc: func(_ context.Context, value RecordingSettings) error {
			hooked = value
			return nil
		},
	}, nil)
	retried, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryRecording, body, "recording-retry", 2))
	if err != nil {
		t.Fatalf("retry recording update: %v", err)
	}
	if retried.State != OperationApplied || retried.DesiredRevision != 2 || hooked.DefaultTTLSeconds != 1800 || hooked.MaxTTLSeconds != 7200 {
		t.Fatalf("recording retry = %+v hook=%+v", retried, hooked)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Recording.ApplyState != ApplyApplied || *snapshot.Recording.AppliedRevision != 2 ||
		snapshot.Recording.Applied.DefaultTTLSeconds != 1800 || snapshot.Recording.Applied.MaxTTLSeconds != 7200 {
		t.Fatalf("recording after retry = %+v", snapshot.Recording)
	}
}

func TestNormalizationRestartRequiresMatchingObservation(t *testing.T) {
	ctx := context.Background()
	var applied NormalizationSettings
	var observed *NormalizationSettings
	applyCalls := 0
	svc, _ := newSeededSettingsService(t, Hooks{
		ApplyNormalizationFunc: func(_ context.Context, value NormalizationSettings) error {
			applyCalls++
			applied = value
			return nil
		},
		ObserveRestartFunc: func(context.Context) RestartObservation {
			return RestartObservation{Normalization: observed}
		},
	}, nil)
	body := `{"ndpi":{"ja3s_fingerprint_enabled":false,"ja4c_fingerprint_enabled":false,"tls_max_blocks":32}}`

	op, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, body, "norm-1", 1))
	if err != nil {
		t.Fatalf("normalization update: %v", err)
	}
	if op.State != OperationAwaitingRestart || !op.RequiresRestart || op.DesiredRevision != 2 || applyCalls != 1 {
		t.Fatalf("normalization operation = %+v calls=%d", op, applyCalls)
	}
	if !reflect.DeepEqual(op.ChangedFields, []string{"ndpi.ja3s_fingerprint_enabled", "ndpi.ja4c_fingerprint_enabled", "ndpi.tls_max_blocks"}) {
		t.Fatalf("normalization changed fields = %v", op.ChangedFields)
	}
	if applied.Ndpi != (NdpiSettings{JA3SFingerprintEnabled: false, JA4CFingerprintEnabled: false, TLSMaxBlocks: 32}) {
		t.Fatalf("normalization runtime value = %+v", applied)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *snapshot.Normalization.Applied != DefaultNormalizationSettings() || *snapshot.Normalization.DesiredRevision != 2 || *snapshot.Normalization.AppliedRevision != 1 || snapshot.Normalization.ApplyState != ApplyPending {
		t.Fatalf("normalization before restart = %+v", snapshot.Normalization)
	}
	for index, field := range snapshot.Normalization.FieldStates {
		if field.ApplyState != ApplyPending {
			t.Fatalf("normalization field %d before restart = %+v", index, field)
		}
	}

	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatalf("confirm without observation: %v", err)
	}
	old := DefaultNormalizationSettings()
	observed = &old
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatalf("confirm with mismatched observation: %v", err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Normalization.ApplyState != ApplyPending || *snapshot.Normalization.AppliedRevision != 1 {
		t.Fatalf("mismatched observation confirmed normalization: %+v", snapshot.Normalization)
	}

	current := NormalizationSettings{Ndpi: NdpiSettings{JA3SFingerprintEnabled: false, JA4CFingerprintEnabled: false, TLSMaxBlocks: 32}}
	observed = &current
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatalf("confirm matching observation: %v", err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Normalization.ApplyState != ApplyApplied || *snapshot.Normalization.AppliedRevision != 2 || *snapshot.Normalization.Applied != current {
		t.Fatalf("normalization after observed restart = %+v", snapshot.Normalization)
	}
}

func TestNormalizationRejectRevertAndRetryStayPendingUntilObserved(t *testing.T) {
	ctx := context.Background()
	applyCalls := 0
	var applyErr error
	var observed *NormalizationSettings
	svc, _ := newSeededSettingsService(t, Hooks{
		ApplyNormalizationFunc: func(_ context.Context, _ NormalizationSettings) error {
			applyCalls++
			return applyErr
		},
		ObserveRestartFunc: func(context.Context) RestartObservation {
			return RestartObservation{Normalization: observed}
		},
	}, nil)
	newBody := `{"ndpi":{"ja3s_fingerprint_enabled":false,"ja4c_fingerprint_enabled":false,"tls_max_blocks":32}}`
	oldBody := `{"ndpi":{"ja3s_fingerprint_enabled":true,"ja4c_fingerprint_enabled":true,"tls_max_blocks":0}}`

	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, newBody, "norm-change", 1)); err != nil {
		t.Fatalf("normalization update: %v", err)
	}
	if applyCalls != 1 {
		t.Fatalf("apply calls = %d, want 1", applyCalls)
	}
	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, oldBody, "norm-stale-revert", 1)); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale revert error = %v, want ErrPreconditionFailed", err)
	}
	if applyCalls != 1 {
		t.Fatalf("stale revert invoked runtime hook: calls=%d", applyCalls)
	}

	reverted, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, oldBody, "norm-revert", 2))
	if err != nil {
		t.Fatalf("revert normalization: %v", err)
	}
	if reverted.State != OperationAwaitingRestart || !reverted.RequiresRestart || reverted.DesiredRevision != 3 || applyCalls != 2 {
		t.Fatalf("revert operation = %+v calls=%d", reverted, applyCalls)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *snapshot.Normalization.Desired != DefaultNormalizationSettings() || *snapshot.Normalization.Applied != DefaultNormalizationSettings() {
		t.Fatalf("revert desired/applied = %+v", snapshot.Normalization)
	}
	if snapshot.Normalization.ApplyState != ApplyPending || *snapshot.Normalization.AppliedRevision != 1 || *snapshot.Normalization.DesiredRevision != 3 {
		t.Fatalf("revert revisions/state = %+v", snapshot.Normalization)
	}
	for index, field := range snapshot.Normalization.FieldStates {
		if field.ApplyState != ApplyPending {
			t.Fatalf("reverted field %d = %+v", index, field)
		}
	}

	retried, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, oldBody, "norm-retry-pending", 3))
	if err != nil {
		t.Fatalf("retry pending normalization: %v", err)
	}
	if retried.State != OperationAwaitingRestart || retried.DesiredRevision != 3 || applyCalls != 3 {
		t.Fatalf("pending normalization retry = %+v calls=%d", retried, applyCalls)
	}

	stale := NormalizationSettings{Ndpi: NdpiSettings{JA3SFingerprintEnabled: false, JA4CFingerprintEnabled: false, TLSMaxBlocks: 32}}
	observed = &stale
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Normalization.ApplyState != ApplyPending || *snapshot.Normalization.AppliedRevision != 1 {
		t.Fatalf("stale observation confirmed revert: %+v", snapshot.Normalization)
	}
	revertedValue := DefaultNormalizationSettings()
	observed = &revertedValue
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Normalization.ApplyState != ApplyApplied || *snapshot.Normalization.AppliedRevision != 3 {
		t.Fatalf("revert after observation = %+v", snapshot.Normalization)
	}

	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, newBody, "norm-change-2", 3)); err != nil {
		t.Fatalf("second normalization update: %v", err)
	}
	applyErr = errors.New("synthetic snapshot failure")
	failedRevert, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, oldBody, "norm-revert-fail", 4))
	if err != nil {
		t.Fatalf("failed revert update: %v", err)
	}
	if failedRevert.State != OperationFailed || failedRevert.DesiredRevision != 5 || failedRevert.LastError == nil {
		t.Fatalf("failed revert operation = %+v", failedRevert)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *snapshot.Normalization.Desired != DefaultNormalizationSettings() || snapshot.Normalization.ApplyState != ApplyFailed || *snapshot.Normalization.AppliedRevision != 3 {
		t.Fatalf("failed revert state = %+v", snapshot.Normalization)
	}

	applyErr = nil
	retryFailed, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, oldBody, "norm-retry-failed", 5))
	if err != nil {
		t.Fatalf("retry failed revert: %v", err)
	}
	if retryFailed.State != OperationAwaitingRestart || retryFailed.DesiredRevision != 5 {
		t.Fatalf("retry failed revert operation = %+v", retryFailed)
	}
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Normalization.ApplyState != ApplyApplied || *snapshot.Normalization.AppliedRevision != 5 {
		t.Fatalf("failed revert after retry/observation = %+v", snapshot.Normalization)
	}
}

func TestNormalizationMissingHookFailsClosed(t *testing.T) {
	ctx := context.Background()
	svc, _ := newSeededSettingsService(t, Hooks{}, nil)
	body := `{"ndpi":{"ja3s_fingerprint_enabled":false,"ja4c_fingerprint_enabled":true,"tls_max_blocks":32}}`
	op, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, body, "norm-no-hook", 1))
	if err != nil {
		t.Fatalf("normalization update without hook: %v", err)
	}
	if op.State != OperationFailed || op.DesiredRevision != 2 || op.LastError == nil {
		t.Fatalf("normalization without hook = %+v", op)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Normalization.ApplyState != ApplyFailed || *snapshot.Normalization.AppliedRevision != 1 || *snapshot.Normalization.Applied != DefaultNormalizationSettings() {
		t.Fatalf("normalization without hook snapshot = %+v", snapshot.Normalization)
	}
}

func TestCaptureRestartRevertRequiresObservation(t *testing.T) {
	ctx := context.Background()
	applyCalls := 0
	observedRing := 128
	svc, _ := newSeededSettingsService(t, Hooks{
		ApplyCaptureHotFunc: func(context.Context, CaptureSettings) error {
			applyCalls++
			return nil
		},
		ObserveRestartFunc: func(context.Context) RestartObservation {
			return RestartObservation{CaptureRingMiB: cloneIntValue(&observedRing)}
		},
	}, nil)

	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":256,"warn_percent":80,"degrade_percent":90}`, "capture-restart", 1)); err != nil {
		t.Fatalf("capture update: %v", err)
	}
	reverted, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":128,"warn_percent":80,"degrade_percent":90}`, "capture-revert", 2))
	if err != nil {
		t.Fatalf("revert pending capture restart: %v", err)
	}
	if reverted.State != OperationAwaitingRestart || !reverted.RequiresRestart || reverted.DesiredRevision != 3 ||
		!reflect.DeepEqual(reverted.ChangedFields, []string{"ring_mib"}) || applyCalls != 0 {
		t.Fatalf("capture revert operation = %+v calls=%d", reverted, applyCalls)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *snapshot.Capture.Desired != (CaptureSettings{RingMiB: 128, WarnPercent: 80, DegradePercent: 90}) ||
		*snapshot.Capture.Applied != *snapshot.Capture.Desired || snapshot.Capture.ApplyState != ApplyPending ||
		*snapshot.Capture.AppliedRevision != 1 || *snapshot.Capture.DesiredRevision != 3 {
		t.Fatalf("capture revert state = %+v", snapshot.Capture)
	}

	observedRing = 256
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Capture.ApplyState != ApplyPending || *snapshot.Capture.AppliedRevision != 1 {
		t.Fatalf("unexpected capture confirmation = %+v", snapshot.Capture)
	}

	observedRing = 128
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Capture.ApplyState != ApplyApplied || *snapshot.Capture.AppliedRevision != 3 {
		t.Fatalf("capture after revert confirmation = %+v", snapshot.Capture)
	}
}

func TestFailedApplyRetainsDesiredAndRetrySucceeds(t *testing.T) {
	ctx := context.Background()
	shouldFail := true
	applyCalls := 0
	svc, _ := newSeededSettingsService(t, Hooks{
		ApplyCaptureHotFunc: func(_ context.Context, value CaptureSettings) error {
			applyCalls++
			if shouldFail {
				return errors.New("synthetic runtime failure with secret=/tmp/key")
			}
			return nil
		},
	}, nil)

	failed, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":128,"warn_percent":70,"degrade_percent":90}`, "capture-fail", 1))
	if err != nil {
		t.Fatalf("first update: %v", err)
	}
	if failed.State != OperationFailed || failed.RequiresRestart || failed.DesiredRevision != 2 || failed.LastError == nil {
		t.Fatalf("failed operation = %+v", failed)
	}
	if failed.LastError.Code != "apply_failed" || !failed.LastError.Retryable || failed.LastError.OccurredAt != settingsTestNow {
		t.Fatalf("failed operation error = %+v", failed.LastError)
	}
	if stringContains(failed.LastError.Message, "/tmp/key") {
		t.Fatalf("failure leaked runtime error detail: %q", failed.LastError.Message)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *snapshot.Capture.Desired != (CaptureSettings{RingMiB: 128, WarnPercent: 70, DegradePercent: 90}) {
		t.Fatalf("desired after failure = %+v", *snapshot.Capture.Desired)
	}
	if *snapshot.Capture.Applied != (CaptureSettings{RingMiB: 128, WarnPercent: 80, DegradePercent: 90}) {
		t.Fatalf("applied after failure = %+v", *snapshot.Capture.Applied)
	}
	if *snapshot.Capture.DesiredRevision != 2 || *snapshot.Capture.AppliedRevision != 1 || snapshot.Capture.ApplyState != ApplyFailed {
		t.Fatalf("capture after failure = %+v", snapshot.Capture)
	}
	if snapshot.Capture.FieldStates[1].ApplyState != ApplyFailed || snapshot.Capture.FieldStates[1].LastError == nil {
		t.Fatalf("warn field state = %+v", snapshot.Capture.FieldStates[1])
	}
	if !reflect.DeepEqual(snapshot.Summary.FailedSections, []Category{CategoryCapture}) || len(snapshot.Summary.PendingSections) != 0 {
		t.Fatalf("failed summary = %+v", snapshot.Summary)
	}

	shouldFail = false
	retried, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":128,"warn_percent":70,"degrade_percent":90}`, "capture-retry", 2))
	if err != nil {
		t.Fatalf("retry update: %v", err)
	}
	if retried.State != OperationApplied || retried.DesiredRevision != 2 || retried.OperationID == failed.OperationID || applyCalls != 2 {
		t.Fatalf("retry operation = %+v calls=%d", retried, applyCalls)
	}
	stillFailed, err := svc.GetOperation(ctx, failed.OperationID)
	if err != nil || stillFailed.State != OperationFailed {
		t.Fatalf("historical failed operation = %+v err=%v", stillFailed, err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Capture.ApplyState != ApplyApplied || *snapshot.Capture.AppliedRevision != 2 || len(snapshot.Summary.FailedSections) != 0 {
		t.Fatalf("capture after retry = %+v summary=%+v", snapshot.Capture, snapshot.Summary)
	}
}

func TestRevertToAppliedValuesCompletesWithoutRuntimeCall(t *testing.T) {
	ctx := context.Background()
	applyCalls := 0
	shouldFail := false
	svc, _ := newSeededSettingsService(t, Hooks{
		ApplyCaptureHotFunc: func(_ context.Context, _ CaptureSettings) error {
			applyCalls++
			if shouldFail {
				return errors.New("fail")
			}
			return nil
		},
	}, nil)
	shouldFail = true
	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":128,"warn_percent":60,"degrade_percent":90}`, "revert-fail", 1)); err != nil {
		t.Fatalf("failing update: %v", err)
	}
	if applyCalls != 1 {
		t.Fatalf("apply calls = %d", applyCalls)
	}

	reverted, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":128,"warn_percent":80,"degrade_percent":90}`, "revert-ok", 2))
	if err != nil {
		t.Fatalf("revert update: %v", err)
	}
	if reverted.State != OperationApplied || reverted.DesiredRevision != 3 || len(reverted.ChangedFields) != 0 || applyCalls != 1 {
		t.Fatalf("revert operation = %+v calls=%d", reverted, applyCalls)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *snapshot.Capture.DesiredRevision != 3 || *snapshot.Capture.AppliedRevision != 3 || snapshot.Capture.ApplyState != ApplyApplied {
		t.Fatalf("capture after revert = %+v", snapshot.Capture)
	}
}

func TestConnectivityProbeAggregationAndValidation(t *testing.T) {
	ctx := context.Background()
	seed := settingsTestSeed(nil)
	repo := NewMemoryRepository()
	if err := repo.MigrateAndSeed(ctx, seed); err != nil {
		t.Fatal(err)
	}
	var seen []string
	tester := connectivityTesterFunc(func(_ context.Context, endpoints []string) []EndpointConnectivityResult {
		seen = append([]string(nil), endpoints...)
		latencyOne := 2.0
		latencyTwo := 7.0
		return []EndpointConnectivityResult{
			{Endpoint: "ignored-one", State: ConnectivityReachable, LatencyMS: &latencyOne},
			{Endpoint: "ignored-two", State: ConnectivityReachable, LatencyMS: &latencyTwo},
		}
	})
	svc := NewService(repo, seed, nil, tester)
	svc.now = func() time.Time { return settingsTestNow }

	result, err := svc.ConnectivityTest(ctx, []string{"10.0.0.1", "broker.example"})
	if err != nil {
		t.Fatalf("connectivity test: %v", err)
	}
	if !reflect.DeepEqual(seen, []string{"10.0.0.1:9092", "broker.example:9092"}) {
		t.Fatalf("probed endpoints = %v", seen)
	}
	if result.State != ConnectivityReachable || result.LatencyMS == nil || *result.LatencyMS != 7.0 || result.LastError != nil {
		t.Fatalf("aggregate = %+v", result)
	}
	if len(result.Results) != 2 || result.Results[0].Endpoint != "10.0.0.1:9092" || result.Results[1].Endpoint != "broker.example:9092" {
		t.Fatalf("per-endpoint results = %+v", result.Results)
	}

	svc.ConfigureRuntime(nil, connectivityTesterFunc(func(_ context.Context, _ []string) []EndpointConnectivityResult {
		return []EndpointConnectivityResult{
			{Endpoint: "a", State: ConnectivityUnreachable, LatencyMS: ptrFloat(99), LastError: nil},
			{Endpoint: "b", State: ConnectivityReachable, LatencyMS: ptrFloat(3)},
		}
	}))
	failed, err := svc.ConnectivityTest(ctx, []string{"10.0.0.1", "10.0.0.2"})
	if err != nil {
		t.Fatalf("failure aggregation: %v", err)
	}
	if failed.State != ConnectivityUnreachable || failed.LatencyMS != nil || failed.LastError == nil || failed.LastError.Code != "kafka_handshake_failed" {
		t.Fatalf("failed aggregate = %+v", failed)
	}
	if failed.Results[0].LatencyMS != nil || failed.Results[0].LastError == nil {
		t.Fatalf("failed endpoint result = %+v", failed.Results[0])
	}

	if _, err := svc.ConnectivityTest(ctx, []string{"http://10.0.0.1"}); err == nil {
		t.Fatal("invalid broker accepted by connectivity test")
	} else {
		var inputErr *InputError
		if !errors.As(err, &inputErr) || inputErr.Status != 422 || inputErr.Field != "kafka_brokers[0]" {
			t.Fatalf("invalid broker error = %#v", err)
		}
	}

	withoutTester := NewService(repo, seed, nil, nil)
	if _, err := withoutTester.ConnectivityTest(ctx, []string{"10.0.0.1"}); !errors.Is(err, ErrConnectivityUnavailable) {
		t.Fatalf("missing tester error = %v", err)
	}
	svc.ConfigureRuntime(nil, connectivityTesterFunc(func(context.Context, []string) []EndpointConnectivityResult {
		return nil
	}))
	if _, err := svc.ConnectivityTest(ctx, []string{"10.0.0.1"}); !errors.Is(err, ErrConnectivityUnavailable) {
		t.Fatalf("short tester response error = %v", err)
	}
}

func TestSnapshotRejectsFutureSchemaAndCorruptRows(t *testing.T) {
	ctx := context.Background()
	seed := settingsTestSeed(nil)
	repo := NewMemoryRepository()
	if err := repo.MigrateAndSeed(ctx, seed); err != nil {
		t.Fatal(err)
	}
	svc := NewService(repo, seed, nil, nil)

	repo.mu.Lock()
	repo.state.schemaVersion = SettingsSchemaVersion + 1
	repo.mu.Unlock()
	if _, err := svc.Snapshot(ctx); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("future schema snapshot error = %v", err)
	}

	repo.mu.Lock()
	repo.state.schemaVersion = SettingsSchemaVersion
	record := repo.state.categories[CategoryCapture]
	record.DesiredJSON = []byte(`{"ring_mib":1}`)
	repo.state.categories[CategoryCapture] = record
	repo.mu.Unlock()
	if _, err := svc.Snapshot(ctx); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("corrupt row snapshot error = %v", err)
	}
}

type connectivityTesterFunc func(context.Context, []string) []EndpointConnectivityResult

func (f connectivityTesterFunc) Test(ctx context.Context, endpoints []string) []EndpointConnectivityResult {
	return f(ctx, endpoints)
}

func ptrFloat(value float64) *float64 { return &value }

func stringContains(haystack, needle string) bool {
	for index := 0; index+len(needle) <= len(haystack); index++ {
		if haystack[index:index+len(needle)] == needle {
			return true
		}
	}
	return false
}
