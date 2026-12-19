package settings

import (
	"context"
	"errors"
	gatewaytrust "github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/platformtrust"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestPlatformSnapshotProjectsReadOnlyTrust(t *testing.T) {
	ip := "172.16.196.77"
	leaf := "84a80b75d455036a2320a8df2613a97b05c6ee418afd0d3110bede62aaad95bb"
	spki := "ab" + leaf[2:]
	serial := "1f2e3d"
	actor := "operator@example"
	sans := []string{"IP:" + ip}
	notBefore := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2125, 11, 24, 0, 0, 0, 0, time.UTC)
	boundAt := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	service, _ := newSeededSettingsService(t, Hooks{
		PlatformTrustFunc: func() PlatformTrustStatus {
			return PlatformTrustStatus{
				Bound: true, PlatformIP: &ip, LeafSHA256: &leaf, SPKISHA256: &spki,
				SerialNumber: &serial, SANs: &sans, Actor: &actor,
				NotBefore: &notBefore, NotAfter: &notAfter, BoundAt: &boundAt, ProbePort: 9094,
			}
		},
	}, nil)
	snapshot, err := service.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	platform := snapshot.Platform
	if !platform.PlatformTrustBound {
		t.Fatal("bound trust was not projected")
	}
	if platform.BoundPlatformIP == nil || *platform.BoundPlatformIP != ip {
		t.Fatalf("bound_platform_ip = %v", platform.BoundPlatformIP)
	}
	if platform.PlatformTLSLeafSHA256 == nil || *platform.PlatformTLSLeafSHA256 != leaf {
		t.Fatalf("leaf = %v", platform.PlatformTLSLeafSHA256)
	}
	if platform.PlatformTLSSPKISHA256 == nil || *platform.PlatformTLSSPKISHA256 != spki {
		t.Fatalf("spki = %v", platform.PlatformTLSSPKISHA256)
	}
	if platform.PlatformTLSSANs == nil || len(*platform.PlatformTLSSANs) != 1 || (*platform.PlatformTLSSANs)[0] != "IP:"+ip {
		t.Fatalf("sans = %v", platform.PlatformTLSSANs)
	}
	if platform.PlatformTLSBoundAt == nil || !platform.PlatformTLSBoundAt.Equal(boundAt) {
		t.Fatalf("bound_at = %v", platform.PlatformTLSBoundAt)
	}
	if platform.PlatformTLSProbePort != 9094 {
		t.Fatalf("probe port = %d", platform.PlatformTLSProbePort)
	}
	for _, field := range platform.FieldStates {
		if field.Field == "platform_ip" {
			t.Fatal("platform_ip must be absent from field_states")
		}
	}
}

func TestPlatformSnapshotUnboundTrustStaysNull(t *testing.T) {
	service, _ := newSeededSettingsService(t, Hooks{}, nil)
	snapshot, err := service.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	platform := snapshot.Platform
	if platform.PlatformTrustBound || platform.BoundPlatformIP != nil || platform.PlatformTLSLeafSHA256 != nil {
		t.Fatalf("unbound trust projection = %+v", platform)
	}
	if platform.PlatformTLSProbePort != 9094 {
		t.Fatalf("default probe port = %d", platform.PlatformTLSProbePort)
	}
}

func TestSettingsStoreReadableAfterPlatformIPSave(t *testing.T) {
	ctx := context.Background()
	service, repo := newSeededSettingsService(t, Hooks{
		ApplyPlatformFunc: func(context.Context, []string) error { return nil },
	}, nil)
	if _, err := service.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1"]}`, "ip-save-1", 1)); err != nil {
		t.Fatalf("broker update: %v", err)
	}
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "settings")
	if err := os.Mkdir(settingsDir, 0o750); err != nil {
		t.Fatalf("settings dir: %v", err)
	}
	trustSvc, err := gatewaytrust.NewService(gatewaytrust.Options{
		TrustPath:      filepath.Join(dir, "trust.json"),
		IntentPath:     filepath.Join(dir, "apply.json"),
		SettingsIPPath: filepath.Join(settingsDir, "platform-ip"),
		StatePath:      filepath.Join(settingsDir, "state"),
		LastApplyPath:  filepath.Join(dir, "last-apply.json"),
	})
	if err != nil {
		t.Fatalf("trust service: %v", err)
	}
	if err := trustSvc.SaveSettingsIP(ctx, "operator", "172.16.196.77"); err != nil {
		t.Fatalf("save platform_ip: %v", err)
	}
	if _, err := service.Snapshot(ctx); err != nil {
		t.Fatalf("settings store unreadable after platform_ip save: %v", err)
	}
	// A fresh Service over the same repository simulates a restart.
	restarted := NewService(repo, settingsTestSeed(nil), Hooks{}, nil)
	restarted.now = func() time.Time { return settingsTestNow }
	if _, err := restarted.Snapshot(ctx); err != nil {
		t.Fatalf("settings store unreadable after restart: %v", err)
	}
}

func TestLegacyPlatformIPKeyIsStrippedBeforeParseAndAudited(t *testing.T) {
	ctx := context.Background()
	seed := settingsTestSeed(nil)
	repo := NewMemoryRepository()
	if err := repo.MigrateAndSeed(ctx, seed); err != nil {
		t.Fatalf("seed: %v", err)
	}
	legacy := []byte(`{"kafka_brokers":["10.0.0.1:9092"],"platform_ip":"172.16.196.77"}`)
	repo.state.fieldStates[CategoryPlatform] = []fieldStateRecord{{Field: "kafka_brokers", ApplyMode: ApplyHot, ApplyState: ApplyApplied}}
	repo.state.categories[CategoryPlatform] = categoryRecord{
		Category:        CategoryPlatform,
		DesiredRevision: i64(1),
		AppliedRevision: i64(1),
		Source:          src(SourceMySQL),
		DesiredJSON:     legacy,
		AppliedJSON:     legacy,
		UpdatedAt:       &settingsTestNow,
		AppliedAt:       &settingsTestNow,
	}
	legacyAudits := 0
	service := NewService(repo, seed, Hooks{
		PlatformLegacyKeyIgnoredFunc: func(context.Context) { legacyAudits++ },
	}, nil)
	service.now = func() time.Time { return settingsTestNow }
	snapshot, err := service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot with legacy key must stay readable: %v", err)
	}
	if snapshot.Platform.Desired == nil || !reflect.DeepEqual(snapshot.Platform.Desired.KafkaBrokers, []string{"10.0.0.1:9092"}) {
		t.Fatalf("legacy desired = %+v", snapshot.Platform.Desired)
	}
	if legacyAudits != 1 {
		t.Fatalf("legacy key audit calls = %d, want 1", legacyAudits)
	}
	// Unknown keys still fail closed.
	record := repo.state.categories[CategoryPlatform]
	record.DesiredJSON = []byte(`{"kafka_brokers":["10.0.0.1:9092"],"unknown":"x"}`)
	repo.state.categories[CategoryPlatform] = record
	if _, err := service.Snapshot(ctx); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("unknown key error = %v", err)
	}
}

func i64(value int64) *int64                   { return &value }
func src(value SettingsSource) *SettingsSource { return &value }
