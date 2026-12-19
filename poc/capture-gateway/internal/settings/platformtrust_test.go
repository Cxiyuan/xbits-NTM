package settings

import (
	"context"
	"errors"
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

func TestPlatformIPValidationAndPreserveOnOmit(t *testing.T) {
	for _, invalid := range []string{"platform.example", "172.16.196.77:9094", "[2001:db8::1]", "127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "::1"} {
		if issue := validatePlatformIPv4(invalid); issue == "" {
			t.Fatalf("invalid platform_ip %q was accepted", invalid)
		}
	}
	for _, valid := range []string{"172.16.196.77", "2001:db8::1"} {
		if issue := validatePlatformIPv4(valid); issue != "" {
			t.Fatalf("valid platform_ip %q rejected: %s", valid, issue)
		}
	}

	var oldIP, newIP string
	service, _ := newSeededSettingsService(t, Hooks{
		ApplyPlatformFunc: func(context.Context, []string) error { return nil },
		PlatformIPChangedFunc: func(_ context.Context, _ Principal, old, next string) error {
			oldIP, newIP = old, next
			return nil
		},
	}, nil)
	ctx := context.Background()
	if _, err := service.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1"],"platform_ip":"172.16.196.77"}`, "ip-set-1", 1)); err != nil {
		t.Fatalf("set platform_ip: %v", err)
	}
	if oldIP != "" || newIP != "172.16.196.77" {
		t.Fatalf("IP change hook old=%q new=%q", oldIP, newIP)
	}
	// A PUT without platform_ip preserves the saved value.
	if _, err := service.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.2"]}`, "ip-preserve-2", 2)); err != nil {
		t.Fatalf("preserve platform_ip: %v", err)
	}
	snapshot, err := service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.Platform.Desired == nil || snapshot.Platform.Desired.PlatformIP != "172.16.196.77" {
		t.Fatalf("desired platform_ip was not preserved: %+v", snapshot.Platform.Desired)
	}
	// Explicit clear is a trust-invalidating change.
	if _, err := service.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.2"],"platform_ip":""}`, "ip-clear-3", 3)); err != nil {
		t.Fatalf("clear platform_ip: %v", err)
	}
	if oldIP != "172.16.196.77" || newIP != "" {
		t.Fatalf("IP clear hook old=%q new=%q", oldIP, newIP)
	}
}

func TestPlatformIPExternalFailureAfterCommit(t *testing.T) {
	failIP := true
	ipCalls := 0
	brokerCalls := 0
	service, _ := newSeededSettingsService(t, Hooks{
		ApplyPlatformFunc: func(context.Context, []string) error {
			brokerCalls++
			return nil
		},
		PlatformIPChangedFunc: func(context.Context, Principal, string, string) error {
			ipCalls++
			if failIP {
				return errors.New("trust publish failed")
			}
			return nil
		},
	}, nil)
	ctx := context.Background()
	before, err := service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	beforeRevision := *before.Platform.DesiredRevision
	beforeApplied := *before.Platform.AppliedRevision
	failed, err := service.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1"],"platform_ip":"172.16.196.77"}`, "ip-fail-1", beforeRevision))
	if err != nil {
		t.Fatalf("external failure must return a FAILED operation, not an error: %v", err)
	}
	if failed.State != OperationFailed {
		t.Fatalf("external failure operation state = %s", failed.State)
	}
	afterFailure, err := service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after failure: %v", err)
	}
	if *afterFailure.Platform.DesiredRevision != beforeRevision+1 {
		t.Fatalf("committed settings desired revision = %d, want %d", *afterFailure.Platform.DesiredRevision, beforeRevision+1)
	}
	if *afterFailure.Platform.AppliedRevision != beforeApplied {
		t.Fatalf("applied revision advanced after external failure: %d -> %d", beforeApplied, *afterFailure.Platform.AppliedRevision)
	}
	if afterFailure.Platform.Desired == nil || afterFailure.Platform.Desired.PlatformIP != "172.16.196.77" {
		t.Fatalf("committed desired platform_ip missing: %+v", afterFailure.Platform.Desired)
	}
	if afterFailure.Platform.Applied != nil && afterFailure.Platform.Applied.PlatformIP == "172.16.196.77" {
		t.Fatalf("failed external apply leaked into applied: %+v", afterFailure.Platform.Applied)
	}
	if ipCalls != 1 || brokerCalls != 1 {
		t.Fatalf("call counts ip=%d broker=%d", ipCalls, brokerCalls)
	}

}

type failingCommitRepository struct {
	*memoryRepository
}

func (r *failingCommitRepository) Update(ctx context.Context, fn func(Tx) error) error {
	candidate := cloneMemoryState(r.memoryRepository.state)
	if err := fn(&memoryTx{state: &candidate, writable: true}); err != nil {
		return err
	}
	// Simulate a failed final commit: the callback ran, but nothing persisted
	// and the external effect must not have run before this point.
	return ErrStoreUnavailable
}

func TestPlatformIPCommitFailureDoesNotRunExternalEffect(t *testing.T) {
	ctx := context.Background()
	seed := settingsTestSeed(nil)
	repository := NewMemoryRepository()
	if err := repository.MigrateAndSeed(ctx, seed); err != nil {
		t.Fatalf("seed: %v", err)
	}
	ipCalls := 0
	brokerCalls := 0
	service := NewService(&failingCommitRepository{memoryRepository: repository}, seed, Hooks{
		ApplyPlatformFunc: func(context.Context, []string) error {
			brokerCalls++
			return nil
		},
		PlatformIPChangedFunc: func(context.Context, Principal, string, string) error {
			ipCalls++
			return nil
		},
	}, nil)
	service.now = func() time.Time { return settingsTestNow }
	before, err := service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if _, err := service.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1"],"platform_ip":"172.16.196.77"}`, "commit-fail-1", *before.Platform.DesiredRevision)); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("commit failure error = %v", err)
	}
	if ipCalls != 0 || brokerCalls != 0 {
		t.Fatalf("external effects ran before commit: ip=%d broker=%d", ipCalls, brokerCalls)
	}
	after, err := service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after: %v", err)
	}
	if *after.Platform.DesiredRevision != *before.Platform.DesiredRevision {
		t.Fatalf("commit failure advanced revision")
	}
}
