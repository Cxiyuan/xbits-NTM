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

func TestPlatformIPApplyFailureHasNoSideEffects(t *testing.T) {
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
	if _, err := service.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1"],"platform_ip":"172.16.196.77"}`, "ip-fail-1", beforeRevision)); err == nil {
		t.Fatal("IP callback failure did not fail the update")
	}
	afterFailure, err := service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after failure: %v", err)
	}
	if *afterFailure.Platform.DesiredRevision != beforeRevision {
		t.Fatalf("desired revision advanced on failed IP apply: %d -> %d", beforeRevision, *afterFailure.Platform.DesiredRevision)
	}
	if afterFailure.Platform.Desired != nil && afterFailure.Platform.Desired.PlatformIP != "" {
		t.Fatalf("failed IP apply persisted platform_ip: %+v", afterFailure.Platform.Desired)
	}
	if brokerCalls != 0 {
		t.Fatalf("broker apply ran %d times after IP apply failure", brokerCalls)
	}
	failIP = false
	op, err := service.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1"],"platform_ip":"172.16.196.77"}`, "ip-ok-2", beforeRevision))
	if err != nil {
		t.Fatalf("successful IP update: %v", err)
	}
	if op.State != OperationAccepted {
		t.Fatalf("operation state = %s", op.State)
	}
	afterSuccess, err := service.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after success: %v", err)
	}
	if *afterSuccess.Platform.DesiredRevision != beforeRevision+1 || afterSuccess.Platform.Desired == nil || afterSuccess.Platform.Desired.PlatformIP != "172.16.196.77" {
		t.Fatalf("successful update did not persist revision/IP: %+v", afterSuccess.Platform)
	}
	if ipCalls != 2 || brokerCalls != 1 {
		t.Fatalf("call counts ip=%d broker=%d", ipCalls, brokerCalls)
	}
}
