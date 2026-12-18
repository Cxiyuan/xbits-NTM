package settings

import (
	"context"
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
	if platform.PlatformIP == nil || *platform.PlatformIP != ip {
		t.Fatalf("platform_ip = %v", platform.PlatformIP)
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
	if platform.PlatformTrustBound || platform.PlatformIP != nil || platform.PlatformTLSLeafSHA256 != nil {
		t.Fatalf("unbound trust projection = %+v", platform)
	}
	if platform.PlatformTLSProbePort != 9094 {
		t.Fatalf("default probe port = %d", platform.PlatformTLSProbePort)
	}
}
