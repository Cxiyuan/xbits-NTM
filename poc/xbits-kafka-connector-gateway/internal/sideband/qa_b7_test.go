package sideband

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestB7RuntimePairerContractCounterNamesAndStructuredAudit(t *testing.T) {
	pairer, err := NewRuntimePairer(50*time.Millisecond, 2001, []string{"rec-01"})
	if err != nil {
		t.Fatal(err)
	}
	var audited []AttestAudit
	var auditMu sync.Mutex
	pairer.SetOnAudit(func(audit AttestAudit) {
		auditMu.Lock()
		audited = append(audited, audit)
		auditMu.Unlock()
	})
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	// Trigger all runtime-pairer branches.
	timeoutCh := pairer.Register("conn-1", "corr-timeout", true, "suricata", "alert", base)
	pairer.Expire(base.Add(51 * time.Millisecond))
	<-timeoutCh
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-timeout", "captured", nil, nil)}, base.Add(52*time.Millisecond))
	dupCh := pairer.Register("conn-1", "corr-dup", true, "suricata", "alert", base)
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-dup", "captured", nil, nil)}, base.Add(10*time.Millisecond))
	<-dupCh
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-dup", "captured", nil, nil)}, base.Add(11*time.Millisecond))
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-orphan", "captured", nil, nil)}, base.Add(12*time.Millisecond))
	forgedCh := pairer.Register("conn-1", "corr-forged", true, "suricata", "alert", base)
	_ = forgedCh
	pairer.Deliver(AttestStep{PeerUID: 9999, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-forged", "captured", nil, nil)}, base.Add(13*time.Millisecond))
	pairer.Register("conn-1", "corr-wrong", true, "suricata", "alert", base)
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-2", "corr-wrong", "captured", nil, nil)}, base.Add(14*time.Millisecond))
	rejCh := pairer.Register("conn-1", "corr-rejected", true, "suricata", "alert", base)
	rejected := CaptureAttest{
		Schema: AttestSchemaV1, TransportConnectionID: "conn-1", CorrelationID: "corr-rejected",
		Disposition: "rejected", OutcomeCode: "CAPTURE_ATTEST_REJECTED", Accepted: false,
		PairedAt: "2026-12-14T10:00:01.000Z", Detail: strPtr("rejected"), AuditReceipt: "audit:rec:1",
	}
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: rejected}, base.Add(15*time.Millisecond))
	<-rejCh
	pairer.Deliver(AttestStep{PeerUID: 2001, Binding: "rec-01", Attest: validAcceptedAttest("conn-1", "corr-rejected", "captured", nil, nil)}, base.Add(16*time.Millisecond))

	counters := pairer.Snapshot().Counters
	for name, want := range map[string]int64{
		"accepted":                              1,
		"capture_attest_timeout_total":          1,
		"late_capture_attest_total":             1,
		"capture_attest_duplicate_total":        1,
		"capture_attest_orphan_total":           1,
		"capture_attest_forged_total":           1,
		"capture_attest_wrong_connection_total": 1,
		"capture_attest_rejected_total":         1,
		"capture_attest_unknown_rejected_total": 1,
	} {
		if counters[name] != want {
			t.Fatalf("contract counter %s=%d want %d (all=%v)", name, counters[name], want, counters)
		}
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		auditMu.Lock()
		count := len(audited)
		auditMu.Unlock()
		if count >= 8 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	auditMu.Lock()
	gotAudits := append([]AttestAudit(nil), audited...)
	auditMu.Unlock()
	if len(gotAudits) == 0 {
		t.Fatal("SetOnAudit callback received no structured audits")
	}
	for _, audit := range gotAudits {
		if audit.Schema != "xbits.capture.attest.audit.v1" || audit.AuditID == "" || audit.Counter == "" {
			t.Fatalf("unstructured sideband audit: %+v", audit)
		}
		if audit.AuditReceipt != "" {
			t.Fatalf("sideband audit must not synthesize local receipt: %+v", audit)
		}
		for _, prefix := range []string{"capture_attest_", "late_capture_attest_"} {
			if len(audit.Counter) >= len(prefix) && audit.Counter[:len(prefix)] == prefix {
				goto contractChecked
			}
		}
		if audit.Counter != "accepted" {
			t.Fatalf("audit counter not contract name: %+v", audit)
		}
	contractChecked:
	}
}

func TestB7RuntimePairerAuditsBounded(t *testing.T) {
	pairer, err := NewRuntimePairer(50*time.Millisecond, 2001, []string{"rec-01"})
	if err != nil {
		t.Fatal(err)
	}
	pairer.auditLimit = 3
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 8; i++ {
		pairer.Deliver(AttestStep{
			PeerUID: 2001, Binding: "rec-01",
			Attest: validAcceptedAttest("conn-1", "corr-missing", "captured", nil, nil),
		}, base.Add(time.Duration(i)*time.Millisecond))
	}
	snapshot := pairer.Snapshot()
	if len(snapshot.Audits) != 3 || snapshot.AuditEvicted < 5 {
		t.Fatalf("runtime audits must be bounded: len=%d evicted=%d limit=%d", len(snapshot.Audits), snapshot.AuditEvicted, snapshot.AuditLimit)
	}
}

func TestB7ClientExposesVerifiedPeerCredentials(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "capture-attest.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	client, err := NewClient(socketPath, uint32(os.Getuid()), DefaultWindow)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Dial(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	uid, _, ok := client.VerifiedPeerUID()
	if !ok || uid != uint32(os.Getuid()) {
		t.Fatalf("verified peer UID=%d ok=%v want %d", uid, ok, os.Getuid())
	}
}
