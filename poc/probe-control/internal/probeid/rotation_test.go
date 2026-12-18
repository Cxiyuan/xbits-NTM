package probeid

import (
	"testing"
	"time"
)

func approvedBinding(t *testing.T, probeID string, epoch int64, at time.Time) (KeyPair, Binding) {
	t.Helper()
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBinding(probeID, kp, epoch, at)
	if err != nil {
		t.Fatal(err)
	}
	b.Status = BindingApproved
	b.ApprovedAt = formatTimestamp(at)
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	return kp, b
}

func TestRotationOverlapAtLeast30Days(t *testing.T) {
	_, previous := approvedBinding(t, "probe-1", 1, testNow)
	_, next := approvedBinding(t, "probe-1", 2, testNow.Add(time.Minute))
	plan, err := NewRotationPlan(previous, next, testNow.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	wantOverlap := testNow.Add(time.Minute).Add(MinRotationOverlap)
	if !plan.OverlapEnd.Equal(wantOverlap) {
		t.Fatalf("overlap = %s, want %s", plan.OverlapEnd, wantOverlap)
	}
	firstSuccess := testNow.Add(time.Hour)
	if got := plan.EndRotationEarly(firstSuccess); !got.Equal(firstSuccess) {
		t.Fatalf("first-success end = %s, want %s", got, firstSuccess)
	}
	if got := plan.EndRotationEarly(time.Time{}); !got.Equal(wantOverlap) {
		t.Fatalf("no-first-success end = %s, want %s", got, wantOverlap)
	}
	rotated, err := ApplyRotation(plan, firstSuccess)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.RetireAfter != formatTimestamp(firstSuccess) {
		t.Fatalf("retire_after = %s", rotated.RetireAfter)
	}
	if rotated.CanUse(firstSuccess.Add(time.Second)) {
		t.Fatal("retired previous key still usable")
	}
	if !next.CanUse(firstSuccess.Add(time.Second)) {
		t.Fatal("new key not usable")
	}
}

func TestRotationRejectsSameKeyAndOlderEpoch(t *testing.T) {
	_, previous := approvedBinding(t, "probe-1", 2, testNow)
	if _, err := NewRotationPlan(previous, previous, testNow); CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("same key code = %q", CodeOf(err))
	}
	_, older := approvedBinding(t, "probe-1", 1, testNow)
	if _, err := NewRotationPlan(previous, older, testNow); CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("older epoch code = %q", CodeOf(err))
	}
}

func revocationPayload() RevocationRequest {
	return RevocationRequest{
		Schema:           SchemaRevocation,
		ProbeID:          "probe-1",
		KeyID:            "key-1",
		ReasonCode:       "key_compromise",
		RequestedBy:      "operator-a",
		ApprovedBy:       "operator-b",
		RequestedAt:      formatTimestamp(testNow.Add(-time.Minute)),
		ApprovedAt:       formatTimestamp(testNow),
		EndRotationEarly: true,
	}
}

func TestSignedRevocationRequiresDualApproval(t *testing.T) {
	payload := revocationPayload()
	payload.ApprovedBy = payload.RequestedBy
	if err := payload.Validate(testNow, 300*time.Second); CodeOf(err) != CodeRevocationInvalid {
		t.Fatalf("same approver code = %q", CodeOf(err))
	}
	payload = revocationPayload()
	payload.ReasonCode = "made_up"
	if err := payload.Validate(testNow, 300*time.Second); CodeOf(err) != CodeRevocationInvalid {
		t.Fatalf("reason code = %q", CodeOf(err))
	}
}

func TestSignedRevocationVerifyAndApply(t *testing.T) {
	platformKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	payload := revocationPayload()
	_, binding := approvedBinding(t, "probe-1", 1, testNow)
	payload.KeyID = binding.KeyID
	signed, err := SignRevocation(platformKey.PrivateKey(), payload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySignedRevocation(signed, platformKey.PublicKey(), testNow, 300*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := ApplyRevocation(binding, verified, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.Status != BindingRevoked || revoked.RevokedAt == "" {
		t.Fatalf("revoked = %+v", revoked)
	}
	// Tampering the signed payload must be rejected: only a signed revocation
	// object can drive revocation.
	signed.Payload.ReasonCode = "operator_request"
	if _, err := VerifySignedRevocation(signed, platformKey.PublicKey(), testNow, 300*time.Second); CodeOf(err) != CodeSignatureInvalid {
		t.Fatalf("tamper code = %q", CodeOf(err))
	}
}

func TestRotationOldApproved31DaysGetsFresh30DayOverlap(t *testing.T) {
	now := testNow
	_, previous := approvedBinding(t, "probe-1", 1, now.Add(-31*24*time.Hour))
	_, next := approvedBinding(t, "probe-1", 2, now)
	plan, err := NewRotationPlan(previous, next, now)
	if err != nil {
		t.Fatal(err)
	}
	want := now.Add(MinRotationOverlap)
	if !plan.OverlapEnd.Equal(want) {
		t.Fatalf("overlap = %s, want %s", plan.OverlapEnd, want)
	}
	rotated, err := ApplyRotation(plan, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if rotated.RetireAfter != formatTimestamp(want) {
		t.Fatalf("retire_after = %s, want %s", rotated.RetireAfter, formatTimestamp(want))
	}
	if previous.RetireAfter != "" {
		t.Fatal("failed/apply path mutated the old binding in memory")
	}
}

func TestRotationFailureDoesNotChangeOldBinding(t *testing.T) {
	_, previous := approvedBinding(t, "probe-1", 1, testNow)
	_, next := approvedBinding(t, "probe-1", 2, testNow.Add(time.Minute))
	bad := RotationPlan{Previous: previous, Next: previous, OverlapEnd: testNow.Add(MinRotationOverlap)}
	if _, err := ApplyRotation(bad, time.Time{}); CodeOf(err) != CodeRotationInvalid {
		t.Fatalf("code = %q", CodeOf(err))
	}
	if previous.RetireAfter != "" {
		t.Fatal("failed rotation changed the old binding")
	}
	_ = next
}

func TestRotationWindowSettlementThreeCases(t *testing.T) {
	rotationStart := testNow
	_, previous := approvedBinding(t, "probe-1", 1, rotationStart.Add(-31*24*time.Hour))
	_, next := approvedBinding(t, "probe-1", 2, rotationStart)
	plan, err := NewRotationPlan(previous, next, rotationStart)
	if err != nil {
		t.Fatal(err)
	}
	capEnd := rotationStart.Add(MinRotationOverlap)

	t.Run("old key approved 31 days ago gets full 30 days", func(t *testing.T) {
		out, err := plan.Settle(rotationStart, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if out.Previous.RetireAfter != formatTimestamp(capEnd) {
			t.Fatalf("retire_after = %s, want %s", out.Previous.RetireAfter, formatTimestamp(capEnd))
		}
		if out.ReEnrollRequired {
			t.Fatal("re-enroll before the cap")
		}
	})

	t.Run("first new-key success retires old key immediately", func(t *testing.T) {
		first := rotationStart.Add(time.Hour)
		out, err := plan.Settle(first, first)
		if err != nil {
			t.Fatal(err)
		}
		if out.Previous.RetireAfter != formatTimestamp(first) {
			t.Fatalf("retire_after = %s, want %s", out.Previous.RetireAfter, formatTimestamp(first))
		}
		if out.ReEnrollRequired || !out.Next.Approved() {
			t.Fatal("first success must keep the new key approved")
		}
	})

	t.Run("no success at cap retires old key and requires re-enroll", func(t *testing.T) {
		out, err := plan.Settle(capEnd, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if out.Previous.RetireAfter != formatTimestamp(capEnd) {
			t.Fatalf("retire_after = %s, want cap %s", out.Previous.RetireAfter, formatTimestamp(capEnd))
		}
		if out.Previous.RetireAfter == formatTimestamp(capEnd.Add(-MinRotationOverlap)) {
			t.Fatal("retire_after was rewritten to now")
		}
		if !out.ReEnrollRequired || out.Next.Status != BindingPending || out.Next.ApprovedAt != "" {
			t.Fatalf("new key did not return to re-enroll: %+v", out)
		}
	})

	t.Run("failure does not change old binding", func(t *testing.T) {
		bad := RotationPlan{Previous: previous, Next: previous, OverlapEnd: capEnd}
		if _, err := bad.Settle(rotationStart, time.Time{}); CodeOf(err) != CodeRotationInvalid {
			t.Fatalf("code = %q", CodeOf(err))
		}
		if previous.RetireAfter != "" {
			t.Fatal("failed Settle changed the old binding")
		}
	})
}
