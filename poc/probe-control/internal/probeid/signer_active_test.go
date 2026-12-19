package probeid

import (
	"net/http"
	"testing"
	"time"
)

func activeRotationFixture(t *testing.T) (KeyPair, Binding, KeyPair, Binding, RotationRecord) {
	t.Helper()
	oldKey, oldBinding := testKeyAndBinding(t)
	newKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	newBinding, err := NewBinding("probe-1", newKey, 2, testNow)
	if err != nil {
		t.Fatal(err)
	}
	newBinding.Status = BindingApproved
	newBinding.ApprovedAt = formatTimestamp(testNow)
	if err := newBinding.Validate(); err != nil {
		t.Fatal(err)
	}
	rec, err := NewRotationRecord("probe-1", oldBinding.KeyID, newBinding.KeyID, testNow)
	if err != nil {
		t.Fatal(err)
	}
	rec.Phase = RotationCommitted
	rec.CommittedAt = formatTimestamp(testNow.Add(time.Hour))
	rec.PreviousStopAt = rec.CommittedAt
	if err := rec.Validate(); err != nil {
		t.Fatal(err)
	}
	return oldKey, oldBinding, newKey, newBinding, rec
}

func TestSignerRequiresActiveKey(t *testing.T) {
	oldKey, oldBinding, newKey, newBinding, rec := activeRotationFixture(t)
	seq := testSeqStore(t)
	clock := func() time.Time { return testNow }
	if _, err := NewSignerWithRotation(oldKey, oldBinding, rec, seq, clock); CodeOf(err) != CodeKeyIDMismatch {
		t.Fatalf("retiring key signer code = %q", CodeOf(err))
	}
	if !rec.CanVerify(oldBinding.KeyID, testNow) {
		t.Fatal("retiring key must remain verifiable inside the overlap")
	}
	signer, err := NewSignerWithRotation(newKey, newBinding, rec, seq, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Sign(http.MethodGet, BaseControlPath+"/control", nil); err != nil {
		t.Fatal(err)
	}
	if current, _ := seq.Current(); current != 1 {
		t.Fatalf("active signer did not reserve once: %d", current)
	}
	signer.activeKeyID = oldBinding.KeyID
	if _, err := signer.Sign(http.MethodGet, BaseControlPath+"/control", nil); CodeOf(err) != CodeKeyIDMismatch {
		t.Fatalf("tampered active key code = %q", CodeOf(err))
	}
}

func TestVerifierRejectsRetiringKeyForNewRequest(t *testing.T) {
	oldKey, oldBinding, newKey, newBinding, rec := activeRotationFixture(t)
	seq := testSeqStore(t)
	oldVerifier := &Verifier{
		ProbeID: oldBinding.ProbeID, KeyID: oldBinding.KeyID, PublicKey: oldKey.PublicKey(),
		State: CredentialActive, Now: func() time.Time { return testNow },
		HighWater: seq, Rotation: &rec,
	}
	oldReq := Request{
		Method: http.MethodGet, PathAndQuery: BaseControlPath + "/control",
		Header: signedHeader(t, oldKey, oldBinding, http.MethodGet, BaseControlPath+"/control", testNow, 1, nil),
		TLS:    true, RemoteIP: "10.0.0.1",
	}
	if _, err := oldVerifier.Verify(oldReq); CodeOf(err) != CodeKeyIDMismatch {
		t.Fatalf("retiring key verify code = %q", CodeOf(err))
	}
	if current, _ := seq.Current(); current != 0 {
		t.Fatalf("retiring key request consumed sequence %d", current)
	}
	nextVerifier := &Verifier{
		ProbeID: newBinding.ProbeID, KeyID: newBinding.KeyID, PublicKey: newKey.PublicKey(),
		State: CredentialActive, Now: func() time.Time { return testNow },
		HighWater: seq, Rotation: &rec,
	}
	nextReq := Request{
		Method: http.MethodGet, PathAndQuery: BaseControlPath + "/control",
		Header: signedHeader(t, newKey, newBinding, http.MethodGet, BaseControlPath+"/control", testNow, 1, nil),
		TLS:    true, RemoteIP: "10.0.0.1",
	}
	if _, err := nextVerifier.Verify(nextReq); err != nil {
		t.Fatalf("active key verify: %v", err)
	}
}
