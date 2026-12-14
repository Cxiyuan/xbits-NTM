package suppress

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
)

// Draft test-only signer. Fixtures provide only a public key, so synthetic
// commands for lifecycle/capacity/idempotency tests are signed with an
// ephemeral test key generated inside the test process. No private key is
// committed.
type testSigner struct {
	keyID string
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
}

func newTestSigner(t *testing.T) *testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	return &testSigner{keyID: "ephemeral-test-key", priv: priv, pub: pub}
}

func (s *testSigner) verifier() *Verifier {
	verifier := NewVerifier()
	if err := verifier.AddPublicKey(s.keyID, s.pub); err != nil {
		panic(err)
	}
	return verifier
}

func syntheticTuple(srcPort, dstPort int) map[string]any {
	return map[string]any{
		"src_ip":   "10.0.0.10",
		"src_port": srcPort,
		"dst_ip":   "10.0.0.20",
		"dst_port": dstPort,
		"protocol": "tcp",
	}
}

func syntheticRuleTuple(suppressionID string, sid, rev uint32, srcPort, dstPort int) map[string]any {
	return map[string]any{
		"suppression_id": suppressionID,
		"unit":           "rule_tuple",
		"sid":            int(sid),
		"rev":            int(rev),
		"tuple":          syntheticTuple(srcPort, dstPort),
	}
}

func syntheticRuleGroup(suppressionID, groupID, groupSHA string, srcPort, dstPort int) map[string]any {
	return map[string]any{
		"suppression_id":    suppressionID,
		"unit":              "rule_group",
		"rule_group_id":     groupID,
		"rule_group_sha256": groupSHA,
		"tuple":             syntheticTuple(srcPort, dstPort),
	}
}

func syntheticCommandObject(signer *testSigner, op Op, requestID string, epoch, seq int64) map[string]any {
	object := map[string]any{
		"schema":                  SchemaV1,
		"request_id":              requestID,
		"op":                      string(op),
		"scope":                   map[string]any{"probe_id": "probe-review-01", "iface": "eth0", "engine": "recorder"},
		"issued_at":               "2026-12-14T10:00:00Z",
		"not_before":              "2026-12-14T10:00:00Z",
		"expires_at":              "2026-12-14T11:00:00Z",
		"ttl_s":                   3600,
		"epoch":                   epoch,
		"seq":                     seq,
		"reason_code":             "R_FALSE_POSITIVE_WEB_SCANNER",
		"analysis_conclusion_ref": "conclusion:item140:s1-review#fp-001",
		"key_id":                  signer.keyID,
		"sig_alg":                 "ed25519",
	}
	return object
}

func signSyntheticCommand(t *testing.T, signer *testSigner, object map[string]any) []byte {
	t.Helper()
	withoutSig := cloneObjectWithout(object, "sig")
	canonical, err := CanonicalJSON(withoutSig)
	if err != nil {
		t.Fatalf("canonicalize synthetic command: %v", err)
	}
	signature := ed25519.Sign(signer.priv, append([]byte(SigPrefix), canonical...))
	object["sig"] = base64.StdEncoding.EncodeToString(signature)
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatalf("marshal synthetic command: %v", err)
	}
	if _, err := ParseCommand(raw); err != nil {
		t.Fatalf("synthetic command failed schema parse: %v", err)
	}
	return raw
}

func syntheticSuppressTuple(t *testing.T, signer *testSigner, requestID string, epoch, seq int64, suppressionID string, sid, rev uint32, srcPort, dstPort int) []byte {
	t.Helper()
	object := syntheticCommandObject(signer, OpSuppress, requestID, epoch, seq)
	object["ruleset_version"] = "et-open-review-2026-12-14"
	object["ruleset_sha256"] = "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
	object["rules"] = []any{syntheticRuleTuple(suppressionID, sid, rev, srcPort, dstPort)}
	return signSyntheticCommand(t, signer, object)
}

func syntheticSuppressGroup(t *testing.T, signer *testSigner, requestID string, epoch, seq int64, suppressionID, groupID, groupSHA string, srcPort, dstPort int) []byte {
	t.Helper()
	object := syntheticCommandObject(signer, OpSuppress, requestID, epoch, seq)
	object["ruleset_version"] = "et-open-review-2026-12-14"
	object["ruleset_sha256"] = "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
	object["rules"] = []any{syntheticRuleGroup(suppressionID, groupID, groupSHA, srcPort, dstPort)}
	return signSyntheticCommand(t, signer, object)
}

func syntheticResumeAll(t *testing.T, signer *testSigner, requestID string, epoch, seq int64) []byte {
	t.Helper()
	object := syntheticCommandObject(signer, OpResumeAll, requestID, epoch, seq)
	return signSyntheticCommand(t, signer, object)
}

func syntheticRelease(t *testing.T, signer *testSigner, requestID string, epoch, seq int64, ids ...string) []byte {
	t.Helper()
	object := syntheticCommandObject(signer, OpRelease, requestID, epoch, seq)
	values := make([]any, 0, len(ids))
	for _, id := range ids {
		values = append(values, id)
	}
	object["suppression_ids"] = values
	return signSyntheticCommand(t, signer, object)
}

func newSignedTable(t *testing.T, dir string, signer *testSigner, maxEntries int, epoch, lastSeq int64, ruleset *Ruleset) *Table {
	t.Helper()
	if ruleset == nil {
		loaded, err := LoadRulesetSnapshot(readBytes(t, filepath.Join(dir, "ruleset-snapshot.json")))
		if err != nil {
			t.Fatalf("load ruleset: %v", err)
		}
		ruleset = loaded
	}
	table := NewTable(Options{
		Scope:        Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"},
		MaxEntries:   maxEntries,
		Ruleset:      ruleset,
		Verifier:     signer.verifier(),
		CurrentEpoch: epoch,
	})
	if lastSeq > 0 {
		table.ReplayGuard().LoadAppliedState(epoch, lastSeq, nil)
	}
	return table
}
