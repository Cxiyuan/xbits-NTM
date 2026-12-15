package suppress

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"
)

const fixedPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA8/ytykVg6NOM1Bh7iprtMymrhlnzQT+urG4g+P3yYn0=
-----END PUBLIC KEY-----
`

const fixedPositiveCommand = `{
  "schema": "xbits.suppress.v1",
  "request_id": "11111111-1111-4111-8111-111111111111",
  "op": "suppress",
  "scope": {
    "probe_id": "probe-review-01",
    "iface": "eth0",
    "engine": "recorder"
  },
  "issued_at": "2026-12-14T10:00:00Z",
  "not_before": "2026-12-14T10:00:00Z",
  "expires_at": "2026-12-14T11:00:00Z",
  "ttl_s": 3600,
  "epoch": 7,
  "seq": 101,
  "ruleset_version": "et-open-review-2026-12-14",
  "ruleset_sha256": "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e",
  "rules": [
    {
      "suppression_id": "22222222-2222-4222-8222-222222222222",
      "unit": "rule_tuple",
      "sid": 2100101,
      "rev": 1,
      "tuple": {
        "src_ip": "10.0.0.10",
        "src_port": 54321,
        "dst_ip": "10.0.0.20",
        "dst_port": 443,
        "protocol": "tcp"
      }
    }
  ],
  "reason_code": "R_FALSE_POSITIVE_WEB_SCANNER",
  "analysis_conclusion_ref": "conclusion:item140:s1-review#fp-001",
  "key_id": "platform-suppress-review-2026-12",
  "sig_alg": "ed25519",
  "sig": "6vAZf2Q6EWBzhGyzIa3uqi3pG0t7jg+5BQO1KK1t23rAe7hl+dv9Nl/2Up6qM5jpWYr2aKummAU56Y1poH47AA=="
}`

func TestCanonicalJSONFixedVectors(t *testing.T) {
	value, err := ParseStrictJSON([]byte(`{"b":1,"a":{"z":"x\n","y":[true,null,2]},"ü":"ok"}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	canonical, err := CanonicalJSON(value)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	want := `{"a":{"y":[true,null,2],"z":"x\n"},"b":1,"ü":"ok"}`
	if string(canonical) != want {
		t.Fatalf("canonical mismatch:\n got %s\nwant %s", canonical, want)
	}

	escaped, err := CanonicalJSON(map[string]any{"k": "\x01\t\""})
	if err != nil {
		t.Fatalf("canonicalize escape: %v", err)
	}
	if string(escaped) != `{"k":"\u0001\t\""}` {
		t.Fatalf("unexpected escape canonicalization: %s", escaped)
	}
}

func TestStrictJSONRejectsDuplicateKeysTrailingAndInvalidUTF8(t *testing.T) {
	cases := [][]byte{
		[]byte(`{"a":1,"a":2}`),
		[]byte(`{"a":{"b":1,"b":2}}`),
		[]byte(`{"a":1} trailing`),
		{0xff, 0xfe, '{', '}'},
	}
	for _, input := range cases {
		if _, err := ParseStrictJSON(input); err == nil {
			t.Fatalf("expected strict parse failure for %q", input)
		}
	}
}

func TestFixedSignatureVector(t *testing.T) {
	cmd, err := ParseCommand([]byte(fixedPositiveCommand))
	if err != nil {
		t.Fatalf("parse fixed command: %v", err)
	}
	if cmd.DigestSHA256 != "217a66fa96ae992b6a788cc2a9b2cfc314b9dc06379dc5a36bd4a9e51cfa76f9" {
		t.Fatalf("digest mismatch: %s", cmd.DigestSHA256)
	}
	verifier := NewVerifier()
	if err := verifier.LoadPublicKeyPEM(cmd.KeyID, []byte(fixedPublicKeyPEM)); err != nil {
		t.Fatalf("load key: %v", err)
	}
	if err := verifier.Verify(cmd); err != nil {
		t.Fatalf("fixed vector signature failed: %v", err)
	}

	// Unknown key_id and tampered content must fail.
	unknown := *cmd
	unknown.KeyID = "unknown-key"
	if err := verifier.Verify(&unknown); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("expected unknown key_id error, got %v", err)
	}
	badSigBytes := make([]byte, ed25519.SignatureSize)
	badSig := *cmd
	badSig.Sig = base64.StdEncoding.EncodeToString(badSigBytes)
	if err := verifier.Verify(&badSig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected bad signature error, got %v", err)
	}
	// SignatureInput must carry the required schema prefix.
	input := SignatureInput(cmd)
	if string(input[:len(SigPrefix)]) != SigPrefix {
		t.Fatalf("signature input prefix mismatch")
	}
}

func TestFixturePositiveSignaturesAndStateDigests(t *testing.T) {
	dir := fixtureDir(t)
	state := readJSON[ReplayState](t, filepath.Join(dir, "s1-review-state.json"))
	digests := make(map[string]string, len(state.AppliedRequests))
	for _, record := range state.AppliedRequests {
		digests[record.RequestID] = record.DigestSHA256
	}
	verifier := NewVerifier()
	if err := verifier.LoadPublicKeyPEM("platform-suppress-review-2026-12", readBytes(t, filepath.Join(dir, "test-only-ed25519-public.pem"))); err != nil {
		t.Fatalf("load public key: %v", err)
	}
	for _, name := range []string{
		"suppress-rule-tuple.json",
		"suppress-rule-group.json",
		"release.json",
		"resume-all.json",
	} {
		cmd, err := ParseCommand(readBytes(t, filepath.Join(dir, name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := verifier.Verify(cmd); err != nil {
			t.Fatalf("%s signature: %v", name, err)
		}
		if want, ok := digests[cmd.RequestID]; ok && want != cmd.DigestSHA256 {
			t.Fatalf("%s digest mismatch: got %s want %s", name, cmd.DigestSHA256, want)
		}
	}

	// A schema-valid signature field carrying the wrong bytes must fail verify.
	cmd, err := ParseCommand(readBytes(t, filepath.Join(dir, "suppress-rule-tuple.json")))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	cmd.Sig = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := verifier.Verify(cmd); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected invalid signature, got %v", err)
	}
}
