package probeid

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCanonicalRequestExact(t *testing.T) {
	body := []byte(`{"a":1}`)
	sum := sha256.Sum256(body)
	want := strings.Join([]string{
		"v1",
		"POST",
		"/v1/probe-control/v1/control?probe=1",
		"probe-1",
		"key-1",
		"2026-12-19T03:05:43Z",
		"7",
		hex.EncodeToString(sum[:]),
	}, "\n")
	got, err := CanonicalRequest("POST", "/v1/probe-control/v1/control?probe=1", "probe-1", "key-1", testNow, 7, body)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("canonical mismatch:\n got %q\nwant %q", got, want)
	}
}

func TestCanonicalRejectsBadInputs(t *testing.T) {
	cases := []struct {
		name   string
		method string
		path   string
		seq    uint64
	}{
		{"unsupported method", "PUT", "/v1/probe-control/v1/control", 1},
		{"relative path", "GET", "control", 1},
		{"newline path", "GET", "/v1/probe-control/v1/control\nx", 1},
		{"zero seq", "GET", "/v1/probe-control/v1/control", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CanonicalRequest(tc.method, tc.path, "probe-1", "key-1", testNow, tc.seq, nil); err == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}

func TestSignAndVerifyRequestRoundTrip(t *testing.T) {
	kp, b := testKeyAndBinding(t)
	body := []byte("hello")
	headers := signedHeader(t, kp, b, http.MethodPost, BaseControlPath+"/control", testNow, 9, body)
	got, err := VerifyRequestSignature(kp.PublicKey(), http.MethodPost, BaseControlPath+"/control", headers, body)
	if err != nil {
		t.Fatal(err)
	}
	if got.RequestSeq != "9" || got.ProbeID != b.ProbeID || got.KeyID != b.KeyID {
		t.Fatalf("unexpected headers: %+v", got)
	}
	if _, err := VerifyRequestSignature(kp.PublicKey(), http.MethodPost, BaseControlPath+"/control", headers, []byte("tampered")); CodeOf(err) != CodeSignatureInvalid {
		t.Fatalf("tamper code = %q", CodeOf(err))
	}
}

func TestHeaderRejectsDuplicateAndMissing(t *testing.T) {
	h := http.Header{}
	if _, err := FromHeader(h); err == nil {
		t.Fatal("accepted missing headers")
	}
	for _, name := range []string{HeaderProbeID, HeaderKeyID, HeaderTimestamp, HeaderRequestSeq, HeaderSignature} {
		h.Set(name, "x")
	}
	h.Add(HeaderProbeID, "y")
	if _, err := FromHeader(h); err == nil {
		t.Fatal("accepted duplicate header")
	}
}

func TestTimestampFormatStable(t *testing.T) {
	if formatTimestamp(testNow) != "2026-12-19T03:05:43Z" {
		t.Fatalf("timestamp = %q", formatTimestamp(testNow))
	}
	if _, err := parseTimestamp("2026-12-19T03:05:43.1Z"); err == nil {
		t.Fatal("accepted sub-second timestamp")
	}
	_ = time.Second
}
