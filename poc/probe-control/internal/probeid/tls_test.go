package probeid

import (
	"strings"
	"testing"
)

func TestPinnedTLSConfigRequiresValidPin(t *testing.T) {
	if _, err := PinnedTLSConfig("", nil); CodeOf(err) != CodeTLSPinInvalid {
		t.Fatalf("empty pin code = %q", CodeOf(err))
	}
	if _, err := PinnedTLSConfig(strings.Repeat("z", 64), nil); CodeOf(err) != CodeTLSPinInvalid {
		t.Fatalf("bad pin code = %q", CodeOf(err))
	}
	if _, err := PinnedTLSConfig(strings.Repeat("0", 64), nil); err != nil {
		t.Fatal(err)
	}
}

func TestParseHTTPSBaseURLFixedPrefix(t *testing.T) {
	cases := []struct {
		raw  string
		ok   bool
		code Code
		path string
	}{
		{"https://platform.example", true, "", BaseControlPath},
		{"https://platform.example/v1/probe-control/v1", true, "", BaseControlPath},
		{"https://platform.example/v1/probe-control/v1/", true, "", BaseControlPath},
		{"http://platform.example/v1/probe-control/v1", false, CodeTLSRequired, ""},
		{"https://user@platform.example/v1/probe-control/v1", false, CodeTLSRequired, ""},
		{"https://platform.example/other", false, CodeConfig, ""},
		{"https://platform.example/v1/probe-control/v1?x=1", false, CodeTLSRequired, ""},
	}
	for _, tc := range cases {
		u, err := ParseHTTPSBaseURL(tc.raw)
		if tc.ok {
			if err != nil || u.Path != tc.path {
				t.Fatalf("%s: err=%v path=%v", tc.raw, err, u)
			}
			continue
		}
		if CodeOf(err) != tc.code {
			t.Fatalf("%s: code=%q want %q", tc.raw, CodeOf(err), tc.code)
		}
	}
}

func TestJoinControlPathFixedPrefix(t *testing.T) {
	path, err := JoinControlPath("/control", "probe=1")
	if err != nil {
		t.Fatal(err)
	}
	if path != BaseControlPath+"/control?probe=1" {
		t.Fatalf("path = %q", path)
	}
	for _, bad := range []string{"control", "/../x", "/control\nx"} {
		if _, err := JoinControlPath(bad, ""); err == nil {
			t.Fatalf("accepted endpoint %q", bad)
		}
	}
}
