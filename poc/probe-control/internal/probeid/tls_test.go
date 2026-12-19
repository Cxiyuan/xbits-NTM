package probeid

import (
	"testing"
)

func TestPlatformTLSConfigRequiresPlatformIP(t *testing.T) {
	for _, value := range []string{"", "platform.example", "127.0.0.1", "::1"} {
		if _, err := PlatformTLSConfig(value); err == nil {
			t.Fatalf("invalid platform IP %q accepted", value)
		}
	}
	if _, err := PlatformTLSConfig(testPlatformIP); err != nil {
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
