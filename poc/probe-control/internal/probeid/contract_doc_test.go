package probeid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestControlTransportContractDocument keeps the shipped S1 contract chapter in
// sync with the implementation's frozen vocabulary.
func TestControlTransportContractDocument(t *testing.T) {
	path := filepath.Join("..", "..", "S1-CONTROL-TRANSPORT.txt")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read contract chapter: %v", err)
	}
	text := string(raw)
	for _, required := range []string{
		"/v1/probe-control/v1",
		"X-Xbits-Probe-Id",
		"X-Xbits-Key-Id",
		"X-Xbits-Timestamp",
		"X-Xbits-Request-Seq",
		"X-Xbits-Signature",
		"v1\\nMETHOD\\npath?query\\nprobe_id\\nkey_id\\ntimestamp\\nrequest_seq\\nsha256(body)",
		"Ed25519 command signatures remain",
		"enrollment token",
		"900 seconds",
		"401 and 403 are unsigned signals",
		"AC-24",
		"R18",
		"N15",
		"firewall source",
		"minimal one-key identity set",
		"s1-identity-rotation-deferred",
		"AC-13/AC-14/AC-15",
		"no remote revoke/rotate/recover",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("contract chapter is missing %q", required)
		}
	}
}
