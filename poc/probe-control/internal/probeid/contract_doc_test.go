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
	normalized := strings.Join(strings.Fields(text), " ")
	if !strings.Contains(normalized, "SaveBinding rejects revoked or any status outside pending/approved (rejected is readable but not writable)") {
		t.Fatal("SaveBinding writable-set wording is not machine-checkable")
	}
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
		"ID-AC-13",
		"TLS-AC-13",
		"generation_set_changed",
		"CANCELLED",
		"THREAT MODEL",
		"remote revocation",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("contract chapter is missing %q", required)
		}
	}
}
