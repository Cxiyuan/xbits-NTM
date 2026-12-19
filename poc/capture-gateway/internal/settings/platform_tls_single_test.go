package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The capture gateway vendors the single platform-tls module. This test fails
// closed if the vendored copy diverges from the source module, so there is no
// second hand-maintained verifier implementation.
func TestVendoredPlatformTLSCopyIsByteIdentical(t *testing.T) {
	sourceDir := filepath.Join("..", "..", "..", "platform-tls")
	vendorDir := filepath.Join("..", "..", "vendor", "github.com", "Cxiyuan", "xbits-NTM", "poc", "platform-tls")
	entries, err := os.ReadDir(sourceDir)
	if err != nil {
		t.Fatalf("read platform-tls source: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		source, err := os.ReadFile(filepath.Join(sourceDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		vendored, err := os.ReadFile(filepath.Join(vendorDir, entry.Name()))
		if err != nil {
			t.Fatalf("vendored platform-tls is missing %s: %v", entry.Name(), err)
		}
		if string(source) != string(vendored) {
			t.Fatalf("vendored platform-tls %s differs from the source module", entry.Name())
		}
	}
}
