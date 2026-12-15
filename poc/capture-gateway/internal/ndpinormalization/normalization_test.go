package ndpinormalization

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	defaultConfigSHA  = "b1556cad35b780414798d624ff1f5d4fa4765c16369d75f4f3a272ca227cea08"
	changedConfigSHA  = "b69fc9190c353316c20111ff711b1e8598895cff9eead4c62ce92f39ca5e8ebf"
	exporterConfigSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func TestConfigEncodeDecodeAndSHA256(t *testing.T) {
	cfg := Config{JA3SFingerprintEnabled: true, JA4CFingerprintEnabled: true, TLSMaxBlocks: 0}
	if got := cfg.SHA256(); got != defaultConfigSHA {
		t.Fatalf("default SHA256 = %s, want %s", got, defaultConfigSHA)
	}
	want := "schema=xbits.ndpi.normalization.v1\n" +
		"ja3s_fingerprint_enabled=true\n" +
		"ja4c_fingerprint_enabled=true\n" +
		"tls_max_blocks=0\n" +
		"config_sha256=" + defaultConfigSHA + "\n"
	if got := string(cfg.Encode()); got != want {
		t.Fatalf("default snapshot = %q, want %q", got, want)
	}
	decoded, digest, err := Decode(cfg.Encode())
	if err != nil {
		t.Fatalf("decode default snapshot: %v", err)
	}
	if decoded != cfg || digest != defaultConfigSHA {
		t.Fatalf("decoded = %+v sha=%s, want %+v/%s", decoded, digest, cfg, defaultConfigSHA)
	}

	changed := Config{JA3SFingerprintEnabled: false, JA4CFingerprintEnabled: true, TLSMaxBlocks: 32}
	if got := changed.SHA256(); got != changedConfigSHA {
		t.Fatalf("changed SHA256 = %s, want %s", got, changedConfigSHA)
	}
	decoded, digest, err = Decode(changed.Encode())
	if err != nil {
		t.Fatalf("decode changed snapshot: %v", err)
	}
	if decoded != changed || digest != changedConfigSHA {
		t.Fatalf("decoded changed = %+v sha=%s", decoded, digest)
	}
}

func TestDecodeRejectsMalformedSnapshots(t *testing.T) {
	valid := string((Config{JA3SFingerprintEnabled: true, JA4CFingerprintEnabled: true}).Encode())
	mismatched := strings.Replace(valid, defaultConfigSHA, strings.Repeat("0", 64), 1)
	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "empty", raw: []byte{}},
		{name: "too large", raw: bytes.Repeat([]byte("a"), MaxConfigBytes+1)},
		{name: "missing final LF", raw: []byte(valid[:len(valid)-1])},
		{name: "CRLF", raw: []byte(strings.ReplaceAll(valid, "\n", "\r\n"))},
		{name: "wrong schema", raw: []byte(strings.Replace(valid, "xbits.ndpi.normalization.v1", "xbits.ndpi.normalization.v2", 1))},
		{name: "extra line", raw: []byte(valid + "extra=1\n")},
		{name: "wrong ja3s bool", raw: []byte(strings.Replace(valid, "ja3s_fingerprint_enabled=true", "ja3s_fingerprint_enabled=TRUE", 1))},
		{name: "wrong tls key", raw: []byte(strings.Replace(valid, "tls_max_blocks=0", "tls_blocks=0", 1))},
		{name: "leading zero", raw: []byte(strings.Replace(valid, "tls_max_blocks=0", "tls_max_blocks=00", 1))},
		{name: "negative blocks", raw: []byte(strings.Replace(valid, "tls_max_blocks=0", "tls_max_blocks=-1", 1))},
		{name: "blocks above max", raw: []byte(strings.Replace(valid, "tls_max_blocks=0", "tls_max_blocks=257", 1))},
		{name: "uppercase hash", raw: []byte(strings.Replace(valid, defaultConfigSHA, strings.ToUpper(defaultConfigSHA), 1))},
		{name: "short hash", raw: []byte(strings.Replace(valid, defaultConfigSHA, defaultConfigSHA[:63], 1))},
		{name: "hash mismatch", raw: []byte(mismatched)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Decode(tc.raw); err == nil {
				t.Fatalf("Decode accepted %s", tc.name)
			}
		})
	}
}

func TestApplyIsAtomicAndPreservesReceiptOnlyWhenUnchanged(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "ndpi-normalization.conf")
	receiptPath := filepath.Join(dir, "ndpi-normalization.receipt.json")
	cfg := Config{JA3SFingerprintEnabled: true, JA4CFingerprintEnabled: true, TLSMaxBlocks: 0}

	if err := Apply(configPath, receiptPath, cfg); err != nil {
		t.Fatalf("apply default snapshot: %v", err)
	}
	raw, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(raw, cfg.Encode()) {
		t.Fatalf("snapshot = %q err=%v, want %q", raw, err, cfg.Encode())
	}
	if err := WriteReceipt(receiptPath, Receipt{
		Schema:                 ReceiptSchema,
		JA3SFingerprintEnabled: cfg.JA3SFingerprintEnabled,
		JA4CFingerprintEnabled: cfg.JA4CFingerprintEnabled,
		TLSMaxBlocks:           cfg.TLSMaxBlocks,
		ConfigSHA256:           cfg.SHA256(),
		ExporterConfigSHA256:   exporterConfigSHA,
	}); err != nil {
		t.Fatalf("write receipt: %v", err)
	}
	if err := Apply(configPath, receiptPath, cfg); err != nil {
		t.Fatalf("reapply unchanged snapshot: %v", err)
	}
	if _, err := os.Stat(receiptPath); err != nil {
		t.Fatalf("unchanged snapshot removed receipt: %v", err)
	}

	changed := Config{JA3SFingerprintEnabled: false, JA4CFingerprintEnabled: false, TLSMaxBlocks: 64}
	if err := Apply(configPath, receiptPath, changed); err != nil {
		t.Fatalf("apply changed snapshot: %v", err)
	}
	raw, err = os.ReadFile(configPath)
	if err != nil || !bytes.Equal(raw, changed.Encode()) {
		t.Fatalf("changed snapshot = %q err=%v, want %q", raw, err, changed.Encode())
	}
	if _, err := os.Stat(receiptPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("changed snapshot kept receipt: %v", err)
	}

	// An existing corrupt snapshot must fail closed without being replaced and
	// without removing an existing receipt.
	if err := WriteReceipt(receiptPath, Receipt{
		Schema:                 ReceiptSchema,
		JA3SFingerprintEnabled: changed.JA3SFingerprintEnabled,
		JA4CFingerprintEnabled: changed.JA4CFingerprintEnabled,
		TLSMaxBlocks:           changed.TLSMaxBlocks,
		ConfigSHA256:           changed.SHA256(),
		ExporterConfigSHA256:   exporterConfigSHA,
	}); err != nil {
		t.Fatalf("rewrite receipt: %v", err)
	}
	corrupt := []byte("schema=corrupt\n")
	if err := os.WriteFile(configPath, corrupt, 0o644); err != nil {
		t.Fatalf("write corrupt snapshot: %v", err)
	}
	if err := Apply(configPath, receiptPath, cfg); err == nil {
		t.Fatal("Apply overwrote an invalid existing snapshot")
	}
	if got, _ := os.ReadFile(configPath); !bytes.Equal(got, corrupt) {
		t.Fatalf("corrupt snapshot mutated to %q", got)
	}
	if _, err := os.Stat(receiptPath); err != nil {
		t.Fatalf("failed Apply removed existing receipt: %v", err)
	}
}

func TestApplyRejectsUnsafePathsAndInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config")
	receiptPath := filepath.Join(dir, "receipt")
	valid := Config{JA3SFingerprintEnabled: true, JA4CFingerprintEnabled: true}

	if err := Apply("", receiptPath, valid); err == nil {
		t.Fatal("empty config path accepted")
	}
	if err := Apply(configPath, "", valid); err == nil {
		t.Fatal("empty receipt path accepted")
	}
	if err := Apply(configPath, receiptPath, Config{TLSMaxBlocks: MaxTLSBlocks + 1}); err == nil {
		t.Fatal("out-of-range config accepted")
	}

	if err := os.WriteFile(configPath, valid.Encode(), 0o644); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "config-link")
	if err := os.Symlink(configPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := Apply(linkPath, receiptPath, valid); err == nil {
		t.Fatal("symlink config path accepted")
	}
	if err := Apply(configPath, linkPath, valid); err == nil {
		t.Fatal("symlink receipt path accepted")
	}
	directoryPath := filepath.Join(dir, "directory")
	if err := os.Mkdir(directoryPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Apply(directoryPath, receiptPath, valid); err == nil {
		t.Fatal("directory config path accepted")
	}
	if err := Apply(configPath, directoryPath, valid); err == nil {
		t.Fatal("directory receipt path accepted")
	}
}

func TestWriteReceiptAndReadObservationFailClosed(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config")
	receiptPath := filepath.Join(dir, "receipt")
	cfg := Config{JA3SFingerprintEnabled: false, JA4CFingerprintEnabled: true, TLSMaxBlocks: 32}
	if err := Apply(configPath, receiptPath, cfg); err != nil {
		t.Fatalf("apply snapshot: %v", err)
	}
	receipt := Receipt{
		Schema:                 ReceiptSchema,
		JA3SFingerprintEnabled: cfg.JA3SFingerprintEnabled,
		JA4CFingerprintEnabled: cfg.JA4CFingerprintEnabled,
		TLSMaxBlocks:           cfg.TLSMaxBlocks,
		ConfigSHA256:           cfg.SHA256(),
		ExporterConfigSHA256:   exporterConfigSHA,
	}
	if err := WriteReceipt(receiptPath, receipt); err != nil {
		t.Fatalf("write receipt: %v", err)
	}
	observation, err := ReadObservation(configPath, receiptPath)
	if err != nil {
		t.Fatalf("read observation: %v", err)
	}
	if observation.Config != cfg || observation.ConfigSHA256 != cfg.SHA256() || observation.ExporterConfigSHA256 != exporterConfigSHA {
		t.Fatalf("observation = %+v", observation)
	}

	validRaw, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(validRaw, &decoded); err != nil {
		t.Fatal(err)
	}
	mutate := func(t *testing.T, fn func(map[string]any)) []byte {
		t.Helper()
		copyMap := make(map[string]any, len(decoded))
		for key, value := range decoded {
			copyMap[key] = value
		}
		fn(copyMap)
		raw, err := json.Marshal(copyMap)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "mismatched config value", raw: mutate(t, func(m map[string]any) { m["tls_max_blocks"] = 33 })},
		{name: "mismatched config digest", raw: mutate(t, func(m map[string]any) { m["config_sha256"] = strings.Repeat("a", 64) })},
		{name: "wrong schema", raw: mutate(t, func(m map[string]any) { m["schema"] = "wrong" })},
		{name: "unknown key", raw: mutate(t, func(m map[string]any) { m["extra"] = true })},
		{name: "uppercase exporter digest", raw: mutate(t, func(m map[string]any) { m["exporter_config_sha256"] = strings.ToUpper(exporterConfigSHA) })},
		{name: "fractional blocks", raw: mutate(t, func(m map[string]any) { m["tls_max_blocks"] = 1.5 })},
		{name: "missing key", raw: []byte(`{"schema":"xbits.ndpi.normalization.receipt.v1"}`)},
		{name: "duplicate key", raw: []byte(`{"schema":"xbits.ndpi.normalization.receipt.v1","schema":"xbits.ndpi.normalization.receipt.v1","ja3s_fingerprint_enabled":false,"ja4c_fingerprint_enabled":true,"tls_max_blocks":32,"config_sha256":"` + cfg.SHA256() + `","exporter_config_sha256":"` + exporterConfigSHA + `"}`)},
		{name: "trailing data", raw: append(append([]byte(nil), validRaw...), []byte("extra")...)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(receiptPath, tc.raw, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadObservation(configPath, receiptPath); err == nil {
				t.Fatalf("ReadObservation accepted %s", tc.name)
			}
		})
	}

	if err := os.WriteFile(receiptPath, validRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "receipt-link")
	if err := os.Symlink(receiptPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadObservation(configPath, linkPath); err == nil {
		t.Fatal("ReadObservation accepted symlink receipt")
	}
	if _, err := ReadObservation(configPath, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("ReadObservation accepted missing receipt")
	}

	invalid := []Receipt{
		{Schema: "wrong", JA3SFingerprintEnabled: true, JA4CFingerprintEnabled: true, ConfigSHA256: cfg.SHA256(), ExporterConfigSHA256: exporterConfigSHA},
		{Schema: ReceiptSchema, JA3SFingerprintEnabled: true, JA4CFingerprintEnabled: true, TLSMaxBlocks: MaxTLSBlocks + 1, ConfigSHA256: cfg.SHA256(), ExporterConfigSHA256: exporterConfigSHA},
		{Schema: ReceiptSchema, JA3SFingerprintEnabled: true, JA4CFingerprintEnabled: true, ConfigSHA256: strings.ToUpper(cfg.SHA256()), ExporterConfigSHA256: exporterConfigSHA},
		{Schema: ReceiptSchema, JA3SFingerprintEnabled: true, JA4CFingerprintEnabled: true, ConfigSHA256: cfg.SHA256(), ExporterConfigSHA256: "short"},
	}
	for _, item := range invalid {
		if err := WriteReceipt(receiptPath, item); err == nil {
			t.Fatalf("WriteReceipt accepted invalid receipt %+v", item)
		}
	}
}
