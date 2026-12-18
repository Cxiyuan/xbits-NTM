package platformtrust

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNewDerivesPinsSANsAndWindow(t *testing.T) {
	_, cert := mustCert(t, certOptions{
		ips:       []string{testPlatformIP, "10.0.0.10"},
		dnsNames:  []string{"Platform.Example.", "other.example"},
		notBefore: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(2027, 6, 18, 0, 0, 0, 0, time.UTC),
	})
	trust, err := New(testPlatformIP, cert, time.Date(2026, 12, 19, 1, 2, 3, 4, time.UTC), "operator@example")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if trust.SchemaVersion != TrustSchemaVersion {
		t.Fatalf("schema = %q", trust.SchemaVersion)
	}
	if trust.PlatformIP != testPlatformIP {
		t.Fatalf("platform ip = %q", trust.PlatformIP)
	}
	if len(trust.LeafSHA256) != 64 || len(trust.SPKISHA256) != 64 {
		t.Fatalf("pins are not 32-byte hex: %q %q", trust.LeafSHA256, trust.SPKISHA256)
	}
	wantSANs := []string{"DNS:other.example", "DNS:platform.example", "IP:10.0.0.10", "IP:" + testPlatformIP}
	if !reflect.DeepEqual(trust.SANs, wantSANs) {
		t.Fatalf("sans = %v, want %v", trust.SANs, wantSANs)
	}
	if !trust.NotBefore.Equal(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("not_before = %v", trust.NotBefore)
	}
	if !trust.NotAfter.Equal(time.Date(2027, 6, 18, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("not_after = %v", trust.NotAfter)
	}
	if trust.Actor != "operator@example" {
		t.Fatalf("actor = %q", trust.Actor)
	}
	if err := trust.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestNewRejectsMissingIPSANAndNonIPAddress(t *testing.T) {
	_, cert := mustCert(t, certOptions{ips: []string{"10.0.0.10"}})
	if _, err := New(testPlatformIP, cert, time.Now(), "tester"); !errors.Is(err, ErrSANMismatch) {
		t.Fatalf("missing IP SAN error = %v, want ErrSANMismatch", err)
	}
	if _, err := New("platform.example", cert, time.Now(), "tester"); err == nil {
		t.Fatal("hostname platform_ip must be rejected")
	}
	if _, err := New("127.0.0.1", cert, time.Now(), "tester"); err == nil {
		t.Fatal("loopback platform_ip must be rejected")
	}
	if _, err := New("0.0.0.0", cert, time.Now(), "tester"); err == nil {
		t.Fatal("unspecified platform_ip must be rejected")
	}
}

func TestValidateRejectsTampering(t *testing.T) {
	_, cert := mustCert(t, certOptions{})
	good := mustTrust(t, cert)
	cases := map[string]func(*Trust){
		"leaf pin":    func(value *Trust) { value.LeafSHA256 = strings.Repeat("a", 64) },
		"spki pin":    func(value *Trust) { value.SPKISHA256 = strings.Repeat("b", 64) },
		"der":         func(value *Trust) { value.LeafDERBase64 = base64.StdEncoding.EncodeToString([]byte("not a cert")) },
		"schema":      func(value *Trust) { value.SchemaVersion = "v0" },
		"sans":        func(value *Trust) { value.SANs = []string{"IP:10.0.0.1"} },
		"window":      func(value *Trust) { value.NotAfter = value.NotBefore.Add(-time.Hour) },
		"bound_at":    func(value *Trust) { value.BoundAt = value.NotAfter.Add(time.Hour) },
		"upper hex":   func(value *Trust) { value.LeafSHA256 = strings.ToUpper(value.LeafSHA256) },
		"short hex":   func(value *Trust) { value.SPKISHA256 = value.SPKISHA256[:63] },
		"platform IP": func(value *Trust) { value.PlatformIP = "172.16.196.077" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			broken := good
			broken.SANs = append([]string(nil), good.SANs...)
			mutate(&broken)
			if err := broken.Validate(); err == nil {
				t.Fatalf("%s tampering was accepted", name)
			}
			if _, err := broken.Encode(); err == nil {
				t.Fatalf("%s tampering encoded", name)
			}
		})
	}
}

func TestDecodeIsStrict(t *testing.T) {
	_, cert := mustCert(t, certOptions{})
	good := mustTrust(t, cert)
	data, err := good.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if _, err := Decode(data); err != nil {
		t.Fatalf("decode good: %v", err)
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	object["skip_verification"] = true
	extra, _ := json.Marshal(object)
	if _, err := Decode(extra); err == nil {
		t.Fatal("unknown field was accepted")
	}
	if _, err := Decode(append(data, []byte("\n{}")...)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
	if _, err := Decode([]byte(`{"platform_ip":"172.16.196.77"}`)); err == nil {
		t.Fatal("missing required fields were accepted")
	}
}

func TestWriteAtomicReplacesCompleteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")
	_, certA := mustCert(t, certOptions{commonName: "a"})
	trustA := mustTrust(t, certA)
	if err := WriteAtomic(path, trustA, WriteOptions{Mode: 0o640, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write A: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !loaded.SamePeer(trustA) {
		t.Fatalf("loaded trust does not match written record")
	}

	_, certB := mustCert(t, certOptions{commonName: "b"})
	trustB := mustTrust(t, certB)
	if err := WriteAtomic(path, trustB, WriteOptions{Mode: 0o640, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write B: %v", err)
	}
	loaded, err = Load(path)
	if err != nil {
		t.Fatalf("load B: %v", err)
	}
	if loaded.LeafSHA256 != trustB.LeafSHA256 {
		t.Fatalf("replacement did not take effect")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".trust-") {
			t.Fatalf("temporary file was left behind: %s", entry.Name())
		}
	}
}

func TestWriteAtomicRefusesInvalidTrust(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")
	_, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	trust.LeafSHA256 = strings.Repeat("0", 64)
	if err := WriteAtomic(path, trust, WriteOptions{}); err == nil {
		t.Fatal("invalid trust was written")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid write left a file: %v", err)
	}
}

func TestLoadMissingIsNoTrust(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("missing trust error = %v, want ErrNoTrust", err)
	}
}

func TestNoDowngradeSwitchInModule(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read module dir: %v", err)
	}
	forbidden := []string{"InsecureSkipVerify: true", "InsecureSkipVerify = true", "--insecure", "mc -k"}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, token := range forbidden {
			if strings.Contains(string(data), token) {
				t.Fatalf("%s must not contain the downgrade switch %q", name, token)
			}
		}
	}
}

func TestLeafProfileAcceptance(t *testing.T) {
	now := time.Now().UTC()
	// The owner accepted the current CA:TRUE / 99-year certificate, so the trust
	// record must accept it instead of failing closed on profile grounds.
	_, longLived := mustCert(t, certOptions{
		isCA:      true,
		notBefore: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(2125, 11, 24, 0, 0, 0, 0, time.UTC),
	})
	boundAt := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := New(testPlatformIP, longLived, boundAt, "tester"); err != nil {
		t.Fatalf("owner-accepted CA:TRUE/99y certificate rejected: %v", err)
	}
	// A certificate that cannot be its own TLS root is still refused.
	cases := map[string]certOptions{
		"expired window": {notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-24 * time.Hour)},
		"future window":  {notBefore: now.Add(24 * time.Hour), notAfter: now.Add(48 * time.Hour)},
		"no IP SAN":      {ips: []string{"10.9.8.7"}},
	}
	for name, options := range cases {
		t.Run(name, func(t *testing.T) {
			_, cert := mustCert(t, options)
			if _, err := New(testPlatformIP, cert, now, "tester"); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
}
