// Package ndpinormalization owns the canonical nDPI normalization snapshot and
// the strict exporter receipt that proves the snapshot was consumed.
package ndpinormalization

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	Schema             = "xbits.ndpi.normalization.v1"
	ReceiptSchema      = "xbits.ndpi.normalization.receipt.v1"
	DefaultConfigPath  = "/run/xbits/config/ndpi-normalization.conf"
	DefaultReceiptPath = "/run/xbits/status/ndpi-normalization.receipt.json"
	MaxConfigBytes     = 4096
	MaxTLSBlocks       = 256
)

// Config is the canonical set of nDPI TLS normalization parameters consumed by
// xbits-ndpi-exporter before nDPI finalizes initialization.
type Config struct {
	JA3SFingerprintEnabled bool
	JA4CFingerprintEnabled bool
	TLSMaxBlocks           int
}

// Validate rejects values outside the frozen 0.4.0 normalization contract.
func (c Config) Validate() error {
	if c.TLSMaxBlocks < 0 || c.TLSMaxBlocks > MaxTLSBlocks {
		return fmt.Errorf("tls_max_blocks must be between 0 and %d", MaxTLSBlocks)
	}
	return nil
}

func (c Config) prefix() []byte {
	return []byte(fmt.Sprintf(
		"schema=%s\nja3s_fingerprint_enabled=%t\nja4c_fingerprint_enabled=%t\ntls_max_blocks=%d\n",
		Schema, c.JA3SFingerprintEnabled, c.JA4CFingerprintEnabled, c.TLSMaxBlocks,
	))
}

// SHA256 returns the lowercase SHA-256 digest of the four canonical parameter
// lines, including each line's terminating LF.
func (c Config) SHA256() string {
	sum := sha256.Sum256(c.prefix())
	return hex.EncodeToString(sum[:])
}

// Encode returns the canonical five-line snapshot, including the LF after the
// final hash line.
func (c Config) Encode() []byte {
	prefix := c.prefix()
	encoded := make([]byte, 0, len(prefix)+len("config_sha256=")+64+1)
	encoded = append(encoded, prefix...)
	encoded = append(encoded, "config_sha256="...)
	encoded = append(encoded, c.SHA256()...)
	encoded = append(encoded, '\n')
	return encoded
}

// Decode strictly parses a canonical snapshot and verifies the embedded hash.
func Decode(raw []byte) (Config, string, error) {
	if len(raw) == 0 || len(raw) > MaxConfigBytes {
		return Config{}, "", fmt.Errorf("normalization snapshot size must be between 1 and %d bytes", MaxConfigBytes)
	}
	if raw[len(raw)-1] != '\n' {
		return Config{}, "", errors.New("normalization snapshot must end with LF")
	}
	if bytes.IndexByte(raw, '\r') >= 0 || bytes.IndexByte(raw, 0) >= 0 {
		return Config{}, "", errors.New("normalization snapshot contains forbidden characters")
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte("\n"))
	if len(lines) != 5 {
		return Config{}, "", errors.New("normalization snapshot must contain exactly five lines")
	}
	if string(lines[0]) != "schema="+Schema {
		return Config{}, "", errors.New("normalization snapshot schema is invalid")
	}
	ja3s, err := decodeBoolLine(lines[1], "ja3s_fingerprint_enabled")
	if err != nil {
		return Config{}, "", err
	}
	ja4c, err := decodeBoolLine(lines[2], "ja4c_fingerprint_enabled")
	if err != nil {
		return Config{}, "", err
	}
	maxBlocks, err := decodeTLSBlocksLine(lines[3])
	if err != nil {
		return Config{}, "", err
	}
	const hashPrefix = "config_sha256="
	if len(lines[4]) != len(hashPrefix)+64 || !bytes.HasPrefix(lines[4], []byte(hashPrefix)) {
		return Config{}, "", errors.New("normalization snapshot config_sha256 line is invalid")
	}
	digest := string(lines[4][len(hashPrefix):])
	if !isLowerHex64(digest) {
		return Config{}, "", errors.New("normalization snapshot config_sha256 must be 64 lowercase hex characters")
	}
	prefixEnd := 0
	for index := 0; index < 4; index++ {
		offset := bytes.IndexByte(raw[prefixEnd:], '\n')
		if offset < 0 {
			return Config{}, "", errors.New("normalization snapshot line is incomplete")
		}
		prefixEnd += offset + 1
	}
	sum := sha256.Sum256(raw[:prefixEnd])
	if !bytes.Equal([]byte(digest), []byte(hex.EncodeToString(sum[:]))) {
		return Config{}, "", errors.New("normalization snapshot config_sha256 does not match its content")
	}
	cfg := Config{
		JA3SFingerprintEnabled: ja3s,
		JA4CFingerprintEnabled: ja4c,
		TLSMaxBlocks:           maxBlocks,
	}
	return cfg, digest, nil
}

func decodeBoolLine(line []byte, key string) (bool, error) {
	prefix := key + "="
	if !bytes.HasPrefix(line, []byte(prefix)) {
		return false, fmt.Errorf("normalization snapshot %s line is invalid", key)
	}
	switch string(line[len(prefix):]) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("normalization snapshot %s must be true or false", key)
	}
}

func decodeTLSBlocksLine(line []byte) (int, error) {
	const prefix = "tls_max_blocks="
	if !bytes.HasPrefix(line, []byte(prefix)) {
		return 0, errors.New("normalization snapshot tls_max_blocks line is invalid")
	}
	raw := string(line[len(prefix):])
	if raw == "" || (len(raw) > 1 && raw[0] == '0') {
		return 0, errors.New("normalization snapshot tls_max_blocks must be canonical decimal")
	}
	for index := 0; index < len(raw); index++ {
		if raw[index] < '0' || raw[index] > '9' {
			return 0, errors.New("normalization snapshot tls_max_blocks must be canonical decimal")
		}
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 || value > MaxTLSBlocks {
		return 0, fmt.Errorf("normalization snapshot tls_max_blocks must be between 0 and %d", MaxTLSBlocks)
	}
	return value, nil
}

// Receipt is the strict proof written by a running exporter after it applied
// and read back the snapshot during initialization.
type Receipt struct {
	Schema                 string `json:"schema"`
	JA3SFingerprintEnabled bool   `json:"ja3s_fingerprint_enabled"`
	JA4CFingerprintEnabled bool   `json:"ja4c_fingerprint_enabled"`
	TLSMaxBlocks           int    `json:"tls_max_blocks"`
	ConfigSHA256           string `json:"config_sha256"`
	ExporterConfigSHA256   string `json:"exporter_config_sha256"`
}

// Validate rejects a receipt that cannot be trusted as an observation.
func (r Receipt) Validate() error {
	if r.Schema != ReceiptSchema {
		return errors.New("normalization receipt schema is invalid")
	}
	if r.TLSMaxBlocks < 0 || r.TLSMaxBlocks > MaxTLSBlocks {
		return fmt.Errorf("normalization receipt tls_max_blocks must be between 0 and %d", MaxTLSBlocks)
	}
	if !isLowerHex64(r.ConfigSHA256) {
		return errors.New("normalization receipt config_sha256 must be 64 lowercase hex characters")
	}
	if !isLowerHex64(r.ExporterConfigSHA256) {
		return errors.New("normalization receipt exporter_config_sha256 must be 64 lowercase hex characters")
	}
	return nil
}

// Observation is the receipt validated against its exact config snapshot.
type Observation struct {
	Config               Config
	ConfigSHA256         string
	ExporterConfigSHA256 string
}

// WriteReceipt atomically writes a validated exporter receipt.
func WriteReceipt(receiptPath string, receipt Receipt) error {
	if strings.TrimSpace(receiptPath) == "" {
		return errors.New("normalization receipt path is required")
	}
	if err := receipt.Validate(); err != nil {
		return err
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return writeFileAtomic(receiptPath, append(encoded, '\n'), MaxConfigBytes)
}

// Apply stages the canonical snapshot for the next exporter start. A changed
// snapshot invalidates any pre-existing receipt before the atomic replacement;
// an unchanged snapshot is left untouched, including its receipt.
func Apply(configPath, receiptPath string, cfg Config) error {
	if strings.TrimSpace(configPath) == "" || strings.TrimSpace(receiptPath) == "" {
		return errors.New("normalization config and receipt paths are required")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	encoded := cfg.Encode()
	if _, err := validateRegularTarget(receiptPath); err != nil {
		return err
	}
	exists, err := validateRegularTarget(configPath)
	if err != nil {
		return err
	}
	if exists {
		current, err := readFileStrict(configPath, MaxConfigBytes)
		if err != nil {
			return err
		}
		if _, _, err := Decode(current); err != nil {
			return fmt.Errorf("existing normalization snapshot is invalid: %w", err)
		}
		if bytes.Equal(current, encoded) {
			return nil
		}
	}
	if err := removeReceipt(receiptPath); err != nil {
		return err
	}
	return writeFileAtomic(configPath, encoded, MaxConfigBytes)
}

// ReadObservation requires a complete strict snapshot and a matching receipt.
// Any missing, corrupt, or mismatched artifact fails closed.
func ReadObservation(configPath, receiptPath string) (Observation, error) {
	if strings.TrimSpace(configPath) == "" || strings.TrimSpace(receiptPath) == "" {
		return Observation{}, errors.New("normalization config and receipt paths are required")
	}
	rawConfig, err := readFileStrict(configPath, MaxConfigBytes)
	if err != nil {
		return Observation{}, err
	}
	cfg, configSHA, err := Decode(rawConfig)
	if err != nil {
		return Observation{}, err
	}
	rawReceipt, err := readFileStrict(receiptPath, MaxConfigBytes)
	if err != nil {
		return Observation{}, err
	}
	receipt, err := decodeReceipt(rawReceipt)
	if err != nil {
		return Observation{}, err
	}
	if err := receipt.Validate(); err != nil {
		return Observation{}, err
	}
	if receipt.JA3SFingerprintEnabled != cfg.JA3SFingerprintEnabled ||
		receipt.JA4CFingerprintEnabled != cfg.JA4CFingerprintEnabled ||
		receipt.TLSMaxBlocks != cfg.TLSMaxBlocks ||
		receipt.ConfigSHA256 != configSHA {
		return Observation{}, errors.New("normalization receipt does not match the current config snapshot")
	}
	return Observation{
		Config:               cfg,
		ConfigSHA256:         configSHA,
		ExporterConfigSHA256: receipt.ExporterConfigSHA256,
	}, nil
}

func decodeReceipt(raw []byte) (Receipt, error) {
	if len(raw) == 0 || len(raw) > MaxConfigBytes {
		return Receipt{}, fmt.Errorf("normalization receipt size must be between 1 and %d bytes", MaxConfigBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	first, err := decoder.Token()
	if err != nil {
		return Receipt{}, errors.New("normalization receipt is not valid JSON")
	}
	if delimiter, ok := first.(json.Delim); !ok || delimiter != '{' {
		return Receipt{}, errors.New("normalization receipt must be a JSON object")
	}
	seen := make(map[string]struct{}, 6)
	var receipt Receipt
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return Receipt{}, errors.New("normalization receipt key is invalid")
		}
		key, ok := keyToken.(string)
		if !ok {
			return Receipt{}, errors.New("normalization receipt key must be a string")
		}
		if _, duplicate := seen[key]; duplicate {
			return Receipt{}, errors.New("normalization receipt contains a duplicate key")
		}
		seen[key] = struct{}{}
		switch key {
		case "schema":
			value, err := receiptString(decoder)
			if err != nil {
				return Receipt{}, err
			}
			receipt.Schema = value
		case "ja3s_fingerprint_enabled":
			value, err := receiptBool(decoder)
			if err != nil {
				return Receipt{}, err
			}
			receipt.JA3SFingerprintEnabled = value
		case "ja4c_fingerprint_enabled":
			value, err := receiptBool(decoder)
			if err != nil {
				return Receipt{}, err
			}
			receipt.JA4CFingerprintEnabled = value
		case "tls_max_blocks":
			value, err := receiptInt(decoder)
			if err != nil {
				return Receipt{}, err
			}
			receipt.TLSMaxBlocks = value
		case "config_sha256":
			value, err := receiptString(decoder)
			if err != nil {
				return Receipt{}, err
			}
			receipt.ConfigSHA256 = value
		case "exporter_config_sha256":
			value, err := receiptString(decoder)
			if err != nil {
				return Receipt{}, err
			}
			receipt.ExporterConfigSHA256 = value
		default:
			return Receipt{}, errors.New("normalization receipt contains an unknown key")
		}
	}
	last, err := decoder.Token()
	if err != nil {
		return Receipt{}, errors.New("normalization receipt object is incomplete")
	}
	if delimiter, ok := last.(json.Delim); !ok || delimiter != '}' {
		return Receipt{}, errors.New("normalization receipt object is incomplete")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Receipt{}, errors.New("normalization receipt contains trailing data")
	}
	if len(seen) != 6 {
		return Receipt{}, errors.New("normalization receipt is missing a required key")
	}
	return receipt, nil
}

func receiptString(decoder *json.Decoder) (string, error) {
	token, err := decoder.Token()
	if err != nil {
		return "", errors.New("normalization receipt string value is invalid")
	}
	value, ok := token.(string)
	if !ok {
		return "", errors.New("normalization receipt value must be a string")
	}
	return value, nil
}

func receiptBool(decoder *json.Decoder) (bool, error) {
	token, err := decoder.Token()
	if err != nil {
		return false, errors.New("normalization receipt boolean value is invalid")
	}
	value, ok := token.(bool)
	if !ok {
		return false, errors.New("normalization receipt value must be a boolean")
	}
	return value, nil
}

func receiptInt(decoder *json.Decoder) (int, error) {
	token, err := decoder.Token()
	if err != nil {
		return 0, errors.New("normalization receipt integer value is invalid")
	}
	number, ok := token.(json.Number)
	if !ok {
		return 0, errors.New("normalization receipt value must be an integer")
	}
	value, err := strconv.Atoi(number.String())
	if err != nil {
		return 0, errors.New("normalization receipt value must be an integer")
	}
	return value, nil
}

func isLowerHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validateRegularTarget(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("target %q must be a regular file and must not be a symlink", path)
	}
	return true, nil
}

func readFileStrict(path string, maxBytes int) (data []byte, err error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, fmt.Errorf("target %q must be a regular file and must not be a symlink", path)
	}
	if before.Size() < 0 || before.Size() > int64(maxBytes) {
		return nil, fmt.Errorf("target %q exceeds %d bytes", path, maxBytes)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := file.Close(); err == nil && closeErr != nil {
			data = nil
			err = fmt.Errorf("closing %q: %w", path, closeErr)
		}
	}()
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Size() != before.Size() {
		return nil, fmt.Errorf("target %q changed while it was being opened", path)
	}
	data, err = io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes || int64(len(data)) != before.Size() {
		return nil, fmt.Errorf("target %q changed while it was being read", path)
	}
	return data, nil
}

func removeReceipt(receiptPath string) error {
	exists, err := validateRegularTarget(receiptPath)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if err := os.Remove(receiptPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeFileAtomic(path string, data []byte, maxBytes int) error {
	if len(data) > maxBytes {
		return fmt.Errorf("target %q content exceeds %d bytes", path, maxBytes)
	}
	if _, err := validateRegularTarget(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	keep := false
	defer func() {
		_ = temporary.Close()
		if !keep {
			_ = os.Remove(temporaryName)
		}
	}()
	if _, err := temporary.Write(data); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Chmod(0o644); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if _, err := validateRegularTarget(path); err != nil {
		return err
	}
	if err := os.Rename(temporaryName, path); err != nil {
		return err
	}
	keep = true
	return nil
}
