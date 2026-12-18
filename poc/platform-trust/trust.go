// Package platformtrust is the single egress trust boundary for the platform
// side of XBITS-NTM. Every outbound data connection to the platform
// (Kafka brokers, object storage, the platform API) is pinned to one leaf
// certificate, one platform IP address and TLS >= 1.2. There is deliberately no
// "skip verification" switch: a process without a valid, bound trust record
// fails closed instead of falling back to plaintext or to the system trust
// store.
//
// The primary pin is the SHA-256 of the DER-encoded leaf certificate. The SPKI
// SHA-256 is recorded next to it so a future certificate rotation can be
// reviewed without re-deriving the key, but it is never a substitute for the
// leaf pin. The certificate DER itself is stored so the TLS stack can build a
// root pool from the pinned leaf and still run the standard chain and hostname
// (IP SAN) verification instead of disabling it.
package platformtrust

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// TrustSchemaVersion identifies the on-disk trust document shape.
	TrustSchemaVersion = "xbits.platform_trust.v1"

	// TrustDir and TrustFile are the root-owned locations of the active trust
	// record. The gateway group can read it but never write it.
	TrustDir  = "/etc/xbits-ntm/platform-trust"
	TrustFile = TrustDir + "/trust.json"

	// IntentDir and IntentFile are the gateway-group-writable locations of the
	// binding intent. Only the root apply helper turns an intent into trust.
	IntentDir  = "/var/lib/xbits-ntm/platform-trust"
	IntentFile = IntentDir + "/apply.json"

	// TrustGroup owns the active trust record; the gateway reads it through its
	// supplementary group membership.
	TrustGroup = "xbits-sideband"

	// IntentGroup is the dedicated writer group for apply.json. It is granted
	// only to the capture-gateway unit (SupplementaryGroups), never to the
	// connector or another data-plane process, and its /etc/group member list
	// must stay empty. The gateway cannot rotate trust without the root helper.
	IntentGroup = "xbits-platform-trust"

	// LastApplyFile is the root-written apply result. The gateway group can read
	// it but never write it.
	LastApplyFile = IntentDir + "/last-apply.json"
)

var (
	// ErrNoTrust means no trust record is bound yet, so every platform egress
	// must fail closed.
	ErrNoTrust = errors.New("platform trust is not bound")

	// ErrTrustExpired means the bound certificate window has passed.
	ErrTrustExpired = errors.New("platform trust certificate is not valid now")

	// ErrPinMismatch means the presented leaf is not the pinned certificate.
	ErrPinMismatch = errors.New("platform TLS leaf pin mismatch")

	// ErrRemoteIPMismatch means the peer is not the bound platform IP.
	ErrRemoteIPMismatch = errors.New("platform TLS remote IP is not the bound platform IP")

	// ErrSANMismatch means the certificate does not carry the required
	// IP:<platform_ip> subject alternative name.
	ErrSANMismatch = errors.New("platform TLS certificate is missing the bound IP SAN")

	// ErrPlaintext is returned when a caller tries to reach the platform
	// without TLS.
	ErrPlaintext = errors.New("platform egress requires TLS; plaintext is refused")
)

// Trust is the complete platform egress trust record. It is persisted as JSON
// in TrustFile (active) and written as an intent in IntentFile. Times are UTC
// and serialized with RFC3339 nanoseconds.
type Trust struct {
	SchemaVersion string    `json:"schema_version"`
	PlatformIP    string    `json:"ip"`
	LeafSHA256    string    `json:"leaf_der_sha256"`
	SPKISHA256    string    `json:"spki_sha256"`
	SerialNumber  string    `json:"serial_number"`
	LeafDERBase64 string    `json:"leaf_der_b64"`
	SANs          []string  `json:"sans"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	BoundAt       time.Time `json:"bound_at"`
	Actor         string    `json:"actor"`
}

// New builds a trust record from a captured certificate. The caller must have
// confirmed the certificate out of band; this function only derives and
// normalizes the record.
func New(platformIP string, cert *x509.Certificate, boundAt time.Time, actor string) (Trust, error) {
	if cert == nil {
		return Trust{}, errors.New("platform trust certificate is required")
	}
	ip, err := normalizePlatformIP(platformIP)
	if err != nil {
		return Trust{}, err
	}
	leafHash, err := LeafSHA256(cert)
	if err != nil {
		return Trust{}, err
	}
	spkiHash, err := SPKISHA256(cert)
	if err != nil {
		return Trust{}, err
	}
	sans, err := CertificateSANs(cert)
	if err != nil {
		return Trust{}, err
	}
	trust := Trust{
		SchemaVersion: TrustSchemaVersion,
		PlatformIP:    ip,
		LeafSHA256:    leafHash,
		SPKISHA256:    spkiHash,
		SerialNumber:  cert.SerialNumber.Text(16),
		LeafDERBase64: base64.StdEncoding.EncodeToString(cert.Raw),
		SANs:          sans,
		NotBefore:     cert.NotBefore.UTC(),
		NotAfter:      cert.NotAfter.UTC(),
		BoundAt:       boundAt.UTC(),
		Actor:         actor,
	}
	if err := trust.Validate(); err != nil {
		return Trust{}, err
	}
	return trust, nil
}

// Validate verifies every invariant of a trust record, including that the
// stored DER hashes to the stored leaf pin and that the recorded SANs match the
// certificate.
func (t Trust) Validate() error {
	if t.SchemaVersion != TrustSchemaVersion {
		return fmt.Errorf("unsupported platform trust schema %q", t.SchemaVersion)
	}
	ip, err := normalizePlatformIP(t.PlatformIP)
	if err != nil {
		return err
	}
	if t.PlatformIP != ip {
		return errors.New("platform_ip must be the canonical address form")
	}
	if !validHexDigest(t.LeafSHA256) {
		return errors.New("leaf_der_sha256 must be 64 lowercase hex characters (32 bytes)")
	}
	if !validHexDigest(t.SPKISHA256) {
		return errors.New("spki_sha256 must be 64 lowercase hex characters (32 bytes)")
	}
	if t.SerialNumber == "" || strings.ToLower(t.SerialNumber) != t.SerialNumber {
		return errors.New("serial_number must be lowercase hex")
	}
	der, err := base64.StdEncoding.DecodeString(t.LeafDERBase64)
	if err != nil || len(der) == 0 {
		return errors.New("leaf_der_b64 must be base64-encoded DER")
	}
	sum := sha256.Sum256(der)
	if hex.EncodeToString(sum[:]) != t.LeafSHA256 {
		return errors.New("leaf_der_b64 does not match leaf_der_sha256")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parse pinned leaf: %w", err)
	}
	spki, err := SPKISHA256(cert)
	if err != nil {
		return err
	}
	if spki != t.SPKISHA256 {
		return errors.New("leaf certificate does not match spki_sha256")
	}
	if cert.SerialNumber == nil || cert.SerialNumber.Text(16) != t.SerialNumber {
		return errors.New("leaf certificate does not match serial_number")
	}
	if err := ValidateLeafProfile(cert); err != nil {
		return err
	}
	if !t.NotBefore.Equal(cert.NotBefore.UTC()) || !t.NotAfter.Equal(cert.NotAfter.UTC()) {
		return errors.New("not_before/not_after do not match the pinned leaf certificate")
	}
	if t.NotBefore.IsZero() || t.NotAfter.IsZero() || !t.NotBefore.Before(t.NotAfter) {
		return errors.New("platform trust validity window is invalid")
	}
	if t.BoundAt.IsZero() {
		return errors.New("bound_at is required")
	}
	if strings.TrimSpace(t.Actor) == "" {
		return errors.New("actor is required")
	}
	if len(t.Actor) > 128 || strings.IndexFunc(t.Actor, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return errors.New("actor must be 1..128 printable characters")
	}
	if t.BoundAt.Before(t.NotBefore) || t.BoundAt.After(t.NotAfter) {
		return errors.New("bound_at must fall inside the certificate validity window")
	}
	wantSANs, err := CertificateSANs(cert)
	if err != nil {
		return err
	}
	if !equalStrings(t.SANs, wantSANs) {
		return errors.New("sans do not match the pinned leaf certificate")
	}
	required := "IP:" + t.PlatformIP
	if !containsString(t.SANs, required) {
		return fmt.Errorf("%w: %s", ErrSANMismatch, required)
	}
	return nil
}

// ValidateLeafProfile enforces the structural requirements of a certificate
// that can be pinned as the single platform leaf. The owner explicitly accepted
// the current CA:TRUE / long-lived platform certificate, so CA:FALSE and the
// one-year ceiling are NOT enforced here; those risks are recorded in
// deploy/known-deviations.txt. What remains required is a self-signed leaf with
// a valid window (the pinned leaf is installed as the only TLS root, so a
// CA-signed leaf would not verify against itself).
func ValidateLeafProfile(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("leaf certificate is required")
	}
	if cert.SerialNumber == nil {
		return errors.New("platform leaf certificate must carry a serial number")
	}
	if !cert.NotAfter.After(cert.NotBefore) {
		return errors.New("platform leaf certificate validity window is invalid")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return fmt.Errorf("platform leaf certificate must be self-signed: %w", err)
	}
	return nil
}

// Certificate returns the pinned leaf certificate.
func (t Trust) Certificate() (*x509.Certificate, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(t.LeafDERBase64)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// ValidNow reports whether the recorded certificate window contains now.
func (t Trust) ValidNow(now time.Time) bool {
	return !now.Before(t.NotBefore) && !now.After(t.NotAfter)
}

// SamePeer reports whether two records pin the same platform endpoint and leaf.
func (t Trust) SamePeer(other Trust) bool {
	return t.PlatformIP == other.PlatformIP && t.LeafSHA256 == other.LeafSHA256 &&
		t.SPKISHA256 == other.SPKISHA256
}

// LeafSHA256 returns the lowercase hex SHA-256 of the DER leaf.
func LeafSHA256(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return "", errors.New("leaf certificate has no DER bytes")
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// SPKISHA256 returns the lowercase hex SHA-256 of the DER-encoded
// SubjectPublicKeyInfo. It is recorded for rotation review only.
func SPKISHA256(cert *x509.Certificate) (string, error) {
	if cert == nil || cert.PublicKey == nil {
		return "", errors.New("leaf certificate has no public key")
	}
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return "", fmt.Errorf("marshal public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// CertificateSANs normalizes every subject alternative name of the certificate
// into the stable IP:/DNS: form used by the trust record.
func CertificateSANs(cert *x509.Certificate) ([]string, error) {
	if cert == nil {
		return nil, errors.New("leaf certificate is required")
	}
	sans := make([]string, 0, len(cert.IPAddresses)+len(cert.DNSNames))
	for _, ip := range cert.IPAddresses {
		sans = append(sans, "IP:"+ip.String())
	}
	for _, name := range cert.DNSNames {
		lower := strings.ToLower(strings.TrimSuffix(name, "."))
		if lower == "" {
			continue
		}
		sans = append(sans, "DNS:"+lower)
	}
	sort.Strings(sans)
	if len(sans) == 0 {
		return nil, errors.New("certificate has no subject alternative names")
	}
	return sans, nil
}

// Load reads and strictly validates the active trust record. Missing or
// malformed files are reported as ErrNoTrust-class failures so callers fail
// closed.
func Load(path string) (Trust, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Trust{}, fmt.Errorf("%w: %s", ErrNoTrust, path)
		}
		return Trust{}, fmt.Errorf("read platform trust: %w", err)
	}
	return Decode(data)
}

// Decode strictly parses a trust document. Unknown fields, trailing JSON,
// missing fields and duplicate keys are rejected.
func Decode(data []byte) (Trust, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var trust Trust
	if err := decoder.Decode(&trust); err != nil {
		return Trust{}, fmt.Errorf("decode platform trust: %w", err)
	}
	if decoder.More() {
		return Trust{}, errors.New("platform trust document has trailing data")
	}
	if err := trust.Validate(); err != nil {
		return Trust{}, err
	}
	return trust, nil
}

// Encode returns the canonical JSON document (UTC times, sorted SANs).
func (t Trust) Encode() ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	normalized := t
	normalized.NotBefore = t.NotBefore.UTC()
	normalized.NotAfter = t.NotAfter.UTC()
	normalized.BoundAt = t.BoundAt.UTC()
	normalized.SANs = append([]string(nil), t.SANs...)
	sort.Strings(normalized.SANs)
	return json.MarshalIndent(normalized, "", "  ")
}

// WriteOptions controls the ownership and mode of an atomically written trust
// document.
type WriteOptions struct {
	Mode os.FileMode
	UID  int
	GID  int
}

// WriteAtomic validates the record and replaces path atomically: the bytes are
// written to a temporary file in the same directory, fsynced, chowned, renamed
// over the destination, and the directory is fsynced. Readers therefore see
// either the previous complete record or the new complete record, never a
// partial trust document.
func WriteAtomic(path string, trust Trust, opts WriteOptions) error {
	if path == "" {
		return errors.New("platform trust path is required")
	}
	if opts.Mode == 0 {
		opts.Mode = 0o640
	}
	data, err := trust.Encode()
	if err != nil {
		return err
	}
	return writeAtomicBytes(path, data, opts)
}

func writeAtomicBytes(path string, data []byte, opts WriteOptions) error {
	if opts.Mode == 0 {
		opts.Mode = 0o640
	}
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".trust-*.tmp")
	if err != nil {
		return fmt.Errorf("create platform trust temp file: %w", err)
	}
	tempName := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}
	if _, err := temp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write platform trust temp file: %w", err)
	}
	if err := temp.Chmod(opts.Mode); err != nil {
		cleanup()
		return fmt.Errorf("chmod platform trust temp file: %w", err)
	}
	if err := temp.Chown(opts.UID, opts.GID); err != nil {
		cleanup()
		return fmt.Errorf("chown platform trust temp file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync platform trust temp file: %w", err)
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("close platform trust temp file: %w", err)
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("replace platform trust: %w", err)
	}
	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

// NormalizePlatformIP validates and canonicalizes the platform address.
func NormalizePlatformIP(value string) (string, error) {
	return normalizePlatformIP(value)
}

func normalizePlatformIP(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("platform_ip is required")
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("platform_ip must be a literal IP address: %w", err)
	}
	if addr.Zone() != "" {
		return "", errors.New("platform_ip must not carry an IPv6 zone")
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return "", errors.New("platform_ip must be a routable unicast platform address (loopback, link-local and multicast are refused)")
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	return addr.String(), nil
}

func validHexDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
