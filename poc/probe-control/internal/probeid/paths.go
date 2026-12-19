package probeid

import "path/filepath"

// Frozen local identity layout. The directory is root-only 0700; every file is
// root-only 0600.
const (
	DefaultControlDir          = "/var/lib/xbits-ntm/control"
	PrivateKeyFileName         = "probe-ed25519.key"
	BindingFileName            = "probe-binding.json"
	RequestSeqFileName         = "probe-request-seq.json"
	RotationPendingKeyFileName = "probe-rotation-pending.key"
	EnrollmentTokenName        = "enrollment-token.json"
	IdentityAuditFileName      = "probe-identity-audit.jsonl"
	TokenFallbackFileName      = "probe-enrollment-token.txt"
	TokenFallbackDirectory     = "/var/lib/xbits-ntm/installer"
)

// Paths is the complete local identity file set.
type Paths struct {
	Dir           string
	PrivateKey    string
	Binding       string
	RequestSeq    string
	PendingKey    string
	Enrollment    string
	Audit         string
	TokenFallback string
}

// DefaultPaths returns the fixed layout under dir (or DefaultControlDir).
func DefaultPaths(dir string) Paths {
	if dir == "" {
		dir = DefaultControlDir
	}
	return Paths{
		Dir:           dir,
		PrivateKey:    filepath.Join(dir, PrivateKeyFileName),
		Binding:       filepath.Join(dir, BindingFileName),
		RequestSeq:    filepath.Join(dir, RequestSeqFileName),
		PendingKey:    filepath.Join(dir, RotationPendingKeyFileName),
		Enrollment:    filepath.Join(dir, EnrollmentTokenName),
		Audit:         filepath.Join(dir, IdentityAuditFileName),
		TokenFallback: filepath.Join(TokenFallbackDirectory, TokenFallbackFileName),
	}
}
