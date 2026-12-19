// Command probe-enroll is the root-only local entry point for the S1 probe
// identity. It generates the Ed25519 key, issues a single-use enrollment
// token, performs the token-bound enrollment and reports the local binding.
//
// The private key is never printed and never accepted as an argument. The
// enrollment token is read from stdin (never argv) and delivered once through
// /dev/console -> /dev/tty1 -> the root-only fallback.
package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/probeid"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = runKeygen(os.Args[2:])
	case "token":
		err = runToken(os.Args[2:])
	case "enroll":
		err = runEnroll(os.Args[2:])
	case "status":
		err = runStatus(os.Args[2:])
	case "cleanup-token":
		err = runCleanupToken(os.Args[2:])
	case "audit-repair":
		err = runAuditRepair(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe-enroll:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: probe-enroll <keygen|token|enroll|status|cleanup-token|audit-repair> [flags]")
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("this verb only runs as root")
	}
	return nil
}

func runKeygen(args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	dir := fs.String("dir", probeid.DefaultControlDir, "root-only control directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := probeid.DefaultPaths(*dir)
	kp, created, err := probeid.LoadOrCreatePrivateKey(paths.PrivateKey)
	if err != nil {
		return err
	}
	fmt.Printf("created=%t key_id=%s public_key=%s\n", created, kp.KeyID(), kp.PublicKeyBase64())
	return nil
}

func runToken(args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	return tokenCommand(args)
}

// tokenCommand opens and proves the audit ledger before a usable token record
// is written or delivered. A broken ledger therefore leaves no valid token.
func tokenCommand(args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	dir := fs.String("dir", probeid.DefaultControlDir, "root-only control directory")
	epoch := fs.Int64("binding-epoch", 1, "binding epoch this token may enroll")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := probeid.DefaultPaths(*dir)
	audit, err := probeid.OpenAuditLog(paths.Audit)
	if err != nil {
		return err
	}
	token, rec, err := probeid.GenerateEnrollmentToken(time.Now(), *epoch)
	if err != nil {
		return err
	}
	if err := audit.Record(probeid.AuditTokenIssued, "", "", "issued", "", time.Now()); err != nil {
		return err
	}
	if err := probeid.SaveEnrollmentTokenRecord(paths.Enrollment, rec); err != nil {
		return err
	}
	console, _ := os.OpenFile("/dev/console", os.O_WRONLY, 0)
	if console != nil {
		defer console.Close()
	}
	tty, _ := os.OpenFile("/dev/tty1", os.O_WRONLY, 0)
	if tty != nil {
		defer tty.Close()
	}
	where, err := probeid.DeliverEnrollmentToken(token, probeid.TokenSinks{
		Console: console, ConsoleTTY: probeid.IsTerminal(console),
		TTY1: tty, TTY1TTY: probeid.IsTerminal(tty),
		FallbackPath: paths.TokenFallback, Now: time.Now,
	})
	if err != nil {
		return err
	}
	fmt.Printf("delivered=%s expires_at=%s\n", where, rec.ExpiresAt)
	return nil
}

func runEnroll(args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	return enrollCommand(args, nil)
}

// enrollCommand is the CLI body minus the root gate so the real production path
// can be exercised by the append-failure integration test.
func enrollCommand(args []string, beforeEnroll func() error) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	dir := fs.String("dir", probeid.DefaultControlDir, "root-only control directory")
	rawURL := fs.String("url", "", "platform HTTPS base URL")
	probeID := fs.String("probe-id", "", "operator-visible probe id")
	version := fs.String("probe-version", "", "probe build version")
	epoch := fs.Int64("binding-epoch", 1, "binding epoch for a new enrollment")
	pin := fs.String("pin-sha256", "", "TLS leaf DER SHA-256 pin")
	caFile := fs.String("ca-file", "", "PEM CA that issued the platform certificate")
	tokenFile := fs.String("token-file", "", "read enrollment token from this file instead of stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rawURL == "" || *probeID == "" || *version == "" || *pin == "" || *caFile == "" {
		return fmt.Errorf("enroll requires --url, --probe-id, --probe-version, --pin-sha256 and --ca-file")
	}
	token, err := readToken(*tokenFile)
	if err != nil {
		return err
	}
	paths := probeid.DefaultPaths(*dir)
	kp, _, err := probeid.LoadOrCreatePrivateKey(paths.PrivateKey)
	if err != nil {
		return err
	}
	binding, err := probeid.NewBinding(*probeID, kp, *epoch, time.Now())
	if err != nil {
		return err
	}
	pendingPath := paths.Binding
	if existing, err := probeid.LoadBinding(pendingPath); err == nil {
		// An existing approved binding is never overwritten by a pending one.
		if existing.KeyID == kp.KeyID() && existing.Approved() {
			binding = existing
		}
	}
	pem, err := os.ReadFile(*caFile)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("--ca-file contains no usable certificate")
	}
	tlsCfg, err := probeid.PinnedTLSConfig(*pin, roots)
	if err != nil {
		return err
	}
	client, err := probeid.NewEnrollmentClient(*rawURL, tlsCfg)
	if err != nil {
		return err
	}
	audit, err := probeid.OpenAuditLog(paths.Audit)
	if err != nil {
		return err
	}
	if beforeEnroll != nil {
		if err := beforeEnroll(); err != nil {
			return err
		}
	}
	req := probeid.EnrollmentRequest{
		Token: token, ProbeID: binding.ProbeID, KeyID: binding.KeyID,
		PublicKey: binding.PublicKey, ProbeVersion: *version, BindingEpoch: binding.BindingEpoch,
	}
	next, err := client.EnrollAndBind(context.Background(), req, binding, pendingPath, paths.Enrollment, paths.TokenFallback, audit)
	if err != nil {
		return err
	}
	fmt.Printf("probe_id=%s key_id=%s status=%s approved_at=%s\n", next.ProbeID, next.KeyID, next.Status, next.ApprovedAt)
	return nil
}

func readToken(path string) (string, error) {
	var raw []byte
	var err error
	if path != "" {
		raw, err = os.ReadFile(path)
	} else {
		raw, err = os.ReadFile("/dev/stdin")
	}
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if _, err := probeid.HashEnrollmentToken(token); err != nil {
		return "", err
	}
	return token, nil
}

// runCleanupToken is the explicit retry entry after a fallback plaintext
// token delete failed post-enrollment.
func runCleanupToken(args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	fs := flag.NewFlagSet("cleanup-token", flag.ContinueOnError)
	dir := fs.String("dir", probeid.DefaultControlDir, "root-only control directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := probeid.DefaultPaths(*dir)
	if err := probeid.RetryDeliveredTokenCleanup(paths.TokenFallback); err != nil {
		return err
	}
	fmt.Printf("cleaned=%s\n", paths.TokenFallback)
	return nil
}

// runAuditRepair is the root-only normal repair path for an over-limit active
// ledger: OpenAuditLog rotates it and validates the cross-generation chain.
func runAuditRepair(args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	fs := flag.NewFlagSet("audit-repair", flag.ContinueOnError)
	dir := fs.String("dir", probeid.DefaultControlDir, "root-only control directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := probeid.DefaultPaths(*dir)
	audit, err := probeid.OpenAuditLog(paths.Audit)
	if err != nil {
		return err
	}
	events, last, err := audit.ReadAll()
	if err != nil {
		return err
	}
	fmt.Printf("audit_ok events=%d last_hash=%s\n", len(events), last)
	return nil
}

func runStatus(args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dir := fs.String("dir", probeid.DefaultControlDir, "root-only control directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := probeid.DefaultPaths(*dir)
	b, err := probeid.LoadBinding(paths.Binding)
	if err != nil {
		return err
	}
	fmt.Printf("probe_id=%s key_id=%s status=%s binding_epoch=%d approved_at=%s\n", b.ProbeID, b.KeyID, b.Status, b.BindingEpoch, b.ApprovedAt)
	if _, err := os.Stat(filepath.Join(paths.Dir, probeid.PrivateKeyFileName)); err != nil {
		return err
	}
	return nil
}
