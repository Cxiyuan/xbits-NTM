package consoleauth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CommandRunner is the narrow exec seam so privileged actions can be tested
// without root. stdin is only ever used for the password on chpasswd.
type CommandRunner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error)

// DefaultShadowPath is the root-only shadow file used to snapshot and verify
// root's credential without inventing a second password store.
const DefaultShadowPath = "/etc/shadow"

// SystemHost performs the root-only host mutations of the console helper. It
// never uses a shell: every argv is fixed and the password only travels on
// stdin, never argv or environment.
//
// The shadow file is only ever read to *prove* a rollback: the credential field
// is compared in memory, never persisted, never logged and never sent over the
// helper protocol.
type SystemHost struct {
	DropInPath  string
	ShadowPath  string
	Run         CommandRunner
	Chpasswd    string
	Passwd      string
	SSHD        string
	Systemctl   string
	SSHUnit     string
	ExpiryTimer string
}

// NewSystemHost returns the production host implementation with absolute paths.
func NewSystemHost() *SystemHost {
	return &SystemHost{
		DropInPath:  DefaultSSHDDropInPath,
		ShadowPath:  DefaultShadowPath,
		Run:         execRunner,
		Chpasswd:    "/usr/sbin/chpasswd",
		Passwd:      "/usr/bin/passwd",
		SSHD:        "/usr/sbin/sshd",
		Systemctl:   "/bin/systemctl",
		SSHUnit:     "ssh.service",
		ExpiryTimer: "xbits-console-ssh-expiry.timer",
	}
}

func execRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	if stdin != nil {
		command.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// RotateRootPassword sets root's password to derivedPassword via chpasswd and
// verifies the account is usable (`passwd -S root` reports P).
func (h *SystemHost) RotateRootPassword(ctx context.Context, derivedPassword string) error {
	if len(derivedPassword) == 0 || len(derivedPassword) > 256 {
		return errors.New("derived root password length is invalid")
	}
	input := []byte("root:" + derivedPassword + "\n")
	defer zero(input)
	if _, stderr, err := h.Run(ctx, input, h.Chpasswd); err != nil {
		return fmt.Errorf("chpasswd failed: %s", sanitizeToolOutput(stderr))
	}
	return h.verifyRootActive(ctx)
}

// RootPasswordCredential returns the opaque credential field of root's shadow
// entry. It exists only so a failed rotation can be rolled back *and proven*:
// the caller captures the field before touching root and compares it with a
// fresh read afterwards. The value never leaves the process.
func (h *SystemHost) RootPasswordCredential(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	path := h.ShadowPath
	if path == "" {
		path = DefaultShadowPath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	defer zero(raw)
	for _, line := range bytes.Split(raw, []byte("\n")) {
		fields := bytes.Split(line, []byte(":"))
		if len(fields) < 2 || string(fields[0]) != "root" {
			continue
		}
		if len(fields[1]) == 0 {
			return "", errors.New("root has no password credential")
		}
		return string(fields[1]), nil
	}
	return "", errors.New("root entry is missing from the shadow file")
}

// RestoreRootPasswordCredential writes the snapshot taken before a rotation back
// verbatim (`chpasswd -e`) and then re-reads it. The exact previous hash is the
// only proof that root carries the credential the caller still knows: a restore
// that cannot be read back byte-for-byte is an error, never a silent success.
func (h *SystemHost) RestoreRootPasswordCredential(ctx context.Context, credential string) error {
	if len(credential) == 0 || len(credential) > 512 || strings.ContainsAny(credential, ":\r\n") {
		return errors.New("root credential snapshot is invalid")
	}
	input := []byte("root:" + credential + "\n")
	defer zero(input)
	if _, stderr, err := h.Run(ctx, input, h.Chpasswd, "-e"); err != nil {
		return fmt.Errorf("chpasswd -e failed: %s", sanitizeToolOutput(stderr))
	}
	restored, err := h.RootPasswordCredential(ctx)
	if err != nil {
		return fmt.Errorf("re-read root credential after rollback: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(restored), []byte(credential)) != 1 {
		return errors.New("root credential does not match the pre-change snapshot after rollback")
	}
	if strings.HasPrefix(credential, "!") || strings.HasPrefix(credential, "*") {
		return nil
	}
	return h.verifyRootActive(ctx)
}

// verifyRootActive asserts `passwd -S root` reports the account usable.
func (h *SystemHost) verifyRootActive(ctx context.Context) error {
	stdout, stderr, err := h.Run(ctx, nil, h.Passwd, "-S", "root")
	if err != nil {
		return fmt.Errorf("passwd -S root failed: %s", sanitizeToolOutput(stderr))
	}
	fields := strings.Fields(string(stdout))
	if len(fields) < 2 || fields[0] != "root" || fields[1] != "P" {
		return errors.New("root password is not active after rotation")
	}
	return nil
}

// LockRootPassword locks root after the maintenance window closes. The root
// hash stays in /etc/shadow (never copied into the console state).
func (h *SystemHost) LockRootPassword(ctx context.Context) error {
	if _, stderr, err := h.Run(ctx, nil, h.Passwd, "-l", "root"); err != nil {
		return fmt.Errorf("passwd -l root failed: %s", sanitizeToolOutput(stderr))
	}
	stdout, stderr, err := h.Run(ctx, nil, h.Passwd, "-S", "root")
	if err != nil {
		return fmt.Errorf("passwd -S root failed: %s", sanitizeToolOutput(stderr))
	}
	fields := strings.Fields(string(stdout))
	if len(fields) < 2 || fields[0] != "root" {
		return errors.New("root account state is unreadable")
	}
	if fields[1] != "L" && fields[1] != "NP" {
		return errors.New("root account is not locked after passwd -l")
	}
	return nil
}

// SSHTimerActive reports whether the host expiry timer is both *enabled* and
// active. A merely running timer disappears on the next boot, and the helper
// refuses to open a window it cannot guarantee to close.
func (h *SystemHost) SSHTimerActive(ctx context.Context) (bool, error) {
	enabled, stderr, err := h.Run(ctx, nil, h.Systemctl, "is-enabled", h.ExpiryTimer)
	if err != nil {
		return false, fmt.Errorf("systemctl is-enabled %s failed: %s", h.ExpiryTimer, sanitizeToolOutput(stderr))
	}
	if strings.TrimSpace(string(enabled)) != "enabled" {
		return false, nil
	}
	stdout, stderr, err := h.Run(ctx, nil, h.Systemctl, "is-active", h.ExpiryTimer)
	if err != nil {
		return false, fmt.Errorf("systemctl is-active %s failed: %s", h.ExpiryTimer, sanitizeToolOutput(stderr))
	}
	return strings.TrimSpace(string(stdout)) == "active", nil
}

// ApplySSHD writes the managed drop-in, validates it with `sshd -t`, asserts the
// effective values with `sshd -T`, then reloads ssh. On any failure the previous
// file is restored and ssh is reloaded again, so state and running sshd never
// disagree.
func (h *SystemHost) ApplySSHD(ctx context.Context, enabled bool) error {
	previous, readErr := os.ReadFile(h.DropInPath)
	hadPrevious := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("read sshd drop-in: %w", readErr)
	}
	if err := writeSSHDDropIn(h.DropInPath, SSHDropIn(enabled)); err != nil {
		return err
	}
	if err := h.validateSSHD(ctx, enabled); err != nil {
		h.restoreSSHD(ctx, previous, hadPrevious)
		return err
	}
	if !h.sshUnitActive(ctx) {
		// Nothing is running to reload. The boot guard is ordered Before=
		// ssh.service, so on a fresh boot sshd is still activating and a
		// `systemctl reload` would fail (or block on the start job that is
		// waiting for this very unit) and take the closed baseline with it.
		// With socket activation sshd may legitimately be idle too: it reads
		// the drop-in when the first connection starts it, so the policy is
		// already enforced without a reload.
		return nil
	}
	if _, stderr, err := h.Run(ctx, nil, h.Systemctl, "reload", h.SSHUnit); err != nil {
		h.restoreSSHD(ctx, previous, hadPrevious)
		return fmt.Errorf("reload %s failed: %s", h.SSHUnit, sanitizeToolOutput(stderr))
	}
	return nil
}

// sshUnitActive reports whether sshd is actually running. Only the exact
// "active" state counts: "activating" (the boot guard's own dependency),
// "inactive" (socket-activated and idle) and an unreadable state all mean
// there is no sshd process to reload.
func (h *SystemHost) sshUnitActive(ctx context.Context) bool {
	stdout, _, err := h.Run(ctx, nil, h.Systemctl, "is-active", h.SSHUnit)
	return err == nil && strings.TrimSpace(string(stdout)) == "active"
}

func (h *SystemHost) validateSSHD(ctx context.Context, enabled bool) error {
	if _, stderr, err := h.Run(ctx, nil, h.SSHD, "-t"); err != nil {
		return fmt.Errorf("sshd -t rejected the drop-in: %s", sanitizeToolOutput(stderr))
	}
	stdout, stderr, err := h.Run(ctx, nil, h.SSHD, "-T", "-C", "user=root,host=localhost,addr=127.0.0.1")
	if err != nil {
		return fmt.Errorf("sshd -T failed: %s", sanitizeToolOutput(stderr))
	}
	effective := parseSSHDTest(string(stdout))
	wantPermit := "no"
	wantPassword := "no"
	wantKbd := "no"
	if enabled {
		wantPermit = "yes"
		wantPassword = "yes"
		wantKbd = "yes"
	}
	if effective["permitrootlogin"] != wantPermit ||
		effective["passwordauthentication"] != wantPassword ||
		effective["kbdinteractiveauthentication"] != wantKbd {
		return fmt.Errorf("sshd effective configuration is permitrootlogin=%s passwordauthentication=%s kbdinteractiveauthentication=%s",
			effective["permitrootlogin"], effective["passwordauthentication"], effective["kbdinteractiveauthentication"])
	}
	return nil
}

func (h *SystemHost) restoreSSHD(ctx context.Context, previous []byte, hadPrevious bool) {
	if hadPrevious {
		_ = writeSSHDDropIn(h.DropInPath, previous)
	} else {
		_ = writeSSHDDropIn(h.DropInPath, SSHDropIn(false))
	}
	if h.sshUnitActive(ctx) {
		_, _, _ = h.Run(ctx, nil, h.Systemctl, "reload", h.SSHUnit)
	}
}

func writeSSHDDropIn(path string, payload []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temp := path + ".tmp"
	if err := os.WriteFile(temp, payload, 0o644); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return nil
}

func parseSSHDTest(output string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		values[strings.ToLower(fields[0])] = strings.ToLower(fields[1])
	}
	return values
}

func sanitizeToolOutput(raw []byte) string {
	text := strings.TrimSpace(string(raw))
	if len(text) > 240 {
		text = text[:240]
	}
	return text
}
