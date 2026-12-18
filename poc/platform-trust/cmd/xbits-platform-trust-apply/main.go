// Command xbits-platform-trust-apply is the root side of the platform egress
// trust binding. A gateway-group-writable intent (apply.json) is validated here
// and only this process writes the root-owned trust record (trust.json). It is
// started by xbits-platform-trust-apply.path whenever the intent changes.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	platformtrust "github.com/Cxiyuan/xbits-NTM/poc/platform-trust"
)

func main() {
	intentPath := flag.String("intent", platformtrust.IntentFile, "gateway-written binding intent")
	trustPath := flag.String("trust", platformtrust.TrustFile, "root-owned active trust record")
	groupName := flag.String("group", platformtrust.TrustGroup, "group that owns the trust record")
	dryRun := flag.Bool("dry-run", false, "validate the intent without changing the active trust")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(*intentPath, *trustPath, *groupName, *dryRun); err != nil {
		logger.Error("platform trust apply rejected", "error", err.Error())
		os.Exit(1)
	}
}

func run(intentPath, trustPath, groupName string, dryRun bool) error {
	if os.Geteuid() != 0 && !dryRun {
		return errors.New("platform trust apply must run as root")
	}
	if err := validateDirectories(trustPath); err != nil {
		return err
	}
	gid := os.Getgid()
	if groupName != "" {
		group, err := user.LookupGroup(groupName)
		if err != nil {
			return fmt.Errorf("resolve trust group %q: %w", groupName, err)
		}
		parsed, err := strconv.Atoi(group.Gid)
		if err != nil {
			return fmt.Errorf("group %q has a non-numeric GID: %w", groupName, err)
		}
		gid = parsed
	}
	outcome, err := platformtrust.ApplyIntent(platformtrust.ApplyOptions{
		IntentPath: intentPath,
		TrustPath:  trustPath,
		Mode:       0o640,
		UID:        0,
		GID:        gid,
		DryRun:     dryRun,
	})
	if err != nil {
		return err
	}
	slog.Info("platform trust apply completed", "outcome", outcome, "intent", intentPath, "trust", trustPath, "dry_run", dryRun)
	return nil
}

// validateDirectories refuses an unsafe trust directory before any write: the
// path must be a real directory, root-owned, and not world-writable. Group
// ownership is applied to the file, so the directory itself stays root:root.
func validateDirectories(trustPath string) error {
	dir := filepath.Dir(trustPath)
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat trust directory: %w", err)
	}
	if !info.IsDir() {
		return errors.New("trust directory must be a directory, not a symlink or file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if ok && stat.Uid != 0 {
		return errors.New("trust directory must be owned by root")
	}
	if info.Mode().Perm()&0o002 != 0 {
		return errors.New("trust directory must not be world-writable")
	}
	return nil
}
