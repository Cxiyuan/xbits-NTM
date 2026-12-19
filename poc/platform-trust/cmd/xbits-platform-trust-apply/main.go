// Command xbits-platform-trust-apply is the root side of the platform egress
// trust binding. It reads the gateway-written intent through a dirfd + openat
// (O_NOFOLLOW) after checking the dedicated intent group, mode 0660, nlink 1 and
// the directory root:<intent> 2770, then atomically installs trust.json and
// writes last-apply.json. A result-write failure never rolls back a committed
// trust: the gateway reports "result unknown" from the journal instead.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	platformtrust "github.com/Cxiyuan/xbits-NTM/poc/platform-trust"
)

func main() {
	intentPath := flag.String("intent", platformtrust.IntentFile, "gateway-written binding intent")
	trustPath := flag.String("trust", platformtrust.TrustFile, "root-owned active trust record")
	trustGroup := flag.String("group", platformtrust.TrustGroup, "group that owns the active trust record")
	intentGroup := flag.String("intent-group", platformtrust.IntentGroup, "dedicated writer group for the intent")
	dryRun := flag.Bool("dry-run", false, "validate the intent without changing the active trust")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(*intentPath, *trustPath, *trustGroup, *intentGroup, *dryRun); err != nil {
		logger.Error("platform trust apply rejected", "error", err.Error())
		os.Exit(1)
	}
}

func run(intentPath, trustPath, trustGroupName, intentGroupName string, dryRun bool) error {
	if os.Geteuid() != 0 && !dryRun {
		return errors.New("platform trust apply must run as root")
	}
	trustGID, err := groupGID(trustGroupName)
	if err != nil {
		return err
	}
	intentGID, err := groupGID(intentGroupName)
	if err != nil {
		return err
	}
	if err := validateTrustDirectory(trustPath); err != nil {
		return err
	}
	var intentBytes []byte
	readIntent := func() ([]byte, error) {
		data, readErr := readIntentSecurely(intentPath, intentGID)
		if readErr != nil {
			// Best-effort read only for the audit hash: the apply still fails
			// closed, but last-apply must never carry an empty intent_sha256.
			if raw, rawErr := os.ReadFile(intentPath); rawErr == nil {
				intentBytes = raw
			} else {
				intentBytes = []byte("unreadable-intent:" + readErr.Error())
			}
			return nil, readErr
		}
		intentBytes = data
		return data, nil
	}
	outcome, applyErr := platformtrust.ApplyIntent(platformtrust.ApplyOptions{
		IntentPath:  intentPath,
		TrustPath:   trustPath,
		Mode:        0o640,
		UID:         0,
		GID:         trustGID,
		DryRun:      dryRun,
		Now:         time.Now,
		IntentBytes: readIntent,
	})
	result := platformtrust.ApplyResult{
		SchemaVersion: platformtrust.ApplyResultSchemaVersion,
		Outcome:       string(outcome),
		AppliedAt:     time.Now().UTC(),
		IntentSHA256:  platformtrust.IntentSHA256(intentBytes),
	}
	if applyErr != nil {
		result.Outcome = "failed"
		result.Reason = applyErr.Error()
	}
	if !dryRun {
		if writeErr := platformtrust.WriteApplyResultAtomic(platformtrust.LastApplyFile, result, trustGID); writeErr != nil {
			slog.Error("platform trust apply result could not be written; trust state may be unknown", "error", writeErr, "outcome", result.Outcome, "intent_sha256", result.IntentSHA256)
			// Never roll back a committed trust because the result file failed.
			if applyErr == nil {
				slog.Warn("platform trust apply committed; only the result record is unknown", "journal", "xbits-platform-trust-apply.service")
			}
		}
	}
	if applyErr != nil {
		return applyErr
	}
	slog.Info("platform trust apply completed", "outcome", outcome, "intent", intentPath, "trust", trustPath, "dry_run", dryRun)
	return nil
}

func groupGID(name string) (int, error) {
	if name == "" {
		return os.Getgid(), nil
	}
	group, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("resolve group %q: %w", name, err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return 0, fmt.Errorf("group %q has a non-numeric GID: %w", name, err)
	}
	return gid, nil
}

// readIntentSecurely opens the intent via dirfd + openat(O_NOFOLLOW) and checks
// the directory and file exactly. The writer is identified only by the
// dedicated intent GID: every data-plane process shares UID 1000, so st_uid is
// not an authorisation signal.
func readIntentSecurely(path string, intentGID int) ([]byte, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	dirFD, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open intent directory: %w", err)
	}
	defer func() { _ = syscall.Close(dirFD) }()
	var dirStat syscall.Stat_t
	if err := syscall.Fstat(dirFD, &dirStat); err != nil {
		return nil, fmt.Errorf("stat intent directory: %w", err)
	}
	if dirStat.Uid != uint32(os.Geteuid()) || int(dirStat.Gid) != intentGID || dirStat.Mode&0o7777 != 0o2770 {
		return nil, fmt.Errorf("intent directory %s must be root:%d mode 2770 (got uid=%d gid=%d mode=%o)", dir, intentGID, dirStat.Uid, dirStat.Gid, dirStat.Mode&0o7777)
	}
	fd, err := syscall.Openat(dirFD, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open intent: %w", err)
	}
	file := os.NewFile(uintptr(fd), base)
	defer func() { _ = file.Close() }()
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		return nil, fmt.Errorf("stat intent: %w", err)
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFREG || stat.Nlink != 1 || int(stat.Gid) != intentGID || stat.Mode&0o7777 != 0o660 {
		return nil, fmt.Errorf("intent %s must be a regular nlink=1 file in group %d with mode 0660 (got gid=%d mode=%o nlink=%d)", path, intentGID, stat.Gid, stat.Mode&0o7777, stat.Nlink)
	}
	if stat.Size > 1<<20 {
		return nil, errors.New("platform trust intent is too large")
	}
	data := make([]byte, 0, stat.Size)
	buffer := make([]byte, 32*1024)
	for {
		count, readErr := file.Read(buffer)
		if count > 0 {
			data = append(data, buffer[:count]...)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, fmt.Errorf("read intent: %w", readErr)
		}
	}
	return data, nil
}

func validateTrustDirectory(trustPath string) error {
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
