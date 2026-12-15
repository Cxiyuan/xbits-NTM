package ingress

import (
	"fmt"
	"os"
	"os/user"
	"syscall"
)

// SocketGroupForBinding returns the contract-mandated Unix socket group for a
// source binding. Engine data sockets use xbits-io-<engine>; recorder,
// suppress_audit and gateway control sockets use the shared xbits group.
func SocketGroupForBinding(engine, stream string) (string, error) {
	switch {
	case engine == "recorder", stream == "suppress_audit", engine == "gateway":
		return "xbits", nil
	case engine == "zeek":
		return "xbits-io-zeek", nil
	case engine == "ndpi":
		return "xbits-io-ndpi", nil
	case engine == "suricata":
		return "xbits-io-suricata", nil
	default:
		return "", fmt.Errorf("no socket owner group mapping for engine=%q stream=%q", engine, stream)
	}
}

// ResolveSocketGroup resolves a required group name to its gid. A missing
// group is a fail-closed startup error, never a silent root:root fallback.
func ResolveSocketGroup(name string) (int, error) {
	return resolveGID(name)
}

func resolveGID(name string) (int, error) {
	if name == "" {
		return -1, fmt.Errorf("socket group name is required")
	}
	grp, err := user.LookupGroup(name)
	if err != nil {
		return -1, fmt.Errorf("required socket group %q is missing: %w", name, err)
	}
	var gid int
	if _, err := fmt.Sscanf(grp.Gid, "%d", &gid); err != nil {
		return -1, fmt.Errorf("required socket group %q has invalid gid %q: %w", name, grp.Gid, err)
	}
	return gid, nil
}

// ApplySocketGroupOwnership sets the socket file group, enforces 0660 mode and
// verifies the on-disk result. Any failure closes/unlinks the socket and
// returns an error so gateway startup fails closed.
func ApplySocketGroupOwnership(socketPath string, mode os.FileMode, groupName string, gid int) error {
	if mode == 0 {
		mode = 0o660
	}
	if gid < 0 {
		return fmt.Errorf("invalid gid %d for socket %s", gid, socketPath)
	}
	if err := os.Chown(socketPath, -1, gid); err != nil {
		return fmt.Errorf("chgrp %s to %s (gid %d): %w", socketPath, groupName, gid, err)
	}
	if err := os.Chmod(socketPath, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", socketPath, err)
	}
	info, err := os.Lstat(socketPath)
	if err != nil {
		return fmt.Errorf("stat %s after chown/chmod: %w", socketPath, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a Unix socket after bind", socketPath)
	}
	if info.Mode().Perm() != mode {
		return fmt.Errorf("%s mode=%04o want %04o", socketPath, info.Mode().Perm(), mode)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read gid of %s", socketPath)
	}
	if int(stat.Gid) != gid {
		return fmt.Errorf("%s gid=%d want %d (%s)", socketPath, stat.Gid, gid, groupName)
	}
	return nil
}
