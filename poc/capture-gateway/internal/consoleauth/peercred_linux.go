//go:build linux

package consoleauth

import (
	"errors"
	"net"
	"syscall"
)

// peerUID reads SO_PEERCRED for an accepted AF_UNIX connection. This is the
// second gate behind the 0660 socket mode: the helper trusts only the kernel's
// credential report, never client-supplied identity.
func peerUID(conn net.Conn) (uint32, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("console helper peer is not a unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	if cred == nil {
		return 0, errors.New("SO_PEERCRED returned no credentials")
	}
	uid = cred.Uid
	return uid, nil
}
