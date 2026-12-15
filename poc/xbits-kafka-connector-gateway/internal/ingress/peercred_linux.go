//go:build linux

package ingress

import (
	"fmt"
	"net"
	"syscall"
)

// PeerCredentials are the Linux SO_PEERCRED values of a Unix socket peer.
type PeerCredentials struct {
	PID int32
	UID uint32
	GID uint32
}

// AuthError reports an exact-UID authentication failure.
type AuthError struct {
	ExpectedUID uint32
	ActualUID   uint32
	Detail      string
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("peer UID %d is not allowlisted (expected exact UID %d): %s", e.ActualUID, e.ExpectedUID, e.Detail)
}

// GetPeerCredentials reads SO_PEERCRED from a Unix socket connection.
func GetPeerCredentials(conn net.Conn) (PeerCredentials, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerCredentials{}, fmt.Errorf("connection %T is not a Unix socket", conn)
	}
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return PeerCredentials{}, err
	}
	var cred *syscall.Ucred
	var sockErr error
	controlErr := rawConn.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if controlErr != nil {
		return PeerCredentials{}, controlErr
	}
	if sockErr != nil {
		return PeerCredentials{}, sockErr
	}
	if cred == nil {
		return PeerCredentials{}, fmt.Errorf("SO_PEERCRED returned no credentials")
	}
	return PeerCredentials{PID: cred.Pid, UID: cred.Uid, GID: cred.Gid}, nil
}

// AuthenticatePeer enforces exact SO_PEERCRED UID equality; no wildcard UID
// and no shared gateway UID are accepted.
func AuthenticatePeer(conn net.Conn, expectedUID uint32) (PeerCredentials, error) {
	credentials, err := GetPeerCredentials(conn)
	if err != nil {
		return PeerCredentials{}, err
	}
	if credentials.UID != expectedUID {
		return credentials, &AuthError{ExpectedUID: expectedUID, ActualUID: credentials.UID}
	}
	return credentials, nil
}
