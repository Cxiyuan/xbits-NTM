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

// EnablePassCred enables SCM_CREDENTIALS delivery on a bound unix_dgram
// socket so each datagram can be authenticated against its sending UID.
func EnablePassCred(conn *net.UnixConn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

// ReadDatagramWithCredentials reads one datagram and its SCM_CREDENTIALS.
// truncated is true when the datagram did not fit in buf (MSG_TRUNC).
func ReadDatagramWithCredentials(conn *net.UnixConn, buf []byte) (n int, truncated bool, credentials PeerCredentials, err error) {
	oob := make([]byte, 128)
	n, oobn, flags, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return 0, false, PeerCredentials{}, err
	}
	if flags&syscall.MSG_TRUNC != 0 {
		return n, true, PeerCredentials{}, nil
	}
	if oobn == 0 {
		return 0, false, PeerCredentials{}, &AuthError{Detail: "datagram has no SCM_CREDENTIALS"}
	}
	messages, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return 0, false, PeerCredentials{}, err
	}
	for _, message := range messages {
		if message.Header.Level != syscall.SOL_SOCKET || message.Header.Type != syscall.SCM_CREDENTIALS {
			continue
		}
		if len(message.Data) < 12 {
			return 0, false, PeerCredentials{}, &AuthError{Detail: "short SCM_CREDENTIALS control message"}
		}
		pid := int32(uint32(message.Data[0]) | uint32(message.Data[1])<<8 | uint32(message.Data[2])<<16 | uint32(message.Data[3])<<24)
		uid := uint32(message.Data[4]) | uint32(message.Data[5])<<8 | uint32(message.Data[6])<<16 | uint32(message.Data[7])<<24
		gid := uint32(message.Data[8]) | uint32(message.Data[9])<<8 | uint32(message.Data[10])<<16 | uint32(message.Data[11])<<24
		return n, false, PeerCredentials{PID: pid, UID: uid, GID: gid}, nil
	}
	return 0, false, PeerCredentials{}, &AuthError{Detail: "datagram has no SCM_CREDENTIALS"}
}

// AuthenticatePeer enforces exact SO_PEERCRED UID equality for the
// pre-registered binding; no wildcard or range matching is accepted. One
// (engine, instance_id) group may share a single dedicated non-zero UID across
// its streams, but different engine instances and the sideband UID never share
// that UID.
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
