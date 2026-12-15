//go:build !linux

package ingress

import (
	"errors"
	"net"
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
	return "peer UID authentication unsupported on this platform"
}

func GetPeerCredentials(net.Conn) (PeerCredentials, error) {
	return PeerCredentials{}, errors.New("SO_PEERCRED is only implemented on Linux; TODO(impl)")
}

func EnablePassCred(*net.UnixConn) error {
	return errors.New("SO_PASSCRED is only implemented on Linux")
}

func ReadDatagramWithCredentials(*net.UnixConn, []byte) (int, bool, PeerCredentials, error) {
	return 0, false, PeerCredentials{}, errors.New("SCM_CREDENTIALS is only implemented on Linux")
}

func AuthenticatePeer(net.Conn, uint32) (PeerCredentials, error) {
	return PeerCredentials{}, errors.New("SO_PEERCRED is only implemented on Linux; TODO(impl)")
}
