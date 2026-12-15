package ingress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

// Listener wraps a bound AF_UNIX stream socket with mode 0660. Readiness is
// verified and published by the ready package only after listen + stat.
type Listener struct {
	SocketPath string
	Mode       os.FileMode
	Group      string
	GID        int
	Unix       *net.UnixListener
}

// Listen binds and listens on socketPath with the requested mode and required
// owner group. Existing socket files are not silently removed; startup owns
// stale cleanup. Missing group or chgrp/chmod failure is fail-closed.
func Listen(socketPath string, mode os.FileMode, groupName string) (*Listener, error) {
	if socketPath == "" {
		return nil, errors.New("socket path is required")
	}
	if mode == 0 {
		mode = 0o660
	}
	if groupName == "" {
		return nil, fmt.Errorf("socket group is required for %s", socketPath)
	}
	gid, err := ResolveSocketGroup(groupName)
	if err != nil {
		return nil, err
	}
	address := &net.UnixAddr{Name: socketPath, Net: "unix"}
	unixListener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, err
	}
	if err := ApplySocketGroupOwnership(socketPath, mode, groupName, gid); err != nil {
		_ = unixListener.Close()
		_ = os.Remove(socketPath)
		return nil, err
	}
	unixListener.SetUnlinkOnClose(true)
	return &Listener{SocketPath: socketPath, Mode: mode, Group: groupName, GID: gid, Unix: unixListener}, nil
}

// Accept waits for one connection and returns it with the SO_PEERCRED
// credentials of the peer.
func (l *Listener) Accept() (net.Conn, PeerCredentials, error) {
	if l == nil || l.Unix == nil {
		return nil, PeerCredentials{}, errors.New("nil listener")
	}
	conn, err := l.Unix.AcceptUnix()
	if err != nil {
		return nil, PeerCredentials{}, err
	}
	credentials, err := GetPeerCredentials(conn)
	if err != nil {
		_ = conn.Close()
		return nil, PeerCredentials{}, err
	}
	return conn, credentials, nil
}

// Close closes the listening socket.
func (l *Listener) Close() error {
	if l == nil || l.Unix == nil {
		return nil
	}
	return l.Unix.Close()
}

// DatagramListener wraps a bound AF_UNIX datagram socket (Suricata unix_dgram
// alternate transport). Each datagram is one complete payload frame.
type DatagramListener struct {
	SocketPath string
	Mode       os.FileMode
	Group      string
	GID        int
	Unix       *net.UnixConn
}

// ListenDatagram binds one AF_UNIX SOCK_DGRAM socket with the requested mode
// and owner group and enables sender credential delivery (SO_PASSCRED).
func ListenDatagram(socketPath string, mode os.FileMode, groupName string) (*DatagramListener, error) {
	if socketPath == "" {
		return nil, errors.New("socket path is required")
	}
	if mode == 0 {
		mode = 0o660
	}
	if groupName == "" {
		return nil, fmt.Errorf("socket group is required for %s", socketPath)
	}
	gid, err := ResolveSocketGroup(groupName)
	if err != nil {
		return nil, err
	}
	address := &net.UnixAddr{Name: socketPath, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", address)
	if err != nil {
		return nil, err
	}
	if err := ApplySocketGroupOwnership(socketPath, mode, groupName, gid); err != nil {
		_ = conn.Close()
		_ = os.Remove(socketPath)
		return nil, err
	}
	if err := EnablePassCred(conn); err != nil {
		_ = conn.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("enable SO_PASSCRED on %s: %w", socketPath, err)
	}
	return &DatagramListener{SocketPath: socketPath, Mode: mode, Group: groupName, GID: gid, Unix: conn}, nil
}

// Receive reads one datagram and returns its exact bytes and peer credentials.
// Oversized/truncated datagrams are returned with truncated=true so callers
// reject them without allocating seq.
func (d *DatagramListener) Receive(maxBytes int64) ([]byte, bool, PeerCredentials, error) {
	if d == nil || d.Unix == nil {
		return nil, false, PeerCredentials{}, errors.New("nil datagram listener")
	}
	if maxBytes < 0 {
		maxBytes = 0
	}
	buffer := make([]byte, maxBytes+1)
	n, truncated, credentials, err := ReadDatagramWithCredentials(d.Unix, buffer)
	if err != nil {
		return nil, false, PeerCredentials{}, err
	}
	if truncated {
		return nil, true, credentials, nil
	}
	return append([]byte(nil), buffer[:n]...), false, credentials, nil
}

// Close closes the datagram socket.
func (d *DatagramListener) Close() error {
	if d == nil || d.Unix == nil {
		return nil
	}
	return d.Unix.Close()
}

// Handler consumes one authenticated connection for a resolved binding.
type Handler func(ctx context.Context, binding *routing.SourceBinding, conn net.Conn) error

// Server accepts connections and resolves exact (socket path, UID) source
// bindings before handing authenticated connections to the gateway pipeline.
type Server struct {
	Listener *Listener
	Bindings *routing.Table
	Handler  Handler

	AcceptTotal     atomic.Int64
	AuthFailedTotal atomic.Int64
}

// Serve accepts connections until ctx is cancelled or the listener closes.
func (s *Server) Serve(ctx context.Context) error {
	if s == nil || s.Listener == nil || s.Bindings == nil {
		return errors.New("server requires listener and binding table")
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		conn, credentials, err := s.Listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.AcceptTotal.Add(1)
		binding, ok := s.Bindings.LookupBinding(s.Listener.SocketPath, credentials.UID)
		if !ok {
			s.AuthFailedTotal.Add(1)
			_ = conn.Close()
			continue
		}
		if s.Handler == nil {
			_ = conn.Close()
			continue
		}
		go func(binding *routing.SourceBinding, conn net.Conn) {
			defer func() { _ = conn.Close() }()
			_ = s.Handler(ctx, binding, conn)
		}(binding, conn)
	}
}
