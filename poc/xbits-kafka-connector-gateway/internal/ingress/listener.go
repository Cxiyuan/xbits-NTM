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

// Listener wraps a bound AF_UNIX stream socket with the draft socket mode.
// TODO(impl): stale-socket cleanup and SO_ACCEPTCONN readiness are wired by the
// ready package in main; this skeleton only binds/listens.
type Listener struct {
	SocketPath string
	Mode       os.FileMode
	Unix       *net.UnixListener
}

// Listen binds and listens on socketPath with the requested mode. Existing
// socket files are not silently removed; startup owns stale cleanup.
func Listen(socketPath string, mode os.FileMode) (*Listener, error) {
	if socketPath == "" {
		return nil, errors.New("socket path is required")
	}
	if mode == 0 {
		mode = 0o660
	}
	address := &net.UnixAddr{Name: socketPath, Net: "unix"}
	unixListener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, mode); err != nil {
		_ = unixListener.Close()
		return nil, fmt.Errorf("chmod %s: %w", socketPath, err)
	}
	unixListener.SetUnlinkOnClose(true)
	return &Listener{SocketPath: socketPath, Mode: mode, Unix: unixListener}, nil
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

// Handler consumes one authenticated connection for a resolved binding.
type Handler func(ctx context.Context, binding *routing.SourceBinding, conn net.Conn) error

// Server is a draft accept loop that resolves exact (socket path, UID) source
// bindings. It does not implement scope serialisation, queueing or sideband
// pairing; those are separate packages in this skeleton.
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
			defer conn.Close()
			_ = s.Handler(ctx, binding, conn)
		}(binding, conn)
	}
}
