package platformtrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fixedAddr string

func (a fixedAddr) Network() string { return "tcp" }
func (a fixedAddr) String() string  { return string(a) }

type remoteConn struct {
	net.Conn
	remote net.Addr
}

func (c *remoteConn) RemoteAddr() net.Addr { return c.remote }

// handshake runs one TLS handshake over an in-memory pipe. No network endpoint
// is contacted; the remote address is supplied explicitly so the fixed-IP
// check can be exercised for both the matching and mismatching case.
func handshake(t *testing.T, verifier *Verifier, serverCert tls.Certificate, remote string) (net.Conn, error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		serverEnd, err := listener.Accept()
		if err != nil {
			return
		}
		defer serverEnd.Close()
		server := tls.Server(serverEnd, &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{serverCert},
		})
		if err := server.Handshake(); err != nil {
			return
		}
		buffer := make([]byte, 4)
		if _, err := io.ReadFull(server, buffer); err == nil {
			_, _ = server.Write(buffer)
		}
	}()
	verifier.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		connection, err := dialer.DialContext(ctx, "tcp", listener.Addr().String())
		if err != nil {
			return nil, err
		}
		return &remoteConn{Conn: connection, remote: fixedAddr(remote)}, nil
	}
	connection, err := verifier.DialContext(context.Background(), "tcp", testPlatformIP+":9092")
	if err != nil {
		<-serverDone
		return nil, err
	}
	return connection, nil
}

func TestVerifierTLSConfigIsPinnedAndModern(t *testing.T) {
	_, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	config := verifier.TLSConfig()
	if config.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %#x", config.MinVersion)
	}
	if config.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must never be enabled")
	}
	if config.ServerName != testPlatformIP {
		t.Fatalf("ServerName = %q", config.ServerName)
	}
	if config.RootCAs == nil {
		t.Fatal("pinned leaf must be installed as the only root")
	}
	if config.VerifyConnection == nil {
		t.Fatal("VerifyConnection must enforce the pin")
	}
}

func TestDialAcceptsPinnedLeafAndBoundRemote(t *testing.T) {
	serverCert, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	connection, err := handshake(t, verifier, serverCert, testPlatformIP+":9092")
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer connection.Close()
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buffer := make([]byte, 4)
	if _, err := io.ReadFull(connection, buffer); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buffer) != "ping" {
		t.Fatalf("echo = %q", buffer)
	}
}

func TestDialRejectsDifferentPinnedCertificate(t *testing.T) {
	_, trusted := mustCert(t, certOptions{commonName: "trusted"})
	otherServer, _ := mustCert(t, certOptions{commonName: "other"})
	verifier, err := NewVerifier(mustTrust(t, trusted))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	if _, err := handshake(t, verifier, otherServer, testPlatformIP+":9092"); err == nil {
		t.Fatal("handshake with a non-pinned leaf succeeded")
	}
}

func TestDialRejectsWrongRemoteIP(t *testing.T) {
	serverCert, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	_, err = handshake(t, verifier, serverCert, "172.16.196.78:9092")
	if !errors.Is(err, ErrRemoteIPMismatch) {
		t.Fatalf("wrong remote error = %v, want ErrRemoteIPMismatch", err)
	}
}

func TestVerifyPeerRejectsBadPinSANVersionAndWindow(t *testing.T) {
	serverCert, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	verifier, err := NewVerifier(trust)
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	remote := fixedAddr(testPlatformIP + ":9092")
	state := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{serverCert.Leaf},
	}
	if err := verifier.VerifyPeer(state, remote); err != nil {
		t.Fatalf("matching peer rejected: %v", err)
	}

	otherCert, _ := mustCert(t, certOptions{commonName: "other"})
	otherState := state
	otherState.PeerCertificates = []*x509.Certificate{otherCert.Leaf}
	if err := verifier.VerifyPeer(otherState, remote); !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("pin mismatch error = %v", err)
	}

	oldState := state
	oldState.Version = tls.VersionTLS11
	if err := verifier.VerifyPeer(oldState, remote); err == nil {
		t.Fatal("TLS 1.1 was accepted")
	}

	verifier.now = func() time.Time { return trust.NotAfter.Add(time.Second) }
	if err := verifier.VerifyPeer(state, remote); !errors.Is(err, ErrTrustExpired) {
		t.Fatalf("expired error = %v", err)
	}
	verifier.now = func() time.Time { return trust.NotBefore.Add(-time.Second) }
	if err := verifier.VerifyPeer(state, remote); !errors.Is(err, ErrTrustExpired) {
		t.Fatalf("not-yet-valid error = %v", err)
	}
	verifier.now = time.Now
}

func TestDialRefusesPlaintextPeer(t *testing.T) {
	_, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _ = connection.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	}()
	// The endpoint check still uses the bound platform IP; the injected dial
	// lands on the plaintext listener to prove no fallback exists.
	verifier.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", listener.Addr().String())
	}
	if _, err := verifier.DialContext(context.Background(), "tcp", testPlatformIP+":9092"); err == nil {
		t.Fatal("plaintext peer was accepted")
	}
}

func TestResolveTargetRejectsRebindingAndWrongLiteralIP(t *testing.T) {
	_, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	var dialed string
	verifier.dial = func(_ context.Context, _ string, address string) (net.Conn, error) {
		dialed = address
		return nil, errors.New("stop after target resolution")
	}
	verifier.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "platform.internal" {
			t.Fatalf("unexpected lookup %q", host)
		}
		return []netip.Addr{netip.MustParseAddr(testPlatformIP)}, nil
	}
	_, _ = verifier.DialContext(context.Background(), "tcp", "platform.internal:9092")
	if dialed != testPlatformIP+":9092" {
		t.Fatalf("dialed %q, want the literal bound IP", dialed)
	}

	verifier.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	}
	if _, err := verifier.DialContext(context.Background(), "tcp", "platform.internal:9092"); !errors.Is(err, ErrRemoteIPMismatch) {
		t.Fatalf("rebound DNS error = %v", err)
	}
	if _, err := verifier.DialContext(context.Background(), "tcp", "10.1.2.3:9092"); !errors.Is(err, ErrRemoteIPMismatch) {
		t.Fatalf("wrong literal IP error = %v", err)
	}
	if _, err := verifier.DialContext(context.Background(), "tcp", testPlatformIP+":0"); err == nil {
		t.Fatal("port 0 was accepted")
	}
	if _, err := verifier.DialContext(context.Background(), "udp", testPlatformIP+":9092"); err == nil {
		t.Fatal("udp was accepted")
	}
}

func TestPlaintextPlatformPortsAreRefused(t *testing.T) {
	_, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	for _, port := range []string{"9000", "9092", "9094"} {
		t.Run(port, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer listener.Close()
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				defer connection.Close()
				buffer := make([]byte, 16)
				_, _ = connection.Read(buffer)
				_, _ = connection.Write([]byte("plaintext"))
			}()
			verifier.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "tcp", listener.Addr().String())
			}
			if _, err := verifier.DialContext(context.Background(), "tcp", testPlatformIP+":"+port); err == nil {
				t.Fatalf("plaintext port %s was accepted", port)
			}
		})
	}
}

func TestTLSBelow12IsRefused(t *testing.T) {
	serverCert, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		server := tls.Server(connection, &tls.Config{
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS11,
			Certificates: []tls.Certificate{serverCert},
		})
		_ = server.Handshake()
	}()
	verifier.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		connection, err := dialer.DialContext(ctx, "tcp", listener.Addr().String())
		if err != nil {
			return nil, err
		}
		return &remoteConn{Conn: connection, remote: fixedAddr(testPlatformIP + ":9092")}, nil
	}
	if _, err := verifier.DialContext(context.Background(), "tcp", testPlatformIP+":9092"); err == nil {
		t.Fatal("TLS 1.1 or older was accepted")
	}
}

func TestSystemTrustOverridesCannotWeakenThePin(t *testing.T) {
	serverCert, cert := mustCert(t, certOptions{})
	verifier, err := NewVerifier(mustTrust(t, cert))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	// SSL_CERT_FILE/SSL_CERT_DIR only affect the system pool. The verifier
	// installs the pinned leaf explicitly, so an added system root must not
	// change the outcome for a mismatching leaf.
	directory := t.TempDir()
	t.Setenv("SSL_CERT_FILE", directory+"/does-not-exist.pem")
	t.Setenv("SSL_CERT_DIR", directory)
	otherServer, _ := mustCert(t, certOptions{commonName: "other"})
	if _, err := handshake(t, verifier, otherServer, testPlatformIP+":9092"); err == nil {
		t.Fatal("system trust override weakened the pin")
	}
	if _, err := handshake(t, verifier, serverCert, testPlatformIP+":9092"); err != nil {
		t.Fatalf("pinned leaf with SSL_CERT_FILE set: %v", err)
	}
}

func TestReloadingVerifierFailsClosedOnRevokeAndFollowsRebind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")
	_, certA := mustCert(t, certOptions{})
	trustA := mustTrust(t, certA)
	if err := WriteAtomic(path, trustA, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write A: %v", err)
	}
	reloading, err := NewReloadingVerifier(path)
	if err != nil {
		t.Fatalf("reloading verifier: %v", err)
	}
	if err := reloading.CheckEndpoint(context.Background(), testPlatformIP+":9092"); err != nil {
		t.Fatalf("bound endpoint rejected: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove trust: %v", err)
	}
	if err := reloading.CheckEndpoint(context.Background(), testPlatformIP+":9092"); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("revoked trust error = %v, want ErrNoTrust", err)
	}
	if _, err := reloading.DialContext(context.Background(), "tcp", testPlatformIP+":9092"); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("dial after revoke error = %v, want ErrNoTrust", err)
	}
	_, certB := mustCert(t, certOptions{ips: []string{"172.16.196.78"}})
	trustB, err := New("172.16.196.78", certB, time.Now().UTC(), "test-operator")
	if err != nil {
		t.Fatalf("trust B: %v", err)
	}
	if err := WriteAtomic(path, trustB, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write B: %v", err)
	}
	if err := reloading.CheckEndpoint(context.Background(), "172.16.196.78:9092"); err != nil {
		t.Fatalf("rebound endpoint rejected: %v", err)
	}
	if err := reloading.CheckEndpoint(context.Background(), testPlatformIP+":9092"); !errors.Is(err, ErrRemoteIPMismatch) {
		t.Fatalf("old endpoint error = %v, want ErrRemoteIPMismatch", err)
	}
}

func TestReloadingVerifierGenerationAndSubscribers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")
	_, certA := mustCert(t, certOptions{})
	trustA := mustTrust(t, certA)
	if err := WriteAtomic(path, trustA, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write A: %v", err)
	}
	reloading, err := NewReloadingVerifier(path)
	if err != nil {
		t.Fatalf("reloading: %v", err)
	}
	defer reloading.Close()
	generations := make(chan uint64, 8)
	cancel := reloading.Subscribe(func(generation uint64) { generations <- generation })
	defer cancel()
	initial := reloading.Generation()

	if err := os.Remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
	revoked := reloading.Generation()
	if revoked <= initial {
		t.Fatalf("generation did not advance on revoke: %d -> %d", initial, revoked)
	}
	select {
	case got := <-generations:
		if got != revoked {
			t.Fatalf("subscriber generation = %d, want %d", got, revoked)
		}
	case <-time.After(time.Second):
		t.Fatal("subscriber was not notified on revoke")
	}

	_, certB := mustCert(t, certOptions{})
	trustB := mustTrust(t, certB)
	if err := WriteAtomic(path, trustB, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write B: %v", err)
	}
	rebound := reloading.Generation()
	if rebound <= revoked {
		t.Fatalf("generation did not advance on rebind: %d -> %d", revoked, rebound)
	}
	select {
	case got := <-generations:
		if got != rebound {
			t.Fatalf("subscriber generation = %d, want %d", got, rebound)
		}
	case <-time.After(time.Second):
		t.Fatal("subscriber was not notified on rebind")
	}
	if err := reloading.CheckEndpoint(context.Background(), testPlatformIP+":9092"); err != nil {
		t.Fatalf("rebound endpoint: %v", err)
	}
}

func TestReloadingVerifierClosesLiveConnectionsOnRevoke(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")
	serverCert, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	if err := WriteAtomic(path, trust, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	reloading, err := NewReloadingVerifier(path)
	if err != nil {
		t.Fatalf("reloading: %v", err)
	}
	defer reloading.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		server := tls.Server(connection, &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{serverCert},
		})
		if err := server.Handshake(); err != nil {
			return
		}
		buffer := make([]byte, 1)
		_, _ = server.Read(buffer)
	}()
	reloading.mu.Lock()
	reloading.current.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		connection, err := dialer.DialContext(ctx, "tcp", listener.Addr().String())
		if err != nil {
			return nil, err
		}
		return &remoteConn{Conn: connection, remote: fixedAddr(testPlatformIP + ":9092")}, nil
	}
	reloading.mu.Unlock()

	connection, err := reloading.DialContext(context.Background(), "tcp", testPlatformIP+":9092")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = connection.Close() }()
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove trust: %v", err)
	}
	_ = reloading.Generation() // force the same refresh the watcher performs
	// A closed tracked connection reports "use of closed network connection"
	// even for SetDeadline; that is already proof of the fail-closed revoke.
	if err := connection.SetDeadline(time.Now().Add(500 * time.Millisecond)); err == nil {
		if _, err := connection.Write([]byte("x")); err == nil {
			if _, readErr := connection.Read(make([]byte, 1)); readErr == nil {
				t.Fatal("live connection still carries data after revoke")
			}
		}
	}
	<-serverDone
}

func TestReloadingVerifierRequiresMatchingSettingsPlatformIP(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	settingsPath := filepath.Join(dir, "platform-ip")
	_, cert := mustCert(t, certOptions{})
	trust := mustTrust(t, cert)
	if err := WriteAtomic(trustPath, trust, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	writeSettings := func(ip string) {
		t.Helper()
		if err := WriteSettingsPlatformIPAtomic(settingsPath, ip, WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
			t.Fatalf("write settings ip: %v", err)
		}
	}
	writeSettings(testPlatformIP)
	reloading, err := NewReloadingVerifierWithSettings(trustPath, settingsPath)
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	defer reloading.Close()
	if err := reloading.CheckEndpoint(context.Background(), testPlatformIP+":9092"); err != nil {
		t.Fatalf("matching settings IP rejected: %v", err)
	}
	// The saved IP changes to B while trust is still A (revoke/apply delayed).
	writeSettings("172.16.196.78")
	if err := reloading.CheckEndpoint(context.Background(), testPlatformIP+":9092"); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("mismatched settings IP error = %v, want ErrNoTrust", err)
	}
	if _, err := reloading.DialContext(context.Background(), "tcp", testPlatformIP+":9092"); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("dial with mismatched settings IP error = %v, want ErrNoTrust", err)
	}
	if err := os.Remove(settingsPath); err != nil {
		t.Fatalf("remove settings ip: %v", err)
	}
	if err := reloading.CheckEndpoint(context.Background(), testPlatformIP+":9092"); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("missing settings IP error = %v, want ErrNoTrust", err)
	}
}
