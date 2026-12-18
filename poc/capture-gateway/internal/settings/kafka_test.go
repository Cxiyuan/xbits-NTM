package settings

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	platformtrust "github.com/Cxiyuan/xbits-NTM/poc/platform-trust"
)

func metadataV1ResponseBody(correlation int32, brokerCount int32, brokers []byte, controller int32, topicCount int32, topics []byte) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, correlation)
	_ = binary.Write(&body, binary.BigEndian, brokerCount)
	_, _ = body.Write(brokers)
	_ = binary.Write(&body, binary.BigEndian, controller)
	_ = binary.Write(&body, binary.BigEndian, topicCount)
	_, _ = body.Write(topics)
	return body.Bytes()
}

func encodeBroker(nodeID int32, host string, port int32, rack *string) []byte {
	var buffer bytes.Buffer
	_ = binary.Write(&buffer, binary.BigEndian, nodeID)
	_ = binary.Write(&buffer, binary.BigEndian, int16(len(host)))
	_, _ = buffer.WriteString(host)
	_ = binary.Write(&buffer, binary.BigEndian, port)
	if rack == nil {
		_ = binary.Write(&buffer, binary.BigEndian, int16(-1))
	} else {
		_ = binary.Write(&buffer, binary.BigEndian, int16(len(*rack)))
		_, _ = buffer.WriteString(*rack)
	}
	return buffer.Bytes()
}

func frameKafkaResponse(body []byte) []byte {
	framed := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(framed[:4], uint32(len(body)))
	copy(framed[4:], body)
	return framed
}

func metadataV1Response(correlation int32, brokerPort int32) []byte {
	var brokers bytes.Buffer
	_, _ = brokers.Write(encodeBroker(1, "broker.example", brokerPort, nil))
	return metadataV1ResponseBody(correlation, 1, brokers.Bytes(), 1, 0, nil)
}

type kafkaTestServer struct {
	address string
	result  <-chan error
}

func localTestIP(t *testing.T) string {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("list interfaces: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ipnet, ok := address.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			return ip.String()
		}
	}
	t.Skip("no non-loopback IPv4 address available for the TLS fixture")
	return ""
}

func testCertificate(t *testing.T, ip string, serialOffset int64) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano() + serialOffset),
		Subject:               pkix.Name{CommonName: ip},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP(ip)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, cert
}

func testTrustPath(t *testing.T, ip string, cert *x509.Certificate) string {
	t.Helper()
	trust, err := platformtrust.New(ip, cert, time.Now().UTC(), "settings-test")
	if err != nil {
		t.Fatalf("trust: %v", err)
	}
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := platformtrust.WriteAtomic(path, trust, platformtrust.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	return path
}

// startKafkaTestServer accepts one TLS connection with the supplied certificate,
// validates the framed Metadata v1 request, then delegates the response.
func startKafkaTestServer(t *testing.T, ip string, certificate tls.Certificate, respond func(net.Conn, int32) error) kafkaTestServer {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("listen fake Kafka: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	result := make(chan error, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			result <- fmt.Errorf("accept: %w", err)
			return
		}
		defer func() { _ = raw.Close() }()
		server := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
		if err := server.Handshake(); err != nil {
			result <- fmt.Errorf("TLS handshake: %w", err)
			return
		}
		defer func() { _ = server.Close() }()
		var sizeBytes [4]byte
		if _, err := io.ReadFull(server, sizeBytes[:]); err != nil {
			result <- fmt.Errorf("read request size: %w", err)
			return
		}
		size := binary.BigEndian.Uint32(sizeBytes[:])
		if size < 14 || size > 1<<16 {
			result <- fmt.Errorf("invalid request size %d", size)
			return
		}
		request := make([]byte, int(size))
		if _, err := io.ReadFull(server, request); err != nil {
			result <- fmt.Errorf("read request body: %w", err)
			return
		}
		if len(request) < 10 || binary.BigEndian.Uint16(request[0:2]) != 3 || binary.BigEndian.Uint16(request[2:4]) != 1 {
			result <- errors.New("request is not Metadata v1")
			return
		}
		clientLength := int(binary.BigEndian.Uint16(request[8:10]))
		if clientLength < 0 || len(request) != 8+2+clientLength+4 {
			result <- errors.New("request has invalid client id or topics size")
			return
		}
		if topics := int32(binary.BigEndian.Uint32(request[len(request)-4:])); topics != 0 {
			result <- fmt.Errorf("topics length = %d, want 0", topics)
			return
		}
		correlation := int32(binary.BigEndian.Uint32(request[4:8]))
		result <- respond(server, correlation)
	}()
	return kafkaTestServer{address: listener.Addr().String(), result: result}
}

// startTLSOnlyServer accepts one TLS connection and runs handler after the
// handshake; it never parses a Kafka frame.
func startTLSOnlyServer(t *testing.T, ip string, certificate tls.Certificate, handler func(net.Conn) error) kafkaTestServer {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	result := make(chan error, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			result <- fmt.Errorf("accept: %w", err)
			return
		}
		defer func() { _ = raw.Close() }()
		server := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
		if err := server.Handshake(); err != nil {
			result <- fmt.Errorf("TLS handshake: %w", err)
			return
		}
		result <- handler(server)
	}()
	return kafkaTestServer{address: listener.Addr().String(), result: result}
}

// startPlaintextServer accepts one plaintext connection and records whether the
// client sent anything.
func startPlaintextServer(t *testing.T, ip string) kafkaTestServer {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	result := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			result <- fmt.Errorf("accept: %w", err)
			return
		}
		defer func() { _ = connection.Close() }()
		_ = connection.SetReadDeadline(time.Now().Add(time.Second))
		buffer := make([]byte, 64)
		n, _ := connection.Read(buffer)
		if n == 0 {
			result <- errors.New("plaintext server received no bytes")
			return
		}
		result <- nil
	}()
	return kafkaTestServer{address: listener.Addr().String(), result: result}
}

func waitKafkaServer(t *testing.T, server kafkaTestServer) {
	t.Helper()
	select {
	case err := <-server.result:
		if err != nil {
			t.Fatalf("fake Kafka server: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fake Kafka server")
	}
}

func TestBuildMetadataV1RequestFramesSizePrefix(t *testing.T) {
	request, err := buildMetadataV1Request(0x01020304, "cid")
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	body := []byte{
		0x00, 0x03, // Metadata
		0x00, 0x01, // v1
		0x01, 0x02, 0x03, 0x04, // correlation id
		0x00, 0x03, 'c', 'i', 'd', // client id
		0x00, 0x00, 0x00, 0x00, // empty topics array
	}
	want := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(want[:4], uint32(len(body)))
	copy(want[4:], body)
	if !bytes.Equal(request, want) {
		t.Fatalf("request bytes = %x, want %x", request, want)
	}
	if _, err := buildMetadataV1Request(1, strings.Repeat("x", 32768)); err == nil {
		t.Fatal("oversized client id accepted")
	}
}

func TestParseMetadataV1ResponseAcceptsBrokersAndTopics(t *testing.T) {
	var brokers bytes.Buffer
	_, _ = brokers.Write(encodeBroker(11, "kafka-1.example", 19092, nil))
	_, _ = brokers.Write(encodeBroker(12, "kafka-2.example", 19093, ptrString("rack-b")))

	var topics bytes.Buffer
	_ = binary.Write(&topics, binary.BigEndian, int16(0)) // error_code
	_ = binary.Write(&topics, binary.BigEndian, int16(4))
	_, _ = topics.WriteString("test")
	_ = binary.Write(&topics, binary.BigEndian, byte(0)) // is_internal
	_ = binary.Write(&topics, binary.BigEndian, int32(1))
	_ = binary.Write(&topics, binary.BigEndian, int16(0))
	_ = binary.Write(&topics, binary.BigEndian, int32(0))
	_ = binary.Write(&topics, binary.BigEndian, int32(11))
	_ = binary.Write(&topics, binary.BigEndian, int32(1))
	_ = binary.Write(&topics, binary.BigEndian, int32(11))
	_ = binary.Write(&topics, binary.BigEndian, int32(1))
	_ = binary.Write(&topics, binary.BigEndian, int32(12))

	body := metadataV1ResponseBody(99, 2, brokers.Bytes(), 11, 1, topics.Bytes())
	if err := parseMetadataV1Response(body, 99); err != nil {
		t.Fatalf("valid metadata v1 response rejected: %v", err)
	}
}

func TestParseMetadataV1ResponseRejectsMalformedBodies(t *testing.T) {
	valid := metadataV1Response(7, 9092)
	cases := []struct {
		name string
		body []byte
	}{
		{"short correlation", []byte{0, 0, 0}},
		{"mismatched correlation", metadataV1Response(8, 9092)},
		{"zero brokers", metadataV1ResponseBody(7, 0, nil, -1, 0, nil)},
		{"trailing bytes", append(append([]byte(nil), valid...), 0)},
		{"invalid broker port", metadataV1Response(7, 0)},
		{"invalid bool", func() []byte {
			var brokers bytes.Buffer
			_, _ = brokers.Write(encodeBroker(1, "broker.example", 9092, nil))
			var topic bytes.Buffer
			_ = binary.Write(&topic, binary.BigEndian, int16(0))
			_ = binary.Write(&topic, binary.BigEndian, int16(1))
			_, _ = topic.WriteString("t")
			_, _ = topic.Write([]byte{2}) // invalid bool
			_ = binary.Write(&topic, binary.BigEndian, int32(0))
			return metadataV1ResponseBody(7, 1, brokers.Bytes(), 1, 1, topic.Bytes())
		}()},
		{"oversized replica array", func() []byte {
			var brokers bytes.Buffer
			_, _ = brokers.Write(encodeBroker(1, "broker.example", 9092, nil))
			var topic bytes.Buffer
			_ = binary.Write(&topic, binary.BigEndian, int16(0))
			_ = binary.Write(&topic, binary.BigEndian, int16(1))
			_, _ = topic.WriteString("t")
			_ = binary.Write(&topic, binary.BigEndian, byte(0))
			_ = binary.Write(&topic, binary.BigEndian, int32(1))
			_ = binary.Write(&topic, binary.BigEndian, int16(0))
			_ = binary.Write(&topic, binary.BigEndian, int32(0))
			_ = binary.Write(&topic, binary.BigEndian, int32(1))
			_ = binary.Write(&topic, binary.BigEndian, int32(maxKafkaArrayLength+1))
			return metadataV1ResponseBody(7, 1, brokers.Bytes(), 1, 1, topic.Bytes())
		}()},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := parseMetadataV1Response(test.body, 7); err == nil {
				t.Fatal("malformed metadata response accepted")
			}
		})
	}
}

func TestKafkaConnectivityTesterReachableHandshake(t *testing.T) {
	ip := localTestIP(t)
	certificate, cert := testCertificate(t, ip, 0)
	trustPath := testTrustPath(t, ip, cert)
	server := startKafkaTestServer(t, ip, certificate, func(conn net.Conn, correlation int32) error {
		_, err := conn.Write(frameKafkaResponse(metadataV1Response(correlation, 9092)))
		return err
	})
	tester := NewKafkaConnectivityTester(2*time.Second, trustPath)
	tester.ClientID = "xbits-settings-test"
	results := tester.Test(context.Background(), []string{server.address})
	waitKafkaServer(t, server)
	if len(results) != 1 || results[0].Endpoint != server.address {
		t.Fatalf("results = %+v", results)
	}
	if results[0].State != ConnectivityReachable || results[0].LatencyMS == nil || *results[0].LatencyMS < 0 || results[0].LastError != nil {
		t.Fatalf("reachable result = %+v", results[0])
	}
}

func TestKafkaConnectivityTesterClassifiesTransportAndProtocolFailures(t *testing.T) {
	ip := localTestIP(t)
	certificate, cert := testCertificate(t, ip, 0)
	trustPath := testTrustPath(t, ip, cert)
	tests := []struct {
		name          string
		respond       func(net.Conn, int32) error
		wantCode      string
		wantRetryable bool
		wantTimeout   bool
	}{
		{
			name: "eof after request",
			respond: func(conn net.Conn, _ int32) error {
				return conn.Close()
			},
			wantCode:      "kafka_handshake_failed",
			wantRetryable: true,
		},
		{
			name: "short frame",
			respond: func(conn net.Conn, _ int32) error {
				_, err := conn.Write([]byte{0, 0, 0, 3, 1, 2, 3})
				return err
			},
			wantCode: "kafka_invalid_response",
		},
		{
			name: "oversized frame",
			respond: func(conn net.Conn, _ int32) error {
				var prefix [4]byte
				binary.BigEndian.PutUint32(prefix[:], maxKafkaProbeResponse+1)
				_, err := conn.Write(prefix[:])
				return err
			},
			wantCode: "kafka_invalid_response",
		},
		{
			name: "correlation mismatch",
			respond: func(conn net.Conn, correlation int32) error {
				_, err := conn.Write(frameKafkaResponse(metadataV1Response(correlation+1, 9092)))
				return err
			},
			wantCode: "kafka_invalid_response",
		},
		{
			name: "trailing response bytes",
			respond: func(conn net.Conn, correlation int32) error {
				body := append(metadataV1Response(correlation, 9092), 0)
				_, err := conn.Write(frameKafkaResponse(body))
				return err
			},
			wantCode: "kafka_invalid_response",
		},
		{
			name: "timeout",
			respond: func(conn net.Conn, _ int32) error {
				var one [1]byte
				_, _ = conn.Read(one[:])
				return nil
			},
			wantCode:      "kafka_handshake_timeout",
			wantRetryable: true,
			wantTimeout:   true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := startKafkaTestServer(t, ip, certificate, test.respond)
			tester := NewKafkaConnectivityTester(50*time.Millisecond, trustPath)
			results := tester.Test(context.Background(), []string{server.address})
			if test.wantTimeout {
				select {
				case err := <-server.result:
					if err != nil {
						t.Fatalf("fake Kafka server: %v", err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("timed out waiting for fake server cleanup")
				}
			} else {
				waitKafkaServer(t, server)
			}
			if len(results) != 1 || results[0].State != ConnectivityUnreachable || results[0].LastError == nil {
				t.Fatalf("result = %+v", results)
			}
			if results[0].LastError.Code != test.wantCode || results[0].LastError.Retryable != test.wantRetryable {
				t.Fatalf("error = %+v, want code=%s retryable=%v", results[0].LastError, test.wantCode, test.wantRetryable)
			}
		})
	}
}

func TestKafkaConnectivityTesterUnboundOnlyCapturesCertificate(t *testing.T) {
	ip := localTestIP(t)
	certificate, _ := testCertificate(t, ip, 0)
	missingTrust := filepath.Join(t.TempDir(), "missing.json")
	server := startTLSOnlyServer(t, ip, certificate, func(conn net.Conn) error {
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buffer := make([]byte, 1)
		n, _ := conn.Read(buffer)
		if n > 0 {
			return fmt.Errorf("received %d application bytes before trust was bound", n)
		}
		return nil
	})
	tester := NewKafkaConnectivityTester(2*time.Second, missingTrust)
	results := tester.Test(context.Background(), []string{server.address})
	select {
	case err := <-server.result:
		if err != nil {
			t.Fatalf("unbound TLS probe sent application data: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the unbound TLS probe server")
	}
	if len(results) != 1 || results[0].State != ConnectivityReachable {
		t.Fatalf("unbound TLS probe result = %+v", results)
	}
}

func TestKafkaConnectivityTesterRejectsPlaintextRegardlessOfTrust(t *testing.T) {
	ip := localTestIP(t)
	_, cert := testCertificate(t, ip, 0)
	trustPath := testTrustPath(t, ip, cert)
	for _, test := range []struct {
		name string
		path string
	}{
		{name: "unbound", path: filepath.Join(t.TempDir(), "missing.json")},
		{name: "bound", path: trustPath},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := startPlaintextServer(t, ip)
			tester := NewKafkaConnectivityTester(time.Second, test.path)
			results := tester.Test(context.Background(), []string{server.address})
			select {
			case err := <-server.result:
				if err != nil {
					t.Fatalf("plaintext server: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("plaintext server did not receive the TLS probe")
			}
			if len(results) != 1 || results[0].State != ConnectivityUnreachable || results[0].LastError == nil {
				t.Fatalf("plaintext result = %+v", results)
			}
		})
	}
}

func TestKafkaConnectivityTesterRejectsWrongPin(t *testing.T) {
	ip := localTestIP(t)
	_, trustedCert := testCertificate(t, ip, 0)
	trustPath := testTrustPath(t, ip, trustedCert)
	serverCertificate, _ := testCertificate(t, ip, 1)
	server := startTLSOnlyServer(t, ip, serverCertificate, func(conn net.Conn) error {
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buffer := make([]byte, 1)
		_, _ = conn.Read(buffer)
		return nil
	})
	tester := NewKafkaConnectivityTester(2*time.Second, trustPath)
	results := tester.Test(context.Background(), []string{server.address})
	select {
	case err := <-server.result:
		// The client aborts the handshake after pin verification; the server
		// observes a bad-certificate alert, which is the expected failure.
		if err != nil && !strings.Contains(err.Error(), "TLS handshake") {
			t.Fatalf("wrong-pin server: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wrong-pin server did not finish")
	}
	if len(results) != 1 || results[0].State != ConnectivityUnreachable || results[0].LastError == nil {
		t.Fatalf("wrong-pin result = %+v", results)
	}
	if results[0].LastError.Code != "kafka_tls_handshake_failed" {
		t.Fatalf("wrong-pin error code = %q", results[0].LastError.Code)
	}
}

func TestKafkaConnectivityTesterHandlesPreCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tester := NewKafkaConnectivityTester(20*time.Millisecond, filepath.Join(t.TempDir(), "missing.json"))
	results := tester.Test(ctx, []string{"127.0.0.1:1"})
	if len(results) != 1 || results[0].State != ConnectivityUnreachable || results[0].LastError == nil {
		t.Fatalf("canceled probe results = %+v", results)
	}
	if results[0].LastError.Code != "kafka_handshake_failed" && results[0].LastError.Code != "kafka_connect_failed" && results[0].LastError.Code != "kafka_tls_handshake_failed" {
		t.Fatalf("canceled error code = %q", results[0].LastError.Code)
	}
}

func ptrString(value string) *string { return &value }
