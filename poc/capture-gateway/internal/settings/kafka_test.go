package settings

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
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

// startKafkaTestServer accepts one connection, validates the framed Metadata
// v1 request, then delegates the response to respond. The handler receives the
// parsed correlation id so correlation-mismatch cases can be exercised.
func startKafkaTestServer(t *testing.T, respond func(net.Conn, int32) error) kafkaTestServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake Kafka: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- fmt.Errorf("accept: %w", err)
			return
		}
		defer func() { _ = conn.Close() }()
		var sizeBytes [4]byte
		if _, err := io.ReadFull(conn, sizeBytes[:]); err != nil {
			result <- fmt.Errorf("read request size: %w", err)
			return
		}
		size := binary.BigEndian.Uint32(sizeBytes[:])
		if size < 14 || size > 1<<16 {
			result <- fmt.Errorf("invalid request size %d", size)
			return
		}
		request := make([]byte, int(size))
		if _, err := io.ReadFull(conn, request); err != nil {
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
		result <- respond(conn, correlation)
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
	server := startKafkaTestServer(t, func(conn net.Conn, correlation int32) error {
		_, err := conn.Write(frameKafkaResponse(metadataV1Response(correlation, 9092)))
		return err
	})
	tester := NewKafkaConnectivityTester(2 * time.Second)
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
			server := startKafkaTestServer(t, test.respond)
			tester := NewKafkaConnectivityTester(50 * time.Millisecond)
			results := tester.Test(context.Background(), []string{server.address})
			if test.wantTimeout {
				// Closing the listener unblocks the responder only after the probe
				// deadline expires; do not require the helper goroutine to report
				// success for this intentional timeout case.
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

func TestKafkaConnectivityTesterHandlesPreCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tester := NewKafkaConnectivityTester(20 * time.Millisecond)
	results := tester.Test(ctx, []string{"127.0.0.1:1"})
	if len(results) != 1 || results[0].State != ConnectivityUnreachable || results[0].LastError == nil {
		t.Fatalf("canceled probe results = %+v", results)
	}
	if results[0].LastError.Code != "kafka_handshake_failed" && results[0].LastError.Code != "kafka_connect_failed" {
		t.Fatalf("canceled error code = %q", results[0].LastError.Code)
	}
}

func ptrString(value string) *string { return &value }
