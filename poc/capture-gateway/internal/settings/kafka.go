package settings

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	platformtls "github.com/Cxiyuan/xbits-NTM/poc/platform-tls"
)

const (
	defaultKafkaProbeTimeout = 2 * time.Second
	maxKafkaProbeResponse    = 1 << 20
	maxKafkaArrayLength      = 65536
)

// KafkaConnectivityTester performs a bounded Kafka Metadata v1 handshake. It
// never performs an HTTP request, follows no redirect, and never persists the
// candidate target.
type KafkaConnectivityTester struct {
	Timeout      time.Duration
	Now          func() time.Time
	ClientID     string
	platformIPMu sync.RWMutex
	platformIP   func(context.Context) (string, error)
	DialTLS      func(context.Context, string, string) (net.Conn, error)
	correlation  atomic.Uint32
}

func NewKafkaConnectivityTester(timeout time.Duration) *KafkaConnectivityTester {
	if timeout <= 0 {
		timeout = defaultKafkaProbeTimeout
	}
	return &KafkaConnectivityTester{
		Timeout:  timeout,
		Now:      func() time.Time { return time.Now().UTC() },
		ClientID: "xbits-capture-gateway",
	}
}

// SetPlatformIPProvider wires the saved settings.platform_ip into the
// connectivity probe. The probe never falls back to a default address, a
// hostname, the system trust store or plaintext.
func (t *KafkaConnectivityTester) SetPlatformIPProvider(provider func(context.Context) (string, error)) {
	t.platformIPMu.Lock()
	defer t.platformIPMu.Unlock()
	t.platformIP = provider
}

func (t *KafkaConnectivityTester) platformIPValue(ctx context.Context) (string, error) {
	t.platformIPMu.RLock()
	provider := t.platformIP
	t.platformIPMu.RUnlock()
	if provider == nil {
		return "", ErrPlatformIPNotConfigured
	}
	value, err := provider(ctx)
	if err != nil {
		return "", err
	}
	if value == "" {
		return "", ErrPlatformIPNotConfigured
	}
	return value, nil
}

func (t *KafkaConnectivityTester) Test(ctx context.Context, endpoints []string) []EndpointConnectivityResult {
	results := make([]EndpointConnectivityResult, len(endpoints))
	var wait sync.WaitGroup
	for index, endpoint := range endpoints {
		index, endpoint := index, endpoint
		wait.Add(1)
		go func() {
			defer wait.Done()
			start := t.now()
			probeErr := t.probe(ctx, endpoint)
			elapsed := t.now().Sub(start)
			result := EndpointConnectivityResult{Endpoint: endpoint}
			if probeErr == nil {
				latency := milliseconds(elapsed)
				result.State = ConnectivityReachable
				result.LatencyMS = &latency
				results[index] = result
				return
			}
			result.State = ConnectivityUnreachable
			result.LastError = probeOperationError(probeErr, t.now())
			results[index] = result
		}()
	}
	wait.Wait()
	return results
}

func (t *KafkaConnectivityTester) now() time.Time {
	if t.Now != nil {
		return t.Now().UTC()
	}
	return time.Now().UTC()
}

func (t *KafkaConnectivityTester) timeout() time.Duration {
	if t.Timeout > 0 {
		return t.Timeout
	}
	return defaultKafkaProbeTimeout
}

type kafkaProbeError struct {
	code      string
	message   string
	retryable bool
}

func (e *kafkaProbeError) Error() string { return e.message }

func (t *KafkaConnectivityTester) probe(parent context.Context, endpoint string) error {
	timeout := t.timeout()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	platformIP, err := t.platformIPValue(ctx)
	if err != nil {
		var verifierErr *platformtls.Error
		if errors.As(err, &verifierErr) {
			return &kafkaProbeError{code: verifierErr.Code, message: verifierErr.Message, retryable: false}
		}
		return &kafkaProbeError{code: platformtls.CodePlatformIPNotConfigured, message: "platform IP is not configured; Kafka connectivity probe is refused", retryable: false}
	}
	verifier, err := platformtls.NewVerifier(platformIP)
	if err != nil {
		return &kafkaProbeError{code: platformtls.CodeOf(err), message: "platform IP is invalid; Kafka connectivity probe is refused", retryable: false}
	}
	if t.DialTLS != nil {
		verifier.SetDialer(t.DialTLS)
	}
	conn, err := verifier.DialTLSContext(ctx, "tcp", endpoint)
	if err != nil {
		if code := platformtls.CodeOf(err); code != "" {
			return &kafkaProbeError{code: code, message: "Kafka broker TLS verification failed: " + err.Error(), retryable: false}
		}
		return classifyKafkaTransportError(err, parent)
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(timeout)
	if parentDeadline, ok := parent.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return &kafkaProbeError{code: "kafka_handshake_failed", message: "Kafka metadata handshake could not be configured", retryable: true}
	}
	correlation := t.nextCorrelationID()
	request, err := buildMetadataV1Request(correlation, t.clientID())
	if err != nil {
		return &kafkaProbeError{code: "kafka_handshake_failed", message: "Kafka metadata handshake request could not be encoded", retryable: false}
	}
	for written := 0; written < len(request); {
		count, writeErr := conn.Write(request[written:])
		if writeErr != nil {
			return classifyKafkaTransportError(writeErr, parent)
		}
		if count <= 0 {
			return &kafkaProbeError{code: "kafka_handshake_failed", message: "Kafka metadata handshake write failed", retryable: true}
		}
		written += count
	}
	var sizeBuffer [4]byte
	if _, err := io.ReadFull(conn, sizeBuffer[:]); err != nil {
		return classifyKafkaTransportError(err, parent)
	}
	size := int32(binary.BigEndian.Uint32(sizeBuffer[:]))
	if size < 4 || size > maxKafkaProbeResponse {
		return &kafkaProbeError{code: "kafka_invalid_response", message: "Kafka broker returned an invalid metadata response size", retryable: false}
	}
	body := make([]byte, int(size))
	if _, err := io.ReadFull(conn, body); err != nil {
		return classifyKafkaTransportError(err, parent)
	}
	if err := parseMetadataV1Response(body, correlation); err != nil {
		return &kafkaProbeError{code: "kafka_invalid_response", message: "Kafka broker returned an invalid metadata response", retryable: false}
	}
	return nil
}

func (t *KafkaConnectivityTester) clientID() string {
	if t.ClientID != "" && len(t.ClientID) <= 255 {
		return t.ClientID
	}
	return "xbits-capture-gateway"
}

func (t *KafkaConnectivityTester) nextCorrelationID() int32 {
	var buffer [4]byte
	if _, err := rand.Read(buffer[:]); err == nil {
		value := int32(binary.BigEndian.Uint32(buffer[:]) & 0x7fffffff)
		if value != 0 {
			return value
		}
	}
	value := t.correlation.Add(1) & 0x7fffffff
	if value == 0 {
		value = t.correlation.Add(1) & 0x7fffffff
	}
	return int32(value)
}

func buildMetadataV1Request(correlation int32, clientID string) ([]byte, error) {
	if len(clientID) > 32767 {
		return nil, errors.New("kafka client id is too long")
	}
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, int16(3)) // Metadata
	_ = binary.Write(&body, binary.BigEndian, int16(1)) // v1
	_ = binary.Write(&body, binary.BigEndian, correlation)
	_ = binary.Write(&body, binary.BigEndian, int16(len(clientID)))
	_, _ = body.WriteString(clientID)
	_ = binary.Write(&body, binary.BigEndian, int32(0)) // empty topics array

	var request bytes.Buffer
	_ = binary.Write(&request, binary.BigEndian, int32(body.Len()))
	_, _ = request.Write(body.Bytes())
	return request.Bytes(), nil
}

type kafkaBinaryReader struct {
	data []byte
	off  int
}

func (r *kafkaBinaryReader) remaining() int { return len(r.data) - r.off }

func (r *kafkaBinaryReader) readInt16() (int16, error) {
	if r.remaining() < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	value := int16(binary.BigEndian.Uint16(r.data[r.off : r.off+2]))
	r.off += 2
	return value, nil
}

func (r *kafkaBinaryReader) readInt32() (int32, error) {
	if r.remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	value := int32(binary.BigEndian.Uint32(r.data[r.off : r.off+4]))
	r.off += 4
	return value, nil
}

func (r *kafkaBinaryReader) readBool() (bool, error) {
	if r.remaining() < 1 {
		return false, io.ErrUnexpectedEOF
	}
	value := r.data[r.off]
	r.off++
	if value > 1 {
		return false, errors.New("invalid Kafka boolean")
	}
	return value == 1, nil
}

func (r *kafkaBinaryReader) readString(nullable bool) error {
	length, err := r.readInt16()
	if err != nil {
		return err
	}
	if length == -1 && nullable {
		return nil
	}
	if length < 0 || r.remaining() < int(length) {
		return errors.New("invalid Kafka string length")
	}
	r.off += int(length)
	return nil
}

func (r *kafkaBinaryReader) readInt32Array() error {
	length, err := r.readInt32()
	if err != nil {
		return err
	}
	if length < 0 || length > maxKafkaArrayLength || int64(length)*4 > int64(r.remaining()) {
		return errors.New("invalid Kafka array length")
	}
	r.off += int(length) * 4
	return nil
}

func parseMetadataV1Response(body []byte, expectedCorrelation int32) error {
	reader := &kafkaBinaryReader{data: body}
	correlation, err := reader.readInt32()
	if err != nil || correlation != expectedCorrelation {
		return errors.New("kafka response correlation mismatch")
	}
	brokerCount, err := reader.readInt32()
	if err != nil || brokerCount < 1 || brokerCount > maxKafkaArrayLength {
		return errors.New("invalid Kafka broker count")
	}
	for index := int32(0); index < brokerCount; index++ {
		if _, err := reader.readInt32(); err != nil {
			return err
		}
		if err := reader.readString(false); err != nil {
			return err
		}
		port, err := reader.readInt32()
		if err != nil || port < 1 || port > 65535 {
			return errors.New("invalid Kafka broker port")
		}
		if err := reader.readString(true); err != nil {
			return err
		}
	}
	if _, err := reader.readInt32(); err != nil { // controller_id
		return err
	}
	topicCount, err := reader.readInt32()
	if err != nil || topicCount < 0 || topicCount > maxKafkaArrayLength {
		return errors.New("invalid Kafka topic count")
	}
	for index := int32(0); index < topicCount; index++ {
		if _, err := reader.readInt16(); err != nil { // topic error_code
			return err
		}
		if err := reader.readString(false); err != nil {
			return err
		}
		if _, err := reader.readBool(); err != nil { // is_internal
			return err
		}
		partitionCount, err := reader.readInt32()
		if err != nil || partitionCount < 0 || partitionCount > maxKafkaArrayLength {
			return errors.New("invalid Kafka partition count")
		}
		for partition := int32(0); partition < partitionCount; partition++ {
			if _, err := reader.readInt16(); err != nil { // error_code
				return err
			}
			if _, err := reader.readInt32(); err != nil { // partition_index
				return err
			}
			if _, err := reader.readInt32(); err != nil { // leader_id
				return err
			}
			if err := reader.readInt32Array(); err != nil { // replicas
				return err
			}
			if err := reader.readInt32Array(); err != nil { // isr
				return err
			}
		}
	}
	if reader.remaining() != 0 {
		return errors.New("kafka metadata response has trailing bytes")
	}
	return nil
}

func classifyKafkaTransportError(err error, parent context.Context) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(parent.Err(), context.DeadlineExceeded) {
		return &kafkaProbeError{code: "kafka_handshake_timeout", message: "Kafka metadata handshake timed out", retryable: true}
	}
	if errors.Is(err, context.Canceled) || errors.Is(parent.Err(), context.Canceled) {
		return &kafkaProbeError{code: "kafka_handshake_failed", message: "Kafka metadata handshake was canceled", retryable: true}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &kafkaProbeError{code: "kafka_handshake_timeout", message: "Kafka metadata handshake timed out", retryable: true}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return &kafkaProbeError{code: "kafka_handshake_failed", message: "Kafka broker closed the metadata handshake", retryable: true}
	}
	return &kafkaProbeError{code: "kafka_connect_failed", message: "Kafka broker connection failed", retryable: true}
}

func probeOperationError(err error, at time.Time) *OperationError {
	var probe *kafkaProbeError
	if !errors.As(err, &probe) || probe == nil {
		probe = &kafkaProbeError{code: "kafka_handshake_failed", message: "Kafka metadata handshake failed", retryable: true}
	}
	return &OperationError{
		Code:       probe.code,
		Message:    probe.message,
		Retryable:  probe.retryable,
		OccurredAt: at.UTC(),
	}
}

func milliseconds(duration time.Duration) float64 {
	if duration < 0 {
		duration = 0
	}
	return math.Round(float64(duration)/float64(time.Microsecond)) / 1000
}
