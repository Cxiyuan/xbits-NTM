package settings

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gatewaytrust "github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/platformtrust"
	platformtrust "github.com/Cxiyuan/xbits-NTM/poc/platform-trust"
)

const (
	defaultKafkaProbeTimeout = 2 * time.Second
	maxKafkaProbeResponse    = 1 << 20
	maxKafkaArrayLength      = 65536
)

// KafkaConnectivityTester performs a bounded reachability test over the unified
// platform TLS trust. When a trust record is bound it dials with the pinned leaf
// and then performs a Kafka Metadata v1 handshake over that TLS connection. When
// no trust is bound it only completes a TLS handshake and captures the
// certificate (the same isolated probe as the binding UI): it never sends a
// plaintext Kafka protocol frame. It never performs an HTTP request, follows no
// redirect, and never persists the candidate target.
type KafkaConnectivityTester struct {
	Timeout     time.Duration
	TrustPath   string
	Now         func() time.Time
	ClientID    string
	correlation atomic.Uint32
}

func NewKafkaConnectivityTester(timeout time.Duration, trustPath string) *KafkaConnectivityTester {
	if timeout <= 0 {
		timeout = defaultKafkaProbeTimeout
	}
	return &KafkaConnectivityTester{
		Timeout:   timeout,
		TrustPath: trustPath,
		Now:       func() time.Time { return time.Now().UTC() },
		ClientID:  "xbits-capture-gateway",
	}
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

	trust, err := platformtrust.Load(t.TrustPath)
	if err != nil {
		if errors.Is(err, platformtrust.ErrNoTrust) {
			// Unbound: TLS handshake/certificate capture only. No Kafka bytes
			// are ever written before a pinned trust record exists.
			if probeErr := t.probeCertificate(ctx, endpoint); probeErr != nil {
				return classifyKafkaTLSFailure(probeErr, parent, t.now())
			}
			return nil
		}
		return &kafkaProbeError{code: "platform_trust_unavailable", message: "platform trust record is invalid; platform egress is fail-closed", retryable: false}
	}
	verifier, err := platformtrust.NewVerifier(trust)
	if err != nil {
		return &kafkaProbeError{code: "platform_trust_unavailable", message: "platform trust record is invalid; platform egress is fail-closed", retryable: false}
	}
	conn, err := verifier.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return classifyKafkaTLSFailure(err, parent, t.now())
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

// probeCertificate performs the isolated TLS handshake/certificate capture used
// while no trust is bound. It is the same probe as the binding UI and never
// sends an application byte.
func (t *KafkaConnectivityTester) probeCertificate(ctx context.Context, endpoint string) error {
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("endpoint port must be 1..65535")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		addresses, lookupErr := net.LookupIP(host)
		if lookupErr != nil || len(addresses) == 0 {
			return errors.New("endpoint host could not be resolved for the TLS certificate probe")
		}
		ip = addresses[0]
	}
	_, err = gatewaytrust.ProbeCertificate(ctx, ip.String(), port)
	return err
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

// classifyKafkaTLSFailure maps a TLS trust/probe failure without ever falling
// back to plaintext or an unverified Kafka handshake.
func classifyKafkaTLSFailure(err error, parent context.Context, _ time.Time) error {
	if classified := classifyKafkaTransportError(err, parent); classified != nil {
		var probe *kafkaProbeError
		if errors.As(classified, &probe) && probe.code != "kafka_connect_failed" {
			return classified
		}
	}
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) || strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "x509:") {
		return &kafkaProbeError{code: "kafka_tls_handshake_failed", message: "Kafka TLS handshake or platform trust verification failed", retryable: false}
	}
	return &kafkaProbeError{code: "kafka_connect_failed", message: "Kafka TLS endpoint connection failed", retryable: true}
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
