package gateway

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	sidebandRequestSchemaV1 = "xbits.capture.request.v1"
	sidebandAttestSchemaV1  = "xbits.capture.attest.v1"
	maxSidebandHeaderBytes  = 1 << 20
	maxSidebandPayloadBytes = 8388608
	maxSidebandAttestBytes  = 1 << 20
)

var (
	sidebandIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
	sidebandIfacePattern      = regexp.MustCompile(`^[A-Za-z0-9_.:@+-]+$`)
	sidebandUUIDPattern       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	sidebandReasonPattern     = regexp.MustCompile(`^R_[A-Z0-9_]+$`)
)

// SidebandCaptureRequest mirrors r3 xbits.capture.request.v1.
type SidebandCaptureRequest struct {
	Schema                string  `json:"schema"`
	TransportConnectionID string  `json:"transport_connection_id"`
	CorrelationID         string  `json:"correlation_id"`
	ProbeID               string  `json:"probe_id"`
	Iface                 string  `json:"iface"`
	RecorderInstanceID    string  `json:"recorder_instance_id"`
	PcapState             string  `json:"pcap_state"`
	SuppressionID         *string `json:"suppression_id,omitempty"`
	ReasonCode            *string `json:"reason_code,omitempty"`
}

// SidebandCaptureAttest mirrors r3 xbits.capture.attest.v1; nullable fields are
// pointers and always serialize (null when nil).
type SidebandCaptureAttest struct {
	Schema                string  `json:"schema"`
	TransportConnectionID string  `json:"transport_connection_id"`
	CorrelationID         string  `json:"correlation_id"`
	Disposition           string  `json:"disposition"`
	OutcomeCode           string  `json:"outcome_code"`
	Accepted              bool    `json:"accepted"`
	PcapState             *string `json:"pcap_state"`
	SuppressionID         *string `json:"suppression_id"`
	ReasonCode            *string `json:"reason_code"`
	PairedAt              string  `json:"paired_at"`
	Detail                *string `json:"detail"`
	AuditReceipt          string  `json:"audit_receipt"`
}

// SidebandOptions configures the recorder-side AF_UNIX sideband server. The
// server is the production caller for the Suricata alert evidence path.
type SidebandOptions struct {
	SocketPath         string
	TrustedUID         int
	ProbeID            string
	Iface              string
	RecorderInstanceID string
}

// SidebandServer serves recorder-side capture attestations for the Kafka
// connector gateway over a mode 0660 AF_UNIX stream socket.
type SidebandServer struct {
	gateway   *Gateway
	opts      SidebandOptions
	listener  *net.UnixListener
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	mu        sync.Mutex
	conns     map[*net.UnixConn]struct{}
	closing   bool
	requests  int64
	rejected  int64
	lastError string
}

func NewSidebandServer(gateway *Gateway, opts SidebandOptions) (*SidebandServer, error) {
	if gateway == nil {
		return nil, errors.New("sideband server requires a gateway")
	}
	if strings.TrimSpace(opts.SocketPath) == "" {
		return nil, errors.New("sideband socket path is required")
	}
	if len(opts.SocketPath) > 107 {
		return nil, errors.New("sideband socket path exceeds AF_UNIX limit")
	}
	return &SidebandServer{gateway: gateway, opts: opts}, nil
}

// Start binds the socket (0660), and starts accepting the trusted gateway UID.
func (s *SidebandServer) Start(ctx context.Context) error {
	if info, err := os.Lstat(s.opts.SocketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("sideband path %s exists and is not a socket", s.opts.SocketPath)
		}
		_ = os.Remove(s.opts.SocketPath)
	}
	if err := os.MkdirAll(filepathDir(s.opts.SocketPath), 0o750); err != nil {
		return err
	}
	addr := &net.UnixAddr{Name: s.opts.SocketPath, Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.opts.SocketPath, 0o660); err != nil {
		_ = listener.Close()
		return err
	}
	listener.SetUnlinkOnClose(true)
	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.conns = make(map[*net.UnixConn]struct{})
	s.closing = false
	s.mu.Unlock()
	s.listener = listener
	s.cancel = cancel
	s.wg.Add(1)
	go s.acceptLoop(runCtx)
	return nil
}

func filepathDir(path string) string {
	index := strings.LastIndex(path, "/")
	if index <= 0 {
		return "."
	}
	return path[:index]
}

func (s *SidebandServer) acceptLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			if ctx.Err() == nil {
				select {
				case <-ctx.Done():
				default:
				}
			}
			return
		}
		if !s.registerConn(conn) {
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(ctx, conn)
		}()
	}
}

func (s *SidebandServer) registerConn(conn *net.UnixConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	if s.conns == nil {
		s.conns = make(map[*net.UnixConn]struct{})
	}
	s.conns[conn] = struct{}{}
	return true
}

func peerUID(conn net.Conn) (int, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, errors.New("not a unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return -1, err
	}
	var uid int
	var sysErr error
	err = raw.Control(func(fd uintptr) {
		credentials, credErr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if credErr != nil {
			sysErr = credErr
			return
		}
		uid = int(credentials.Uid)
	})
	if err != nil {
		return -1, err
	}
	if sysErr != nil {
		return -1, sysErr
	}
	return uid, nil
}

func (s *SidebandServer) handleConn(ctx context.Context, conn *net.UnixConn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	uid, err := peerUID(conn)
	if err != nil {
		if ctx.Err() == nil {
			s.recordError(err)
			s.recordSidebandReject("capture_attest_rejected_total", "CAPTURE_ATTEST_REJECTED", "", "", err.Error())
		}
		return
	}
	if s.opts.TrustedUID >= 0 && uid != s.opts.TrustedUID {
		s.mu.Lock()
		s.rejected++
		s.lastError = fmt.Sprintf("sideband peer uid %d != trusted %d", uid, s.opts.TrustedUID)
		s.mu.Unlock()
		s.recordSidebandReject("capture_attest_forged_total", "CAPTURE_ATTEST_FORGED", "", "", s.lastError)
		return
	}
	reader := bufio.NewReader(conn)
	for {
		if ctx.Err() != nil {
			return
		}
		request, payload, err := decodeSidebandRequest(reader)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.recordError(err)
				s.recordSidebandReject("capture_attest_rejected_total", "CAPTURE_ATTEST_REJECTED", "", "", err.Error())
			}
			return
		}
		s.handleRequest(ctx, conn, request, payload)
	}
}

func (s *SidebandServer) handleRequest(ctx context.Context, conn net.Conn, request *SidebandCaptureRequest, payload []byte) {
	s.mu.Lock()
	s.requests++
	s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	reject := func(detail string) {
		s.mu.Lock()
		s.rejected++
		s.lastError = detail
		s.mu.Unlock()
		receipt := s.recordSidebandReject("capture_attest_rejected_total", "CAPTURE_ATTEST_REJECTED",
			request.CorrelationID, request.TransportConnectionID, detail)
		attest := SidebandCaptureAttest{
			Schema:                sidebandAttestSchemaV1,
			TransportConnectionID: request.TransportConnectionID,
			CorrelationID:         request.CorrelationID,
			Disposition:           "rejected", OutcomeCode: "CAPTURE_ATTEST_REJECTED",
			Accepted: false, PairedAt: now, Detail: &detail, AuditReceipt: receipt,
		}
		_ = writeSidebandAttest(conn, attest)
	}
	if request.Schema != sidebandRequestSchemaV1 || request.PcapState != "pending" ||
		!sidebandIdentifierPattern.MatchString(request.TransportConnectionID) ||
		!sidebandIdentifierPattern.MatchString(request.CorrelationID) ||
		!sidebandIdentifierPattern.MatchString(request.ProbeID) ||
		!sidebandIfacePattern.MatchString(request.Iface) ||
		!sidebandIdentifierPattern.MatchString(request.RecorderInstanceID) {
		reject("capture request shape/identity invalid")
		return
	}
	if s.opts.ProbeID != "" && request.ProbeID != s.opts.ProbeID {
		reject("capture request probe_id mismatch")
		return
	}
	if s.opts.Iface != "" && request.Iface != s.opts.Iface {
		reject("capture request iface mismatch")
		return
	}
	if s.opts.RecorderInstanceID != "" && request.RecorderInstanceID != s.opts.RecorderInstanceID {
		reject("capture request recorder_instance_id mismatch")
		return
	}
	evidence, err := s.gateway.HandleSuricataAlert(request.CorrelationID, payload)
	if err != nil {
		reject("suricata alert evidence decision failed: " + err.Error())
		return
	}
	result := evidence.Result
	capture := result.Capture
	if capture == nil {
		pending := "pending"
		attest := SidebandCaptureAttest{
			Schema:                sidebandAttestSchemaV1,
			TransportConnectionID: request.TransportConnectionID,
			CorrelationID:         request.CorrelationID,
			Disposition:           "accepted", OutcomeCode: "CAPTURE_ATTEST_ACCEPTED",
			Accepted: true, PcapState: &pending, PairedAt: now,
			AuditReceipt: evidence.Result.AuditReceipt,
		}
		if attest.AuditReceipt == "" {
			attest.AuditReceipt = s.recordSidebandReject("accepted", "CAPTURE_ATTEST_ACCEPTED",
				request.CorrelationID, request.TransportConnectionID, "accepted pending capture attestation")
		}
		_ = writeSidebandAttest(conn, attest)
		return
	}
	var suppressionID, reasonCode *string
	switch capture.PcapState {
	case "pcap_suppressed":
		value := capture.SuppressionID
		reason := capture.ReasonCode
		if !sidebandUUIDPattern.MatchString(value) || !sidebandReasonPattern.MatchString(reason) {
			reject("pcap_suppressed attestation metadata invalid")
			return
		}
		suppressionID = &value
		reasonCode = &reason
	case "capture_failed":
		if !sidebandReasonPattern.MatchString(capture.ReasonCode) {
			reject("capture_failed attestation reason invalid")
			return
		}
		reason := capture.ReasonCode
		reasonCode = &reason
	case "captured", "pending":
	default:
		reject("unsupported capture pcap_state")
		return
	}
	pcapState := capture.PcapState
	receipt := evidence.Result.AuditReceipt
	if receipt == "" {
		receipt = s.recordSidebandReject("accepted", "CAPTURE_ATTEST_ACCEPTED",
			request.CorrelationID, request.TransportConnectionID, "accepted capture attestation")
	}
	attest := SidebandCaptureAttest{
		Schema:                sidebandAttestSchemaV1,
		TransportConnectionID: request.TransportConnectionID,
		CorrelationID:         request.CorrelationID,
		Disposition:           "accepted", OutcomeCode: "CAPTURE_ATTEST_ACCEPTED",
		Accepted: true, PcapState: &pcapState,
		SuppressionID: suppressionID, ReasonCode: reasonCode,
		PairedAt: now, AuditReceipt: receipt,
	}
	if err := writeSidebandAttest(conn, attest); err != nil {
		s.recordError(err)
	}
}

func (s *SidebandServer) recordSidebandReject(counter, outcomeCode, correlationID, transportConnectionID, detail string) string {
	if receipt := s.gateway.recordSidebandAudit(counter, outcomeCode, correlationID, transportConnectionID, detail); receipt != "" {
		return receipt
	}
	return ""
}

func (s *SidebandServer) recordError(err error) {
	s.mu.Lock()
	s.lastError = err.Error()
	s.mu.Unlock()
}

func decodeSidebandRequest(reader io.Reader) (*SidebandCaptureRequest, []byte, error) {
	var length [4]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, nil, err
	}
	headerLen := binary.BigEndian.Uint32(length[:])
	if headerLen == 0 || int(headerLen) > maxSidebandHeaderBytes {
		return nil, nil, fmt.Errorf("sideband header_len %d out of range", headerLen)
	}
	headerBytes := make([]byte, headerLen)
	if _, err := io.ReadFull(reader, headerBytes); err != nil {
		return nil, nil, err
	}
	var request SidebandCaptureRequest
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(headerBytes, &raw); err != nil {
		return nil, nil, err
	}
	required := []string{"schema", "transport_connection_id", "correlation_id", "probe_id", "iface", "recorder_instance_id", "pcap_state"}
	for _, field := range required {
		if _, ok := raw[field]; !ok {
			return nil, nil, fmt.Errorf("sideband request missing %s", field)
		}
	}
	allowed := map[string]bool{"schema": true, "transport_connection_id": true, "correlation_id": true, "probe_id": true, "iface": true, "recorder_instance_id": true, "pcap_state": true, "suppression_id": true, "reason_code": true}
	for key := range raw {
		if !allowed[key] {
			return nil, nil, fmt.Errorf("sideband request unexpected field %s", key)
		}
	}
	if err := json.Unmarshal(headerBytes, &request); err != nil {
		return nil, nil, err
	}
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, nil, err
	}
	payloadLen := binary.BigEndian.Uint32(length[:])
	if int(payloadLen) > maxSidebandPayloadBytes {
		return nil, nil, fmt.Errorf("sideband payload_len %d out of range", payloadLen)
	}
	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(reader, payload); err != nil {
			return nil, nil, err
		}
	}
	return &request, payload, nil
}

func writeSidebandAttest(writer io.Writer, attest SidebandCaptureAttest) error {
	data, err := json.Marshal(attest)
	if err != nil {
		return err
	}
	if len(data) > maxSidebandAttestBytes {
		return errors.New("sideband attest exceeds limit")
	}
	frame := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(data)))
	copy(frame[4:], data)
	_, err = writer.Write(frame)
	return err
}

// Close stops accepting connections and removes the socket.
func (s *SidebandServer) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closing = true
	conns := make([]*net.UnixConn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	var err error
	if s.listener != nil {
		err = s.listener.Close()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	s.wg.Wait()
	return err
}

// Stats returns basic sideband server request counters.
func (s *SidebandServer) Stats() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{
		"requests": s.requests, "rejected": s.rejected, "last_error": s.lastError,
		"socket": s.opts.SocketPath, "counters": s.gateway.EvidenceAuditCounters(),
	}
}
