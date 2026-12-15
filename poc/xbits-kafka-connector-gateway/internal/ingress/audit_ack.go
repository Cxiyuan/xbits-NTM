package ingress

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// suppress_audit ACK capability is scoped to the recorder/suppress_audit
// stream only. Other seven streams and the three raw ingress framings keep
// their frozen r3 behavior; no fields are added to xbits.event.v1.
const (
	AuditAckSchema          = "xbits.suppress_audit_ack.v1"
	AuditAckCapabilityField = "xbits_suppress_audit_ack_capability"
	AuditAckCapabilityV1    = "xbits.suppress_audit.ack.v1"
	MaxAuditAckBytes        = 4096
)

// AuditAck is the gateway receipt frame sent after a suppress_audit record is
// accepted into the gateway checkpoint+control queue (not a Kafka delivery
// receipt; Kafka mirroring remains asynchronous).
type AuditAck struct {
	Schema     string `json:"schema"`
	AuditAcked bool   `json:"audit_acked"`
	Accepted   bool   `json:"accepted"`
	Epoch      int64  `json:"epoch,omitempty"`
	Seq        int64  `json:"seq,omitempty"`
	Reason     string `json:"reason,omitempty"`
	At         string `json:"at"`
}

type auditAckCapability struct {
	Field string `json:"xbits_suppress_audit_ack_capability"`
}

// AuditAckCapabilityPayload returns the raw JSON capability declaration frame
// sent once per suppress_audit connection by new recorder clients.
func AuditAckCapabilityPayload() []byte {
	return []byte(`{"` + AuditAckCapabilityField + `":"` + AuditAckCapabilityV1 + `"}`)
}

// IsAuditAckCapability reports whether a raw suppress_audit payload is the
// explicit ACK capability declaration. It never matches audit event payloads.
func IsAuditAckCapability(payload []byte) bool {
	if len(payload) == 0 || len(payload) > 256 || !strings.HasPrefix(strings.TrimSpace(string(payload)), "{") {
		return false
	}
	var declaration auditAckCapability
	if err := json.Unmarshal(payload, &declaration); err != nil {
		return false
	}
	return declaration.Field == AuditAckCapabilityV1
}

// EncodeAuditAck marshals one ACK frame payload.
func EncodeAuditAck(ack AuditAck) ([]byte, error) {
	if ack.Schema == "" {
		ack.Schema = AuditAckSchema
	}
	if ack.Schema != AuditAckSchema {
		return nil, fmt.Errorf("audit ack schema must be %s", AuditAckSchema)
	}
	return json.Marshal(ack)
}

// WriteAuditAck writes one u32be length-prefixed ACK frame.
func WriteAuditAck(writer io.Writer, ack AuditAck) error {
	payload, err := EncodeAuditAck(ack)
	if err != nil {
		return err
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	for len(frame) > 0 {
		written, writeErr := writer.Write(frame)
		if writeErr != nil {
			return writeErr
		}
		frame = frame[written:]
	}
	return nil
}

// ReadAuditAck reads one u32be length-prefixed ACK frame.
func ReadAuditAck(reader io.Reader) (*AuditAck, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > MaxAuditAckBytes {
		return nil, errors.New("invalid suppress_audit ack length")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	var ack AuditAck
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&ack); err != nil {
		return nil, err
	}
	if ack.Schema != AuditAckSchema {
		return nil, fmt.Errorf("unexpected suppress_audit ack schema %q", ack.Schema)
	}
	return &ack, nil
}

// AuditPayloadDigest is a small helper for structure-preserving audit tests.
func AuditPayloadDigest(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}
