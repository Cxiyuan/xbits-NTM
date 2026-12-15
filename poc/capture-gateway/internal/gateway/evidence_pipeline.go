package gateway

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

const maxRecentEvidenceFramesPerTuple = 64

// AlertEvidence is the runtime result of one Suricata alert evidence decision:
// the evidence recorder result plus the xbits.event.v1 envelope carrying the
// optional capture block copied from the recorder sideband attestation.
type AlertEvidence struct {
	OfferID   string                   `json:"offer_id"`
	Result    recording.EvidenceResult `json:"result"`
	Event     map[string]any           `json:"event"`
	EventJSON []byte                   `json:"-"`
}

func suppressTupleFromFilter(tuple filter.Tuple) (suppress.Tuple, bool) {
	if tuple.Malformed || tuple.Truncated || !tuple.Source.IsValid() || !tuple.Destination.IsValid() {
		return suppress.Tuple{}, false
	}
	protocol := strings.ToLower(tuple.Protocol)
	switch protocol {
	case "tcp", "udp", "icmp", "sctp", "other":
	default:
		switch protocol {
		case "6":
			protocol = "tcp"
		case "17":
			protocol = "udp"
		case "1", "58":
			protocol = "icmp"
		case "132":
			protocol = "sctp"
		default:
			protocol = "other"
		}
	}
	result := suppress.Tuple{
		SrcIP: tuple.Source.String(), DstIP: tuple.Destination.String(),
		Protocol: suppress.Protocol(protocol),
	}
	if protocol == "icmp" || protocol == "other" {
		result.SrcPort = suppress.NullablePort{Set: true, Null: true}
		result.DstPort = suppress.NullablePort{Set: true, Null: true}
	} else {
		result.SrcPort = suppress.NullablePort{Set: true, Value: int(tuple.SourcePort)}
		result.DstPort = suppress.NullablePort{Set: true, Value: int(tuple.DestPort)}
	}
	return result, true
}

func evidenceTupleKey(tuple suppress.Tuple) string {
	encoded, _ := json.Marshal(tuple)
	return string(encoded)
}

func (g *Gateway) recordRecentEvidenceFrame(iface string, tuple filter.Tuple, frame recording.EvidenceFrame) {
	suppressTuple, ok := suppressTupleFromFilter(tuple)
	if !ok {
		return
	}
	key := evidenceTupleKey(suppressTuple)
	g.evidenceMu.Lock()
	defer g.evidenceMu.Unlock()
	if g.recentFrames == nil {
		g.recentFrames = make(map[string][]recording.EvidenceFrame)
	}
	frames := append(g.recentFrames[key], frame)
	if len(frames) > maxRecentEvidenceFramesPerTuple {
		frames = frames[len(frames)-maxRecentEvidenceFramesPerTuple:]
	}
	g.recentFrames[key] = frames
}

func (g *Gateway) recentFramesForTuple(tuple suppress.Tuple) []recording.EvidenceFrame {
	key := evidenceTupleKey(tuple)
	g.evidenceMu.Lock()
	defer g.evidenceMu.Unlock()
	frames := g.recentFrames[key]
	out := make([]recording.EvidenceFrame, len(frames))
	copy(out, frames)
	return out
}

type suricataEVEAlert struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	SrcPort   *int   `json:"src_port"`
	DstIP     string `json:"dst_ip"`
	DstPort   *int   `json:"dst_port"`
	Proto     string `json:"proto"`
	Alert     *struct {
		SignatureID uint32 `json:"signature_id"`
		Rev         uint32 `json:"rev"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"`
	} `json:"alert"`
}

func parseSuricataAlert(payload []byte) (suppress.Offer, time.Time, error) {
	var alert suricataEVEAlert
	if err := json.Unmarshal(payload, &alert); err != nil {
		return suppress.Offer{}, time.Time{}, fmt.Errorf("parse Suricata alert payload: %w", err)
	}
	if alert.Alert == nil || alert.Alert.SignatureID == 0 {
		return suppress.Offer{}, time.Time{}, errors.New("suricata alert payload missing alert.signature_id")
	}
	if net.ParseIP(alert.SrcIP) == nil || net.ParseIP(alert.DstIP) == nil {
		return suppress.Offer{}, time.Time{}, errors.New("suricata alert payload has invalid src/dst IP")
	}
	protocol := strings.ToLower(alert.Proto)
	switch protocol {
	case "tcp", "udp", "icmp", "sctp", "other":
	default:
		return suppress.Offer{}, time.Time{}, fmt.Errorf("suricata alert payload protocol %q unsupported", alert.Proto)
	}
	tuple := suppress.Tuple{
		SrcIP: alert.SrcIP, DstIP: alert.DstIP, Protocol: suppress.Protocol(protocol),
	}
	if protocol == "icmp" || protocol == "other" {
		if alert.SrcPort != nil || alert.DstPort != nil {
			return suppress.Offer{}, time.Time{}, errors.New("icmp/other alert must not carry ports")
		}
		tuple.SrcPort = suppress.NullablePort{Set: true, Null: true}
		tuple.DstPort = suppress.NullablePort{Set: true, Null: true}
	} else {
		if alert.SrcPort == nil || alert.DstPort == nil {
			return suppress.Offer{}, time.Time{}, errors.New("tcp/udp/sctp alert requires src_port and dst_port")
		}
		tuple.SrcPort = suppress.NullablePort{Set: true, Value: *alert.SrcPort}
		tuple.DstPort = suppress.NullablePort{Set: true, Value: *alert.DstPort}
	}
	eventTime := time.Now().UTC()
	if alert.Timestamp != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, alert.Timestamp); err == nil {
			eventTime = parsed.UTC()
		}
	}
	return suppress.Offer{
		SID: alert.Alert.SignatureID, Rev: alert.Alert.Rev,
		Tuple: tuple, State: "active",
	}, eventTime, nil
}

// HandleSuricataAlert is the production Suricata alert -> suppression decision
// -> recorder evidence path. It invokes Gateway.OfferEvidence (which calls the
// real EvidenceRecorder), builds the xbits.event.v1 envelope with the optional
// capture block, and records the event for runtime status/evidence output.
func (g *Gateway) HandleSuricataAlert(offerID string, payload []byte) (AlertEvidence, error) {
	if g.evidence == nil {
		return AlertEvidence{}, errors.New("suppression evidence path is not enabled")
	}
	offer, _, err := parseSuricataAlert(payload)
	if err != nil {
		return AlertEvidence{}, err
	}
	if offerID == "" {
		sum := sha256.Sum256(payload)
		offerID = "alert-" + hex.EncodeToString(sum[:8])
	}
	offer.OfferID = offerID
	frames := g.recentFramesForTuple(offer.Tuple)
	result, err := g.OfferEvidence(offer, frames)
	if err != nil {
		return AlertEvidence{}, err
	}
	event, encoded, err := g.buildAlertEvent(payload, result.Capture)
	if err != nil {
		return AlertEvidence{}, err
	}
	g.evidenceMu.Lock()
	g.evidenceEvents = append(g.evidenceEvents, encoded)
	g.evidenceMu.Unlock()
	return AlertEvidence{OfferID: offerID, Result: result, Event: event, EventJSON: encoded}, nil
}

func (g *Gateway) tableScope() suppress.Scope {
	g.mu.RLock()
	defer g.mu.RUnlock()
	scope := suppress.Scope{Engine: "recorder", ProbeID: g.cfg.Suppression.ProbeID, Iface: g.cfg.Suppression.Iface}
	return scope
}

func newUUID() string {
	var bytes [16]byte
	_, _ = rand.Read(bytes[:])
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16])
}

func (g *Gateway) buildAlertEvent(payload []byte, capture *suppress.CaptureBlock) (map[string]any, []byte, error) {
	sum := sha256.Sum256(payload)
	scope := g.tableScope()
	instanceID := g.cfg.Suppression.RecorderInstanceID
	if instanceID == "" {
		instanceID = "recorder-01"
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	event := map[string]any{
		"v":                      "xbits.event.v1",
		"engine":                 "suricata",
		"stream":                 "alert",
		"payload_schema_version": "suricata.eve.v8",
		"payload_encoding":       "json",
		"payload_bytes":          len(payload),
		"payload_sha256":         hex.EncodeToString(sum[:]),
		"epoch":                  int64(1),
		"seq":                    int64(1),
		"event_id":               newUUID(),
		"priority":               "high",
		"ts":                     now,
		"probe_id":               scope.ProbeID,
		"iface":                  scope.Iface,
		"keys": map[string]any{
			"capture_point_id":   scope.ProbeID,
			"engine_instance_id": instanceID,
		},
		"payload": string(payload),
	}
	if capture != nil {
		captureBlock := map[string]any{"pcap_state": capture.PcapState}
		if capture.SuppressionID != "" {
			captureBlock["suppression_id"] = capture.SuppressionID
		}
		if capture.ReasonCode != "" {
			captureBlock["reason_code"] = capture.ReasonCode
		}
		event["capture"] = captureBlock
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return nil, nil, err
	}
	return event, encoded, nil
}

// EvidenceEvents returns the xbits.event.v1 envelopes built by the runtime
// alert evidence path.
func (g *Gateway) EvidenceEvents() [][]byte {
	g.evidenceMu.Lock()
	defer g.evidenceMu.Unlock()
	out := make([][]byte, len(g.evidenceEvents))
	for index := range g.evidenceEvents {
		out[index] = append([]byte(nil), g.evidenceEvents[index]...)
	}
	return out
}
