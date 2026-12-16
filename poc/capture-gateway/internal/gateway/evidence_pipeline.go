package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

const maxRecentEvidenceFramesPerTuple = 64

// AlertEvidence is the runtime result of one Suricata alert evidence decision:
// the evidence recorder result plus the real EVE event time. capture-gateway
// does not build xbits.event.v1 envelopes; the Kafka connector gateway owns
// epoch/seq/event_id/ts assignment when forwarding the exact EVE payload.
type AlertEvidence struct {
	OfferID   string                   `json:"offer_id"`
	Result    recording.EvidenceResult `json:"result"`
	EventTime time.Time                `json:"event_time"`
	EventTS   string                   `json:"event_ts,omitempty"`
	// Legacy fields kept for API compatibility; capture-gateway no longer
	// fabricates xbits.event.v1 envelopes. The Kafka connector gateway owns
	// epoch/seq/event_id/ts envelope assignment when it forwards the raw EVE.
	Event     map[string]any `json:"event,omitempty"`
	EventJSON []byte         `json:"-"`
}

func suppressTupleFromFilter(tuple filter.Tuple) (suppress.Tuple, bool) {
	if tuple.Malformed || tuple.Truncated || !tuple.Source.IsValid() || !tuple.Destination.IsValid() {
		return suppress.Tuple{}, false
	}
	protocol := strings.ToLower(strings.TrimSpace(tuple.Protocol))
	switch protocol {
	case "tcp", "udp", "icmp", "sctp", "other":
	case "icmpv6", "ipv6-icmp":
		// filter.Decode labels IPv6-ICMP separately; S1 tuple identity uses
		// the single "icmp" proto with null ports on both frame and EVE sides.
		protocol = "icmp"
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

// canonicalEvidenceIP normalizes one alert address to the same text form used
// by filter.Tuple (and therefore the recent-frame ring). Suricata EVE emits
// zero-padded IPv6 literals, while netip.Addr.String() emits the canonical
// compressed form used by the packet decoder.
func canonicalEvidenceIP(value string) (string, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || address.Zone() != "" {
		return "", fmt.Errorf("invalid IPv4/IPv6 address %q", value)
	}
	return address.String(), nil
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
	DestIP    string `json:"dest_ip"`
	DestPort  *int   `json:"dest_port"`
	Proto     string `json:"proto"`
	Alert     *struct {
		SignatureID uint32 `json:"signature_id"`
		Rev         uint32 `json:"rev"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"`
	} `json:"alert"`
}

// parseSuricataEVETime accepts real Suricata 8.0.8 EVE timestamps, including
// the "+0000" offset form without a colon, as well as RFC3339 with colon/Z.
func parseSuricataEVETime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, errors.New("suricata alert payload missing timestamp")
	}
	layouts := []string{
		time.RFC3339Nano,
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("suricata alert payload timestamp %q is invalid", value)
}

func parseSuricataAlert(payload []byte) (suppress.Offer, time.Time, error) {
	var alert suricataEVEAlert
	if err := json.Unmarshal(payload, &alert); err != nil {
		return suppress.Offer{}, time.Time{}, fmt.Errorf("parse Suricata alert payload: %w", err)
	}
	if alert.EventType != "" && alert.EventType != "alert" {
		return suppress.Offer{}, time.Time{}, fmt.Errorf("suricata event_type %q is not an alert", alert.EventType)
	}
	if alert.Alert == nil || alert.Alert.SignatureID == 0 {
		return suppress.Offer{}, time.Time{}, errors.New("suricata alert payload missing alert.signature_id")
	}
	srcIP, err := canonicalEvidenceIP(alert.SrcIP)
	if err != nil {
		return suppress.Offer{}, time.Time{}, fmt.Errorf("suricata alert payload src_ip: %w", err)
	}
	dstIP, err := canonicalEvidenceIP(alert.DestIP)
	if err != nil {
		return suppress.Offer{}, time.Time{}, fmt.Errorf("suricata alert payload dest_ip: %w", err)
	}
	protocol := strings.ToLower(strings.TrimSpace(alert.Proto))
	switch protocol {
	case "tcp", "udp", "icmp", "sctp", "other":
	case "icmpv6", "ipv6-icmp":
		protocol = "icmp"
	default:
		return suppress.Offer{}, time.Time{}, fmt.Errorf("suricata alert payload protocol %q unsupported", alert.Proto)
	}
	tuple := suppress.Tuple{
		SrcIP: srcIP, DstIP: dstIP, Protocol: suppress.Protocol(protocol),
	}
	if protocol == "icmp" || protocol == "other" {
		if alert.SrcPort != nil || alert.DestPort != nil {
			return suppress.Offer{}, time.Time{}, errors.New("icmp/other alert must not carry ports")
		}
		tuple.SrcPort = suppress.NullablePort{Set: true, Null: true}
		tuple.DstPort = suppress.NullablePort{Set: true, Null: true}
	} else {
		if alert.SrcPort == nil || alert.DestPort == nil {
			return suppress.Offer{}, time.Time{}, errors.New("tcp/udp/sctp alert requires src_port and dest_port")
		}
		if *alert.SrcPort < 0 || *alert.SrcPort > 65535 || *alert.DestPort < 0 || *alert.DestPort > 65535 {
			return suppress.Offer{}, time.Time{}, errors.New("suricata alert payload port out of range")
		}
		tuple.SrcPort = suppress.NullablePort{Set: true, Value: *alert.SrcPort}
		tuple.DstPort = suppress.NullablePort{Set: true, Value: *alert.DestPort}
	}
	eventTime, err := parseSuricataEVETime(alert.Timestamp)
	if err != nil {
		return suppress.Offer{}, time.Time{}, err
	}
	return suppress.Offer{
		SID: alert.Alert.SignatureID, Rev: alert.Alert.Rev,
		Tuple: tuple, State: "active",
		EventTime: eventTime.Format(time.RFC3339Nano),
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
	offer, eventTime, err := parseSuricataAlert(payload)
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
	// capture-gateway only handles the real EVE event time and returns the
	// evidence decision/capture block; the Kafka connector gateway assigns
	// epoch/seq/event_id/ts when it builds the xbits.event.v1 envelope.
	return AlertEvidence{
		OfferID: offerID, Result: result,
		EventTime: eventTime, EventTS: eventTime.Format(time.RFC3339Nano),
	}, nil
}

// EvidenceEvents is retained for compatibility; capture-gateway no longer
// fabricates xbits.event.v1 envelopes (the Kafka connector gateway owns the
// envelope and its epoch/seq/event_id/ts assignment).
func (g *Gateway) EvidenceEvents() [][]byte {
	g.evidenceMu.Lock()
	defer g.evidenceMu.Unlock()
	out := make([][]byte, len(g.evidenceEvents))
	for index := range g.evidenceEvents {
		out[index] = append([]byte(nil), g.evidenceEvents[index]...)
	}
	return out
}

// recordSidebandAudit persists one structured sideband/attestation audit event
// (including rejected/malformed/forged paths) and returns its persistent
// audit receipt. It never synthesizes a non-persisted receipt when the
// evidence recorder is available.
func (g *Gateway) recordSidebandAudit(counter, outcomeCode, correlationID, transportConnectionID, detail string) string {
	if g.evidence == nil {
		return ""
	}
	audit := g.evidence.RecordSidebandRejection(counter, outcomeCode, correlationID, transportConnectionID, detail)
	return audit.AuditReceipt
}

// RecordSidebandRejection is the exported test/admin entry point for the
// persistent sideband rejection audit path.
func (g *Gateway) RecordSidebandRejection(counter, outcomeCode, correlationID, transportConnectionID, detail string) string {
	return g.recordSidebandAudit(counter, outcomeCode, correlationID, transportConnectionID, detail)
}

// EvidenceAuditCounters returns the §6.1 per-result capture attestation
// counters observed by the recorder sideband/evidence path.
func (g *Gateway) EvidenceAuditCounters() map[string]int64 {
	if g.evidence == nil {
		return map[string]int64{}
	}
	return g.evidence.AuditCounters()
}
