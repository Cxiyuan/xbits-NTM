// Package sourcestatus implements the r3 xbits.source_status.v1 local source
// status contract (no payload, read-only status socket path
// /run/xbits/status/<engine>-<instance_id>.sock).
package sourcestatus

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	SchemaV1    = "xbits.source_status.v1"
	PathPattern = "/run/xbits/status/<engine>-<instance_id>.sock"
)

var (
	identifierPattern  = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
	allowedEngines     = map[string]bool{"zeek": true, "ndpi": true}
	allowedDropReasons = map[string]bool{
		"queue_full": true, "disconnected": true, "write_error": true, "oversize": true,
	}
)

// StreamCounters are the r3 Zeek/nDPI source counters. Zeek uses
// offered_total; nDPI uses flows_seen. No payload fields are allowed.
type StreamCounters struct {
	OfferedTotal    int64            `json:"offered_total,omitempty"`
	FlowsSeen       int64            `json:"flows_seen,omitempty"`
	SentTotal       int64            `json:"sent_total"`
	DroppedTotal    int64            `json:"dropped_total"`
	DroppedByReason map[string]int64 `json:"dropped_by_reason"`
	QueueDepth      int64            `json:"queue_depth"`
	QueueBytes      int64            `json:"queue_bytes"`
}

// Status is the r3 xbits.source_status.v1 response shape.
type Status struct {
	Schema     string                    `json:"schema"`
	Source     string                    `json:"source"`
	InstanceID string                    `json:"instance_id"`
	ProbeID    string                    `json:"probe_id"`
	Iface      string                    `json:"iface"`
	Streams    map[string]StreamCounters `json:"streams"`
}

// SocketPath returns the r3 status socket path for engine/instance.
func SocketPath(engine, instanceID string) (string, error) {
	if !allowedEngines[engine] {
		return "", fmt.Errorf("source status engine invalid: %q", engine)
	}
	if instanceID == "" || !identifierPattern.MatchString(instanceID) {
		return "", fmt.Errorf("source status instance_id invalid: %q", instanceID)
	}
	return "/run/xbits/status/" + engine + "-" + instanceID + ".sock", nil
}

// Validate checks the status shape and counter/drop-reason invariants.
func Validate(status Status) error {
	if status.Schema != SchemaV1 {
		return errors.New("source status schema must be xbits.source_status.v1")
	}
	if !allowedEngines[status.Source] {
		return fmt.Errorf("source status source invalid: %q", status.Source)
	}
	if status.InstanceID == "" || status.ProbeID == "" || status.Iface == "" {
		return errors.New("source status missing instance_id/probe_id/iface")
	}
	if len(status.Streams) == 0 {
		return errors.New("source status requires at least one stream")
	}
	for stream, counters := range status.Streams {
		if stream == "" {
			return errors.New("source status stream name empty")
		}
		if counters.SentTotal < 0 || counters.DroppedTotal < 0 || counters.QueueDepth < 0 || counters.QueueBytes < 0 || counters.OfferedTotal < 0 || counters.FlowsSeen < 0 {
			return fmt.Errorf("stream %s has negative counter", stream)
		}
		var reasonSum int64
		for reason, value := range counters.DroppedByReason {
			if !allowedDropReasons[reason] {
				return fmt.Errorf("stream %s unknown drop reason %q", stream, reason)
			}
			if value < 0 {
				return fmt.Errorf("stream %s negative drop reason count", stream)
			}
			reasonSum += value
		}
		if reasonSum != counters.DroppedTotal {
			return fmt.Errorf("stream %s dropped_by_reason sum %d != dropped_total %d", stream, reasonSum, counters.DroppedTotal)
		}
		offered := counters.OfferedTotal
		if status.Source == "ndpi" {
			offered = counters.FlowsSeen
		}
		if offered < counters.SentTotal+counters.DroppedTotal+counters.QueueDepth {
			return fmt.Errorf("stream %s offered/flows_seen %d < sent+dropped+depth", stream, offered)
		}
	}
	return nil
}

// ParseStatus strict-decodes status JSON (no unknown/payload fields).
func ParseStatus(data []byte) (*Status, error) {
	var status Status
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&status); err != nil {
		return nil, err
	}
	if err := Validate(status); err != nil {
		return nil, err
	}
	return &status, nil
}
