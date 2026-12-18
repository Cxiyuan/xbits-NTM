package platformtrust

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// IntentSchemaVersion identifies the gateway-to-root binding intent document.
const IntentSchemaVersion = "xbits.platform_trust_intent.v1"

// IntentAction is the only operation a gateway may request from the root apply
// helper. The gateway never writes the active trust record itself.
type IntentAction string

const (
	// ActionBind installs or rotates the platform trust record.
	ActionBind IntentAction = "bind"
	// ActionRevoke removes the trust record, making every platform egress fail
	// closed.
	ActionRevoke IntentAction = "revoke"
)

// Intent is the gateway-group-writable binding request. For bind, Trust must be
// a complete, validated record produced by the gateway's isolated probe; a
// client-supplied pin is impossible because the API accepts only a probe id and
// this document is written by the gateway process.
type Intent struct {
	SchemaVersion string       `json:"schema_version"`
	Action        IntentAction `json:"action"`
	Trust         *Trust       `json:"trust,omitempty"`
	RequestedAt   time.Time    `json:"requested_at"`
	Actor         string       `json:"actor"`
}

// Validate checks the intent invariants and the embedded trust record.
func (i Intent) Validate() error {
	if i.SchemaVersion != IntentSchemaVersion {
		return fmt.Errorf("unsupported platform trust intent schema %q", i.SchemaVersion)
	}
	switch i.Action {
	case ActionBind:
		if i.Trust == nil {
			return errors.New("bind intent requires a trust record")
		}
		if err := i.Trust.Validate(); err != nil {
			return err
		}
		if i.Trust.Actor != i.Actor {
			return errors.New("intent actor must match the trust actor")
		}
	case ActionRevoke:
		if i.Trust != nil {
			return errors.New("revoke intent must not carry a trust record")
		}
	default:
		return fmt.Errorf("unsupported platform trust intent action %q", i.Action)
	}
	if i.RequestedAt.IsZero() {
		return errors.New("intent requested_at is required")
	}
	if strings.TrimSpace(i.Actor) == "" || len(i.Actor) > 128 {
		return errors.New("intent actor must be 1..128 characters")
	}
	return nil
}

// EncodeIntent returns the canonical intent JSON.
func EncodeIntent(intent Intent) ([]byte, error) {
	if err := intent.Validate(); err != nil {
		return nil, err
	}
	intent.RequestedAt = intent.RequestedAt.UTC()
	if intent.Trust != nil {
		trust := *intent.Trust
		trust.SANs = append([]string(nil), intent.Trust.SANs...)
		sort.Strings(trust.SANs)
		intent.Trust = &trust
	}
	return json.MarshalIndent(intent, "", "  ")
}

// WriteIntentAtomic validates the intent and replaces path atomically with the
// gateway group ownership. The root apply helper only ever reads this file.
func WriteIntentAtomic(path string, intent Intent, opts WriteOptions) error {
	if path == "" {
		return errors.New("platform trust intent path is required")
	}
	data, err := EncodeIntent(intent)
	if err != nil {
		return err
	}
	return writeAtomicBytes(path, data, opts)
}

// DecodeIntent strictly parses an intent document.
func DecodeIntent(data []byte) (Intent, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var intent Intent
	if err := decoder.Decode(&intent); err != nil {
		return Intent{}, fmt.Errorf("decode platform trust intent: %w", err)
	}
	if decoder.More() {
		return Intent{}, errors.New("platform trust intent has trailing data")
	}
	if err := intent.Validate(); err != nil {
		return Intent{}, err
	}
	return intent, nil
}
