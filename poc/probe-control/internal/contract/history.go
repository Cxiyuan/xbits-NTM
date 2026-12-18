package contract

import "time"

type TerminalStatus string

const (
	TerminalActive     TerminalStatus = "active"
	TerminalReleased   TerminalStatus = "released"
	TerminalTombstoned TerminalStatus = "tombstoned"
	TerminalCleared    TerminalStatus = "cleared"
)

type HistoryEntry struct {
	CommandID       string
	HighestRevision int64
	TerminalStatus  TerminalStatus
	ContentSHA256   string
	RecordSHA256    string
	SignatureSHA256 string
	NonceSHA256     string
	raw             Value
}

type History struct {
	Schema        string
	ProbeID       string
	IdentityEpoch string
	UpdatedAt     time.Time
	Entries       []HistoryEntry
	AnchorMAC     string
	raw           Value
}

func (e HistoryEntry) Value() Value { return e.raw.Clone() }
func (h History) Value() Value      { return h.raw.Clone() }

func (h History) WithoutAnchorMAC() Value {
	if h.raw.Kind() == KindObject {
		return h.raw.WithoutKeys("anchor_mac")
	}
	return h.raw
}

func (h History) SHA256() (string, *ValidationError) {
	return DomainSHA256Hex("", h.WithoutAnchorMAC())
}

func (h History) Lookup(commandID string) (HistoryEntry, bool) {
	for _, e := range h.Entries {
		if e.CommandID == commandID {
			return e, true
		}
	}
	return HistoryEntry{}, false
}

func (h History) NonceOwner(nonceSHA string) (string, bool) {
	for _, e := range h.Entries {
		if e.NonceSHA256 == nonceSHA {
			return e.CommandID, true
		}
	}
	return "", false
}

func parseTerminalStatus(s, field string) (TerminalStatus, *ValidationError) {
	switch TerminalStatus(s) {
	case TerminalActive, TerminalReleased, TerminalTombstoned, TerminalCleared:
		return TerminalStatus(s), nil
	default:
		return "", fail(ERR_SCHEMA, field)
	}
}

func ParseHistoryValue(v Value, integrityKey []byte) (History, *ValidationError) {
	fields, err := exactObject(v, "history", []string{
		"schema", "probe_id", "identity_epoch", "updated_at", "entries", "anchor_mac",
	})
	if err != nil {
		return History{}, err
	}
	if err := requireSchema(fields, SchemaHistory, "history"); err != nil {
		return History{}, err
	}
	probeID, err := stringField(fields, "probe_id", "history")
	if err != nil || !isProbeID(probeID) {
		return History{}, fail(ERR_SCHEMA, "history.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "history")
	if err != nil || !isUUIDv4(epoch) {
		return History{}, fail(ERR_SCHEMA, "history.identity_epoch")
	}
	updatedText, err := stringField(fields, "updated_at", "history")
	if err != nil {
		return History{}, err
	}
	updatedAt, err := parseUTC(updatedText, "history.updated_at")
	if err != nil {
		return History{}, err
	}
	entryArr, err := arrayField(fields, "entries", "history")
	if err != nil {
		return History{}, err
	}
	if len(entryArr) > 8192 {
		return History{}, fail(ERR_HISTORY_FULL, "history.entries")
	}
	entries := make([]HistoryEntry, 0, len(entryArr))
	seen := make(map[string]struct{}, len(entryArr))
	for i, item := range entryArr {
		field := "history.entries[" + itoa(i) + "]"
		ef, err := exactObject(item, field, []string{
			"command_id", "highest_revision", "terminal_status", "content_sha256",
			"record_sha256", "signature_sha256", "nonce_sha256",
		})
		if err != nil {
			return History{}, err
		}
		commandID, err := stringField(ef, "command_id", field)
		if err != nil || !isCommandID(commandID) {
			return History{}, fail(ERR_SCHEMA, field+".command_id")
		}
		if _, dup := seen[commandID]; dup {
			return History{}, fail(ERR_DUPLICATE_CONFLICT, field+".command_id")
		}
		seen[commandID] = struct{}{}
		rev, err := intField(ef, "highest_revision", field)
		if err != nil || rev < 1 {
			return History{}, fail(ERR_SCHEMA, field+".highest_revision")
		}
		statusText, err := stringField(ef, "terminal_status", field)
		if err != nil {
			return History{}, err
		}
		status, err := parseTerminalStatus(statusText, field+".terminal_status")
		if err != nil {
			return History{}, err
		}
		contentSHA, err := stringField(ef, "content_sha256", field)
		if err != nil || !isHex64(contentSHA) {
			return History{}, fail(ERR_SCHEMA, field+".content_sha256")
		}
		recordSHA, err := stringField(ef, "record_sha256", field)
		if err != nil || !isHex64(recordSHA) {
			return History{}, fail(ERR_SCHEMA, field+".record_sha256")
		}
		sigSHA, err := stringField(ef, "signature_sha256", field)
		if err != nil || !isHex64(sigSHA) {
			return History{}, fail(ERR_SCHEMA, field+".signature_sha256")
		}
		nonceSHA, err := stringField(ef, "nonce_sha256", field)
		if err != nil || !isHex64(nonceSHA) {
			return History{}, fail(ERR_SCHEMA, field+".nonce_sha256")
		}
		entries = append(entries, HistoryEntry{
			CommandID: commandID, HighestRevision: rev, TerminalStatus: status,
			ContentSHA256: contentSHA, RecordSHA256: recordSHA,
			SignatureSHA256: sigSHA, NonceSHA256: nonceSHA, raw: item.Clone(),
		})
	}
	mac, err := stringField(fields, "anchor_mac", "history")
	if err != nil || !isHex64(mac) {
		return History{}, fail(ERR_SCHEMA, "history.anchor_mac")
	}
	want, macErr := DomainHMACHex(integrityKey, DOMAIN_LOCAL_FILE_MAC, v.WithoutKeys("anchor_mac"))
	if macErr != nil {
		return History{}, macErr
	}
	if !constantHexEqual(mac, want) {
		return History{}, fail(ERR_DISK_INTEGRITY, "history.anchor_mac")
	}
	return History{
		Schema: SchemaHistory, ProbeID: probeID, IdentityEpoch: epoch,
		UpdatedAt: updatedAt, Entries: entries, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

func HistoryEntryForCommand(c Command, status TerminalStatus) HistoryEntry {
	return HistoryEntry{
		CommandID: c.CommandID, HighestRevision: c.Revision, TerminalStatus: status,
		ContentSHA256: c.ContentSHA256, RecordSHA256: mustRecordSHA(c),
		SignatureSHA256: c.SignatureSHA256(), NonceSHA256: c.NonceSHA256(),
		raw: historyEntryValue(c, status),
	}
}

func mustRecordSHA(c Command) string {
	s, _ := c.RecordSHA256()
	return s
}

func historyEntryValue(c Command, status TerminalStatus) Value {
	return ObjectValue(map[string]Value{
		"command_id":       StringValue(c.CommandID),
		"highest_revision": IntValue(c.Revision),
		"terminal_status":  StringValue(string(status)),
		"content_sha256":   StringValue(c.ContentSHA256),
		"record_sha256":    StringValue(mustRecordSHA(c)),
		"signature_sha256": StringValue(c.SignatureSHA256()),
		"nonce_sha256":     StringValue(c.NonceSHA256()),
	})
}

func BuildHistory(probeID, identityEpoch string, updatedAt time.Time, entries []HistoryEntry, integrityKey []byte) (History, Value, *ValidationError) {
	vals := make([]Value, 0, len(entries))
	for _, e := range entries {
		vals = append(vals, e.raw.Clone())
	}
	withoutMAC := ObjectValue(map[string]Value{
		"schema":         StringValue(SchemaHistory),
		"probe_id":       StringValue(probeID),
		"identity_epoch": StringValue(identityEpoch),
		"updated_at":     StringValue(formatUTC(updatedAt)),
		"entries":        ArrayValue(vals),
	})
	mac, err := DomainHMACHex(integrityKey, DOMAIN_LOCAL_FILE_MAC, withoutMAC)
	if err != nil {
		return History{}, Value{}, err
	}
	raw := withoutMAC.WithField("anchor_mac", StringValue(mac))
	h, err := ParseHistoryValue(raw, integrityKey)
	if err != nil {
		return History{}, Value{}, err
	}
	return h, raw, nil
}
