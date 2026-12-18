package store

// Frozen capacity limits and thresholds from control-interface v1.5 section
// 6.5 / 9. These are storage policy constants owned by P2; violations are
// mapped to frozen contract error codes by the contract adapter.
const (
	RecordsWarningCount  = 768
	RecordsCriticalCount = 922
	RecordsMaxCount      = 1024

	HistoryWarningCount  = 6144
	HistoryCriticalCount = 7372
	HistoryMaxCount      = 8192

	DefaultDirQuotaBytes   int64 = 256 * 1024 * 1024
	StorageWarningPercent  int64 = 80
	StorageBackpressurePct int64 = 90
	StorageFullPercent     int64 = 100
)

// CapacityLevel reports a warning/critical/blocked threshold state.
type CapacityLevel string

const (
	CapacityOK       CapacityLevel = "ok"
	CapacityWarning  CapacityLevel = "warning"
	CapacityCritical CapacityLevel = "critical"
	CapacityBlocked  CapacityLevel = "blocked"
)

// CapacityReason is a storage-policy reason without duplicating contract error
// code constants. The contract adapter maps these to frozen codes.
type CapacityReason string

const (
	ReasonRecordsWarning         CapacityReason = "records_warning"
	ReasonRecordsCritical        CapacityReason = "records_critical"
	ReasonRecordsFull            CapacityReason = "records_full_new_command_id"
	ReasonHistoryWarning         CapacityReason = "history_warning"
	ReasonHistoryCritical        CapacityReason = "history_critical"
	ReasonHistoryFull            CapacityReason = "history_full_new_entry"
	ReasonStorageWarning         CapacityReason = "storage_warning"
	ReasonStorageBackpressure    CapacityReason = "storage_backpressure"
	ReasonStorageFull            CapacityReason = "storage_full"
	ReasonStorageStatUnavailable CapacityReason = "storage_stat_unavailable"
)

// CapacityInput describes the current local usage at a prospective state
// commit or history append.
type CapacityInput struct {
	RecordCount  int
	HistoryCount int
	// AddingNewCommandID is true only for a new command_id (not an update,
	// tombstone, or carry-forward). At the 1024 cap, updates remain allowed.
	AddingNewCommandID bool
	// AddingHistoryEntry is false for carry-forward of an already recorded
	// command_id. At the 8192 cap only non-adding operations remain allowed.
	AddingHistoryEntry bool
	DirBytes           int64
	// QuotaBytes overrides the 256 MiB default when > 0 (used by small-quota
	// tests; production uses the default).
	QuotaBytes int64
	// SizeErr reports that directory size could not be determined.
	SizeErr error
}

// CapacityDecision is the backpressure result. Auto-eviction and compaction
// are intentionally absent and disallowed.
type CapacityDecision struct {
	RecordsLevel CapacityLevel
	HistoryLevel CapacityLevel
	StorageLevel CapacityLevel
	// AcceptNewState allows accepting/persisting a new desired state.
	AcceptNewState bool
	// ApplyNewRevision allows applying a newer state revision.
	ApplyNewRevision bool
	// AdvancePublishedCursor allows pending ACKs to move the cursor. At 100%
	// the disk keeps the last valid state and stops advancing applied/cursor.
	AdvancePublishedCursor bool
	// DrainExistingAudit allows retrying persistence of already queued audit.
	DrainExistingAudit bool
	// AlertStorageDegraded is true at >=80% usage.
	AlertStorageDegraded bool
	Reasons              []CapacityReason
	UsagePercent         int64
}

// EvaluateCapacity applies the frozen 768/922/1024, 6144/7372/8192 and
// 256 MiB / 80% / 90% / 100% thresholds. It never proposes eviction or
// compaction.
func EvaluateCapacity(in CapacityInput) CapacityDecision {
	quota := in.QuotaBytes
	if quota <= 0 {
		quota = DefaultDirQuotaBytes
	}
	decision := CapacityDecision{
		RecordsLevel:           CapacityOK,
		HistoryLevel:           CapacityOK,
		StorageLevel:           CapacityOK,
		AcceptNewState:         true,
		ApplyNewRevision:       true,
		AdvancePublishedCursor: true,
		DrainExistingAudit:     true,
	}

	switch {
	case in.RecordCount >= RecordsMaxCount:
		decision.RecordsLevel = CapacityBlocked
		if in.AddingNewCommandID {
			decision.AcceptNewState = false
			decision.ApplyNewRevision = false
			decision.Reasons = append(decision.Reasons, ReasonRecordsFull)
		}
	case in.RecordCount >= RecordsCriticalCount:
		decision.RecordsLevel = CapacityCritical
		decision.Reasons = append(decision.Reasons, ReasonRecordsCritical)
	case in.RecordCount >= RecordsWarningCount:
		decision.RecordsLevel = CapacityWarning
		decision.Reasons = append(decision.Reasons, ReasonRecordsWarning)
	}

	switch {
	case in.HistoryCount >= HistoryMaxCount:
		decision.HistoryLevel = CapacityBlocked
		if in.AddingHistoryEntry {
			decision.AcceptNewState = false
			decision.ApplyNewRevision = false
			decision.Reasons = append(decision.Reasons, ReasonHistoryFull)
		}
	case in.HistoryCount >= HistoryCriticalCount:
		decision.HistoryLevel = CapacityCritical
		decision.Reasons = append(decision.Reasons, ReasonHistoryCritical)
	case in.HistoryCount >= HistoryWarningCount:
		decision.HistoryLevel = CapacityWarning
		decision.Reasons = append(decision.Reasons, ReasonHistoryWarning)
	}

	if in.SizeErr != nil || in.DirBytes < 0 {
		decision.StorageLevel = CapacityBlocked
		decision.AcceptNewState = false
		decision.ApplyNewRevision = false
		decision.AdvancePublishedCursor = false
		decision.Reasons = append(decision.Reasons, ReasonStorageStatUnavailable)
		return decision
	}

	decision.UsagePercent = (in.DirBytes * 100) / quota
	if in.DirBytes*100 >= quota*StorageWarningPercent {
		decision.AlertStorageDegraded = true
		if decision.StorageLevel == CapacityOK {
			decision.StorageLevel = CapacityWarning
		}
		decision.Reasons = append(decision.Reasons, ReasonStorageWarning)
	}
	if in.DirBytes*100 >= quota*StorageBackpressurePct {
		decision.StorageLevel = CapacityCritical
		decision.AcceptNewState = false
		decision.ApplyNewRevision = false
		decision.Reasons = append(decision.Reasons, ReasonStorageBackpressure)
	}
	if in.DirBytes >= quota {
		decision.StorageLevel = CapacityBlocked
		decision.AcceptNewState = false
		decision.ApplyNewRevision = false
		decision.AdvancePublishedCursor = false
		decision.Reasons = append(decision.Reasons, ReasonStorageFull)
	}
	return decision
}
