package settings

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	platformtls "github.com/Cxiyuan/xbits-NTM/poc/platform-tls"
)

// StartupOverlay is the effective policy set used when the process starts. It
// begins with the last applied values and overlays only RESTART fields whose
// desired value is still pending.
type StartupOverlay struct {
	Platform      *PlatformSettings
	Capture       *CaptureSettings
	Recording     *RecordingSettings
	Filters       *FilterSettings
	Suppression   *SuppressionSettings
	Normalization *NormalizationSettings
}

type Service struct {
	repo           Repository
	seed           BootstrapSeed
	runtimeMu      sync.RWMutex
	runtime        Runtime
	connectivity   ConnectivityTester
	auditMu        sync.RWMutex
	platformAudit  PlatformIPAuditSink
	platformIPMu   sync.Mutex
	platformIPPath string
	now            func() time.Time
	newID          func() string
	categoryLocks  [6]sync.Mutex
	fallbackSeq    atomic.Uint64
}

func NewService(repo Repository, seed BootstrapSeed, runtime Runtime, connectivity ConnectivityTester) *Service {
	if repo == nil {
		repo = NewUnavailableRepository()
	}
	if runtime == nil {
		runtime = Hooks{}
	}
	if seed.LoadedAt.IsZero() {
		seed.LoadedAt = time.Now().UTC()
	}
	svc := &Service{
		repo:         repo,
		seed:         seed,
		runtime:      runtime,
		connectivity: connectivity,
		now:          func() time.Time { return time.Now().UTC() },
	}
	svc.newID = func() string {
		var buffer [16]byte
		if _, err := rand.Read(buffer[:]); err == nil {
			return "op-" + hex.EncodeToString(buffer[:])
		}
		return fmt.Sprintf("op-%d-%d", time.Now().UnixNano(), svc.fallbackSeq.Add(1))
	}
	return svc
}

// LoadStartupOverlay reads and validates the persisted restart overlay without
// constructing a long-lived service. Callers that continue running should use
// Service.StartupOverlay instead.
func LoadStartupOverlay(ctx context.Context, repo Repository) (StartupOverlay, error) {
	if repo == nil {
		return StartupOverlay{}, ErrStoreUnavailable
	}
	return NewService(repo, BootstrapSeed{}, Hooks{}, nil).StartupOverlay(ctx)
}

func (s *Service) ConfigureRuntime(runtime Runtime, connectivity ConnectivityTester) {
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	if runtime != nil {
		s.runtime = runtime
	}
	if connectivity != nil {
		s.connectivity = connectivity
	}
}

func (s *Service) currentRuntime() Runtime {
	s.runtimeMu.RLock()
	defer s.runtimeMu.RUnlock()
	return s.runtime
}

func (s *Service) currentConnectivity() ConnectivityTester {
	s.runtimeMu.RLock()
	defer s.runtimeMu.RUnlock()
	return s.connectivity
}

func (s *Service) Close() error {
	if s.repo == nil {
		return nil
	}
	return s.repo.Close()
}

func (s *Service) timestamp() time.Time {
	return s.now().UTC().Truncate(time.Microsecond)
}

func (s *Service) lockCategory(category Category) func() {
	for index, item := range CategoryOrder {
		if item == category {
			s.categoryLocks[index].Lock()
			return s.categoryLocks[index].Unlock
		}
	}
	return func() {}
}

func (s *Service) Snapshot(ctx context.Context) (SettingsSnapshot, error) {
	state, err := s.repo.ReadState(ctx)
	if err != nil {
		return SettingsSnapshot{}, err
	}
	now := s.timestamp()
	if !state.Ready {
		return s.uninitializedSnapshot(ctx, now), nil
	}
	if err := validateReadyState(state); err != nil {
		return SettingsSnapshot{}, ErrStoreUnavailable
	}
	return s.readySnapshot(ctx, state, now)
}

func (s *Service) Summary(ctx context.Context) (SettingsSummary, error) {
	state, err := s.repo.ReadState(ctx)
	if err != nil {
		return SettingsSummary{}, err
	}
	now := s.timestamp()
	if !state.Ready {
		return emptySummary(StoreUninitialized, now), nil
	}
	if err := validateReadyState(state); err != nil {
		return SettingsSummary{}, ErrStoreUnavailable
	}
	return s.summaryFromState(state, now), nil
}

func (s *Service) GetOperation(ctx context.Context, operationID string) (SettingsApplyOperation, error) {
	if !ValidOperationID(operationID) {
		return SettingsApplyOperation{}, ErrOperationNotFound
	}
	var result SettingsApplyOperation
	found := false
	err := s.repo.View(ctx, func(tx Tx) error {
		if err := ensureReadyTx(ctx, tx); err != nil {
			if errors.Is(err, ErrStoreUninitialized) {
				return ErrOperationNotFound
			}
			return err
		}
		record, exists, err := tx.GetOperation(ctx, operationID)
		if err != nil {
			return err
		}
		if !exists {
			return ErrOperationNotFound
		}
		if err := validateOperation(record); err != nil {
			return ErrStoreUnavailable
		}
		result = operationFromRecord(record)
		found = true
		return nil
	})
	if err != nil {
		return SettingsApplyOperation{}, err
	}
	if !found {
		return SettingsApplyOperation{}, ErrOperationNotFound
	}
	return result, nil
}

func (s *Service) ConnectivityTest(ctx context.Context, brokers []string) (PlatformConnectivityTestResult, error) {
	normalized, err := NormalizePlatformBrokers(brokers)
	if err != nil {
		if inputErr, ok := err.(*InputError); ok {
			return PlatformConnectivityTestResult{}, inputErr
		}
		return PlatformConnectivityTestResult{}, &InputError{Status: 422, Code: "invalid_settings", Message: err.Error(), Category: CategoryPlatform, Field: "kafka_brokers"}
	}
	tester := s.currentConnectivity()
	if tester == nil {
		return PlatformConnectivityTestResult{}, ErrConnectivityUnavailable
	}
	results := tester.Test(ctx, normalized)
	if len(results) != len(normalized) {
		return PlatformConnectivityTestResult{}, ErrConnectivityUnavailable
	}
	now := s.timestamp()
	for index := range results {
		results[index].Endpoint = normalized[index]
		switch results[index].State {
		case ConnectivityReachable:
			results[index].LastError = nil
			if results[index].LatencyMS != nil && !validLatency(*results[index].LatencyMS) {
				return PlatformConnectivityTestResult{}, ErrConnectivityUnavailable
			}
		case ConnectivityUnreachable:
			results[index].LatencyMS = nil
			if results[index].LastError == nil || !validOperationError(results[index].LastError) {
				results[index].LastError = &OperationError{
					Code:       "kafka_handshake_failed",
					Message:    "Kafka metadata handshake failed",
					Retryable:  true,
					OccurredAt: now,
				}
			}
		default:
			return PlatformConnectivityTestResult{}, ErrConnectivityUnavailable
		}
	}
	aggregate := PlatformConnectivityTestResult{
		SchemaVersion: 1,
		State:         ConnectivityReachable,
		CheckedAt:     now,
		Results:       results,
	}
	var maxLatency float64
	haveLatency := false
	for _, item := range results {
		if item.State != ConnectivityReachable {
			aggregate.State = ConnectivityUnreachable
			if aggregate.LastError == nil {
				aggregate.LastError = cloneOperationError(item.LastError)
			}
			continue
		}
		if item.LatencyMS != nil {
			if !haveLatency || *item.LatencyMS > maxLatency {
				maxLatency = *item.LatencyMS
			}
			haveLatency = true
		}
	}
	if aggregate.State == ConnectivityReachable && haveLatency {
		latency := maxLatency
		aggregate.LatencyMS = &latency
	}
	return aggregate, nil
}

func (s *Service) Update(ctx context.Context, request UpdateRequest) (SettingsApplyOperation, error) {
	spec, ok := Spec(request.Category)
	if !ok {
		return SettingsApplyOperation{}, &InputError{Status: 400, Code: "invalid_category", Message: "unsupported settings category"}
	}
	if request.Values == nil {
		return SettingsApplyOperation{}, ErrInvalidRequest
	}
	if !ValidIdempotencyKey(request.IdempotencyKey) {
		return SettingsApplyOperation{}, &InputError{Status: 400, Code: "invalid_request", Message: "Idempotency-Key must be between 1 and 128 characters"}
	}
	if request.IfMatch < 1 {
		return SettingsApplyOperation{}, &InputError{Status: 400, Code: "invalid_request", Message: "If-Match must be a positive integer"}
	}

	unlock := s.lockCategory(request.Category)
	defer unlock()

	rawValues, err := json.Marshal(request.Values)
	if err != nil {
		return SettingsApplyOperation{}, ErrInvalidRequest
	}
	var parsed ParsedInput
	var inputErr *InputError
	if request.Category == CategoryPlatform {
		parsed, inputErr = ParsePlatformInput(rawValues)
	} else {
		parsed, inputErr = ParseProbeConfigInput(request.Category, rawValues)
	}
	if inputErr != nil {
		return SettingsApplyOperation{}, inputErr
	}
	requestValues := parsed.Values
	requestHash := requestDigest(request.Category, requestValues)
	if requestHash == "" {
		return SettingsApplyOperation{}, ErrInvalidRequest
	}
	now := s.timestamp()

	var staged *stagedUpdate
	var replay *operationRecord
	err = s.repo.Update(ctx, func(tx Tx) error {
		if err := ensureReadyTx(ctx, tx); err != nil {
			return err
		}
		existing, exists, err := tx.GetOperationByIdempotencyKey(ctx, request.IdempotencyKey)
		if err != nil {
			return err
		}
		if exists {
			if existing.RequestHash != requestHash {
				return ErrIdempotencyConflict
			}
			if err := validateOperation(existing); err != nil {
				return ErrStoreUnavailable
			}
			copyRecord := cloneOperationRecord(existing)
			replay = &copyRecord
			return nil
		}

		record, exists, err := tx.GetCategory(ctx, request.Category)
		if err != nil {
			return err
		}
		if !exists || record.DesiredRevision == nil {
			return ErrStoreUninitialized
		}
		if *record.DesiredRevision != request.IfMatch {
			return ErrPreconditionFailed
		}
		fieldStates, err := tx.ListFieldStates(ctx, request.Category)
		if err != nil {
			return err
		}
		if err := validateFieldStates(spec, fieldStates); err != nil {
			return ErrStoreUnavailable
		}
		currentDesired, err := validateStoredCategory(request.Category, record.DesiredJSON)
		if err != nil {
			return ErrStoreUnavailable
		}
		currentApplied, err := validateStoredCategory(request.Category, record.AppliedJSON)
		if err != nil {
			return ErrStoreUnavailable
		}
		fieldStateByField := make(map[string]fieldStateRecord, len(fieldStates))
		for _, field := range fieldStates {
			fieldStateByField[field.Field] = field
		}
		desiredChanged := !equalObjects(requestValues, currentDesired)
		changed := diffFields(spec, requestValues, currentApplied)
		changedSet := make(map[string]struct{}, len(changed))
		for _, field := range changed {
			changedSet[field] = struct{}{}
		}
		// A RESTART field cannot be assumed effective merely because its
		// stored applied value matches the request. A previous restart may
		// have consumed a newer value before confirmation, so reverting or
		// retrying it still requires a fresh observation.
		reconfirmSet := make(map[string]struct{})
		for _, item := range spec.Fields {
			if item.Mode != ApplyRestart {
				continue
			}
			state, exists := fieldStateByField[item.Field]
			if !exists || state.ApplyState == ApplyApplied {
				continue
			}
			if currentApplied == nil || !equalJSONValue(fieldValue(requestValues, item.Field), fieldValue(currentApplied, item.Field)) {
				continue
			}
			reconfirmSet[item.Field] = struct{}{}
		}
		operationFields := make([]string, 0, len(spec.Fields))
		for _, item := range spec.Fields {
			if _, isChanged := changedSet[item.Field]; isChanged {
				operationFields = append(operationFields, item.Field)
				continue
			}
			if _, isReconfirm := reconfirmSet[item.Field]; isReconfirm {
				operationFields = append(operationFields, item.Field)
			}
		}
		desiredRevision := *record.DesiredRevision
		if desiredChanged {
			if desiredRevision == int64(^uint64(0)>>1) {
				return ErrStoreUnavailable
			}
			desiredRevision++
		}

		if len(operationFields) == 0 && !desiredChanged {
			operation := operationRecord{
				OperationID:     s.newID(),
				IdempotencyKey:  request.IdempotencyKey,
				Category:        request.Category,
				RequestHash:     requestHash,
				State:           OperationApplied,
				RequiresRestart: false,
				DesiredRevision: desiredRevision,
				ChangedFields:   []string{},
				CreatedAt:       now,
				UpdatedAt:       now,
			}
			if _, err := tx.SupersedeInFlight(ctx, request.Category, operation.OperationID, now); err != nil {
				return err
			}
			if err := tx.InsertOperation(ctx, operation); err != nil {
				return err
			}
			staged = &stagedUpdate{operation: operation, immediate: true}
			return nil
		}

		// A revert with no pending RESTART observation needs no runtime
		// side effect: the requested values already equal the effective ones.
		if len(operationFields) == 0 {
			encoded, err := encodeJSONObject(requestValues)
			if err != nil {
				return ErrInvalidRequest
			}
			source := SourceMySQL
			record.DesiredRevision = &desiredRevision
			record.AppliedRevision = &desiredRevision
			record.Source = &source
			record.DesiredJSON = encoded
			record.AppliedJSON = append([]byte(nil), encoded...)
			record.UpdatedAt = &now
			updatedBy := normalizedPrincipalID(request.Principal)
			record.UpdatedBy = &updatedBy
			record.AppliedAt = &now
			record.LastError = nil
			appliedStates := make([]fieldStateRecord, 0, len(spec.Fields))
			for _, item := range spec.Fields {
				appliedStates = append(appliedStates, fieldStateRecord{
					Field: item.Field, ApplyMode: item.Mode, ApplyState: ApplyApplied,
				})
			}
			operation := operationRecord{
				OperationID:     s.newID(),
				IdempotencyKey:  request.IdempotencyKey,
				Category:        request.Category,
				RequestHash:     requestHash,
				State:           OperationApplied,
				RequiresRestart: false,
				DesiredRevision: desiredRevision,
				ChangedFields:   []string{},
				CreatedAt:       now,
				UpdatedAt:       now,
			}
			if _, err := tx.SupersedeInFlight(ctx, request.Category, operation.OperationID, now); err != nil {
				return err
			}
			if err := tx.SaveCategory(ctx, record); err != nil {
				return err
			}
			if err := tx.SaveFieldStates(ctx, request.Category, appliedStates); err != nil {
				return err
			}
			if err := tx.InsertOperation(ctx, operation); err != nil {
				return err
			}
			staged = &stagedUpdate{operation: operation, immediate: true}
			return nil
		}

		encodedDesired, err := encodeJSONObject(requestValues)
		if err != nil {
			return ErrInvalidRequest
		}
		source := SourceMySQL
		record.DesiredRevision = &desiredRevision
		record.Source = &source
		record.DesiredJSON = encodedDesired
		record.UpdatedAt = &now
		updatedBy := normalizedPrincipalID(request.Principal)
		record.UpdatedBy = &updatedBy
		record.LastError = nil

		newFieldStates := make([]fieldStateRecord, 0, len(spec.Fields))
		for _, item := range spec.Fields {
			state := fieldStateRecord{Field: item.Field, ApplyMode: item.Mode}
			if _, isChanged := changedSet[item.Field]; isChanged {
				if item.Mode == ApplyRestart {
					state.ApplyState = ApplyPending
				} else {
					state.ApplyState = ApplyApplying
				}
			} else if _, isReconfirm := reconfirmSet[item.Field]; isReconfirm {
				state.ApplyState = ApplyPending
			} else if requestHasAppliedValue(requestValues, currentApplied, item.Field) {
				state.ApplyState = ApplyApplied
			} else {
				state.ApplyState = ApplyUnknown
			}
			newFieldStates = append(newFieldStates, state)
		}
		operation := operationRecord{
			OperationID:     s.newID(),
			IdempotencyKey:  request.IdempotencyKey,
			Category:        request.Category,
			RequestHash:     requestHash,
			State:           OperationPending,
			RequiresRestart: changedContainsMode(spec, operationFields, ApplyRestart),
			DesiredRevision: desiredRevision,
			ChangedFields:   append([]string(nil), operationFields...),
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if _, err := tx.SupersedeInFlight(ctx, request.Category, operation.OperationID, now); err != nil {
			return err
		}
		if err := tx.SaveCategory(ctx, record); err != nil {
			return err
		}
		if err := tx.SaveFieldStates(ctx, request.Category, newFieldStates); err != nil {
			return err
		}
		if err := tx.InsertOperation(ctx, operation); err != nil {
			return err
		}
		staged = &stagedUpdate{
			operation:      operation,
			record:         record,
			requestValues:  requestValues,
			currentApplied: currentApplied,
			fieldStates:    newFieldStates,
			changed:        append([]string(nil), operationFields...),
			now:            now,
		}
		return nil
	})
	if err != nil {
		return SettingsApplyOperation{}, err
	}
	if replay != nil {
		return operationFromRecord(*replay), nil
	}
	if staged == nil {
		return SettingsApplyOperation{}, errors.New("settings update did not produce an operation")
	}
	if staged.immediate {
		return operationFromRecord(staged.operation), nil
	}
	return s.finishUpdate(ctx, *staged)
}

// SetPlatformIPAuditSink installs the mandatory audit writer for platform-IP
// saves. Without it SavePlatformIP fails closed and changes nothing.
func (s *Service) SetPlatformIPAuditSink(sink PlatformIPAuditSink) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	s.platformAudit = sink
}

func (s *Service) platformIPAuditSink() PlatformIPAuditSink {
	s.auditMu.RLock()
	defer s.auditMu.RUnlock()
	return s.platformAudit
}

// SetPlatformIPFile overrides the single authority file (tests and packaged
// non-default roots).
func (s *Service) SetPlatformIPFile(path string) {
	if strings.TrimSpace(path) == "" {
		path = platformtls.DefaultPlatformIPFile
	}
	s.platformIPPath = path
}

func (s *Service) platformIPFile() string {
	if s == nil || strings.TrimSpace(s.platformIPPath) == "" {
		return platformtls.DefaultPlatformIPFile
	}
	return s.platformIPPath
}

// SavedPlatformIP reads the single authority file on every call. Missing/empty
// means unconfigured; invalid content fails closed.
func (s *Service) SavedPlatformIP(ctx context.Context) (string, error) {
	if err := ctxErr(ctx); err != nil {
		return "", err
	}
	value, _, err := platformtls.ReadFile(s.platformIPFile())
	if err != nil {
		if errors.Is(err, platformtls.ErrPlatformIPNotSet) {
			return "", ErrPlatformIPNotConfigured
		}
		return "", err
	}
	return value, nil
}

func (s *Service) platformIPReadModel(ctx context.Context) (*string, *time.Time, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, nil, err
	}
	value, updatedAt, err := platformtls.ReadFile(s.platformIPFile())
	if err != nil {
		if errors.Is(err, platformtls.ErrPlatformIPNotSet) {
			return nil, nil, nil
		}
		return nil, nil, ErrStoreUnavailable
	}
	return &value, &updatedAt, nil
}

func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

// SavePlatformIP writes the single authority file: validate -> intent audit ->
// temp+rename+dir fsync -> result audit. Any failure before the file write means
// "not saved"; a result-audit failure rolls the exact old bytes back and reads
// them back. If that rollback cannot be proven, the caller gets an explicit
// indeterminate error instead of a false "not saved".
func (s *Service) SavePlatformIP(ctx context.Context, principal Principal, rawIP string) (PlatformIPChange, error) {
	if !s.platformIPMu.TryLock() {
		return PlatformIPChange{}, ErrPlatformIPBusy
	}
	defer s.platformIPMu.Unlock()
	unlockFile, err := lockPlatformIPFile(s.platformIPFile())
	if err != nil {
		if errors.Is(err, ErrPlatformIPBusy) {
			return PlatformIPChange{}, ErrPlatformIPBusy
		}
		return PlatformIPChange{}, err
	}
	defer unlockFile()
	normalized, err := NormalizePlatformIP(rawIP)
	if err != nil {
		return PlatformIPChange{}, &InputError{
			Status:   422,
			Code:     "invalid_platform_ip",
			Message:  err.Error(),
			Category: CategoryPlatform,
			Field:    "platform_ip",
		}
	}

	path := s.platformIPFile()
	oldRaw, readErr := os.ReadFile(path)
	oldExists := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return PlatformIPChange{}, ErrStoreUnavailable
	}
	oldIP := ""
	if oldExists {
		if normalizedOld, normErr := platformtls.NormalizePlatformIPValue(string(oldRaw)); normErr == nil {
			oldIP = normalizedOld
		}
	}
	now := s.timestamp()
	actor := normalizedPrincipalID(principal)
	sink := s.platformIPAuditSink()
	if sink == nil {
		return PlatformIPChange{}, ErrPlatformIPAuditUnavailable
	}
	intent := PlatformIPAuditEvent{Phase: PlatformIPAuditIntent, OldIP: oldIP, NewIP: normalized, Actor: actor, At: now}
	if err := sink(ctx, intent); err != nil {
		return PlatformIPChange{}, ErrPlatformIPAuditUnavailable
	}
	effectiveAt, err := platformtls.WriteAtomic(path, normalized)
	if err != nil {
		_ = sink(ctx, PlatformIPAuditEvent{Phase: PlatformIPAuditAbort, OldIP: oldIP, NewIP: normalized, Actor: actor, At: now})
		return PlatformIPChange{}, ErrStoreUnavailable
	}
	change := PlatformIPChange{OldIP: oldIP, NewIP: normalized, Actor: actor, At: now, EffectiveAt: effectiveAt}
	result := PlatformIPAuditEvent{Phase: PlatformIPAuditResult, OldIP: oldIP, NewIP: normalized, Actor: actor, At: effectiveAt}
	if err := sink(ctx, result); err != nil {
		rollbackErr := rollbackPlatformIP(path, oldExists, oldRaw)
		if rollbackErr == nil {
			return PlatformIPChange{}, ErrPlatformIPAuditUnavailable
		}
		return PlatformIPChange{}, &PlatformIPAuditIncompleteError{
			Reconcile: "platform_ip file may already contain the new value; inspect " + path + " and the console audit ledger, then re-save the intended IP or run the documented audit repair",
		}
	}
	return change, nil
}

func rollbackPlatformIP(path string, oldExists bool, oldRaw []byte) error {
	var err error
	if oldExists {
		_, err = platformtls.WriteBytesAtomic(path, oldRaw)
	} else {
		err = platformtls.RemoveFile(path)
	}
	if err != nil {
		return err
	}
	after, readErr := os.ReadFile(path)
	if !oldExists {
		if readErr == nil {
			return errors.New("rollback remove left the file present")
		}
		if errors.Is(readErr, os.ErrNotExist) {
			return nil
		}
		return readErr
	}
	if readErr != nil {
		return readErr
	}
	if !bytes.Equal(after, oldRaw) {
		return errors.New("rollback read-back bytes differ from the previous value")
	}
	return nil
}

// MigrateLegacyPlatformIP moves a previous release's settings DB value into the
// single file exactly once. It is called at startup before the service is used.
func MigrateLegacyPlatformIP(ctx context.Context, repo Repository, path string) error {
	reader, ok := repo.(interface {
		LegacyPlatformIP(context.Context) (string, bool, error)
		DropLegacyPlatformIP(context.Context) error
	})
	if !ok {
		return nil
	}
	value, exists, err := reader.LegacyPlatformIP(ctx)
	if err != nil {
		return err
	}
	if !exists || strings.TrimSpace(value) == "" {
		return reader.DropLegacyPlatformIP(ctx)
	}
	normalized, err := NormalizePlatformIP(value)
	if err != nil {
		return err
	}
	if normalized == "" {
		return reader.DropLegacyPlatformIP(ctx)
	}
	if _, _, readErr := platformtls.ReadFile(path); readErr == nil {
		return reader.DropLegacyPlatformIP(ctx)
	} else if !errors.Is(readErr, platformtls.ErrPlatformIPNotSet) {
		return readErr
	}
	if _, err := platformtls.WriteAtomic(path, normalized); err != nil {
		return err
	}
	return reader.DropLegacyPlatformIP(ctx)
}

type stagedUpdate struct {
	immediate      bool
	operation      operationRecord
	record         categoryRecord
	requestValues  map[string]any
	currentApplied map[string]any
	fieldStates    []fieldStateRecord
	changed        []string
	now            time.Time
}

func (s *Service) finishUpdate(ctx context.Context, staged stagedUpdate) (SettingsApplyOperation, error) {
	spec, _ := Spec(staged.operation.Category)
	runtime := s.currentRuntime()
	failures := make(map[string]*OperationError)
	appliedFields := make(map[string]struct{})

	applyMode := func(mode ApplyMode, fn func(context.Context) error) {
		fields := changedWithMode(spec, staged.changed, mode)
		if len(fields) == 0 {
			return
		}
		var applyErr error
		if fn != nil {
			applyErr = fn(ctx)
		}
		if applyErr != nil {
			operationErr := runtimeOperationError(applyErr, s.timestamp())
			for _, field := range fields {
				failures[field] = operationErr
			}
			return
		}
		for _, field := range fields {
			appliedFields[field] = struct{}{}
		}
	}

	switch staged.operation.Category {
	case CategoryPlatform:
		var value PlatformSettings
		if err := decodeTypedInto(staged.requestValues, &value); err != nil {
			return SettingsApplyOperation{}, ErrInvalidRequest
		}
		applyMode(ApplyHot, func(ctx context.Context) error {
			return runtime.ApplyPlatform(ctx, append([]string(nil), value.KafkaBrokers...))
		})
	case CategoryCapture:
		var value CaptureSettings
		if err := decodeTypedInto(staged.requestValues, &value); err != nil {
			return SettingsApplyOperation{}, ErrInvalidRequest
		}
		applyMode(ApplyHot, func(ctx context.Context) error {
			return runtime.ApplyCaptureHot(ctx, value)
		})
	case CategoryRecording:
		var value RecordingSettings
		if err := decodeTypedInto(staged.requestValues, &value); err != nil {
			return SettingsApplyOperation{}, ErrInvalidRequest
		}
		applyMode(ApplyNextRecording, func(ctx context.Context) error {
			return runtime.ApplyRecordingPolicy(ctx, value)
		})
	case CategoryFilters:
		// The only filter setting is RESTART.
	case CategorySuppression:
		var value SuppressionSettings
		if err := decodeTypedInto(staged.requestValues, &value); err != nil {
			return SettingsApplyOperation{}, ErrInvalidRequest
		}
		applyMode(ApplyHot, func(ctx context.Context) error {
			return runtime.ApplySuppressionHot(ctx, value)
		})
	case CategoryNormalization:
		var value NormalizationSettings
		if err := decodeTypedInto(staged.requestValues, &value); err != nil {
			return SettingsApplyOperation{}, ErrInvalidRequest
		}
		if err := runtime.ApplyNormalization(ctx, value); err != nil {
			operationErr := runtimeOperationError(err, s.timestamp())
			for _, field := range staged.changed {
				failures[field] = operationErr
			}
		}
	}

	finalFields := make([]fieldStateRecord, 0, len(staged.fieldStates))
	anyFailure := false
	var firstFailure *OperationError
	anyPendingRestart := false
	allApplied := true
	for _, field := range staged.fieldStates {
		if _, changed := failures[field.Field]; changed {
			field.ApplyState = ApplyFailed
			field.LastError = cloneOperationError(failures[field.Field])
		} else if _, changed := appliedFields[field.Field]; changed {
			field.ApplyState = ApplyApplied
			field.LastError = nil
		}
		if field.ApplyState == ApplyFailed {
			anyFailure = true
			if firstFailure == nil {
				firstFailure = cloneOperationError(field.LastError)
			}
		}
		if field.ApplyState == ApplyPending && field.ApplyMode == ApplyRestart {
			anyPendingRestart = true
		}
		if field.ApplyState != ApplyApplied {
			allApplied = false
		}
		finalFields = append(finalFields, field)
	}

	finalApplied := cloneMap(staged.currentApplied)
	for _, field := range staged.changed {
		if _, ok := appliedFields[field]; !ok {
			continue
		}
		if finalApplied == nil {
			finalApplied = make(map[string]any)
		}
		setFieldValue(finalApplied, field, fieldValue(staged.requestValues, field))
	}

	record := staged.record
	if finalApplied != nil && (staged.currentApplied != nil || allApplied) {
		encoded, err := encodeJSONObject(finalApplied)
		if err != nil {
			return SettingsApplyOperation{}, ErrStoreUnavailable
		}
		record.AppliedJSON = encoded
	} else if !allApplied {
		record.AppliedJSON = append([]byte(nil), staged.record.AppliedJSON...)
	}
	if len(appliedFields) > 0 || allApplied {
		record.AppliedAt = &staged.now
	}
	if allApplied {
		appliedRevision := staged.operation.DesiredRevision
		record.AppliedRevision = &appliedRevision
	}
	record.LastError = cloneOperationError(firstFailure)
	if err := validateFieldStates(spec, finalFields); err != nil {
		return SettingsApplyOperation{}, ErrStoreUnavailable
	}
	finalDesired, err := validateStoredCategory(staged.operation.Category, record.DesiredJSON)
	if err != nil {
		return SettingsApplyOperation{}, ErrStoreUnavailable
	}
	finalAppliedMap, err := validateStoredCategory(staged.operation.Category, record.AppliedJSON)
	if err != nil {
		return SettingsApplyOperation{}, ErrStoreUnavailable
	}
	if err := validateCategoryPayloads(spec, finalDesired, finalAppliedMap, finalFields); err != nil {
		return SettingsApplyOperation{}, ErrStoreUnavailable
	}

	operation := staged.operation
	operation.UpdatedAt = s.timestamp()
	operation.LastError = cloneOperationError(firstFailure)
	switch {
	case anyFailure:
		operation.State = OperationFailed
	case anyPendingRestart:
		operation.State = OperationAwaitingRestart
	default:
		operation.State = OperationApplied
	}

	var finalOperation operationRecord
	err = s.repo.Update(ctx, func(tx Tx) error {
		if err := ensureReadyTx(ctx, tx); err != nil {
			return err
		}
		current, exists, err := tx.GetOperation(ctx, operation.OperationID)
		if err != nil {
			return err
		}
		if !exists {
			return ErrOperationNotFound
		}
		if err := validateOperation(current); err != nil {
			return ErrStoreUnavailable
		}
		if current.State == OperationSuperseded {
			finalOperation = current
			return nil
		}
		if err := tx.SaveCategory(ctx, record); err != nil {
			return err
		}
		if err := tx.SaveFieldStates(ctx, staged.operation.Category, finalFields); err != nil {
			return err
		}
		if err := tx.SaveOperation(ctx, operation); err != nil {
			return err
		}
		finalOperation = operation
		return nil
	})
	if err != nil {
		return SettingsApplyOperation{}, err
	}
	return operationFromRecord(finalOperation), nil
}

func (s *Service) StartupOverlay(ctx context.Context) (StartupOverlay, error) {
	state, err := s.repo.ReadState(ctx)
	if err != nil {
		return StartupOverlay{}, err
	}
	if !state.Ready {
		return StartupOverlay{}, nil
	}
	if err := validateReadyState(state); err != nil {
		return StartupOverlay{}, ErrStoreUnavailable
	}
	overlay := StartupOverlay{}
	for _, category := range CategoryOrder {
		record, exists := state.Categories[category]
		if !exists {
			return StartupOverlay{}, ErrStoreUnavailable
		}
		desired, err := validateStoredCategory(category, record.DesiredJSON)
		if err != nil {
			return StartupOverlay{}, ErrStoreUnavailable
		}
		applied, err := validateStoredCategory(category, record.AppliedJSON)
		if err != nil {
			return StartupOverlay{}, ErrStoreUnavailable
		}
		effective := cloneMap(applied)
		fieldStates := make(map[string]fieldStateRecord)
		for _, field := range state.FieldStates[category] {
			fieldStates[field.Field] = field
		}
		spec, _ := Spec(category)
		for _, item := range spec.Fields {
			if item.Mode != ApplyRestart || desired == nil {
				continue
			}
			field, exists := fieldStates[item.Field]
			if !exists || field.ApplyState != ApplyPending {
				continue
			}
			value := fieldValue(desired, item.Field)
			if value == nil {
				continue
			}
			if effective == nil {
				return StartupOverlay{}, ErrStoreUnavailable
			}
			setFieldValue(effective, item.Field, value)
		}
		if effective == nil {
			continue
		}
		switch category {
		case CategoryPlatform:
			value, err := decodeTyped[PlatformSettings](mustJSON(effective))
			if err != nil {
				return StartupOverlay{}, ErrStoreUnavailable
			}
			overlay.Platform = value
		case CategoryCapture:
			value, err := decodeTyped[CaptureSettings](mustJSON(effective))
			if err != nil {
				return StartupOverlay{}, ErrStoreUnavailable
			}
			overlay.Capture = value
		case CategoryRecording:
			value, err := decodeTyped[RecordingSettings](mustJSON(effective))
			if err != nil {
				return StartupOverlay{}, ErrStoreUnavailable
			}
			overlay.Recording = value
		case CategoryFilters:
			value, err := decodeTyped[FilterSettings](mustJSON(effective))
			if err != nil {
				return StartupOverlay{}, ErrStoreUnavailable
			}
			overlay.Filters = value
		case CategorySuppression:
			value, err := decodeTyped[SuppressionSettings](mustJSON(effective))
			if err != nil {
				return StartupOverlay{}, ErrStoreUnavailable
			}
			overlay.Suppression = value
		case CategoryNormalization:
			value, err := decodeTyped[NormalizationSettings](mustJSON(effective))
			if err != nil {
				return StartupOverlay{}, ErrStoreUnavailable
			}
			overlay.Normalization = value
		}
	}
	if err := overlay.Validate(); err != nil {
		return StartupOverlay{}, ErrStoreUnavailable
	}
	return overlay, nil
}

// Validate checks that every populated startup overlay value is still within
// the frozen settings contract before the process applies it to runtime state.
func (o StartupOverlay) Validate() error {
	if o.Platform != nil {
		normalized, err := NormalizePlatformBrokers(o.Platform.KafkaBrokers)
		if err != nil || len(normalized) != len(o.Platform.KafkaBrokers) {
			return ErrStoreUnavailable
		}
		for index := range normalized {
			if normalized[index] != o.Platform.KafkaBrokers[index] {
				return ErrStoreUnavailable
			}
		}
	}
	if o.Capture != nil && !validCapture(*o.Capture) {
		return ErrStoreUnavailable
	}
	if o.Recording != nil && !validRecording(*o.Recording) {
		return ErrStoreUnavailable
	}
	if o.Filters != nil && !validFilters(*o.Filters) {
		return ErrStoreUnavailable
	}
	if o.Suppression != nil && !validSuppression(*o.Suppression) {
		return ErrStoreUnavailable
	}
	if o.Normalization != nil && !validNormalization(*o.Normalization) {
		return ErrStoreUnavailable
	}
	return nil
}

func (s *Service) ConfirmRestart(ctx context.Context) error {
	state, err := s.repo.ReadState(ctx)
	if err != nil {
		return err
	}
	if !state.Ready {
		return ErrStoreUninitialized
	}
	hasPendingRestart := false
	for _, category := range CategoryOrder {
		for _, field := range state.FieldStates[category] {
			if field.ApplyMode == ApplyRestart && field.ApplyState == ApplyPending {
				hasPendingRestart = true
				break
			}
		}
		if hasPendingRestart {
			break
		}
	}
	if !hasPendingRestart {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	observation := s.currentRuntime().ObserveRestart(ctx)
	now := s.timestamp()
	return s.repo.Update(ctx, func(tx Tx) error {
		if err := ensureReadyTx(ctx, tx); err != nil {
			return err
		}
		for _, category := range CategoryOrder {
			record, exists, err := tx.GetCategory(ctx, category)
			if err != nil {
				return err
			}
			if !exists {
				return ErrStoreUninitialized
			}
			spec, ok := Spec(category)
			if !ok {
				return ErrStoreUnavailable
			}
			desired, err := validateStoredCategory(category, record.DesiredJSON)
			if err != nil {
				return ErrStoreUnavailable
			}
			applied, err := validateStoredCategory(category, record.AppliedJSON)
			if err != nil {
				return ErrStoreUnavailable
			}
			fieldStates, err := tx.ListFieldStates(ctx, category)
			if err != nil {
				return err
			}
			if err := validateFieldStates(spec, fieldStates); err != nil {
				return ErrStoreUnavailable
			}
			if desired == nil {
				continue
			}
			changed := false
			for index := range fieldStates {
				field := &fieldStates[index]
				if field.ApplyMode != ApplyRestart || field.ApplyState != ApplyPending {
					continue
				}
				desiredValue := fieldValue(desired, field.Field)
				if desiredValue == nil {
					continue
				}
				observedValue, observed := observedRestartValue(category, field.Field, observation)
				if !observed || !equalJSONValue(desiredValue, observedValue) {
					continue
				}
				if applied == nil {
					return ErrStoreUnavailable
				}
				setFieldValue(applied, field.Field, desiredValue)
				field.ApplyState = ApplyApplied
				field.LastError = nil
				changed = true
			}
			if !changed {
				continue
			}
			encoded, err := encodeJSONObject(applied)
			if err != nil {
				return ErrStoreUnavailable
			}
			if _, err := validateStoredCategory(category, encoded); err != nil {
				return ErrStoreUnavailable
			}
			record.AppliedJSON = encoded
			record.AppliedAt = &now
			allApplied := true
			var firstError *OperationError
			for _, field := range fieldStates {
				if field.ApplyState != ApplyApplied {
					allApplied = false
				}
				if firstError == nil && field.LastError != nil {
					firstError = cloneOperationError(field.LastError)
				}
			}
			if allApplied && record.DesiredRevision != nil {
				revision := *record.DesiredRevision
				record.AppliedRevision = &revision
			}
			record.LastError = cloneOperationError(firstError)
			if err := validateFieldStates(spec, fieldStates); err != nil {
				return ErrStoreUnavailable
			}
			if err := validateCategoryPayloads(spec, desired, applied, fieldStates); err != nil {
				return ErrStoreUnavailable
			}
			if err := tx.SaveCategory(ctx, record); err != nil {
				return err
			}
			if err := tx.SaveFieldStates(ctx, category, fieldStates); err != nil {
				return err
			}
		}
		return nil
	})
}

func observedRestartValue(category Category, field string, observation RestartObservation) (any, bool) {
	switch category {
	case CategoryCapture:
		if field == "ring_mib" && observation.CaptureRingMiB != nil {
			return *observation.CaptureRingMiB, true
		}
	case CategoryFilters:
		if field == "max_active_sets" && observation.FiltersMaxActiveSets != nil {
			return *observation.FiltersMaxActiveSets, true
		}
	case CategorySuppression:
		if field == "max_entries" && observation.SuppressionMaxEntries != nil {
			return *observation.SuppressionMaxEntries, true
		}
	case CategoryNormalization:
		if observation.Normalization == nil {
			return nil, false
		}
		switch field {
		case "ndpi.ja3s_fingerprint_enabled":
			return observation.Normalization.Ndpi.JA3SFingerprintEnabled, true
		case "ndpi.ja4c_fingerprint_enabled":
			return observation.Normalization.Ndpi.JA4CFingerprintEnabled, true
		case "ndpi.tls_max_blocks":
			return observation.Normalization.Ndpi.TLSMaxBlocks, true
		}
	}
	return nil, false
}

func ensureReadyTx(ctx context.Context, tx Tx) error {
	ready, schemaVersion, migrationVersion, err := tx.Meta(ctx)
	if err != nil {
		return err
	}
	if !ready {
		return ErrStoreUninitialized
	}
	if schemaVersion != SettingsSchemaVersion || migrationVersion < settingsMigrationVersion {
		return ErrStoreUnavailable
	}
	categories, err := tx.ListCategories(ctx)
	if err != nil {
		return err
	}
	if len(categories) < len(CategoryOrder) {
		return ErrStoreUninitialized
	}
	if len(categories) > len(CategoryOrder) {
		return ErrStoreUnavailable
	}
	state := storeState{
		Ready:            true,
		SchemaVersion:    &schemaVersion,
		MigrationVersion: &migrationVersion,
		Categories:       make(map[Category]categoryRecord, len(CategoryOrder)),
		FieldStates:      make(map[Category][]fieldStateRecord, len(CategoryOrder)),
	}
	for _, record := range categories {
		spec, ok := Spec(record.Category)
		if !ok {
			return ErrStoreUnavailable
		}
		if _, duplicate := state.Categories[record.Category]; duplicate {
			return ErrStoreUnavailable
		}
		state.Categories[record.Category] = record
		fields, err := tx.ListFieldStates(ctx, record.Category)
		if err != nil {
			return err
		}
		if len(fields) < len(spec.Fields) {
			return ErrStoreUninitialized
		}
		if len(fields) > len(spec.Fields) {
			return ErrStoreUnavailable
		}
		state.FieldStates[record.Category] = fields
	}
	if err := validateReadyState(state); err != nil {
		return ErrStoreUnavailable
	}
	return nil
}

func validApplyState(state ApplyState) bool {
	switch state {
	case ApplyUnknown, ApplyPending, ApplyApplying, ApplyApplied, ApplyFailed:
		return true
	default:
		return false
	}
}

func (s *Service) uninitializedSnapshot(ctx context.Context, now time.Time) SettingsSnapshot {
	snapshot := SettingsSnapshot{
		SchemaVersion: 1,
		GeneratedAt:   now,
		Store: SettingsStore{
			ConnectionState: ConnectionConnected,
			State:           StoreUninitialized,
		},
		Summary: emptySummary(StoreUninitialized, now),
	}
	snapshot.SystemInfo = s.systemInfo(ctx, nil)
	platformIP, platformIPUpdatedAt, _ := s.platformIPReadModel(ctx)
	snapshot.Platform = PlatformSettingsState{
		CategoryState:       unknownCategoryState[PlatformSettings](CategoryPlatform),
		DefaultPort:         DefaultKafkaPort,
		Health:              unknownPlatformHealth(),
		PlatformIP:          platformIP,
		PlatformIPUpdatedAt: platformIPUpdatedAt,
	}
	snapshot.Capture = CaptureSettingsState{CategoryState: unknownCategoryState[CaptureSettings](CategoryCapture)}
	snapshot.Recording = RecordingSettingsState{CategoryState: unknownCategoryState[RecordingSettings](CategoryRecording)}
	snapshot.Filters = FilterSettingsState{CategoryState: unknownCategoryState[FilterSettings](CategoryFilters)}
	snapshot.Suppression = SuppressionSettingsState{CategoryState: unknownCategoryState[SuppressionSettings](CategorySuppression)}
	snapshot.Normalization = NormalizationSettingsState{
		CategoryState: unknownCategoryState[NormalizationSettings](CategoryNormalization),
		Derived:       unknownNormalizationDerived(),
	}
	return snapshot
}

func unknownCategoryState[T any](category Category) CategoryState[T] {
	spec, _ := Spec(category)
	fields := make([]SettingsFieldState, 0, len(spec.Fields))
	for _, item := range spec.Fields {
		fields = append(fields, SettingsFieldState{
			Field:      item.Field,
			ApplyMode:  item.Mode,
			ApplyState: ApplyUnknown,
		})
	}
	return CategoryState[T]{
		ApplyState:  ApplyUnknown,
		FieldStates: fields,
	}
}

func (s *Service) readySnapshot(ctx context.Context, state storeState, now time.Time) (SettingsSnapshot, error) {
	snapshot := SettingsSnapshot{
		SchemaVersion: 1,
		GeneratedAt:   now,
		Store: SettingsStore{
			ConnectionState:  ConnectionConnected,
			State:            StoreReady,
			SchemaVersion:    cloneIntValue(state.SchemaVersion),
			MigrationVersion: cloneIntValue(state.MigrationVersion),
		},
		Summary: s.summaryFromState(state, now),
	}
	snapshot.SystemInfo = s.systemInfo(ctx, &state)
	platform, err := buildCategoryState[PlatformSettings](state, CategoryPlatform)
	if err != nil {
		return SettingsSnapshot{}, err
	}
	platformState := PlatformSettingsState{
		CategoryState: platform,
		DefaultPort:   DefaultKafkaPort,
		Health:        unknownPlatformHealth(),
	}
	platformIP, platformIPUpdatedAt, err := s.platformIPReadModel(ctx)
	if err != nil {
		return SettingsSnapshot{}, err
	}
	platformState.PlatformIP = platformIP
	platformState.PlatformIPUpdatedAt = platformIPUpdatedAt
	if platform.Applied != nil && len(platform.Applied.KafkaBrokers) > 0 {
		platformState.Health = sanitizePlatformHealth(s.currentRuntime().PlatformHealth(ctx, append([]string(nil), platform.Applied.KafkaBrokers...)))
	}
	snapshot.Platform = platformState
	if snapshot.Capture.CategoryState, err = buildCategoryState[CaptureSettings](state, CategoryCapture); err != nil {
		return SettingsSnapshot{}, err
	}
	if snapshot.Recording.CategoryState, err = buildCategoryState[RecordingSettings](state, CategoryRecording); err != nil {
		return SettingsSnapshot{}, err
	}
	if snapshot.Filters.CategoryState, err = buildCategoryState[FilterSettings](state, CategoryFilters); err != nil {
		return SettingsSnapshot{}, err
	}
	if snapshot.Suppression.CategoryState, err = buildCategoryState[SuppressionSettings](state, CategorySuppression); err != nil {
		return SettingsSnapshot{}, err
	}
	if snapshot.Normalization.CategoryState, err = buildCategoryState[NormalizationSettings](state, CategoryNormalization); err != nil {
		return SettingsSnapshot{}, err
	}
	snapshot.Normalization.Derived = sanitizeNormalizationDerived(s.currentRuntime().NormalizationDerived(ctx))
	return snapshot, nil
}

func buildCategoryState[T any](state storeState, category Category) (CategoryState[T], error) {
	record, exists := state.Categories[category]
	if !exists {
		return CategoryState[T]{}, ErrStoreUnavailable
	}
	spec, ok := Spec(category)
	if !ok {
		return CategoryState[T]{}, ErrStoreUnavailable
	}
	storedFields := state.FieldStates[category]
	if err := validateFieldStates(spec, storedFields); err != nil {
		return CategoryState[T]{}, ErrStoreUnavailable
	}
	desiredValues, err := validateStoredCategory(category, record.DesiredJSON)
	if err != nil {
		return CategoryState[T]{}, ErrStoreUnavailable
	}
	appliedValues, err := validateStoredCategory(category, record.AppliedJSON)
	if err != nil {
		return CategoryState[T]{}, ErrStoreUnavailable
	}
	if err := validateCategoryPayloads(spec, desiredValues, appliedValues, storedFields); err != nil {
		return CategoryState[T]{}, ErrStoreUnavailable
	}
	desired, err := decodeCanonicalTyped[T](desiredValues)
	if err != nil {
		return CategoryState[T]{}, ErrStoreUnavailable
	}
	applied, err := decodeCanonicalTyped[T](appliedValues)
	if err != nil {
		return CategoryState[T]{}, ErrStoreUnavailable
	}
	fields := make([]SettingsFieldState, 0, len(storedFields))
	for _, field := range storedFields {
		fields = append(fields, SettingsFieldState{
			Field:      field.Field,
			ApplyMode:  field.ApplyMode,
			ApplyState: field.ApplyState,
			LastError:  cloneOperationError(field.LastError),
		})
	}
	return CategoryState[T]{
		DesiredRevision: cloneInt64(record.DesiredRevision),
		AppliedRevision: cloneInt64(record.AppliedRevision),
		Source:          cloneSource(record.Source),
		ApplyState:      aggregateApplyState(fields),
		Desired:         desired,
		Applied:         applied,
		FieldStates:     fields,
		UpdatedAt:       cloneTime(record.UpdatedAt),
		UpdatedBy:       cloneString(record.UpdatedBy),
		AppliedAt:       cloneTime(record.AppliedAt),
		LastError:       cloneOperationError(record.LastError),
	}, nil
}

func decodeCanonicalTyped[T any](values map[string]any) (*T, error) {
	if values == nil {
		return nil, nil
	}
	encoded, err := encodeJSONObject(values)
	if err != nil {
		return nil, err
	}
	return decodeTyped[T](encoded)
}

func (s *Service) summaryFromState(state storeState, now time.Time) SettingsSummary {
	summary := emptySummary(StoreReady, now)
	states := make([]ApplyState, 0, len(CategoryOrder))
	for _, category := range CategoryOrder {
		fields := state.FieldStates[category]
		categoryState := aggregateApplyStateFromRecords(fields)
		states = append(states, categoryState)
		hasPendingOrApplying := false
		hasPendingRestart := false
		hasFailed := false
		for _, field := range fields {
			if field.ApplyState == ApplyPending || field.ApplyState == ApplyApplying {
				hasPendingOrApplying = true
			}
			if field.ApplyState == ApplyPending && field.ApplyMode == ApplyRestart {
				hasPendingRestart = true
			}
			if field.ApplyState == ApplyFailed {
				hasFailed = true
			}
		}
		if hasPendingOrApplying {
			summary.PendingSections = append(summary.PendingSections, category)
		}
		if hasPendingRestart {
			summary.PendingRestartSections = append(summary.PendingRestartSections, category)
		}
		if hasFailed {
			summary.FailedSections = append(summary.FailedSections, category)
		}
	}
	summary.ApplyState = aggregateApplyStates(states)
	return summary
}

func emptySummary(store StoreState, now time.Time) SettingsSummary {
	return SettingsSummary{
		SchemaVersion:          1,
		GeneratedAt:            now,
		StoreState:             store,
		ApplyState:             ApplyUnknown,
		PendingSections:        []Category{},
		PendingRestartSections: []Category{},
		FailedSections:         []Category{},
	}
}

func aggregateApplyStateFromRecords(fields []fieldStateRecord) ApplyState {
	converted := make([]SettingsFieldState, 0, len(fields))
	for _, field := range fields {
		converted = append(converted, SettingsFieldState{
			Field: field.Field, ApplyMode: field.ApplyMode, ApplyState: field.ApplyState,
		})
	}
	return aggregateApplyState(converted)
}

func aggregateApplyStates(states []ApplyState) ApplyState {
	hasFailed := false
	hasApplying := false
	hasPending := false
	hasApplied := false
	for _, state := range states {
		switch state {
		case ApplyFailed:
			hasFailed = true
		case ApplyApplying:
			hasApplying = true
		case ApplyPending:
			hasPending = true
		case ApplyApplied:
			hasApplied = true
		}
	}
	switch {
	case hasFailed:
		return ApplyFailed
	case hasApplying:
		return ApplyApplying
	case hasPending:
		return ApplyPending
	case hasApplied:
		return ApplyApplied
	default:
		return ApplyUnknown
	}
}

func (s *Service) systemInfo(ctx context.Context, state *storeState) SystemInfo {
	runtimeInfo := sanitizeRuntimeSystemInfo(s.currentRuntime().SystemInfo(ctx))
	info := SystemInfo{
		Bootstrap: BootstrapInfo{
			Source:            s.seed.Source,
			LoadedAt:          timePointer(s.seed.LoadedAt.UTC()),
			EffectiveSettings: s.seed.Effective,
		},
		Capture:        runtimeInfo.Capture,
		Engines:        runtimeInfo.Engines,
		RulesImage:     runtimeInfo.RulesImage,
		KafkaTransport: runtimeInfo.KafkaTransport,
		Switches:       runtimeInfo.Switches,
		Retention:      runtimeInfo.Retention,
	}
	if state != nil {
		// Once the store is READY, applied MySQL recording values are the only
		// authoritative retention source; bootstrap values belong solely to
		// system_info.bootstrap.effective_settings.
		info.Retention.RecordingDefaultTTLSeconds = nil
		info.Retention.RecordingMaxTTLSeconds = nil
		info.Retention.PcapStagingMaxBytes = nil
		if record, exists := state.Categories[CategoryRecording]; exists {
			values, err := validateStoredCategory(CategoryRecording, record.AppliedJSON)
			if err != nil {
				// ReadState and every snapshot entry validate the full store first;
				// leave unknown values null if a caller reaches this with bad data.
				return info
			}
			var value *RecordingSettings
			if values != nil {
				value, _ = decodeCanonicalTyped[RecordingSettings](values)
			}
			if value != nil {
				defaultTTL := int64(value.DefaultTTLSeconds)
				maxTTL := int64(value.MaxTTLSeconds)
				pcapBytes := int64(value.MaxArtifactBytes)
				info.Retention.RecordingDefaultTTLSeconds = &defaultTTL
				info.Retention.RecordingMaxTTLSeconds = &maxTTL
				info.Retention.PcapStagingMaxBytes = &pcapBytes
			}
		}
	}
	return info
}

func operationFromRecord(record operationRecord) SettingsApplyOperation {
	return SettingsApplyOperation{
		SchemaVersion:   1,
		OperationID:     record.OperationID,
		Category:        record.Category,
		State:           record.State,
		RequiresRestart: record.RequiresRestart,
		DesiredRevision: record.DesiredRevision,
		ChangedFields:   nonNilStrings(append([]string(nil), record.ChangedFields...)),
		CreatedAt:       record.CreatedAt.UTC(),
		UpdatedAt:       record.UpdatedAt.UTC(),
		LastError:       cloneOperationError(record.LastError),
	}
}

func runtimeOperationError(err error, at time.Time) *OperationError {
	switch {
	case errors.Is(err, ErrPlatformConnectorMissing):
		return &OperationError{
			Code:       "platform_connector_unavailable",
			Message:    "platform Kafka connector is not available",
			Retryable:  true,
			OccurredAt: at.UTC(),
		}
	case errors.Is(err, ErrRuntimeUnavailable):
		return &OperationError{
			Code:       "runtime_apply_unavailable",
			Message:    "settings runtime apply path is unavailable",
			Retryable:  true,
			OccurredAt: at.UTC(),
		}
	default:
		return &OperationError{
			Code:       "apply_failed",
			Message:    "settings could not be applied by the runtime",
			Retryable:  true,
			OccurredAt: at.UTC(),
		}
	}
}

func normalizedPrincipalID(principal Principal) string {
	id := strings.TrimSpace(principal.ID)
	if id == "" || !utf8.ValidString(id) {
		return "unknown"
	}
	var builder strings.Builder
	count := 0
	for _, character := range id {
		if unicode.IsControl(character) {
			return "unknown"
		}
		if count >= 128 {
			break
		}
		builder.WriteRune(character)
		count++
	}
	trimmed := strings.TrimSpace(builder.String())
	if trimmed == "" {
		return "unknown"
	}
	return trimmed
}

func requestHasAppliedValue(request, applied map[string]any, field string) bool {
	if applied == nil {
		return false
	}
	return equalJSONValue(fieldValue(request, field), fieldValue(applied, field))
}

func decodeTypedInto(values map[string]any, target any) error {
	encoded, err := encodeJSONObject(values)
	if err != nil {
		return err
	}
	return decodeJSONInto(encoded, target)
}

func decodeJSONInto(raw []byte, target any) error {
	if len(raw) == 0 {
		return errors.New("empty settings JSON")
	}
	return json.Unmarshal(raw, target)
}

func mustJSON(value any) []byte {
	encoded, _ := json.Marshal(value)
	return encoded
}

func cloneIntValue(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func cloneSource(value *SettingsSource) *SettingsSource {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func timePointer(value time.Time) *time.Time {
	copied := value.UTC()
	return &copied
}

func validLatency(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0
}

func sanitizeOperationError(value *OperationError) *OperationError {
	if value == nil || !validOperationError(value) {
		return nil
	}
	copied := *value
	copied.OccurredAt = copied.OccurredAt.UTC()
	return &copied
}

func sanitizePlatformHealth(value PlatformHealth) PlatformHealth {
	switch value.State {
	case PlatformConnected, PlatformDegraded, PlatformDisconnected:
	default:
		return unknownPlatformHealth()
	}
	if value.CheckedAt != nil {
		checkedAt := value.CheckedAt.UTC()
		if checkedAt.IsZero() {
			value.CheckedAt = nil
		} else {
			value.CheckedAt = &checkedAt
		}
	}
	if value.LatencyMS != nil {
		if !validLatency(*value.LatencyMS) {
			value.LatencyMS = nil
		} else {
			latency := *value.LatencyMS
			value.LatencyMS = &latency
		}
	}
	value.LastError = sanitizeOperationError(value.LastError)
	return value
}

func sanitizeNormalizationDerived(value NormalizationDerived) NormalizationDerived {
	derived := unknownNormalizationDerived()
	if value.Ndpi.Ja4r != nil {
		switch Ja4rAvailability(*value.Ndpi.Ja4r) {
		case Ja4rAvailable:
			item := string(Ja4rAvailable)
			derived.Ndpi.Ja4r = &item
		case Ja4rUnsupported:
			item := string(Ja4rUnsupported)
			derived.Ndpi.Ja4r = &item
		}
	}
	derived.Ndpi.RiskBitmapVersion = sanitizeOptionalBoundedString(value.Ndpi.RiskBitmapVersion, 128)
	derived.Ndpi.ModelVersion = sanitizeOptionalBoundedString(value.Ndpi.ModelVersion, 128)
	derived.Ndpi.ConfigSHA256 = sanitizeDigest(value.Ndpi.ConfigSHA256)
	derived.Ndpi.ExporterConfigSHA256 = sanitizeDigest(value.Ndpi.ExporterConfigSHA256)
	return derived
}

func sanitizeRuntimeSystemInfo(value RuntimeSystemInfo) RuntimeSystemInfo {
	result := RuntimeSystemInfo{
		Capture: CaptureSystemSummary{
			Interface:     sanitizeOptionalBoundedString(value.Capture.Interface, 256),
			ProbeID:       sanitizeOptionalBoundedString(value.Capture.ProbeID, 256),
			GatewayID:     sanitizeOptionalBoundedString(value.Capture.GatewayID, 256),
			FanoutProfile: sanitizeOptionalBoundedString(value.Capture.FanoutProfile, 256),
		},
		Engines: EngineSystemSummary{
			SuricataVersion:       sanitizeOptionalBoundedString(value.Engines.SuricataVersion, 128),
			ZeekVersion:           sanitizeOptionalBoundedString(value.Engines.ZeekVersion, 128),
			NdpiVersion:           sanitizeOptionalBoundedString(value.Engines.NdpiVersion, 128),
			NdpiRiskBitmapVersion: sanitizeOptionalBoundedString(value.Engines.NdpiRiskBitmapVersion, 128),
			NdpiModelVersion:      sanitizeOptionalBoundedString(value.Engines.NdpiModelVersion, 128),
		},
		RulesImage: RulesImageSystemSummary{
			Image:          sanitizeImageReference(value.RulesImage.Image),
			Version:        sanitizeOptionalBoundedString(value.RulesImage.Version, 128),
			Digest:         sanitizeDigest(value.RulesImage.Digest),
			SourceCommit:   sanitizeLowerHex(value.RulesImage.SourceCommit, 40),
			RulesetVersion: sanitizeOptionalBoundedString(value.RulesImage.RulesetVersion, 128),
			RulesetSHA256:  sanitizeLowerHex(value.RulesImage.RulesetSHA256, 64),
		},
		KafkaTransport: KafkaTransportSystemSummary{
			TLSConfigured:  sanitizeBool(value.KafkaTransport.TLSConfigured),
			SASLConfigured: sanitizeBool(value.KafkaTransport.SASLConfigured),
		},
		Switches: SwitchSystemSummary{
			SuppressionEnabled:        sanitizeBool(value.Switches.SuppressionEnabled),
			AuditEnabled:              sanitizeBool(value.Switches.AuditEnabled),
			CaptureAttestationEnabled: sanitizeBool(value.Switches.CaptureAttestationEnabled),
		},
		Retention: RetentionSystemSummary{
			RecordingDefaultTTLSeconds: sanitizeNonNegativeInt64(value.Retention.RecordingDefaultTTLSeconds),
			RecordingMaxTTLSeconds:     sanitizeNonNegativeInt64(value.Retention.RecordingMaxTTLSeconds),
			PcapStagingMaxBytes:        sanitizeNonNegativeInt64(value.Retention.PcapStagingMaxBytes),
			LogMaxRetentionSeconds:     sanitizeNonNegativeInt64(value.Retention.LogMaxRetentionSeconds),
		},
	}
	if value.Capture.Feeds != nil {
		feeds := make([]CaptureFeedSystemSummary, 0, len(*value.Capture.Feeds))
		valid := true
		for _, feed := range *value.Capture.Feeds {
			if !validRequiredBoundedString(feed.FeedID, 128) || !validFeedEngine(feed.Engine) {
				valid = false
				break
			}
			var fanoutID *int
			if feed.FanoutID != nil && *feed.FanoutID >= 1 && *feed.FanoutID <= 65535 {
				copied := *feed.FanoutID
				fanoutID = &copied
			}
			feeds = append(feeds, CaptureFeedSystemSummary{
				FeedID:    feed.FeedID,
				Engine:    feed.Engine,
				Interface: sanitizeOptionalBoundedString(feed.Interface, 256),
				FanoutID:  fanoutID,
			})
		}
		if valid {
			result.Capture.Feeds = &feeds
		}
	}
	return result
}

func sanitizeOptionalBoundedString(value *string, maxRunes int) *string {
	if value == nil || maxRunes < 1 || !utf8.ValidString(*value) || utf8.RuneCountInString(*value) > maxRunes {
		return nil
	}
	if strings.IndexFunc(*value, unicode.IsControl) >= 0 {
		return nil
	}
	copied := *value
	return &copied
}

func validRequiredBoundedString(value string, maxRunes int) bool {
	return value != "" && utf8.ValidString(value) &&
		utf8.RuneCountInString(value) <= maxRunes &&
		strings.IndexFunc(value, unicode.IsControl) < 0
}

func validFeedEngine(value string) bool {
	switch value {
	case "suricata", "zeek", "ndpi", "recorder":
		return true
	default:
		return false
	}
}

func sanitizeImageReference(value *string) *string {
	if value == nil || !validRequiredBoundedString(*value, 256) {
		return nil
	}
	if strings.IndexFunc(*value, func(character rune) bool {
		return unicode.IsSpace(character) || unicode.IsControl(character)
	}) >= 0 {
		return nil
	}
	if strings.ContainsAny(*value, "@?#%") || strings.Contains(*value, "://") || strings.Contains(*value, "//") {
		return nil
	}
	copied := *value
	return &copied
}

func sanitizeDigest(value *string) *string {
	if value == nil || len(*value) != len("sha256:")+64 || !strings.HasPrefix(*value, "sha256:") {
		return nil
	}
	digest := strings.TrimPrefix(*value, "sha256:")
	if strings.ToLower(digest) != digest {
		return nil
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return nil
	}
	copied := *value
	return &copied
}

func sanitizeLowerHex(value *string, length int) *string {
	if value == nil || len(*value) != length || strings.ToLower(*value) != *value {
		return nil
	}
	if _, err := hex.DecodeString(*value); err != nil {
		return nil
	}
	copied := *value
	return &copied
}

func sanitizeBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func sanitizeNonNegativeInt64(value *int64) *int64 {
	if value == nil || *value < 0 {
		return nil
	}
	copied := *value
	return &copied
}
