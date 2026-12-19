package settings

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

type categoryRecord struct {
	Category        Category
	DesiredRevision *int64
	AppliedRevision *int64
	Source          *SettingsSource
	DesiredJSON     []byte
	AppliedJSON     []byte
	UpdatedAt       *time.Time
	UpdatedBy       *string
	AppliedAt       *time.Time
	LastError       *OperationError
}

type fieldStateRecord struct {
	Field      string
	ApplyMode  ApplyMode
	ApplyState ApplyState
	LastError  *OperationError
}

type operationRecord struct {
	OperationID     string
	IdempotencyKey  string
	Category        Category
	RequestHash     string
	State           OperationState
	RequiresRestart bool
	DesiredRevision int64
	ChangedFields   []string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	LastError       *OperationError
}

type platformIPRecord struct {
	IP        string
	UpdatedAt time.Time
	UpdatedBy string
}

type storeState struct {
	Ready            bool
	SchemaVersion    *int
	MigrationVersion *int
	Categories       map[Category]categoryRecord
	FieldStates      map[Category][]fieldStateRecord
	PlatformIP       *platformIPRecord
}

type Repository interface {
	Ping(context.Context) error
	ReadState(context.Context) (storeState, error)
	MigrateAndSeed(context.Context, BootstrapSeed) error
	View(context.Context, func(Tx) error) error
	Update(context.Context, func(Tx) error) error
	Close() error
}

type Tx interface {
	Meta(context.Context) (ready bool, schemaVersion int, migrationVersion int, err error)
	GetCategory(context.Context, Category) (categoryRecord, bool, error)
	ListCategories(context.Context) ([]categoryRecord, error)
	SaveCategory(context.Context, categoryRecord) error
	ListFieldStates(context.Context, Category) ([]fieldStateRecord, error)
	SaveFieldStates(context.Context, Category, []fieldStateRecord) error
	GetOperation(context.Context, string) (operationRecord, bool, error)
	GetOperationByIdempotencyKey(context.Context, string) (operationRecord, bool, error)
	GetPlatformIP(context.Context) (platformIPRecord, bool, error)
	SavePlatformIP(context.Context, platformIPRecord) error
	InsertOperation(context.Context, operationRecord) error
	SaveOperation(context.Context, operationRecord) error
	SupersedeInFlight(context.Context, Category, string, time.Time) ([]string, error)
	ListInFlight(context.Context) ([]operationRecord, error)
}

type memoryRepository struct {
	mu    sync.RWMutex
	state memoryState
}

type memoryState struct {
	ready            bool
	schemaVersion    int
	migrationVersion int
	categories       map[Category]categoryRecord
	fieldStates      map[Category][]fieldStateRecord
	operations       map[string]operationRecord
	idempotency      map[string]string
	platformIP       *platformIPRecord
}

func NewMemoryRepository() *memoryRepository {
	return &memoryRepository{state: newMemoryState()}
}

func newMemoryState() memoryState {
	return memoryState{
		categories:  make(map[Category]categoryRecord),
		fieldStates: make(map[Category][]fieldStateRecord),
		operations:  make(map[string]operationRecord),
		idempotency: make(map[string]string),
	}
}

func (m *memoryRepository) Ping(context.Context) error { return nil }

func (m *memoryRepository) ReadState(context.Context) (storeState, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.state.ready {
		return storeState{Ready: false}, nil
	}
	schemaVersion := m.state.schemaVersion
	migrationVersion := m.state.migrationVersion
	state := storeState{
		Ready:            true,
		SchemaVersion:    &schemaVersion,
		MigrationVersion: &migrationVersion,
		Categories:       make(map[Category]categoryRecord, len(m.state.categories)),
		FieldStates:      make(map[Category][]fieldStateRecord, len(m.state.fieldStates)),
		PlatformIP:       clonePlatformIPRecord(m.state.platformIP),
	}
	for category, record := range m.state.categories {
		state.Categories[category] = cloneCategoryRecord(record)
	}
	for category, fields := range m.state.fieldStates {
		state.FieldStates[category] = cloneFieldStateRecords(fields)
	}
	if err := validateReadyState(state); err != nil {
		return storeState{}, err
	}
	return state, nil
}

func (m *memoryRepository) MigrateAndSeed(_ context.Context, seed BootstrapSeed) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.ready {
		return validateReadyState(storeState{
			Ready:            true,
			SchemaVersion:    intPointer(m.state.schemaVersion),
			MigrationVersion: intPointer(m.state.migrationVersion),
			Categories:       m.state.categories,
			FieldStates:      m.state.fieldStates,
		})
	}
	next := newMemoryState()
	if err := populateSeedState(&next, seed, seed.LoadedAt); err != nil {
		return err
	}
	if err := validateReadyState(storeState{
		Ready:            true,
		SchemaVersion:    intPointer(next.schemaVersion),
		MigrationVersion: intPointer(next.migrationVersion),
		Categories:       next.categories,
		FieldStates:      next.fieldStates,
	}); err != nil {
		return err
	}
	m.state = next
	return nil
}

func populateSeedState(state *memoryState, seed BootstrapSeed, seededAt time.Time) error {
	if seededAt.IsZero() {
		seededAt = time.Now().UTC()
	}
	records, err := buildSeedCategoryRecords(seed, seededAt)
	if err != nil {
		return err
	}
	state.ready = true
	state.schemaVersion = SettingsSchemaVersion
	state.migrationVersion = settingsMigrationVersion
	for _, category := range CategoryOrder {
		spec, _ := Spec(category)
		record := records[category]
		state.categories[category] = record
		fields := make([]fieldStateRecord, 0, len(spec.Fields))
		for _, field := range spec.Fields {
			applyState := ApplyUnknown
			if record.DesiredJSON != nil {
				applyState = ApplyApplied
			}
			fields = append(fields, fieldStateRecord{Field: field.Field, ApplyMode: field.Mode, ApplyState: applyState})
		}
		state.fieldStates[category] = fields
	}
	return nil
}

func (m *memoryRepository) View(_ context.Context, fn func(Tx) error) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return fn(&memoryTx{state: &m.state, writable: false})
}

func (m *memoryRepository) Update(_ context.Context, fn func(Tx) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	candidate := cloneMemoryState(m.state)
	if err := fn(&memoryTx{state: &candidate, writable: true}); err != nil {
		return err
	}
	m.state = candidate
	return nil
}

func (m *memoryRepository) Close() error { return nil }

func (t *memoryTx) GetPlatformIP(context.Context) (platformIPRecord, bool, error) {
	if t.state.platformIP == nil {
		return platformIPRecord{}, false, nil
	}
	return *clonePlatformIPRecord(t.state.platformIP), true, nil
}

func (t *memoryTx) SavePlatformIP(_ context.Context, record platformIPRecord) error {
	if err := t.ensureWritable(); err != nil {
		return err
	}
	t.state.platformIP = clonePlatformIPRecord(&record)
	return nil
}

func clonePlatformIPRecord(record *platformIPRecord) *platformIPRecord {
	if record == nil {
		return nil
	}
	copied := *record
	return &copied
}

// attachOperation is a deterministic test helper for exercising stale
// in-flight operations and supersede semantics.
func (m *memoryRepository) attachOperation(operation operationRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.operations == nil {
		m.state.operations = make(map[string]operationRecord)
		m.state.idempotency = make(map[string]string)
	}
	m.state.operations[operation.OperationID] = cloneOperationRecord(operation)
	if operation.IdempotencyKey != "" {
		m.state.idempotency[operation.IdempotencyKey] = operation.OperationID
	}
}

type memoryTx struct {
	state    *memoryState
	writable bool
}

func (t *memoryTx) ensureWritable() error {
	if !t.writable {
		return errors.New("read-only settings transaction")
	}
	return nil
}

func (t *memoryTx) Meta(context.Context) (bool, int, int, error) {
	if !t.state.ready {
		return false, t.state.schemaVersion, t.state.migrationVersion, nil
	}
	if t.state.schemaVersion < SettingsSchemaVersion || t.state.migrationVersion < settingsMigrationVersion {
		return false, t.state.schemaVersion, t.state.migrationVersion, nil
	}
	if t.state.schemaVersion > SettingsSchemaVersion || t.state.migrationVersion > settingsMigrationVersion {
		return false, 0, 0, ErrStoreUnavailable
	}
	seenCategories := make(map[Category]struct{}, len(t.state.categories))
	for key, record := range t.state.categories {
		if _, ok := Spec(key); !ok || record.Category != key {
			return false, 0, 0, ErrStoreUnavailable
		}
		seenCategories[key] = struct{}{}
	}
	fieldCounts := make(map[Category]int, len(CategoryOrder))
	seenFields := make(map[Category]map[string]struct{}, len(CategoryOrder))
	for category, fields := range t.state.fieldStates {
		spec, ok := Spec(category)
		if !ok {
			return false, 0, 0, ErrStoreUnavailable
		}
		seenFields[category] = make(map[string]struct{}, len(fields))
		for _, field := range fields {
			if err := validateFieldStateRecord(spec, field); err != nil {
				return false, 0, 0, err
			}
			if _, duplicate := seenFields[category][field.Field]; duplicate {
				return false, 0, 0, ErrStoreUnavailable
			}
			seenFields[category][field.Field] = struct{}{}
			fieldCounts[category]++
		}
	}
	if len(seenCategories) < len(CategoryOrder) {
		return false, t.state.schemaVersion, t.state.migrationVersion, nil
	}
	for _, category := range CategoryOrder {
		spec, _ := Spec(category)
		if fieldCounts[category] < len(spec.Fields) {
			return false, t.state.schemaVersion, t.state.migrationVersion, nil
		}
		if fieldCounts[category] > len(spec.Fields) {
			return false, 0, 0, ErrStoreUnavailable
		}
	}
	return true, t.state.schemaVersion, t.state.migrationVersion, nil
}

func (t *memoryTx) GetCategory(_ context.Context, category Category) (categoryRecord, bool, error) {
	if _, ok := Spec(category); !ok {
		return categoryRecord{}, false, ErrStoreUnavailable
	}
	record, ok := t.state.categories[category]
	if ok {
		if record.Category != category {
			return categoryRecord{}, false, ErrStoreUnavailable
		}
		if err := validateCategoryRecordShape(record); err != nil {
			return categoryRecord{}, false, err
		}
	}
	return cloneCategoryRecord(record), ok, nil
}

func (t *memoryTx) ListCategories(context.Context) ([]categoryRecord, error) {
	for key, record := range t.state.categories {
		if _, ok := Spec(key); !ok || record.Category != key {
			return nil, ErrStoreUnavailable
		}
		if err := validateCategoryRecordShape(record); err != nil {
			return nil, err
		}
	}
	result := make([]categoryRecord, 0, len(CategoryOrder))
	for _, category := range CategoryOrder {
		if record, ok := t.state.categories[category]; ok {
			result = append(result, cloneCategoryRecord(record))
		}
	}
	return result, nil
}

func (t *memoryTx) SaveCategory(_ context.Context, record categoryRecord) error {
	if err := t.ensureWritable(); err != nil {
		return err
	}
	if err := validateCategoryRecordShape(record); err != nil {
		return err
	}
	t.state.categories[record.Category] = cloneCategoryRecord(record)
	return nil
}

func (t *memoryTx) ListFieldStates(_ context.Context, category Category) ([]fieldStateRecord, error) {
	spec, ok := Spec(category)
	if !ok {
		return nil, ErrStoreUnavailable
	}
	byField := make(map[string]fieldStateRecord)
	for _, field := range t.state.fieldStates[category] {
		if err := validateFieldStateRecord(spec, field); err != nil {
			return nil, err
		}
		if _, duplicate := byField[field.Field]; duplicate {
			return nil, ErrStoreUnavailable
		}
		byField[field.Field] = field
	}
	ordered := make([]fieldStateRecord, 0, len(spec.Fields))
	for _, field := range spec.Fields {
		if record, exists := byField[field.Field]; exists {
			ordered = append(ordered, cloneFieldStateRecord(record))
		}
	}
	return ordered, nil
}

func (t *memoryTx) SaveFieldStates(_ context.Context, category Category, fields []fieldStateRecord) error {
	if err := t.ensureWritable(); err != nil {
		return err
	}
	spec, ok := Spec(category)
	if !ok {
		return ErrStoreUnavailable
	}
	if err := validateFieldStates(spec, fields); err != nil {
		return err
	}
	t.state.fieldStates[category] = cloneFieldStateRecords(fields)
	return nil
}

func (t *memoryTx) GetOperation(_ context.Context, operationID string) (operationRecord, bool, error) {
	record, ok := t.state.operations[operationID]
	if ok {
		if err := validateOperation(record); err != nil {
			return operationRecord{}, false, err
		}
	}
	return cloneOperationRecord(record), ok, nil
}

func (t *memoryTx) GetOperationByIdempotencyKey(_ context.Context, key string) (operationRecord, bool, error) {
	operationID, ok := t.state.idempotency[key]
	if !ok {
		return operationRecord{}, false, nil
	}
	record, exists := t.state.operations[operationID]
	if !exists {
		return operationRecord{}, false, ErrStoreUnavailable
	}
	if err := validateOperation(record); err != nil {
		return operationRecord{}, false, err
	}
	return cloneOperationRecord(record), exists, nil
}

func (t *memoryTx) InsertOperation(_ context.Context, record operationRecord) error {
	if err := t.ensureWritable(); err != nil {
		return err
	}
	if err := validateOperation(record); err != nil {
		return err
	}
	if _, exists := t.state.operations[record.OperationID]; exists {
		return errors.New("duplicate settings operation id")
	}
	if _, exists := t.state.idempotency[record.IdempotencyKey]; exists {
		return ErrIdempotencyConflict
	}
	t.state.operations[record.OperationID] = cloneOperationRecord(record)
	t.state.idempotency[record.IdempotencyKey] = record.OperationID
	return nil
}

func (t *memoryTx) SaveOperation(_ context.Context, record operationRecord) error {
	if err := t.ensureWritable(); err != nil {
		return err
	}
	if err := validateOperation(record); err != nil {
		return err
	}
	if _, exists := t.state.operations[record.OperationID]; !exists {
		return ErrOperationNotFound
	}
	if existingID, exists := t.state.idempotency[record.IdempotencyKey]; exists && existingID != record.OperationID {
		return ErrIdempotencyConflict
	}
	t.state.operations[record.OperationID] = cloneOperationRecord(record)
	if record.IdempotencyKey != "" {
		t.state.idempotency[record.IdempotencyKey] = record.OperationID
	}
	return nil
}

func (t *memoryTx) SupersedeInFlight(_ context.Context, category Category, exceptID string, at time.Time) ([]string, error) {
	if err := t.ensureWritable(); err != nil {
		return nil, err
	}
	ids := make([]string, 0)
	for id, record := range t.state.operations {
		if record.Category != category || id == exceptID {
			continue
		}
		if record.State != OperationPending && record.State != OperationApplying {
			continue
		}
		if err := validateOperation(record); err != nil {
			return nil, err
		}
		record.State = OperationSuperseded
		record.UpdatedAt = at.UTC()
		t.state.operations[id] = record
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func (t *memoryTx) ListInFlight(context.Context) ([]operationRecord, error) {
	result := make([]operationRecord, 0)
	for _, record := range t.state.operations {
		if record.State == OperationPending || record.State == OperationApplying {
			if err := validateOperation(record); err != nil {
				return nil, err
			}
			result = append(result, cloneOperationRecord(record))
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].CreatedAt.Equal(result[j].CreatedAt) {
			return result[i].OperationID < result[j].OperationID
		}
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})
	return result, nil
}

func cloneMemoryState(source memoryState) memoryState {
	result := memoryState{
		ready:            source.ready,
		schemaVersion:    source.schemaVersion,
		migrationVersion: source.migrationVersion,
		categories:       make(map[Category]categoryRecord, len(source.categories)),
		fieldStates:      make(map[Category][]fieldStateRecord, len(source.fieldStates)),
		operations:       make(map[string]operationRecord, len(source.operations)),
		idempotency:      make(map[string]string, len(source.idempotency)),
		platformIP:       clonePlatformIPRecord(source.platformIP),
	}
	for key, record := range source.categories {
		result.categories[key] = cloneCategoryRecord(record)
	}
	for key, fields := range source.fieldStates {
		result.fieldStates[key] = cloneFieldStateRecords(fields)
	}
	for key, record := range source.operations {
		result.operations[key] = cloneOperationRecord(record)
	}
	for key, value := range source.idempotency {
		result.idempotency[key] = value
	}
	return result
}

func cloneCategoryRecord(record categoryRecord) categoryRecord {
	copied := record
	copied.DesiredRevision = cloneInt64(record.DesiredRevision)
	copied.AppliedRevision = cloneInt64(record.AppliedRevision)
	if record.Source != nil {
		source := *record.Source
		copied.Source = &source
	}
	copied.DesiredJSON = append([]byte(nil), record.DesiredJSON...)
	copied.AppliedJSON = append([]byte(nil), record.AppliedJSON...)
	copied.UpdatedAt = cloneTime(record.UpdatedAt)
	copied.UpdatedBy = cloneString(record.UpdatedBy)
	copied.AppliedAt = cloneTime(record.AppliedAt)
	copied.LastError = cloneOperationError(record.LastError)
	return copied
}

func cloneFieldStateRecords(records []fieldStateRecord) []fieldStateRecord {
	if records == nil {
		return nil
	}
	result := make([]fieldStateRecord, len(records))
	for index, record := range records {
		result[index] = record
		result[index].LastError = cloneOperationError(record.LastError)
	}
	return result
}

func cloneFieldStateRecord(record fieldStateRecord) fieldStateRecord {
	copied := record
	copied.LastError = cloneOperationError(record.LastError)
	return copied
}

func cloneOperationRecord(record operationRecord) operationRecord {
	copied := record
	copied.ChangedFields = append([]string(nil), record.ChangedFields...)
	copied.LastError = cloneOperationError(record.LastError)
	return copied
}

func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func intPointer(value int) *int {
	copied := value
	return &copied
}

func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copied := value.UTC()
	return &copied
}

func cloneString(value *string) *string {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}
