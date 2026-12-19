package settings

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

type FieldSpec struct {
	Field string
	Mode  ApplyMode
}

type CategorySpec struct {
	Category Category
	Fields   []FieldSpec
}

var categorySpecs = map[Category]CategorySpec{
	CategoryPlatform: {
		Category: CategoryPlatform,
		Fields:   []FieldSpec{{Field: "kafka_brokers", Mode: ApplyHot}, {Field: "platform_ip", Mode: ApplyHot}},
	},
	CategoryCapture: {
		Category: CategoryCapture,
		Fields: []FieldSpec{
			{Field: "ring_mib", Mode: ApplyRestart},
			{Field: "warn_percent", Mode: ApplyHot},
			{Field: "degrade_percent", Mode: ApplyHot},
		},
	},
	CategoryRecording: {
		Category: CategoryRecording,
		Fields: []FieldSpec{
			{Field: "default_ttl_seconds", Mode: ApplyNextRecording},
			{Field: "max_ttl_seconds", Mode: ApplyNextRecording},
			{Field: "default_snaplen", Mode: ApplyNextRecording},
			{Field: "max_artifact_bytes", Mode: ApplyNextRecording},
		},
	},
	CategoryFilters: {
		Category: CategoryFilters,
		Fields:   []FieldSpec{{Field: "max_active_sets", Mode: ApplyRestart}},
	},
	CategorySuppression: {
		Category: CategorySuppression,
		Fields: []FieldSpec{
			{Field: "max_entries", Mode: ApplyRestart},
			{Field: "clock_skew_seconds", Mode: ApplyHot},
			{Field: "command_rate_per_second", Mode: ApplyHot},
			{Field: "command_rate_burst", Mode: ApplyHot},
		},
	},
	CategoryNormalization: {
		Category: CategoryNormalization,
		Fields: []FieldSpec{
			{Field: "ndpi.ja3s_fingerprint_enabled", Mode: ApplyRestart},
			{Field: "ndpi.ja4c_fingerprint_enabled", Mode: ApplyRestart},
			{Field: "ndpi.tls_max_blocks", Mode: ApplyRestart},
		},
	},
}

func Spec(category Category) (CategorySpec, bool) {
	spec, ok := categorySpecs[category]
	return spec, ok
}

func IsProbeCategory(category Category) bool {
	switch category {
	case CategoryCapture, CategoryRecording, CategoryFilters, CategorySuppression, CategoryNormalization:
		return true
	default:
		return false
	}
}

func DefaultCaptureSettings() CaptureSettings {
	return CaptureSettings{RingMiB: 128, WarnPercent: 80, DegradePercent: 90}
}

func DefaultRecordingSettings() RecordingSettings {
	return RecordingSettings{DefaultTTLSeconds: 3600, MaxTTLSeconds: 86400, DefaultSnaplen: 262144, MaxArtifactBytes: 2147483648}
}

func DefaultFilterSettings() FilterSettings {
	return FilterSettings{MaxActiveSets: 64}
}

func DefaultSuppressionSettings() SuppressionSettings {
	return SuppressionSettings{MaxEntries: 4096, ClockSkewSeconds: 5, CommandRatePerSecond: 20, CommandRateBurst: 100}
}

func DefaultNormalizationSettings() NormalizationSettings {
	return NormalizationSettings{Ndpi: NdpiSettings{JA3SFingerprintEnabled: true, JA4CFingerprintEnabled: true, TLSMaxBlocks: 0}}
}

func mapFromValue(value any) (map[string]any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return decodeJSONObject(encoded)
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if err := ensureSingleJSON(decoder); err != nil {
		return nil, err
	}
	if value == nil {
		return nil, nil
	}
	return value, nil
}

// decodeStrictJSONObject decodes exactly one JSON object without duplicate
// keys or trailing content. Unlike decodeJSONObject it rejects empty input and
// a literal null, which is required when reading persisted settings rows.
func decodeStrictJSONObject(raw []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("settings value must be a JSON object")
	}
	if err := validateSingleJSONValue(trimmed); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || value == nil {
		return nil, errors.New("settings value must be a JSON object")
	}
	return value, nil
}

func decodeStrictJSONObjectRaw(raw []byte) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("value must be a JSON object")
	}
	if err := validateSingleJSONValue(trimmed); err != nil {
		return nil, err
	}
	var value map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &value); err != nil || value == nil {
		return nil, errors.New("value must be a JSON object")
	}
	return value, nil
}

func decodeStrictStringArray(raw []byte) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("value must be a JSON array of strings")
	}
	if err := validateSingleJSONValue(trimmed); err != nil {
		return nil, err
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, errors.New("value must be a JSON array of strings")
	}
	result := make([]string, 0, len(rawItems))
	for _, item := range rawItems {
		item = bytes.TrimSpace(item)
		if len(item) == 0 || item[0] != '"' {
			return nil, errors.New("value must be a JSON array of strings")
		}
		var value string
		if err := json.Unmarshal(item, &value); err != nil {
			return nil, errors.New("value must be a JSON array of strings")
		}
		result = append(result, value)
	}
	return result, nil
}

func validateSingleJSONValue(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := scanJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return errors.New("JSON contains more than one value")
		}
		return err
	}
	return nil
}

func ensureSingleJSON(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("JSON contains more than one value")
		}
		return err
	}
	return nil
}

func encodeJSONObject(value map[string]any) ([]byte, error) {
	if value == nil {
		return nil, nil
	}
	return json.Marshal(value)
}

func requestDigest(category Category, values map[string]any) string {
	payload, err := json.Marshal(struct {
		Category Category       `json:"category"`
		Values   map[string]any `json:"values"`
	}{Category: category, Values: values})
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

func cloneValue(value any) any {
	switch typed := value.(type) {
	case []string:
		return append([]string(nil), typed...)
	case []any:
		copied := make([]any, len(typed))
		for index := range typed {
			copied[index] = cloneValue(typed[index])
		}
		return copied
	case map[string]any:
		copied := make(map[string]any, len(typed))
		for key, item := range typed {
			copied[key] = cloneValue(item)
		}
		return copied
	default:
		return typed
	}
}

func cloneMap(value map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	return cloneValue(value).(map[string]any)
}

func fieldValue(value map[string]any, path string) any {
	if value == nil {
		return nil
	}
	parts := strings.Split(path, ".")
	var current any = value
	for _, part := range parts {
		mapping, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current, ok = mapping[part]
		if !ok {
			return nil
		}
	}
	return current
}

func setFieldValue(target map[string]any, path string, value any) {
	if target == nil {
		return
	}
	parts := strings.Split(path, ".")
	current := target
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			next = make(map[string]any)
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = cloneValue(value)
}

func equalJSONValue(left, right any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	if leftErr != nil || rightErr != nil {
		return false
	}
	return bytes.Equal(leftJSON, rightJSON)
}

func equalObjects(left, right map[string]any) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	if leftErr != nil || rightErr != nil {
		return false
	}
	return bytes.Equal(leftJSON, rightJSON)
}

func diffFields(spec CategorySpec, desired, applied map[string]any) []string {
	changed := make([]string, 0, len(spec.Fields))
	for _, field := range spec.Fields {
		if applied == nil || !equalJSONValue(fieldValue(desired, field.Field), fieldValue(applied, field.Field)) {
			changed = append(changed, field.Field)
		}
	}
	return changed
}

func changedContainsMode(spec CategorySpec, changed []string, mode ApplyMode) bool {
	set := make(map[string]struct{}, len(changed))
	for _, field := range changed {
		set[field] = struct{}{}
	}
	for _, field := range spec.Fields {
		if field.Mode != mode {
			continue
		}
		if _, ok := set[field.Field]; ok {
			return true
		}
	}
	return false
}

func changedWithMode(spec CategorySpec, changed []string, mode ApplyMode) []string {
	set := make(map[string]struct{}, len(changed))
	for _, field := range changed {
		set[field] = struct{}{}
	}
	selected := make([]string, 0, len(changed))
	for _, field := range spec.Fields {
		if field.Mode != mode {
			continue
		}
		if _, ok := set[field.Field]; ok {
			selected = append(selected, field.Field)
		}
	}
	return selected
}

func aggregateApplyState(fields []SettingsFieldState) ApplyState {
	hasFailed := false
	hasApplying := false
	hasPending := false
	hasAccepted := false
	hasApplied := false
	for _, field := range fields {
		switch field.ApplyState {
		case ApplyFailed:
			hasFailed = true
		case ApplyApplying:
			hasApplying = true
		case ApplyPending:
			hasPending = true
		case ApplyAccepted:
			hasAccepted = true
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
	case hasAccepted:
		return ApplyAccepted
	case hasApplied:
		return ApplyApplied
	default:
		return ApplyUnknown
	}
}

func cloneOperationError(value *OperationError) *OperationError {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func decodeTyped[T any](raw []byte) (*T, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var value T
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return nil, fmt.Errorf("decode settings value: %w", err)
	}
	return &value, nil
}

func validSource(value *SettingsSource) bool {
	if value == nil {
		return true
	}
	switch *value {
	case SourceMySQL, SourceBootstrapFile, SourceEnvironment, SourceDefault:
		return true
	default:
		return false
	}
}

func validOperationError(value *OperationError) bool {
	if value == nil {
		return true
	}
	return !value.OccurredAt.IsZero() &&
		utf8.ValidString(value.Code) && utf8.ValidString(value.Message) &&
		strings.TrimSpace(value.Code) != "" &&
		strings.TrimSpace(value.Message) != "" &&
		strings.IndexFunc(value.Code, unicode.IsControl) < 0 &&
		strings.IndexFunc(value.Message, unicode.IsControl) < 0
}

func validOperationState(state OperationState) bool {
	switch state {
	case OperationPending, OperationApplying, OperationApplied, OperationAccepted, OperationFailed,
		OperationAwaitingRestart, OperationSuperseded:
		return true
	default:
		return false
	}
}

// validateStoredCategory re-runs the strict input contract against persisted
// JSON. It returns the canonical map so callers never render unvalidated
// values, even if MySQL rows were edited or corrupted outside the service.
func validateStoredCategory(category Category, raw []byte) (map[string]any, error) {
	if raw == nil {
		return nil, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, ErrStoreUnavailable
	}
	if _, err := decodeStrictJSONObject(trimmed); err != nil {
		return nil, ErrStoreUnavailable
	}
	var parsed ParsedInput
	var inputErr *InputError
	if category == CategoryPlatform {
		parsed, inputErr = ParsePlatformInput(trimmed)
	} else {
		parsed, inputErr = ParseProbeConfigInput(category, trimmed)
	}
	if inputErr != nil {
		return nil, ErrStoreUnavailable
	}
	stored, err := decodeStrictJSONObject(trimmed)
	if err != nil || stored == nil {
		return nil, ErrStoreUnavailable
	}
	if category == CategoryPlatform {
		if value, exists := stored["platform_ip"]; exists && value == nil {
			delete(stored, "platform_ip")
		}
		if _, exists := stored["platform_ip"]; !exists {
			stored["platform_ip"] = ""
		}
		if _, exists := parsed.Values["platform_ip"]; !exists {
			parsed.Values["platform_ip"] = ""
		}
	}
	if !equalObjects(stored, parsed.Values) {
		return nil, ErrStoreUnavailable
	}
	return parsed.Values, nil
}

func validateFieldStates(spec CategorySpec, fields []fieldStateRecord) error {
	if len(fields) != len(spec.Fields) {
		return ErrStoreUnavailable
	}
	for index, item := range spec.Fields {
		field := fields[index]
		if field.Field != item.Field || field.ApplyMode != item.Mode {
			return ErrStoreUnavailable
		}
		if err := validateFieldStateRecord(spec, field); err != nil {
			return err
		}
	}
	return nil
}

func validateFieldStateRecord(spec CategorySpec, field fieldStateRecord) error {
	known := false
	for _, item := range spec.Fields {
		if item.Field != field.Field {
			continue
		}
		known = true
		if item.Mode != field.ApplyMode {
			return ErrStoreUnavailable
		}
		break
	}
	if !known || !validApplyState(field.ApplyState) || !validOperationError(field.LastError) {
		return ErrStoreUnavailable
	}
	if (field.ApplyState == ApplyFailed) != (field.LastError != nil) {
		return ErrStoreUnavailable
	}
	return nil
}

func totalSpecFieldCount() int {
	total := 0
	for _, category := range CategoryOrder {
		if spec, ok := Spec(category); ok {
			total += len(spec.Fields)
		}
	}
	return total
}

func validateCategoryRecordShape(record categoryRecord) error {
	if _, ok := Spec(record.Category); !ok {
		return ErrStoreUnavailable
	}
	if record.DesiredRevision == nil || *record.DesiredRevision < 1 ||
		record.AppliedRevision == nil || *record.AppliedRevision < 1 {
		return ErrStoreUnavailable
	}
	if !validSource(record.Source) || !validOperationError(record.LastError) {
		return ErrStoreUnavailable
	}
	if record.UpdatedBy != nil && !validUpdatedBy(*record.UpdatedBy) {
		return ErrStoreUnavailable
	}
	if record.DesiredJSON != nil {
		values, err := validateStoredCategory(record.Category, record.DesiredJSON)
		if err != nil || values == nil {
			return ErrStoreUnavailable
		}
	}
	if record.AppliedJSON != nil {
		values, err := validateStoredCategory(record.Category, record.AppliedJSON)
		if err != nil || values == nil {
			return ErrStoreUnavailable
		}
	}
	if (record.DesiredJSON != nil) != (record.Source != nil) {
		return ErrStoreUnavailable
	}
	if record.DesiredJSON == nil && record.AppliedJSON != nil {
		return ErrStoreUnavailable
	}
	return nil
}

func validUpdatedBy(value string) bool {
	return utf8.ValidString(value) &&
		utf8.RuneCountInString(value) <= 128 &&
		strings.IndexFunc(value, unicode.IsControl) < 0
}

func validateCategoryPayloads(spec CategorySpec, desired, applied map[string]any, fields []fieldStateRecord) error {
	if desired == nil && applied != nil {
		return ErrStoreUnavailable
	}
	if desired == nil {
		for _, field := range fields {
			if field.ApplyState != ApplyUnknown || field.LastError != nil {
				return ErrStoreUnavailable
			}
		}
		return nil
	}
	allApplied := true
	for _, field := range fields {
		if field.ApplyState != ApplyApplied {
			allApplied = false
		}
		if field.ApplyState == ApplyApplied {
			if applied == nil || !equalJSONValue(fieldValue(desired, field.Field), fieldValue(applied, field.Field)) {
				return ErrStoreUnavailable
			}
		}
		if applied != nil && equalJSONValue(fieldValue(desired, field.Field), fieldValue(applied, field.Field)) && field.ApplyState != ApplyApplied && field.ApplyState != ApplyAccepted {
			// Reverting a RESTART field to the stored applied value is not proof
			// that the running process holds that value. Keep it visibly
			// PENDING/FAILED until ObserveRestart proves the effective value.
			if field.ApplyMode != ApplyRestart || (field.ApplyState != ApplyPending && field.ApplyState != ApplyFailed) {
				return ErrStoreUnavailable
			}
		}
		if applied == nil && field.ApplyMode == ApplyRestart && field.ApplyState == ApplyPending {
			return ErrStoreUnavailable
		}
	}
	if allApplied && applied == nil {
		return ErrStoreUnavailable
	}
	return nil
}

func validateReadyState(state storeState) error {
	if !state.Ready {
		return nil
	}
	if state.SchemaVersion == nil || *state.SchemaVersion != SettingsSchemaVersion ||
		state.MigrationVersion == nil || *state.MigrationVersion != settingsMigrationVersion {
		return ErrStoreUnavailable
	}
	if len(state.Categories) != len(CategoryOrder) || len(state.FieldStates) != len(CategoryOrder) {
		return ErrStoreUnavailable
	}
	for _, category := range CategoryOrder {
		spec, ok := Spec(category)
		if !ok {
			return ErrStoreUnavailable
		}
		record, exists := state.Categories[category]
		if !exists || record.Category != category {
			return ErrStoreUnavailable
		}
		if record.DesiredRevision == nil || *record.DesiredRevision < 1 ||
			record.AppliedRevision == nil || *record.AppliedRevision < 1 ||
			!validSource(record.Source) || !validOperationError(record.LastError) {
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
		fields := state.FieldStates[category]
		if err := validateFieldStates(spec, fields); err != nil {
			return err
		}
		if err := validateCategoryPayloads(spec, desired, applied, fields); err != nil {
			return err
		}
		if (desired != nil) != (record.Source != nil) {
			return ErrStoreUnavailable
		}
		allApplied := true
		for _, field := range fields {
			if field.ApplyState != ApplyApplied {
				allApplied = false
				break
			}
		}
		if desired != nil {
			switch {
			case allApplied && *record.AppliedRevision != *record.DesiredRevision:
				return ErrStoreUnavailable
			case !allApplied && *record.AppliedRevision >= *record.DesiredRevision:
				return ErrStoreUnavailable
			}
		}
	}
	return nil
}

func validateOperation(record operationRecord) error {
	if !ValidOperationID(record.OperationID) || !ValidIdempotencyKey(record.IdempotencyKey) ||
		!validOperationState(record.State) || record.DesiredRevision < 1 || !validOperationError(record.LastError) {
		return ErrStoreUnavailable
	}
	spec, ok := Spec(record.Category)
	if !ok {
		return ErrStoreUnavailable
	}
	if record.RequestHash == "" || len(record.RequestHash) != 64 || strings.ToLower(record.RequestHash) != record.RequestHash {
		return ErrStoreUnavailable
	}
	if _, err := hex.DecodeString(record.RequestHash); err != nil {
		return ErrStoreUnavailable
	}
	if record.CreatedAt.IsZero() || record.UpdatedAt.IsZero() {
		return ErrStoreUnavailable
	}
	if record.UpdatedAt.Before(record.CreatedAt) {
		return ErrStoreUnavailable
	}
	fieldOrder := make(map[string]int, len(spec.Fields))
	fieldModes := make(map[string]ApplyMode, len(spec.Fields))
	for index, field := range spec.Fields {
		fieldOrder[field.Field] = index
		fieldModes[field.Field] = field.Mode
	}
	lastIndex := -1
	hasRestart := false
	for _, field := range record.ChangedFields {
		index, exists := fieldOrder[field]
		if !exists || index <= lastIndex {
			return ErrStoreUnavailable
		}
		lastIndex = index
		if fieldModes[field] == ApplyRestart {
			hasRestart = true
		}
	}
	if record.RequiresRestart != hasRestart {
		return ErrStoreUnavailable
	}
	if len(record.ChangedFields) == 0 && record.State != OperationApplied {
		return ErrStoreUnavailable
	}
	if record.State == OperationApplied && record.RequiresRestart {
		return ErrStoreUnavailable
	}
	if record.State == OperationAwaitingRestart && !record.RequiresRestart {
		return ErrStoreUnavailable
	}
	if (record.State == OperationFailed) != (record.LastError != nil) {
		return ErrStoreUnavailable
	}
	return nil
}

// ValidOperationID enforces the opaque operation identifier shape shared by
// persistence, response Location headers, and the OpenAPI path parameter.
func ValidOperationID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '.' || character == '_' || character == ':' || character == '-' {
			continue
		}
		return false
	}
	return true
}

// ValidIdempotencyKey enforces the shared Idempotency-Key contract used by the
// HTTP handler and service layer.
func ValidIdempotencyKey(value string) bool {
	if value == "" || len([]rune(value)) > 128 || !utf8.ValidString(value) || strings.TrimSpace(value) == "" {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

var (
	ErrInvalidRequest = errors.New("invalid settings request")
)
