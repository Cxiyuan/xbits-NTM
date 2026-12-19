package settings

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	mysql "github.com/go-sql-driver/mysql"
)

const settingsMigrationVersion = 1

type MySQLRepository struct {
	db *sql.DB
}

// NewMySQLRepository opens a lazy MySQL connection pool. The DSN is parsed
// locally and never included in returned errors or log fields.
func NewMySQLRepository(dsn string) (*MySQLRepository, error) {
	cfg, err := mysql.ParseDSN(strings.TrimSpace(dsn))
	if err != nil || strings.TrimSpace(cfg.DBName) == "" {
		return nil, errors.New("invalid settings MySQL DSN")
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.ClientFoundRows = true
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = 5 * time.Second
	}
	if cfg.WriteTimeout == 0 {
		cfg.WriteTimeout = 5 * time.Second
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, errors.New("invalid settings MySQL DSN")
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	db.SetConnMaxIdleTime(5 * time.Minute)
	db.SetConnMaxLifetime(30 * time.Minute)
	return &MySQLRepository{db: db}, nil
}

func (r *MySQLRepository) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}

func (r *MySQLRepository) Ping(ctx context.Context) error {
	if r == nil || r.db == nil {
		return ErrStoreUnavailable
	}
	if err := r.db.PingContext(ctx); err != nil {
		return ErrStoreUnavailable
	}
	return nil
}

func (r *MySQLRepository) ReadState(ctx context.Context) (storeState, error) {
	if r == nil || r.db == nil {
		return storeState{}, ErrStoreUnavailable
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return storeState{}, ErrStoreUnavailable
	}
	state, err := readStateTx(ctx, tx)
	if err != nil {
		_ = tx.Rollback()
		return storeState{}, err
	}
	if err := tx.Commit(); err != nil {
		return storeState{}, ErrStoreUnavailable
	}
	return state, nil
}

func readStateTx(ctx context.Context, tx *sql.Tx) (storeState, error) {
	var schemaVersion, migrationVersion int
	err := tx.QueryRowContext(ctx, `SELECT schema_version, migration_version FROM settings_meta WHERE id = 1`).Scan(&schemaVersion, &migrationVersion)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || isMissingSettingsTable(err) {
			return storeState{Ready: false}, nil
		}
		return storeState{}, ErrStoreUnavailable
	}
	if schemaVersion < 0 || migrationVersion < 0 || schemaVersion > SettingsSchemaVersion || migrationVersion > settingsMigrationVersion {
		return storeState{}, ErrStoreUnavailable
	}
	var maxMigration int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM settings_schema_migrations`).Scan(&maxMigration); err != nil {
		if isMissingSettingsTable(err) {
			return storeState{Ready: false}, nil
		}
		return storeState{}, ErrStoreUnavailable
	}
	if maxMigration < 0 || maxMigration > settingsMigrationVersion || maxMigration != migrationVersion {
		return storeState{}, ErrStoreUnavailable
	}
	if schemaVersion < SettingsSchemaVersion || migrationVersion < settingsMigrationVersion {
		return storeState{Ready: false}, nil
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT category, desired_revision, applied_revision, source,
		       desired_json, applied_json, updated_at, updated_by, applied_at, last_error_json
		FROM settings_categories`)
	if err != nil {
		if isMissingSettingsTable(err) {
			return storeState{Ready: false}, nil
		}
		return storeState{}, ErrStoreUnavailable
	}
	categories := make(map[Category]categoryRecord, len(CategoryOrder))
	for rows.Next() {
		record, scanErr := scanCategoryRecord(rows)
		if scanErr != nil {
			_ = rows.Close()
			return storeState{}, ErrStoreUnavailable
		}
		if _, known := Spec(record.Category); !known {
			_ = rows.Close()
			return storeState{}, ErrStoreUnavailable
		}
		if _, duplicate := categories[record.Category]; duplicate {
			_ = rows.Close()
			return storeState{}, ErrStoreUnavailable
		}
		categories[record.Category] = record
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		if isMissingSettingsTable(err) {
			return storeState{Ready: false}, nil
		}
		return storeState{}, ErrStoreUnavailable
	}
	_ = rows.Close()
	if len(categories) > len(CategoryOrder) {
		return storeState{}, ErrStoreUnavailable
	}
	if len(categories) < len(CategoryOrder) {
		return storeState{Ready: false}, nil
	}
	for _, category := range CategoryOrder {
		if _, exists := categories[category]; !exists {
			return storeState{Ready: false}, nil
		}
	}

	fieldRows, err := tx.QueryContext(ctx, `
		SELECT category, field_path, apply_mode, apply_state, last_error_json
		FROM settings_field_states`)
	if err != nil {
		if isMissingSettingsTable(err) {
			return storeState{Ready: false}, nil
		}
		return storeState{}, ErrStoreUnavailable
	}
	storedFields := make(map[Category]map[string]fieldStateRecord, len(CategoryOrder))
	for fieldRows.Next() {
		var categoryRaw, field, mode, state sql.NullString
		var lastErrorRaw sql.NullString
		if err := fieldRows.Scan(&categoryRaw, &field, &mode, &state, &lastErrorRaw); err != nil {
			_ = fieldRows.Close()
			return storeState{}, ErrStoreUnavailable
		}
		if !categoryRaw.Valid || !field.Valid || !mode.Valid || !state.Valid {
			_ = fieldRows.Close()
			return storeState{}, ErrStoreUnavailable
		}
		category := Category(categoryRaw.String)
		spec, known := Spec(category)
		if !known {
			_ = fieldRows.Close()
			return storeState{}, ErrStoreUnavailable
		}
		lastError, decodeErr := decodeOperationErrorRaw(lastErrorRaw)
		if decodeErr != nil {
			_ = fieldRows.Close()
			return storeState{}, ErrStoreUnavailable
		}
		record := fieldStateRecord{
			Field:      field.String,
			ApplyMode:  ApplyMode(mode.String),
			ApplyState: ApplyState(state.String),
			LastError:  lastError,
		}
		if err := validateFieldStateRecord(spec, record); err != nil {
			_ = fieldRows.Close()
			return storeState{}, err
		}
		if storedFields[category] == nil {
			storedFields[category] = make(map[string]fieldStateRecord)
		}
		if _, duplicate := storedFields[category][field.String]; duplicate {
			_ = fieldRows.Close()
			return storeState{}, ErrStoreUnavailable
		}
		storedFields[category][field.String] = record
	}
	if err := fieldRows.Err(); err != nil {
		_ = fieldRows.Close()
		if isMissingSettingsTable(err) {
			return storeState{Ready: false}, nil
		}
		return storeState{}, ErrStoreUnavailable
	}
	_ = fieldRows.Close()

	canonicalFields := make(map[Category][]fieldStateRecord, len(CategoryOrder))
	for _, category := range CategoryOrder {
		spec, _ := Spec(category)
		fields := storedFields[category]
		if len(fields) > len(spec.Fields) {
			return storeState{}, ErrStoreUnavailable
		}
		if len(fields) < len(spec.Fields) {
			return storeState{Ready: false}, nil
		}
		ordered := make([]fieldStateRecord, 0, len(spec.Fields))
		for _, item := range spec.Fields {
			record, exists := fields[item.Field]
			if !exists || record.ApplyMode != item.Mode {
				return storeState{Ready: false}, nil
			}
			ordered = append(ordered, record)
		}
		canonicalFields[category] = ordered
	}

	var platformIP *platformIPRecord
	var platformIPValue, platformIPUpdatedBy sql.NullString
	var platformIPUpdatedAt sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT platform_ip, updated_at, updated_by FROM settings_platform_ip WHERE id = 1`).
		Scan(&platformIPValue, &platformIPUpdatedAt, &platformIPUpdatedBy)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		if isMissingSettingsTable(err) {
			return storeState{Ready: false}, nil
		}
		return storeState{}, ErrStoreUnavailable
	case platformIPValue.Valid && platformIPUpdatedAt.Valid && platformIPUpdatedBy.Valid:
		platformIP = &platformIPRecord{IP: platformIPValue.String, UpdatedAt: platformIPUpdatedAt.Time.UTC(), UpdatedBy: platformIPUpdatedBy.String}
	case platformIPValue.Valid || platformIPUpdatedAt.Valid || platformIPUpdatedBy.Valid:
		return storeState{}, ErrStoreUnavailable
	}

	state := storeState{
		Ready:            true,
		SchemaVersion:    &schemaVersion,
		MigrationVersion: &migrationVersion,
		Categories:       categories,
		FieldStates:      canonicalFields,
		PlatformIP:       platformIP,
	}
	if err := validateReadyState(state); err != nil {
		return storeState{}, err
	}
	return state, nil
}

func (r *MySQLRepository) MigrateAndSeed(ctx context.Context, seed BootstrapSeed) error {
	if r == nil || r.db == nil {
		return ErrStoreUnavailable
	}
	now := seed.LoadedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, statement := range settingsSchemaV1 {
		if _, err := r.db.ExecContext(ctx, statement); err != nil {
			return ErrStoreUnavailable
		}
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrStoreUnavailable
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	var maxMigration int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM settings_schema_migrations`).Scan(&maxMigration); err != nil {
		return ErrStoreUnavailable
	}
	if maxMigration > settingsMigrationVersion {
		return ErrStoreUnavailable
	}
	var currentSchemaVersion, currentMigrationVersion int
	err = tx.QueryRowContext(ctx, `SELECT schema_version, migration_version FROM settings_meta WHERE id = 1`).Scan(&currentSchemaVersion, &currentMigrationVersion)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ErrStoreUnavailable
	}
	if err == nil && (currentSchemaVersion > SettingsSchemaVersion || currentMigrationVersion > settingsMigrationVersion) {
		return ErrStoreUnavailable
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO settings_schema_migrations (version, applied_at) VALUES (?, ?)
		 ON DUPLICATE KEY UPDATE applied_at = applied_at`,
		settingsMigrationVersion, now); err != nil {
		return ErrStoreUnavailable
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO settings_meta (id, schema_version, migration_version, initialized_at)
		 VALUES (1, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE schema_version = GREATEST(schema_version, VALUES(schema_version)),
		                         migration_version = GREATEST(migration_version, VALUES(migration_version))`,
		SettingsSchemaVersion, settingsMigrationVersion, now); err != nil {
		return ErrStoreUnavailable
	}
	var lockedID int
	if err := tx.QueryRowContext(ctx, `SELECT id FROM settings_meta WHERE id = 1 FOR UPDATE`).Scan(&lockedID); err != nil {
		return ErrStoreUnavailable
	}

	migrationTx := &mysqlTx{tx: tx, writable: true}
	existingCategories, err := migrationTx.ListCategories(ctx)
	if err != nil {
		return err
	}
	existingByCategory := make(map[Category]categoryRecord, len(existingCategories))
	for _, record := range existingCategories {
		if _, duplicate := existingByCategory[record.Category]; duplicate {
			return ErrStoreUnavailable
		}
		existingByCategory[record.Category] = record
	}
	if err := validateAllFieldRowKeys(ctx, tx); err != nil {
		return err
	}
	seedRecords, err := buildSeedCategoryRecords(seed, now)
	if err != nil {
		return err
	}

	for _, category := range CategoryOrder {
		spec, _ := Spec(category)
		existing, exists := existingByCategory[category]
		if !exists {
			existing = seedRecords[category]
			if err := validateCategoryRecordShape(existing); err != nil {
				return err
			}
			if err := migrationTx.SaveCategory(ctx, existing); err != nil {
				return err
			}
		} else if err := validateCategoryRecordShape(existing); err != nil {
			return err
		}
		fields, err := migrationTx.ListFieldStates(ctx, category)
		if err != nil {
			return err
		}
		desired, err := validateStoredCategory(category, existing.DesiredJSON)
		if err != nil {
			return ErrStoreUnavailable
		}
		applied, err := validateStoredCategory(category, existing.AppliedJSON)
		if err != nil {
			return ErrStoreUnavailable
		}
		if len(fields) == len(spec.Fields) {
			if err := validateFieldStates(spec, fields); err != nil {
				return err
			}
			if err := validateCategoryPayloads(spec, desired, applied, fields); err != nil {
				return err
			}
			continue
		}
		if !equalObjects(desired, applied) {
			return ErrStoreUnavailable
		}
		byField := make(map[string]fieldStateRecord, len(fields))
		for _, field := range fields {
			byField[field.Field] = field
		}
		canonical := make([]fieldStateRecord, 0, len(spec.Fields))
		for _, item := range spec.Fields {
			field, ok := byField[item.Field]
			if ok {
				canonical = append(canonical, field)
				continue
			}
			state := ApplyUnknown
			if desired != nil {
				state = ApplyApplied
			}
			canonical = append(canonical, fieldStateRecord{Field: item.Field, ApplyMode: item.Mode, ApplyState: state})
		}
		if err := validateFieldStates(spec, canonical); err != nil {
			return err
		}
		if err := validateCategoryPayloads(spec, desired, applied, canonical); err != nil {
			return err
		}
		if err := migrationTx.SaveFieldStates(ctx, category, canonical); err != nil {
			return err
		}
	}
	state, err := readStateTx(ctx, tx)
	if err != nil {
		return err
	}
	if !state.Ready {
		return ErrStoreUnavailable
	}
	if err := tx.Commit(); err != nil {
		return ErrStoreUnavailable
	}
	committed = true
	return nil
}

func seedCategoryRecord(category Category, seed BootstrapSeed, seededAt time.Time) (categoryRecord, error) {
	one := int64(1)
	record := categoryRecord{
		Category:        category,
		DesiredRevision: &one,
		AppliedRevision: &one,
	}
	values := seed.CategoryValues[category]
	if values == nil {
		return record, nil
	}
	encoded, err := encodeJSONObject(values)
	if err != nil {
		return categoryRecord{}, ErrStoreUnavailable
	}
	record.DesiredJSON = encoded
	record.AppliedJSON = append([]byte(nil), encoded...)
	if source, ok := seed.CategorySources[category]; ok && source != "" {
		record.Source = &source
	}
	updatedAt := seededAt.UTC()
	appliedAt := seededAt.UTC()
	updatedBy := "bootstrap"
	record.UpdatedAt = &updatedAt
	record.AppliedAt = &appliedAt
	record.UpdatedBy = &updatedBy
	return record, nil
}

func buildSeedCategoryRecords(seed BootstrapSeed, seededAt time.Time) (map[Category]categoryRecord, error) {
	if seededAt.IsZero() {
		seededAt = time.Now().UTC()
	}
	records := make(map[Category]categoryRecord, len(CategoryOrder))
	for _, category := range CategoryOrder {
		record, err := seedCategoryRecord(category, seed, seededAt)
		if err != nil {
			return nil, err
		}
		if err := validateCategoryRecordShape(record); err != nil {
			return nil, err
		}
		records[category] = record
	}
	return records, nil
}

func validateAllFieldRowKeys(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT category, field_path FROM settings_field_states`)
	if err != nil {
		return ErrStoreUnavailable
	}
	defer func() { _ = rows.Close() }()
	seen := make(map[string]struct{})
	for rows.Next() {
		var categoryRaw, fieldRaw sql.NullString
		if err := rows.Scan(&categoryRaw, &fieldRaw); err != nil || !categoryRaw.Valid || !fieldRaw.Valid {
			return ErrStoreUnavailable
		}
		category := Category(categoryRaw.String)
		spec, ok := Spec(category)
		if !ok {
			return ErrStoreUnavailable
		}
		knownField := false
		for _, item := range spec.Fields {
			if item.Field == fieldRaw.String {
				knownField = true
				break
			}
		}
		if !knownField {
			return ErrStoreUnavailable
		}
		key := string(category) + "\x00" + fieldRaw.String
		if _, duplicate := seen[key]; duplicate {
			return ErrStoreUnavailable
		}
		seen[key] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return ErrStoreUnavailable
	}
	return nil
}

func (r *MySQLRepository) View(ctx context.Context, fn func(Tx) error) error {
	if r == nil || r.db == nil {
		return ErrStoreUnavailable
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ErrStoreUnavailable
	}
	if err := fn(&mysqlTx{tx: tx, writable: false}); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return ErrStoreUnavailable
	}
	return nil
}

func (r *MySQLRepository) Update(ctx context.Context, fn func(Tx) error) error {
	if r == nil || r.db == nil {
		return ErrStoreUnavailable
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrStoreUnavailable
	}
	var lockedID int
	if err := tx.QueryRowContext(ctx, `SELECT id FROM settings_meta WHERE id = 1 FOR UPDATE`).Scan(&lockedID); err != nil {
		_ = tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) || isMissingSettingsTable(err) {
			return ErrStoreUninitialized
		}
		return ErrStoreUnavailable
	}
	if err := fn(&mysqlTx{tx: tx, writable: true}); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return ErrStoreUnavailable
	}
	return nil
}

type mysqlTx struct {
	tx       *sql.Tx
	writable bool
}

func (t *mysqlTx) ensureWritable() error {
	if !t.writable {
		return errors.New("read-only settings transaction")
	}
	return nil
}

func (t *mysqlTx) Meta(ctx context.Context) (bool, int, int, error) {
	var schemaVersion, migrationVersion int
	if err := t.tx.QueryRowContext(ctx, `SELECT schema_version, migration_version FROM settings_meta WHERE id = 1`).Scan(&schemaVersion, &migrationVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) || isMissingSettingsTable(err) {
			return false, 0, 0, nil
		}
		return false, 0, 0, ErrStoreUnavailable
	}
	if schemaVersion < 0 || migrationVersion < 0 || schemaVersion > SettingsSchemaVersion || migrationVersion > settingsMigrationVersion {
		return false, 0, 0, ErrStoreUnavailable
	}
	var maxMigration int
	if err := t.tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM settings_schema_migrations`).Scan(&maxMigration); err != nil {
		if isMissingSettingsTable(err) {
			return false, 0, 0, nil
		}
		return false, 0, 0, ErrStoreUnavailable
	}
	if maxMigration < 0 || maxMigration > settingsMigrationVersion || maxMigration != migrationVersion {
		return false, 0, 0, ErrStoreUnavailable
	}
	if schemaVersion < SettingsSchemaVersion || migrationVersion < settingsMigrationVersion {
		return false, schemaVersion, migrationVersion, nil
	}

	categoryRows, err := t.tx.QueryContext(ctx, `SELECT category FROM settings_categories`)
	if err != nil {
		if isMissingSettingsTable(err) {
			return false, 0, 0, nil
		}
		return false, 0, 0, ErrStoreUnavailable
	}
	seenCategories := make(map[Category]struct{}, len(CategoryOrder))
	for categoryRows.Next() {
		var raw sql.NullString
		if err := categoryRows.Scan(&raw); err != nil || !raw.Valid {
			_ = categoryRows.Close()
			return false, 0, 0, ErrStoreUnavailable
		}
		category := Category(raw.String)
		if _, known := Spec(category); !known {
			_ = categoryRows.Close()
			return false, 0, 0, ErrStoreUnavailable
		}
		if _, duplicate := seenCategories[category]; duplicate {
			_ = categoryRows.Close()
			return false, 0, 0, ErrStoreUnavailable
		}
		seenCategories[category] = struct{}{}
	}
	if err := categoryRows.Err(); err != nil {
		_ = categoryRows.Close()
		if isMissingSettingsTable(err) {
			return false, 0, 0, nil
		}
		return false, 0, 0, ErrStoreUnavailable
	}
	_ = categoryRows.Close()

	fieldRows, err := t.tx.QueryContext(ctx, `SELECT category, field_path FROM settings_field_states`)
	if err != nil {
		if isMissingSettingsTable(err) {
			return false, 0, 0, nil
		}
		return false, 0, 0, ErrStoreUnavailable
	}
	seenFields := make(map[Category]map[string]struct{}, len(CategoryOrder))
	for fieldRows.Next() {
		var categoryRaw, fieldRaw sql.NullString
		if err := fieldRows.Scan(&categoryRaw, &fieldRaw); err != nil || !categoryRaw.Valid || !fieldRaw.Valid {
			_ = fieldRows.Close()
			return false, 0, 0, ErrStoreUnavailable
		}
		category := Category(categoryRaw.String)
		spec, known := Spec(category)
		if !known {
			_ = fieldRows.Close()
			return false, 0, 0, ErrStoreUnavailable
		}
		knownField := false
		for _, item := range spec.Fields {
			if item.Field == fieldRaw.String {
				knownField = true
				break
			}
		}
		if !knownField {
			_ = fieldRows.Close()
			return false, 0, 0, ErrStoreUnavailable
		}
		if seenFields[category] == nil {
			seenFields[category] = make(map[string]struct{}, len(spec.Fields))
		}
		if _, duplicate := seenFields[category][fieldRaw.String]; duplicate {
			_ = fieldRows.Close()
			return false, 0, 0, ErrStoreUnavailable
		}
		seenFields[category][fieldRaw.String] = struct{}{}
	}
	if err := fieldRows.Err(); err != nil {
		_ = fieldRows.Close()
		if isMissingSettingsTable(err) {
			return false, 0, 0, nil
		}
		return false, 0, 0, ErrStoreUnavailable
	}
	_ = fieldRows.Close()

	if len(seenCategories) < len(CategoryOrder) {
		return false, schemaVersion, migrationVersion, nil
	}
	for _, category := range CategoryOrder {
		spec, _ := Spec(category)
		if len(seenFields[category]) < len(spec.Fields) {
			return false, schemaVersion, migrationVersion, nil
		}
		if len(seenFields[category]) > len(spec.Fields) {
			return false, 0, 0, ErrStoreUnavailable
		}
	}
	return true, schemaVersion, migrationVersion, nil
}

func (t *mysqlTx) GetCategory(ctx context.Context, category Category) (categoryRecord, bool, error) {
	query := `SELECT category, desired_revision, applied_revision, source,
	                 desired_json, applied_json, updated_at, updated_by, applied_at, last_error_json
	          FROM settings_categories WHERE category = ?`
	if t.writable {
		query += ` FOR UPDATE`
	}
	record, err := scanCategoryRecord(t.tx.QueryRowContext(ctx, query, category))
	if errors.Is(err, sql.ErrNoRows) {
		return categoryRecord{}, false, nil
	}
	if err != nil {
		return categoryRecord{}, false, ErrStoreUnavailable
	}
	return record, true, nil
}

func (t *mysqlTx) ListCategories(ctx context.Context) ([]categoryRecord, error) {
	rows, err := t.tx.QueryContext(ctx, `SELECT category, desired_revision, applied_revision, source,
		       desired_json, applied_json, updated_at, updated_by, applied_at, last_error_json
		FROM settings_categories`)
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	defer func() { _ = rows.Close() }()
	byCategory := make(map[Category]categoryRecord, len(CategoryOrder))
	for rows.Next() {
		record, err := scanCategoryRecord(rows)
		if err != nil {
			return nil, ErrStoreUnavailable
		}
		if _, known := Spec(record.Category); !known {
			return nil, ErrStoreUnavailable
		}
		if _, duplicate := byCategory[record.Category]; duplicate {
			return nil, ErrStoreUnavailable
		}
		byCategory[record.Category] = record
	}
	if err := rows.Err(); err != nil {
		return nil, ErrStoreUnavailable
	}
	result := make([]categoryRecord, 0, len(CategoryOrder))
	for _, category := range CategoryOrder {
		if record, exists := byCategory[category]; exists {
			result = append(result, record)
		}
	}
	return result, nil
}

func (t *mysqlTx) SaveCategory(ctx context.Context, record categoryRecord) error {
	if err := t.ensureWritable(); err != nil {
		return err
	}
	lastError, err := encodeOperationErrorParam(record.LastError)
	if err != nil {
		return ErrStoreUnavailable
	}
	_, err = t.tx.ExecContext(ctx, `
		INSERT INTO settings_categories
			(category, desired_revision, applied_revision, source, desired_json, applied_json,
			 updated_at, updated_by, applied_at, last_error_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			desired_revision = VALUES(desired_revision),
			applied_revision = VALUES(applied_revision),
			source = VALUES(source),
			desired_json = VALUES(desired_json),
			applied_json = VALUES(applied_json),
			updated_at = VALUES(updated_at),
			updated_by = VALUES(updated_by),
			applied_at = VALUES(applied_at),
			last_error_json = VALUES(last_error_json)`,
		record.Category, nullableInt64(record.DesiredRevision), nullableInt64(record.AppliedRevision),
		nullableSource(record.Source), nullableBytes(record.DesiredJSON), nullableBytes(record.AppliedJSON),
		nullableTime(record.UpdatedAt), nullableStringValue(record.UpdatedBy), nullableTime(record.AppliedAt), lastError)
	if err != nil {
		return ErrStoreUnavailable
	}
	return nil
}

func (t *mysqlTx) ListFieldStates(ctx context.Context, category Category) ([]fieldStateRecord, error) {
	spec, ok := Spec(category)
	if !ok {
		return nil, ErrStoreUnavailable
	}
	rows, err := t.tx.QueryContext(ctx, `SELECT category, field_path, apply_mode, apply_state, last_error_json
		FROM settings_field_states WHERE category = ?`, category)
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	defer func() { _ = rows.Close() }()
	byField := make(map[string]fieldStateRecord)
	for rows.Next() {
		var rowCategory, field, mode, state sql.NullString
		var lastErrorRaw sql.NullString
		if err := rows.Scan(&rowCategory, &field, &mode, &state, &lastErrorRaw); err != nil {
			return nil, ErrStoreUnavailable
		}
		if !rowCategory.Valid || Category(rowCategory.String) != category || !field.Valid || !mode.Valid || !state.Valid {
			return nil, ErrStoreUnavailable
		}
		lastError, err := decodeOperationErrorRaw(lastErrorRaw)
		if err != nil {
			return nil, ErrStoreUnavailable
		}
		record := fieldStateRecord{
			Field:      field.String,
			ApplyMode:  ApplyMode(mode.String),
			ApplyState: ApplyState(state.String),
			LastError:  lastError,
		}
		if err := validateFieldStateRecord(spec, record); err != nil {
			return nil, ErrStoreUnavailable
		}
		if _, duplicate := byField[field.String]; duplicate {
			return nil, ErrStoreUnavailable
		}
		byField[field.String] = record
	}
	if err := rows.Err(); err != nil {
		return nil, ErrStoreUnavailable
	}
	ordered := make([]fieldStateRecord, 0, len(spec.Fields))
	for _, field := range spec.Fields {
		if record, exists := byField[field.Field]; exists {
			ordered = append(ordered, record)
		}
	}
	return ordered, nil
}

func (t *mysqlTx) SaveFieldStates(ctx context.Context, category Category, fields []fieldStateRecord) error {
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
	if _, err := t.tx.ExecContext(ctx, `DELETE FROM settings_field_states WHERE category = ?`, category); err != nil {
		return ErrStoreUnavailable
	}
	for _, field := range fields {
		lastError, err := encodeOperationErrorParam(field.LastError)
		if err != nil {
			return ErrStoreUnavailable
		}
		if _, err := t.tx.ExecContext(ctx, `
			INSERT INTO settings_field_states (category, field_path, apply_mode, apply_state, last_error_json)
			VALUES (?, ?, ?, ?, ?)`,
			category, field.Field, field.ApplyMode, field.ApplyState, lastError); err != nil {
			return ErrStoreUnavailable
		}
	}
	return nil
}

func (t *mysqlTx) GetOperation(ctx context.Context, operationID string) (operationRecord, bool, error) {
	query := `SELECT operation_id, idempotency_key, category, request_hash, state, requires_restart,
	                 desired_revision, changed_fields_json, created_at, updated_at, last_error_json
	          FROM settings_operations WHERE operation_id = ?`
	if t.writable {
		query += ` FOR UPDATE`
	}
	record, err := scanOperationRecord(t.tx.QueryRowContext(ctx, query, operationID))
	if errors.Is(err, sql.ErrNoRows) {
		return operationRecord{}, false, nil
	}
	if err != nil {
		return operationRecord{}, false, ErrStoreUnavailable
	}
	return record, true, nil
}

func (t *mysqlTx) GetOperationByIdempotencyKey(ctx context.Context, key string) (operationRecord, bool, error) {
	query := `SELECT operation_id, idempotency_key, category, request_hash, state, requires_restart,
	                 desired_revision, changed_fields_json, created_at, updated_at, last_error_json
	          FROM settings_operations WHERE idempotency_key = ?`
	if t.writable {
		query += ` FOR UPDATE`
	}
	record, err := scanOperationRecord(t.tx.QueryRowContext(ctx, query, key))
	if errors.Is(err, sql.ErrNoRows) {
		return operationRecord{}, false, nil
	}
	if err != nil {
		return operationRecord{}, false, ErrStoreUnavailable
	}
	return record, true, nil
}

func (t *mysqlTx) GetPlatformIP(ctx context.Context) (platformIPRecord, bool, error) {
	query := `SELECT platform_ip, updated_at, updated_by FROM settings_platform_ip WHERE id = 1`
	if t.writable {
		query += ` FOR UPDATE`
	}
	var ipValue, updatedBy sql.NullString
	var updatedAt sql.NullTime
	err := t.tx.QueryRowContext(ctx, query).Scan(&ipValue, &updatedAt, &updatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return platformIPRecord{}, false, nil
	}
	if err != nil || !ipValue.Valid || !updatedAt.Valid || !updatedBy.Valid {
		return platformIPRecord{}, false, ErrStoreUnavailable
	}
	return platformIPRecord{IP: ipValue.String, UpdatedAt: updatedAt.Time.UTC(), UpdatedBy: updatedBy.String}, true, nil
}

func (t *mysqlTx) SavePlatformIP(ctx context.Context, record platformIPRecord) error {
	if err := t.ensureWritable(); err != nil {
		return err
	}
	_, err := t.tx.ExecContext(ctx, `
		INSERT INTO settings_platform_ip (id, platform_ip, updated_at, updated_by)
		VALUES (1, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			platform_ip = VALUES(platform_ip),
			updated_at = VALUES(updated_at),
			updated_by = VALUES(updated_by)`,
		record.IP, record.UpdatedAt.UTC(), record.UpdatedBy)
	if err != nil {
		return ErrStoreUnavailable
	}
	return nil
}

func (t *mysqlTx) InsertOperation(ctx context.Context, record operationRecord) error {
	if err := t.ensureWritable(); err != nil {
		return err
	}
	changed, err := json.Marshal(nonNilStrings(record.ChangedFields))
	if err != nil {
		return ErrStoreUnavailable
	}
	lastError, err := encodeOperationErrorParam(record.LastError)
	if err != nil {
		return ErrStoreUnavailable
	}
	_, err = t.tx.ExecContext(ctx, `
		INSERT INTO settings_operations
			(operation_id, idempotency_key, category, request_hash, state, requires_restart,
			 desired_revision, changed_fields_json, created_at, updated_at, last_error_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.OperationID, record.IdempotencyKey, record.Category, record.RequestHash,
		record.State, record.RequiresRestart, record.DesiredRevision, string(changed),
		record.CreatedAt.UTC(), record.UpdatedAt.UTC(), lastError)
	if err != nil {
		if isDuplicateKey(err) {
			return ErrIdempotencyConflict
		}
		return ErrStoreUnavailable
	}
	return nil
}

func (t *mysqlTx) SaveOperation(ctx context.Context, record operationRecord) error {
	if err := t.ensureWritable(); err != nil {
		return err
	}
	changed, err := json.Marshal(nonNilStrings(record.ChangedFields))
	if err != nil {
		return ErrStoreUnavailable
	}
	lastError, err := encodeOperationErrorParam(record.LastError)
	if err != nil {
		return ErrStoreUnavailable
	}
	result, err := t.tx.ExecContext(ctx, `
		UPDATE settings_operations SET
			idempotency_key = ?, category = ?, request_hash = ?, state = ?, requires_restart = ?,
			desired_revision = ?, changed_fields_json = ?, created_at = ?, updated_at = ?, last_error_json = ?
		WHERE operation_id = ?`,
		record.IdempotencyKey, record.Category, record.RequestHash, record.State, record.RequiresRestart,
		record.DesiredRevision, string(changed), record.CreatedAt.UTC(), record.UpdatedAt.UTC(), lastError,
		record.OperationID)
	if err != nil {
		return ErrStoreUnavailable
	}
	affected, err := result.RowsAffected()
	if err != nil || affected != 1 {
		return ErrStoreUnavailable
	}
	return nil
}

func (t *mysqlTx) SupersedeInFlight(ctx context.Context, category Category, exceptID string, at time.Time) ([]string, error) {
	if err := t.ensureWritable(); err != nil {
		return nil, err
	}
	rows, err := t.tx.QueryContext(ctx, `
		SELECT operation_id, idempotency_key, category, request_hash, state, requires_restart,
		       desired_revision, changed_fields_json, created_at, updated_at, last_error_json
		FROM settings_operations
		WHERE category = ? AND state IN ('PENDING', 'APPLYING') AND operation_id <> ?
		FOR UPDATE`, category, exceptID)
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	ids := make([]string, 0)
	for rows.Next() {
		record, err := scanOperationRecord(rows)
		if err != nil {
			_ = rows.Close()
			return nil, ErrStoreUnavailable
		}
		ids = append(ids, record.OperationID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, ErrStoreUnavailable
	}
	_ = rows.Close()
	for _, id := range ids {
		if _, err := t.tx.ExecContext(ctx,
			`UPDATE settings_operations SET state = 'SUPERSEDED', updated_at = ? WHERE operation_id = ?`,
			at.UTC(), id); err != nil {
			return nil, ErrStoreUnavailable
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func (t *mysqlTx) ListInFlight(ctx context.Context) ([]operationRecord, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT operation_id, idempotency_key, category, request_hash, state, requires_restart,
		       desired_revision, changed_fields_json, created_at, updated_at, last_error_json
		FROM settings_operations
		WHERE state IN ('PENDING', 'APPLYING')
		ORDER BY created_at, operation_id`)
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	defer func() { _ = rows.Close() }()
	result := make([]operationRecord, 0)
	for rows.Next() {
		record, err := scanOperationRecord(rows)
		if err != nil {
			return nil, ErrStoreUnavailable
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, ErrStoreUnavailable
	}
	return result, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanCategoryRecord(scanner rowScanner) (categoryRecord, error) {
	var record categoryRecord
	var category, source, desired, applied, updatedBy, lastErrorRaw sql.NullString
	var desiredRevision, appliedRevision sql.NullInt64
	var updatedAt, appliedAt sql.NullTime
	if err := scanner.Scan(&category, &desiredRevision, &appliedRevision, &source, &desired, &applied,
		&updatedAt, &updatedBy, &appliedAt, &lastErrorRaw); err != nil {
		return categoryRecord{}, err
	}
	if !category.Valid || strings.TrimSpace(category.String) == "" {
		return categoryRecord{}, ErrStoreUnavailable
	}
	record.Category = Category(category.String)
	record.DesiredRevision = int64Pointer(desiredRevision)
	record.AppliedRevision = int64Pointer(appliedRevision)
	if source.Valid {
		value := SettingsSource(source.String)
		record.Source = &value
	}
	if desired.Valid {
		if _, err := decodeStrictJSONObject([]byte(desired.String)); err != nil {
			return categoryRecord{}, ErrStoreUnavailable
		}
		record.DesiredJSON = []byte(desired.String)
	}
	if applied.Valid {
		if _, err := decodeStrictJSONObject([]byte(applied.String)); err != nil {
			return categoryRecord{}, ErrStoreUnavailable
		}
		record.AppliedJSON = []byte(applied.String)
	}
	if updatedAt.Valid {
		value := updatedAt.Time.UTC()
		record.UpdatedAt = &value
	}
	if updatedBy.Valid {
		value := updatedBy.String
		record.UpdatedBy = &value
	}
	if appliedAt.Valid {
		value := appliedAt.Time.UTC()
		record.AppliedAt = &value
	}
	lastError, err := decodeOperationErrorRaw(lastErrorRaw)
	if err != nil {
		return categoryRecord{}, ErrStoreUnavailable
	}
	record.LastError = lastError
	if err := validateCategoryRecordShape(record); err != nil {
		return categoryRecord{}, err
	}
	return record, nil
}

func scanOperationRecord(scanner rowScanner) (operationRecord, error) {
	var record operationRecord
	var operationID, idempotencyKey, category, requestHash, state, changedRaw, lastErrorRaw sql.NullString
	var requiresRestart sql.NullInt64
	var desiredRevision sql.NullInt64
	var createdAt, updatedAt sql.NullTime
	if err := scanner.Scan(&operationID, &idempotencyKey, &category, &requestHash, &state, &requiresRestart,
		&desiredRevision, &changedRaw, &createdAt, &updatedAt, &lastErrorRaw); err != nil {
		return operationRecord{}, err
	}
	if !operationID.Valid || !idempotencyKey.Valid || !category.Valid || !requestHash.Valid ||
		!state.Valid || !requiresRestart.Valid || !desiredRevision.Valid || !changedRaw.Valid ||
		!createdAt.Valid || !updatedAt.Valid {
		return operationRecord{}, ErrStoreUnavailable
	}
	if requiresRestart.Int64 != 0 && requiresRestart.Int64 != 1 {
		return operationRecord{}, ErrStoreUnavailable
	}
	record.OperationID = operationID.String
	record.IdempotencyKey = idempotencyKey.String
	record.Category = Category(category.String)
	record.RequestHash = requestHash.String
	record.State = OperationState(state.String)
	record.RequiresRestart = requiresRestart.Int64 == 1
	record.DesiredRevision = desiredRevision.Int64
	changedFields, err := decodeStrictStringArray([]byte(changedRaw.String))
	if err != nil {
		return operationRecord{}, ErrStoreUnavailable
	}
	record.ChangedFields = nonNilStrings(changedFields)
	record.CreatedAt = createdAt.Time.UTC()
	record.UpdatedAt = updatedAt.Time.UTC()
	lastError, err := decodeOperationErrorRaw(lastErrorRaw)
	if err != nil {
		return operationRecord{}, ErrStoreUnavailable
	}
	record.LastError = lastError
	if err := validateOperation(record); err != nil {
		return operationRecord{}, err
	}
	return record, nil
}

func decodeOperationErrorRaw(raw sql.NullString) (*OperationError, error) {
	if !raw.Valid {
		return nil, nil
	}
	object, err := decodeStrictJSONObjectRaw([]byte(raw.String))
	if err != nil || len(object) != 4 {
		return nil, ErrStoreUnavailable
	}
	for _, key := range []string{"code", "message", "retryable", "occurred_at"} {
		if _, exists := object[key]; !exists {
			return nil, ErrStoreUnavailable
		}
	}
	code, err := decodeStrictJSONString(object["code"])
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	message, err := decodeStrictJSONString(object["message"])
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	retryableRaw := bytes.TrimSpace(object["retryable"])
	if !bytes.Equal(retryableRaw, []byte("true")) && !bytes.Equal(retryableRaw, []byte("false")) {
		return nil, ErrStoreUnavailable
	}
	occurredAt, err := decodeStrictJSONTimestamp(object["occurred_at"])
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	value := &OperationError{
		Code:       code,
		Message:    message,
		Retryable:  bytes.Equal(retryableRaw, []byte("true")),
		OccurredAt: occurredAt,
	}
	if !validOperationError(value) {
		return nil, ErrStoreUnavailable
	}
	return value, nil
}

func decodeStrictJSONString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return "", ErrStoreUnavailable
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", ErrStoreUnavailable
	}
	return value, nil
}

func decodeStrictJSONTimestamp(raw json.RawMessage) (time.Time, error) {
	value, err := decodeStrictJSONString(raw)
	if err != nil || !strings.HasSuffix(value, "Z") {
		return time.Time{}, ErrStoreUnavailable
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.IsZero() {
		return time.Time{}, ErrStoreUnavailable
	}
	return parsed.UTC(), nil
}

func encodeOperationErrorParam(value *OperationError) (any, error) {
	if value == nil {
		return nil, nil
	}
	if !validOperationError(value) {
		return nil, ErrStoreUnavailable
	}
	copied := *value
	copied.OccurredAt = copied.OccurredAt.UTC()
	encoded, err := json.Marshal(copied)
	if err != nil {
		return nil, err
	}
	return string(encoded), nil
}

func nullableInt64(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

func int64Pointer(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	copyValue := value.Int64
	return &copyValue
}

func nullableSource(value *SettingsSource) any {
	if value == nil {
		return nil
	}
	return string(*value)
}

func nullableBytes(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return string(value)
}

func nullableStringValue(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func nullableTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC()
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func isMissingSettingsTable(err error) bool {
	var mysqlErr *mysql.MySQLError
	if !errors.As(err, &mysqlErr) {
		return false
	}
	return mysqlErr.Number == 1146 || mysqlErr.Number == 1051
}

func isDuplicateKey(err error) bool {
	var mysqlErr *mysql.MySQLError
	return errors.As(err, &mysqlErr) && mysqlErr.Number == 1062
}

var settingsSchemaV1 = []string{
	`CREATE TABLE IF NOT EXISTS settings_schema_migrations (
		version INT NOT NULL PRIMARY KEY,
		applied_at DATETIME(6) NOT NULL
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`,
	`CREATE TABLE IF NOT EXISTS settings_meta (
		id TINYINT NOT NULL PRIMARY KEY,
		schema_version INT NOT NULL,
		migration_version INT NOT NULL,
		initialized_at DATETIME(6) NOT NULL
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`,
	`CREATE TABLE IF NOT EXISTS settings_categories (
		category VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
		desired_revision BIGINT NULL,
		applied_revision BIGINT NULL,
		source VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
		desired_json LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
		applied_json LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
		updated_at DATETIME(6) NULL,
		updated_by VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
		applied_at DATETIME(6) NULL,
		last_error_json LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`,
	`CREATE TABLE IF NOT EXISTS settings_field_states (
		category VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
		field_path VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
		apply_mode VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
		apply_state VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
		last_error_json LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
		PRIMARY KEY (category, field_path)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`,
	`CREATE TABLE IF NOT EXISTS settings_platform_ip (
		id TINYINT NOT NULL PRIMARY KEY,
		platform_ip VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
		updated_at DATETIME(6) NULL,
		updated_by VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`,
	`CREATE TABLE IF NOT EXISTS settings_operations (
		operation_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
		idempotency_key VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
		category VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
		request_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
		state VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
		requires_restart TINYINT(1) NOT NULL,
		desired_revision BIGINT NOT NULL,
		changed_fields_json LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
		created_at DATETIME(6) NOT NULL,
		updated_at DATETIME(6) NOT NULL,
		last_error_json LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
		UNIQUE KEY uq_settings_operations_idempotency (idempotency_key),
		INDEX idx_settings_operations_category_state (category, state, created_at)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`,
}

type unavailableRepository struct{}

func NewUnavailableRepository() Repository { return unavailableRepository{} }

func (unavailableRepository) Ping(context.Context) error { return ErrStoreUnavailable }

func (unavailableRepository) ReadState(context.Context) (storeState, error) {
	return storeState{}, ErrStoreUnavailable
}

func (unavailableRepository) MigrateAndSeed(context.Context, BootstrapSeed) error {
	return ErrStoreUnavailable
}

func (unavailableRepository) View(context.Context, func(Tx) error) error {
	return ErrStoreUnavailable
}

func (unavailableRepository) Update(context.Context, func(Tx) error) error {
	return ErrStoreUnavailable
}

func (unavailableRepository) Close() error { return nil }
