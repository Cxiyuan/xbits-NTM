package settings

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func testMySQLDSN(t *testing.T) string {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("XBITS_TEST_MYSQL_DSN"))
	if dsn == "" {
		require := strings.TrimSpace(os.Getenv("XBITS_REQUIRE_MYSQL_TESTS"))
		if require == "1" || strings.EqualFold(require, "true") {
			t.Fatal("XBITS_TEST_MYSQL_DSN is required when XBITS_REQUIRE_MYSQL_TESTS is enabled")
		}
		t.Skip("XBITS_TEST_MYSQL_DSN is not set; skipping MySQL integration test")
	}
	return dsn
}

func dropSettingsTables(ctx context.Context, db *sql.DB) error {
	for _, table := range []string{
		"settings_operations",
		"settings_field_states",
		"settings_categories",
		"settings_meta",
		"settings_schema_migrations",
	} {
		if _, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
			return err
		}
	}
	return nil
}

func openMySQLTestRepository(t *testing.T) (*MySQLRepository, context.Context) {
	t.Helper()
	dsn := testMySQLDSN(t)
	repo, err := NewMySQLRepository(dsn)
	if err != nil {
		t.Fatalf("open MySQL test repository: %v", err)
	}
	ctx := context.Background()
	if err := dropSettingsTables(ctx, repo.db); err != nil {
		_ = repo.Close()
		t.Fatalf("reset MySQL settings tables: %v", err)
	}
	t.Cleanup(func() {
		_ = dropSettingsTables(context.Background(), repo.db)
		_ = repo.Close()
	})
	return repo, ctx
}

func seedMySQLTestRepository(t *testing.T, repo *MySQLRepository, ctx context.Context) BootstrapSeed {
	t.Helper()
	seed := settingsTestSeed(nil)
	if err := repo.MigrateAndSeed(ctx, seed); err != nil {
		t.Fatalf("migrate/seed MySQL settings store: %v", err)
	}
	return seed
}

func TestMySQLRepositoryRejectsInvalidDSNWithoutLeakingSecrets(t *testing.T) {
	cases := []string{
		"not-a-dsn",
		"alice:supersecret@tcp(127.0.0.1:3306)/",
		"bob:supersecret@tcp(127.0.0.1:3306)/settings?timeout=banana",
	}
	for _, dsn := range cases {
		_, err := NewMySQLRepository(dsn)
		if err == nil {
			t.Fatalf("invalid DSN %q accepted", dsn)
		}
		if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), dsn) {
			t.Fatalf("DSN error leaked credentials: %v", err)
		}
	}

	// A syntactically valid DSN pointing at a closed port must fail closed and
	// still never echo credentials.
	repo, err := NewMySQLRepository("alice:supersecret@tcp(127.0.0.1:1)/settings?timeout=50ms")
	if err != nil {
		t.Fatalf("parse closed-port DSN: %v", err)
	}
	defer func() { _ = repo.Close() }()
	err = repo.Ping(context.Background())
	if !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("ping closed port error = %v, want ErrStoreUnavailable", err)
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("ping error leaked credentials: %v", err)
	}
}

func TestMySQLUninitializedStoreReadsAndWritesFailAsContract(t *testing.T) {
	repo, ctx := openMySQLTestRepository(t)
	seed := settingsTestSeed(nil)
	svc := NewService(repo, seed, Hooks{}, nil)

	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatalf("uninitialized snapshot: %v", err)
	}
	if snapshot.Store.State != StoreUninitialized || snapshot.Store.ConnectionState != ConnectionConnected || snapshot.Store.SchemaVersion != nil {
		t.Fatalf("uninitialized store = %+v", snapshot.Store)
	}
	if snapshot.Capture.Desired != nil || snapshot.Capture.Applied != nil || snapshot.Capture.ApplyState != ApplyUnknown {
		t.Fatalf("uninitialized capture = %+v", snapshot.Capture)
	}
	if snapshot.SystemInfo.Bootstrap.EffectiveSettings.Capture == nil || snapshot.SystemInfo.Bootstrap.EffectiveSettings.Platform != nil {
		t.Fatalf("bootstrap fallback = %+v", snapshot.SystemInfo.Bootstrap.EffectiveSettings)
	}

	summary, err := svc.Summary(ctx)
	if err != nil || summary.StoreState != StoreUninitialized || summary.ApplyState != ApplyUnknown {
		t.Fatalf("uninitialized summary = %+v err=%v", summary, err)
	}

	_, err = svc.Update(ctx, settingsUpdateRequest(t, CategoryFilters, `{"max_active_sets":8}`, "mysql-uninitialized", 1))
	if !errors.Is(err, ErrStoreUninitialized) {
		t.Fatalf("write on uninitialized store error = %v, want ErrStoreUninitialized", err)
	}
	if _, err := svc.GetOperation(ctx, "op-missing"); !errors.Is(err, ErrOperationNotFound) {
		t.Fatalf("operation on uninitialized store error = %v, want ErrOperationNotFound", err)
	}
}

func TestMySQLMigrateAndSeedIsIdempotentAndPreservesState(t *testing.T) {
	repo, ctx := openMySQLTestRepository(t)
	seed := seedMySQLTestRepository(t, repo, ctx)
	svc := NewService(repo, seed, Hooks{}, nil)

	op, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryFilters, `{"max_active_sets":8}`, "mysql-filters", 1))
	if err != nil {
		t.Fatalf("filters update: %v", err)
	}
	if op.State != OperationAwaitingRestart || op.DesiredRevision != 2 {
		t.Fatalf("filters operation = %+v", op)
	}

	if err := repo.MigrateAndSeed(ctx, seed); err != nil {
		t.Fatalf("idempotent migrate/seed: %v", err)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after re-migrate: %v", err)
	}
	if snapshot.Filters.Desired == nil || snapshot.Filters.Applied == nil || *snapshot.Filters.Desired != (FilterSettings{MaxActiveSets: 8}) || *snapshot.Filters.Applied != (FilterSettings{MaxActiveSets: 64}) {
		t.Fatalf("filters after re-migrate = %+v", snapshot.Filters)
	}
	if *snapshot.Filters.DesiredRevision != 2 || *snapshot.Filters.AppliedRevision != 1 || snapshot.Filters.ApplyState != ApplyPending {
		t.Fatalf("filters revisions after re-migrate = %+v", snapshot.Filters)
	}
	var migrationCount, categoryCount, fieldCount int
	if err := repo.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings_schema_migrations`).Scan(&migrationCount); err != nil {
		t.Fatal(err)
	}
	if err := repo.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings_categories`).Scan(&categoryCount); err != nil {
		t.Fatal(err)
	}
	if err := repo.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings_field_states`).Scan(&fieldCount); err != nil {
		t.Fatal(err)
	}
	if migrationCount != 1 || categoryCount != len(CategoryOrder) || fieldCount != totalSpecFieldCount() {
		t.Fatalf("seed counts migrations=%d categories=%d fields=%d", migrationCount, categoryCount, fieldCount)
	}
}

func TestMySQLUpdateReplayAndPreconditionAcrossRepositories(t *testing.T) {
	repoA, ctx := openMySQLTestRepository(t)
	seed := seedMySQLTestRepository(t, repoA, ctx)
	repoB, err := NewMySQLRepository(testMySQLDSN(t))
	if err != nil {
		t.Fatalf("open second repository: %v", err)
	}
	defer func() { _ = repoB.Close() }()

	applyA, applyB := 0, 0
	svcA := NewService(repoA, seed, Hooks{ApplyPlatformFunc: func(context.Context, []string) error {
		applyA++
		return nil
	}}, nil)
	svcB := NewService(repoB, seed, Hooks{ApplyPlatformFunc: func(context.Context, []string) error {
		applyB++
		return nil
	}}, nil)

	first, err := svcA.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1"]}`, "mysql-platform-1", 1))
	if err != nil {
		t.Fatalf("first update: %v", err)
	}
	if first.State != OperationAccepted || applyA != 1 || applyB != 0 {
		t.Fatalf("first operation = %+v applyA=%d applyB=%d", first, applyA, applyB)
	}

	replay, err := svcB.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.1:9092"]}`, "mysql-platform-1", 1))
	if err != nil {
		t.Fatalf("cross-repository replay: %v", err)
	}
	if replay.OperationID != first.OperationID || replay.State != OperationAccepted || applyA != 1 || applyB != 0 {
		t.Fatalf("replay = %+v applyA=%d applyB=%d", replay, applyA, applyB)
	}
	if _, err := svcB.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.2"]}`, "mysql-platform-1", 1)); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("idempotency conflict error = %v", err)
	}
	if _, err := svcB.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.2"]}`, "mysql-platform-stale", 1)); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale revision error = %v", err)
	}
	second, err := svcB.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.0.0.2"]}`, "mysql-platform-2", 2))
	if err != nil {
		t.Fatalf("second repository update: %v", err)
	}
	if second.State != OperationAccepted || second.DesiredRevision != 3 || applyA != 1 || applyB != 1 {
		t.Fatalf("second operation = %+v applyA=%d applyB=%d", second, applyA, applyB)
	}
	stored, err := svcB.GetOperation(ctx, first.OperationID)
	if err != nil || stored.OperationID != first.OperationID || stored.State != OperationAccepted {
		t.Fatalf("stored operation = %+v err=%v", stored, err)
	}
	snapshot, err := svcB.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.Platform.Desired == nil || !reflect.DeepEqual(snapshot.Platform.Desired.KafkaBrokers, []string{"10.0.0.2:9092"}) || *snapshot.Platform.DesiredRevision != 3 {
		t.Fatalf("platform snapshot = %+v", snapshot.Platform)
	}
}

func TestMySQLRestartOverlayAndConfirmation(t *testing.T) {
	repo, ctx := openMySQLTestRepository(t)
	seed := seedMySQLTestRepository(t, repo, ctx)
	observedRing := 128
	svc := NewService(repo, seed, Hooks{
		ApplyCaptureHotFunc: func(context.Context, CaptureSettings) error { return nil },
		ObserveRestartFunc: func(context.Context) RestartObservation {
			return RestartObservation{CaptureRingMiB: cloneIntValue(&observedRing)}
		},
	}, nil)

	op, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryCapture, `{"ring_mib":256,"warn_percent":75,"degrade_percent":85}`, "mysql-capture", 1))
	if err != nil {
		t.Fatalf("capture update: %v", err)
	}
	if op.State != OperationAwaitingRestart || !op.RequiresRestart || op.DesiredRevision != 2 {
		t.Fatalf("capture operation = %+v", op)
	}

	restarted := NewService(repo, seed, Hooks{
		ObserveRestartFunc: func(context.Context) RestartObservation {
			return RestartObservation{CaptureRingMiB: cloneIntValue(&observedRing)}
		},
	}, nil)
	overlay, err := restarted.StartupOverlay(ctx)
	if err != nil {
		t.Fatalf("startup overlay: %v", err)
	}
	if overlay.Capture == nil || *overlay.Capture != (CaptureSettings{RingMiB: 256, WarnPercent: 75, DegradePercent: 85}) {
		t.Fatalf("overlay capture = %+v", overlay.Capture)
	}
	beforeConfirm, err := restarted.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if beforeConfirm.Capture.ApplyState != ApplyPending || *beforeConfirm.Capture.AppliedRevision != 1 {
		t.Fatalf("overlay mutated persisted state: %+v", beforeConfirm.Capture)
	}

	if err := restarted.ConfirmRestart(ctx); err != nil {
		t.Fatalf("confirm restart: %v", err)
	}
	afterConfirm, err := restarted.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterConfirm.Capture.ApplyState != ApplyPending || *afterConfirm.Capture.AppliedRevision != 1 || afterConfirm.Capture.FieldStates[0].ApplyState != ApplyPending {
		t.Fatalf("unobserved restart was confirmed: %+v", afterConfirm.Capture)
	}

	observedRing = 256
	if err := restarted.ConfirmRestart(ctx); err != nil {
		t.Fatalf("confirm observed restart: %v", err)
	}
	afterConfirm, err = restarted.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterConfirm.Capture.Applied == nil || *afterConfirm.Capture.Applied != (CaptureSettings{RingMiB: 256, WarnPercent: 75, DegradePercent: 85}) {
		t.Fatalf("capture after restart = %+v", afterConfirm.Capture)
	}
	if *afterConfirm.Capture.DesiredRevision != 2 || *afterConfirm.Capture.AppliedRevision != 2 || afterConfirm.Capture.ApplyState != ApplyApplied || afterConfirm.Capture.FieldStates[0].ApplyState != ApplyApplied {
		t.Fatalf("capture state after restart = %+v", afterConfirm.Capture)
	}
}

func TestMySQLRestartRevertRequiresObservation(t *testing.T) {
	repo, ctx := openMySQLTestRepository(t)
	seed := seedMySQLTestRepository(t, repo, ctx)
	applyCalls := 0
	observed := DefaultNormalizationSettings()
	svc := NewService(repo, seed, Hooks{
		ApplyNormalizationFunc: func(context.Context, NormalizationSettings) error {
			applyCalls++
			return nil
		},
		ObserveRestartFunc: func(context.Context) RestartObservation {
			value := observed
			return RestartObservation{Normalization: &value}
		},
	}, nil)
	updatedBody := `{"ndpi":{"ja3s_fingerprint_enabled":false,"ja4c_fingerprint_enabled":false,"tls_max_blocks":32}}`
	revertedBody := `{"ndpi":{"ja3s_fingerprint_enabled":true,"ja4c_fingerprint_enabled":true,"tls_max_blocks":0}}`

	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, updatedBody, "mysql-norm-update", 1)); err != nil {
		t.Fatalf("normalization update: %v", err)
	}
	if applyCalls != 1 {
		t.Fatalf("normalization apply calls = %d, want 1", applyCalls)
	}
	if _, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, revertedBody, "mysql-norm-stale-revert", 1)); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale revert error = %v, want ErrPreconditionFailed", err)
	}
	if applyCalls != 1 {
		t.Fatalf("stale revert invoked apply hook: calls=%d", applyCalls)
	}

	reverted, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, revertedBody, "mysql-norm-revert", 2))
	if err != nil {
		t.Fatalf("revert normalization: %v", err)
	}
	if reverted.State != OperationAwaitingRestart || !reverted.RequiresRestart || reverted.DesiredRevision != 3 || applyCalls != 2 {
		t.Fatalf("revert operation = %+v calls=%d", reverted, applyCalls)
	}
	retried, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryNormalization, revertedBody, "mysql-norm-retry", 3))
	if err != nil {
		t.Fatalf("retry reverted normalization: %v", err)
	}
	if retried.State != OperationAwaitingRestart || retried.DesiredRevision != 3 || applyCalls != 3 {
		t.Fatalf("pending revert retry = %+v calls=%d", retried, applyCalls)
	}
	snapshot, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Normalization.ApplyState != ApplyPending || *snapshot.Normalization.AppliedRevision != 1 ||
		*snapshot.Normalization.Desired != DefaultNormalizationSettings() || *snapshot.Normalization.Applied != DefaultNormalizationSettings() {
		t.Fatalf("revert snapshot = %+v", snapshot.Normalization)
	}

	observed = NormalizationSettings{Ndpi: NdpiSettings{JA3SFingerprintEnabled: false, JA4CFingerprintEnabled: false, TLSMaxBlocks: 32}}
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Normalization.ApplyState != ApplyPending || *snapshot.Normalization.AppliedRevision != 1 {
		t.Fatalf("mismatched observation confirmed revert: %+v", snapshot.Normalization)
	}

	observed = DefaultNormalizationSettings()
	if err := svc.ConfirmRestart(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err = svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Normalization.ApplyState != ApplyApplied || *snapshot.Normalization.AppliedRevision != 3 {
		t.Fatalf("revert after matching observation = %+v", snapshot.Normalization)
	}
}

func TestMySQLRejectsFutureAndInconsistentSchemaState(t *testing.T) {
	t.Run("future schema version", func(t *testing.T) {
		repo, ctx := openMySQLTestRepository(t)
		seed := seedMySQLTestRepository(t, repo, ctx)
		if _, err := repo.db.ExecContext(ctx, `UPDATE settings_meta SET schema_version = 2 WHERE id = 1`); err != nil {
			t.Fatal(err)
		}
		if _, err := NewService(repo, seed, Hooks{}, nil).Snapshot(ctx); !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("future schema snapshot error = %v", err)
		}
	})

	t.Run("future migration row", func(t *testing.T) {
		repo, ctx := openMySQLTestRepository(t)
		seed := seedMySQLTestRepository(t, repo, ctx)
		if _, err := repo.db.ExecContext(ctx, `INSERT INTO settings_schema_migrations (version, applied_at) VALUES (2, UTC_TIMESTAMP(6))`); err != nil {
			t.Fatal(err)
		}
		if _, err := NewService(repo, seed, Hooks{}, nil).Snapshot(ctx); !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("future migration snapshot error = %v", err)
		}
	})

	t.Run("meta claims applied migration without history", func(t *testing.T) {
		repo, ctx := openMySQLTestRepository(t)
		seed := seedMySQLTestRepository(t, repo, ctx)
		if _, err := repo.db.ExecContext(ctx, `DELETE FROM settings_schema_migrations`); err != nil {
			t.Fatal(err)
		}
		svc := NewService(repo, seed, Hooks{}, nil)
		if _, err := svc.Snapshot(ctx); !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("inconsistent migration snapshot error = %v", err)
		}
		err := repo.View(ctx, func(tx Tx) error {
			_, _, _, err := tx.Meta(ctx)
			return err
		})
		if !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("inconsistent migration Meta error = %v", err)
		}
	})

	t.Run("corrupt category payload", func(t *testing.T) {
		repo, ctx := openMySQLTestRepository(t)
		seed := seedMySQLTestRepository(t, repo, ctx)
		if _, err := repo.db.ExecContext(ctx, `UPDATE settings_categories SET desired_json = '{"ring_mib":1}' WHERE category = 'capture'`); err != nil {
			t.Fatal(err)
		}
		if _, err := NewService(repo, seed, Hooks{}, nil).Snapshot(ctx); !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("corrupt category snapshot error = %v", err)
		}
	})

	t.Run("unknown category row", func(t *testing.T) {
		repo, ctx := openMySQLTestRepository(t)
		seed := seedMySQLTestRepository(t, repo, ctx)
		if _, err := repo.db.ExecContext(ctx, `INSERT INTO settings_categories (category) VALUES ('unexpected')`); err != nil {
			t.Fatal(err)
		}
		if _, err := NewService(repo, seed, Hooks{}, nil).Snapshot(ctx); !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("unknown category snapshot error = %v", err)
		}
	})
}

func TestMySQLConcurrentUpdatesAllowOneWinnerAndOnePreconditionFailure(t *testing.T) {
	repoA, ctx := openMySQLTestRepository(t)
	seed := seedMySQLTestRepository(t, repoA, ctx)
	repoB, err := NewMySQLRepository(testMySQLDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repoB.Close() }()
	svcA := NewService(repoA, seed, Hooks{}, nil)
	svcB := NewService(repoB, seed, Hooks{}, nil)
	requests := []UpdateRequest{
		settingsUpdateRequest(t, CategoryFilters, `{"max_active_sets":8}`, "mysql-concurrent-a", 1),
		settingsUpdateRequest(t, CategoryFilters, `{"max_active_sets":16}`, "mysql-concurrent-b", 1),
	}
	services := []*Service{svcA, svcB}
	maxValues := []int{8, 16}

	type result struct {
		op  SettingsApplyOperation
		err error
		max int
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	var wait sync.WaitGroup
	for index := range services {
		index := index
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			op, err := services[index].Update(ctx, requests[index])
			results <- result{op: op, err: err, max: maxValues[index]}
		}()
	}
	close(start)
	wait.Wait()
	close(results)

	var winner result
	failures := 0
	for item := range results {
		if item.err == nil {
			if winner.err != nil {
				t.Fatalf("multiple concurrent writers succeeded: winner=%+v second=%+v", winner, item)
			}
			winner = item
			continue
		}
		if !errors.Is(item.err, ErrPreconditionFailed) {
			t.Fatalf("loser error = %v, want ErrPreconditionFailed", item.err)
		}
		failures++
	}
	if winner.err != nil || failures != 1 {
		t.Fatalf("concurrent outcomes winner=%+v preconditionFailures=%d", winner, failures)
	}
	if winner.op.State != OperationAwaitingRestart || winner.op.DesiredRevision != 2 {
		t.Fatalf("winning operation = %+v", winner.op)
	}
	snapshot, err := svcA.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Filters.Desired == nil || snapshot.Filters.Desired.MaxActiveSets != winner.max || *snapshot.Filters.DesiredRevision != 2 {
		t.Fatalf("final filters = %+v winner=%+v", snapshot.Filters, winner)
	}
	var storedOps int
	if err := repoA.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings_operations`).Scan(&storedOps); err != nil {
		t.Fatal(err)
	}
	if storedOps != 1 {
		t.Fatalf("stored operations = %d, want 1", storedOps)
	}
}

func TestMySQLOperationsUseUTCAndSurviveDatabaseRestart(t *testing.T) {
	// Kept lightweight: timestamps read from MySQL must always be UTC and
	// operation polling must load through a fresh pool after the write.
	repo, ctx := openMySQLTestRepository(t)
	seed := seedMySQLTestRepository(t, repo, ctx)
	svc := NewService(repo, seed, Hooks{ApplyPlatformFunc: func(context.Context, []string) error { return nil }}, nil)
	op, err := svc.Update(ctx, settingsUpdateRequest(t, CategoryPlatform, `{"kafka_brokers":["10.20.30.40"]}`, "mysql-utc", 1))
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewMySQLRepository(testMySQLDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reloaded.Close() }()
	polled, err := NewService(reloaded, seed, Hooks{}, nil).GetOperation(ctx, op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if polled.CreatedAt.Location() != time.UTC || polled.UpdatedAt.Location() != time.UTC {
		t.Fatalf("operation timestamps not UTC: %+v", polled)
	}
	if !polled.CreatedAt.Equal(op.CreatedAt) || !polled.UpdatedAt.Equal(op.UpdatedAt) {
		t.Fatalf("reloaded timestamps = %v/%v want %v/%v", polled.CreatedAt, polled.UpdatedAt, op.CreatedAt, op.UpdatedAt)
	}
}
