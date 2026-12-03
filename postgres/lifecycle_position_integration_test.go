//go:build integration

package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Reuse the existing SQL outbox recorder, not a production outbox adapter.
// The marker distinguishes a rejected callback from a later journal failure.
type lifecyclePositionRecorder struct {
	domainLifecyclePhase
	wrote, failAfterWrite bool
}

func (p *lifecyclePositionRecorder) PersistLifecycle(ctx context.Context, w Work) error {
	if err := p.domainLifecyclePhase.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	p.wrote = true
	if p.failAfterWrite {
		return identity.UnavailableError{}
	}
	return nil
}

func TestLifecyclePositionIntegration(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	install := func(source migrations.Source) {
		t.Helper()
		db := stdlib.OpenDBFromPool(pool.Raw())
		defer db.Close()
		backend, err := migrationdb.New(db)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(source, backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("lifecycle position migration", err)
		}
	}
	install(MigrationSource{})
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE)`); err != nil {
		t.Fatal(err)
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: 2 * time.Second, AttributeSchemas: []identity.AttributeSchema{storageSchema()}})
	if err != nil {
		t.Fatal(err)
	}
	outbox := &lifecyclePositionRecorder{}
	registry, err := NewContributorRegistry([]Contributor{repository, &domainAuditPhase{}, outbox})
	if err != nil {
		t.Fatal(err)
	}
	owner := func(track bool) *CreationUnitOfWork {
		t.Helper()
		coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{
			MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute,
			CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}},
			TrackLifecyclePositions: track,
		})
		if err != nil {
			t.Fatal(err)
		}
		creation, err := NewCreationUnitOfWork(coordinator, repository, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1})
		if err != nil {
			t.Fatal(err)
		}
		return creation
	}
	command := func(tenant identity.TenantID, user identity.UserID) (identity.CommandBinding, identity.Command) {
		t.Helper()
		binding := codecBinding()
		binding.TenantID, binding.UserID = tenant, user
		binding.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		creation, err := identity.NewUserCreationCommand(identity.CreateUserCommand{Binding: binding, Status: identity.StatusActive})
		if err != nil {
			t.Fatal(err)
		}
		return binding, creation
	}
	assertState := func(binding identity.CommandBinding, users, events int, position string) {
		t.Helper()
		var gotUsers, gotEvents int
		var gotPosition string
		err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM public.identity_test_lifecycle WHERE command_id=$3),
 coalesce((SELECT position::text FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2),'')`, string(binding.TenantID), string(binding.UserID), string(binding.CommandID)).Scan(&gotUsers, &gotEvents, &gotPosition)
		if err != nil || gotUsers != users || gotEvents != events || gotPosition != position {
			t.Fatalf("subject state: users=%d events=%d position=%q; want %d/%d/%q: %v", gotUsers, gotEvents, gotPosition, users, events, position, err)
		}
	}
	commit := func(creation *CreationUnitOfWork, cmd identity.Command) identity.CommandResult {
		t.Helper()
		outbox.wrote = false
		result, err := creation.Execute(ctx, cmd)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Validate() != nil || !outbox.wrote {
			t.Fatal("native creation did not commit its lifecycle event", err)
		}
		return result
	}

	legacyOwner := owner(false)
	legacy, legacyCommand := command("tenant-a", "legacy-user")
	legacyReceipt := commit(legacyOwner, legacyCommand)
	var schemaPresent bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity.lifecycle_positions') IS NOT NULL`).Scan(&schemaPresent); err != nil || schemaPresent {
		t.Fatal("unselected creation required or installed position schema", err)
	}

	history := LifecyclePositionMigrationSource{Base: MigrationSource{}, Version: 10}
	install(history)
	install(history)
	var positions int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.lifecycle_positions`).Scan(&positions); err != nil || positions != 0 {
		t.Fatal("migration fabricated historical positions", positions, err)
	}
	assertState(legacy, 1, 1, "")

	trackedOwner := owner(true)
	outbox.wrote = false
	legacyReplay, err := trackedOwner.Execute(ctx, legacyCommand)
	if err != nil || legacyReplay != legacyReceipt || outbox.wrote {
		t.Fatal("selecting tracking re-executed a legacy command", err)
	}
	assertState(legacy, 1, 1, "")

	first, firstCommand := command("tenant-a", "tracked-user")
	receipt := commit(trackedOwner, firstCommand)
	assertState(first, 1, 1, "1")
	outbox.wrote = false
	replay, err := trackedOwner.Execute(ctx, firstCommand)
	if err != nil || replay != receipt || outbox.wrote {
		t.Fatal("original command replay changed receipt or executed the outbox again", err)
	}
	assertState(first, 1, 1, "1")

	otherUser, otherUserCommand := command(first.TenantID, "other-user")
	commit(trackedOwner, otherUserCommand)
	otherTenant, otherTenantCommand := command("tenant-b", first.UserID)
	commit(trackedOwner, otherTenantCommand)
	assertState(first, 1, 1, "1")
	assertState(otherUser, 1, 1, "1")
	assertState(otherTenant, 1, 1, "1")
	assertState(legacy, 1, 1, "")

	unselected, unselectedCommand := command(first.TenantID, "unselected-user")
	commit(legacyOwner, unselectedCommand)
	assertState(unselected, 1, 1, "")

	updateBinding := first
	updateBinding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	updateBinding.OperationID = "identity.user.update-admin"
	value := storageValues()[1]
	value.Value.Scalar.Bool = true
	updateCommand, err := identity.NewUserUpdateCommand(identity.UpdateUserCommand{
		Binding: updateBinding, ExpectedVersion: 1, Attributes: []identity.AttributeUpdate{value},
	})
	if err != nil {
		t.Fatal(err)
	}
	updateOwner, err := NewUserUpdateUnitOfWork(trackedOwner.coordinator, repository, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := updateOwner.Execute(ctx, updateCommand)
	if err != nil || updated.Outcome != identity.CommitOutcomeCommitted || updated.User.Version != 2 {
		t.Fatal("next real lifecycle event did not commit", err)
	}
	assertState(first, 1, 1, "2")
	assertState(updateBinding, 1, 1, "2")

	rejected, rejectedCommand := command(first.TenantID, "rejected-user")
	outbox.wrote, outbox.failAfterWrite = false, true
	result, err := trackedOwner.Execute(ctx, rejectedCommand)
	outbox.failAfterWrite = false
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeNotCommitted || !outbox.wrote {
		t.Fatal("lifecycle callback did not reject after its real INSERT", err)
	}
	assertState(rejected, 0, 0, "")

	// Existing committed rows are deliberately not revalidated. Reservations and
	// abort receipts remain allowed; only the final committed journal write fails.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity.commands ADD CONSTRAINT identity_test_reject_committed CHECK (state IS DISTINCT FROM 'committed') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	rolledBack, rolledBackCommand := command(first.TenantID, "late-rollback-user")
	outbox.wrote = false
	result, err = trackedOwner.Execute(ctx, rolledBackCommand)
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeNotCommitted || !outbox.wrote {
		t.Fatal("late journal failure did not roll back an accepted lifecycle event", err)
	}
	assertState(rolledBack, 0, 0, "")
	assertState(first, 1, 1, "2")
	assertState(otherUser, 1, 1, "1")
	assertState(otherTenant, 1, 1, "1")
	assertState(legacy, 1, 1, "")
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.lifecycle_positions`).Scan(&positions); err != nil || positions != 3 {
		t.Fatal("replay, unselected command or rollback changed the position cohort", positions, err)
	}
}

func lifecyclePositionDatabase(t *testing.T) (context.Context, *database.Pool) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test database required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("disposable cluster unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := admin.Close(cleanup); err != nil {
			t.Error("administrative connection cleanup failed")
		}
	})
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "identity_lifecycle_position_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("disposable database creation failed")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("disposable database cleanup failed")
		}
	})
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 3, Configure: func(native *database.PoolConfig) error {
		native.ConnConfig.Database = name
		return nil
	}})
	if err != nil {
		t.Fatal("primary pool unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error("pool cleanup failed")
		}
	})
	return ctx, pool
}
