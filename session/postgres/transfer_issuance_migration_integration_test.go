//go:build integration

package postgres

import (
	"errors"
	"fmt"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestTransferIssuanceMigrationPreservesPopulatedHistoryAndRunnerReplay(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const schema = "transfer_issuance_migration"
	const previous = "session_issuances_purpose_v5"
	const next = "session_issuances_purpose_session_transfer_v1"
	const oldPurpose = "identity.magic-link.consume"
	const transferPurpose = "identity.session.transfer-consume"

	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	migrate := func(history []migrations.Migration) {
		t.Helper()
		runner, err := migrations.NewRunner(fixtureSource(history), backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply transfer issuance history through runner", err)
		}
	}
	fixture, err := migrations.NewMigration(90, "test_transfer_issuance_predecessor", migrations.TransactionModeDefault, `CREATE SCHEMA transfer_issuance_migration;
CREATE TABLE transfer_issuance_migration.session_issuances(
 purpose text NOT NULL,
 marker text PRIMARY KEY,
 CONSTRAINT session_issuances_purpose_v5 CHECK(purpose IN('identity.session.issue','identity.otp.signin','identity.password.signin','identity.password.signup','identity.magic-link.consume')),
 CONSTRAINT marker_check CHECK(marker<>'')
);`, "")
	if err != nil {
		t.Fatal(err)
	}
	history := []migrations.Migration{fixture}
	migrate(history)
	insert := func(purpose, marker string) error {
		_, err := pool.Raw().Exec(ctx, `INSERT INTO transfer_issuance_migration.session_issuances VALUES($1,$2)`, purpose, marker)
		return err
	}
	requireDenied := func(purpose, marker, constraint string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if err := insert(purpose, marker); !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != constraint {
			t.Fatalf("want %s denied by %s: %v", purpose, constraint, err)
		}
	}
	if err := insert(oldPurpose, "retained-before-expansion"); err != nil {
		t.Fatal("populate previous issuance history", err)
	}
	requireDenied(transferPurpose, "denied-before-expansion", previous)
	steps, err := (TransferIssuanceMigrationSource{Schema: schema, Version: 91, ValidationVersion: 92, PreviousConstraint: previous}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatalf("want separate expansion and validation: %v", err)
	}
	for phase, step := range steps {
		history = append(history, step)
		migrate(history)
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid=$1::regclass AND conname=$2`, schema+".session_issuances", next).Scan(&validated); err != nil || validated != (phase == 1) {
			t.Fatalf("phase %d validated = %v: %v", phase, validated, err)
		}
		if err := insert(oldPurpose, fmt.Sprintf("phase-%d-old", phase)); err != nil {
			t.Fatalf("previous purpose rejected in phase %d: %v", phase, err)
		}
		if err := insert(transferPurpose, fmt.Sprintf("phase-%d-transfer", phase)); err != nil {
			t.Fatalf("transfer purpose rejected in phase %d: %v", phase, err)
		}
		requireDenied("identity.session.transfer-consume-extra", "denied-purpose", next)
		requireDenied(transferPurpose, "", "marker_check")
	}
	var beforeReplayOID uint32
	if err := pool.Raw().QueryRow(ctx, `SELECT oid FROM pg_catalog.pg_constraint WHERE conrelid=$1::regclass AND conname=$2`, schema+".session_issuances", next).Scan(&beforeReplayOID); err != nil {
		t.Fatal(err)
	}
	migrate(history)
	var afterReplayOID uint32
	if err := pool.Raw().QueryRow(ctx, `SELECT oid FROM pg_catalog.pg_constraint WHERE conrelid=$1::regclass AND conname=$2 AND convalidated`, schema+".session_issuances", next).Scan(&afterReplayOID); err != nil || afterReplayOID != beforeReplayOID {
		t.Fatalf("runner replay replaced the validated constraint: %v", err)
	}
	for marker, expected := range map[string]string{
		"retained-before-expansion": oldPurpose,
		"phase-0-old":               oldPurpose,
		"phase-1-old":               oldPurpose,
		"phase-0-transfer":          transferPurpose,
		"phase-1-transfer":          transferPurpose,
	} {
		var purpose string
		if err := pool.Raw().QueryRow(ctx, `SELECT purpose FROM transfer_issuance_migration.session_issuances WHERE marker=$1`, marker).Scan(&purpose); err != nil || purpose != expected {
			t.Fatalf("retained issuance %s changed: %v", marker, err)
		}
	}
	var total int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM transfer_issuance_migration.session_issuances`).Scan(&total); err != nil || total != 5 {
		t.Fatalf("unexpected issuance count after runner replay: %d, %v", total, err)
	}
}
