//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeFactorShapeUsesLiveLockedSchema(t *testing.T) {
	root := TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}
	recovery := RecoveryMigrationSource{Base: root, Version: 4}
	proofs := FactorVerificationMigrationSource{Base: recovery, Version: 5}
	f := newSSOOIDCJITFactorMigrationFixture(t, proofs)
	management, err := (FactorManagementMigrationSource{Base: proofs, Version: 6}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}

	reader, err := f.pool.Raw().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback(context.Background())
	var snapshot string
	if err := reader.QueryRow(f.ctx, `SELECT pg_catalog.pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal("establish the borrowed transaction's snapshot before migration", err)
	}
	f.apply(t, management[len(management)-1])
	if present, err := userAnonymizeFactorHasLabel(f.ctx, reader, userAnonymizeTOTPFactorTable); err != nil || !present {
		t.Fatal("the older transaction snapshot hid the live management label", err)
	}

	ddl, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer ddl.Rollback(context.Background())
	_, err = ddl.Exec(f.ctx, `LOCK TABLE identity_mfa.totp_factors IN ACCESS EXCLUSIVE MODE NOWAIT`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatal("label detection allowed a competing schema change before page mutation", err)
	}
}
