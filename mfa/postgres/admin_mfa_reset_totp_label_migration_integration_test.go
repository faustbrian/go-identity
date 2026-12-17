//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestAdminMFAResetTOTPLabelMigrationPreservesLateProofStoragePostgres(t *testing.T) {
	for _, profile := range []struct {
		name               string
		management, revoke bool
	}{{"email", false, false}, {"device", false, true}, {"managed-email", true, false}, {"managed-device", true, true}} {
		t.Run(profile.name, func(t *testing.T) {
			ctx, pool := resetLabelDatabase(t, profile.management, profile.revoke)
			var factor string
			if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='reset-label-owner'`).Scan(&factor); err != nil {
				t.Fatal(err)
			}
			if profile.management {
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.totp_factors SET label='retained presentation' WHERE factor_id=$1`, factor); err != nil {
					t.Fatal(err)
				}
			}
			before := resetLabelStorageSnapshot(t, ctx, pool)
			history, err := (AdminMFAResetTOTPLabelMigrationSource{Base: resetLabelPredecessor(profile.management, profile.revoke), Version: 40, ValidationVersion: 41}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(ctx, history[len(history)-2].UpSQL()); err != nil {
				t.Fatal("apply exact native reset label projection", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var validated bool
			if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.totp_factors'::regclass AND conname='totp_factors_label_check'`).Scan(&validated); err != nil || validated != profile.management {
				t.Fatal("expansion scanned a new CHECK or changed authentic management validation", err)
			}
			// Expansion is committed before validation starts. Inspect the actual
			// held table lock rather than inferring online behavior from SQL text.
			validation, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer validation.Rollback(context.Background())
			if _, err := validation.Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
				t.Fatal("validate reset label CHECK independently", err)
			}
			var weaker, exclusive bool
			if err := validation.QueryRow(ctx, `SELECT coalesce(bool_or(mode='ShareUpdateExclusiveLock'),false),coalesce(bool_or(mode='AccessExclusiveLock'),false) FROM pg_catalog.pg_locks WHERE pid=pg_backend_pid() AND relation='identity_mfa.totp_factors'::regclass AND granted`).Scan(&weaker, &exclusive); err != nil || !weaker || exclusive {
				t.Fatal("validation retained expansion's exclusive table lock", err)
			}
			writer, cancelWriter := context.WithTimeout(ctx, time.Second)
			_, writerErr := pool.Raw().Exec(writer, `UPDATE identity_mfa.totp_factors SET label=label WHERE factor_id=$1`, factor)
			cancelWriter()
			if writerErr != nil {
				t.Fatal("validation blocked an ordinary native factor write", writerErr)
			}
			if err := validation.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.totp_factors'::regclass AND conname='totp_factors_label_check'`).Scan(&validated); err != nil || !validated {
				t.Fatal("separate validation did not establish ready native label shape", err)
			}
			if after := resetLabelStorageSnapshot(t, ctx, pool); after != before {
				t.Fatal("reset label projection changed factor custody, proof CHECK, or management owner")
			}
			var label string
			if err := pool.Raw().QueryRow(ctx, `SELECT label FROM identity_mfa.totp_factors WHERE factor_id=$1`, factor).Scan(&label); err != nil || profile.management && label != "retained presentation" || !profile.management && label != "" {
				t.Fatal("reset label projection lost native presentation/default semantics", err)
			}
			// The actual reset assignment must now work without selecting native
			// factor-management storage or narrowing the retained proof CHECK.
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.totp_factors SET label='' WHERE factor_id=$1`, factor); err != nil {
				t.Fatal("native reset presentation assignment remains unavailable", err)
			}
			for _, value := range []string{strings.Repeat("x", 129), "control\nvalue"} {
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.totp_factors SET label=$2 WHERE factor_id=$1`, factor, value); err == nil {
					t.Fatal("native label bounds or control exclusion was not retained")
				}
			}
		})
	}
}

func TestAdminMFAResetTOTPLabelMigrationRejectsIncompatibleExistingColumnPostgres(t *testing.T) {
	for _, shape := range []struct{ name, ddl string }{
		{"type", `ADD COLUMN label integer NOT NULL DEFAULT 0`},
		{"nullable", `ADD COLUMN label text DEFAULT '' CHECK(octet_length(label)<=128 AND label !~ '[[:cntrl:]]')`},
		{"default", `ADD COLUMN label text NOT NULL DEFAULT 'unexpected' CHECK(octet_length(label)<=128 AND label !~ '[[:cntrl:]]')`},
		{"missing-check", `ADD COLUMN label text NOT NULL DEFAULT ''`},
	} {
		t.Run(shape.name, func(t *testing.T) {
			ctx, pool := resetLabelDatabase(t, false, false)
			if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.totp_factors `+shape.ddl); err != nil {
				t.Fatal(err)
			}
			before := resetLabelStorageSnapshot(t, ctx, pool)
			history, err := (AdminMFAResetTOTPLabelMigrationSource{Base: resetLabelPredecessor(false, false), Version: 40, ValidationVersion: 41}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, history[len(history)-2].UpSQL())
			_ = tx.Rollback(context.Background())
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "mfa_admin_reset_totp_label_predecessor" {
				t.Fatal("incompatible label storage was adopted or lost exact failure", err)
			}
			if resetLabelStorageSnapshot(t, ctx, pool) != before {
				t.Fatal("rejected label projection changed original storage")
			}
		})
	}
}

func resetLabelDatabase(t *testing.T, management, revoke bool) (context.Context, *database.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	_, pool, _ := newOAuthSigninFactorStore(t)
	history, err := resetLabelPredecessor(management, revoke).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The native fixture already owns factor-authority v1. Install only actual
	// native successor history; no reset, approval or fake applied rows are seeded.
	for _, step := range history[1:] {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install actual retained native TOTP predecessor", err)
		}
	}
	seedForeignPasskeyChallengeFactor(t, ctx, pool, "tenant-a", "reset-label-owner", time.Now().UTC().Truncate(time.Microsecond))
	return ctx, pool
}

func resetLabelStorageSnapshot(t *testing.T, ctx context.Context, pool *database.Pool) string {
	t.Helper()
	var snapshot string
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
'factors',(SELECT md5(coalesce(jsonb_agg(to_jsonb(f)-'label' ORDER BY factor_id)::text,'')) FROM identity_mfa.totp_factors f),
'proof-checks',(SELECT jsonb_agg(jsonb_build_object('oid',oid::text,'definition',pg_get_constraintdef(oid),'valid',convalidated) ORDER BY conname) FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.factor_verifications'::regclass),
'management',to_regclass('identity_mfa.factor_update_effects')::text)::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}
