//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeTOTPVerificationPopulatedSchemaExpansion(t *testing.T) {
	source := userAnonymizeTOTPVerificationHistory().(UserAnonymizeTOTPVerificationErasureMigrationSource)
	f := newSSOOIDCJITFactorMigrationFixture(t, source.Base)
	user, signup := f.prepare(t, "identity.password.signup")
	unused := insertUserAnonymizeTOTPVerification(t, f, user, signup)
	consumed := insertUserAnonymizeTOTPVerification(t, f, user, signup)
	used := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.mfa.recovery-regenerate")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_verifications SET used_command_id=$2,used_purpose='identity.mfa.recovery-regenerate',used_at='2026-01-01T00:02:00Z' WHERE proof_id=$1`, consumed, used); err != nil {
		t.Fatal(err)
	}
	const snapshot = `SELECT jsonb_agg(to_jsonb(v) ORDER BY proof_id)::text,pg_relation_filenode('identity_mfa.factor_verifications'::regclass)::text FROM identity_mfa.factor_verifications v`
	var before, heap string
	if err := f.pool.Raw().QueryRow(f.ctx, snapshot).Scan(&before, &heap); err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, history[len(history)-1])
	var after, afterHeap string
	if err := f.pool.Raw().QueryRow(f.ctx, snapshot).Scan(&after, &afterHeap); err != nil || after != before || afterHeap != heap {
		t.Fatal("metadata expansion changed original bytes, use history or heap identity", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	t.Run("changed original during disposal", func(t *testing.T) {
		const original = `SELECT to_jsonb(v)::text FROM identity_mfa.factor_verifications v WHERE proof_id=$1`
		var before, after string
		if err := tx.QueryRow(f.ctx, original, unused).Scan(&before); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, "SAVEPOINT rejected_original_disposal"); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(f.ctx, `UPDATE identity_mfa.factor_verifications SET record=NULL,enrollment_version=3 WHERE proof_id=$1`, unused)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "mfa_totp_verification_erasure_guard" {
			t.Fatal("simultaneous material disposal and original tuple mutation did not fail its native guard", err)
		}
		if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT rejected_original_disposal"); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(f.ctx, original, unused).Scan(&after); err != nil || after != before {
			t.Fatal("rejected disposal changed original signed material or tuple", err)
		}
	})
	page, err := eraseUserAnonymizeTOTPVerificationPage(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}, UserAnonymizeTOTPVerificationPage{Limit: 64}, userAnonymizeTOTPVerificationKeys())
	if err != nil || page.Examined != 2 || page.Erased != 2 {
		t.Fatal("populated valid originals could not be disposed after expansion", err)
	}
	for _, variant := range []struct{ name, statement string }{
		{"absent insert", `INSERT INTO identity_mfa.factor_verifications SELECT * FROM identity_mfa.factor_verifications WHERE proof_id=$1`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			if _, err := tx.Exec(f.ctx, "SAVEPOINT rejected_verification_shape"); err != nil {
				t.Fatal(err)
			}
			_, err := tx.Exec(f.ctx, variant.statement, unused)
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "mfa_totp_verification_erasure_guard" {
				t.Fatal("unsafe disposed shape did not fail its native guard", err)
			}
			if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT rejected_verification_shape"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUserAnonymizeTOTPVerificationSchemaRejectsPreRelaxedHistory(t *testing.T) {
	source := userAnonymizeTOTPVerificationHistory().(UserAnonymizeTOTPVerificationErasureMigrationSource)
	f := newSSOOIDCJITFactorMigrationFixture(t, source.Base)
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE identity_mfa.factor_verifications ALTER COLUMN record DROP NOT NULL`); err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.pool.Raw().Exec(f.ctx, history[len(history)-1].UpSQL())
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "mfa_totp_verification_erasure_predecessor" {
		t.Fatal("pre-relaxed nullable predecessor was accepted", err)
	}
}
