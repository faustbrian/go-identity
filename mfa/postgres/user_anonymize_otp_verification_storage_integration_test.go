//go:build integration

package mfapostgres

import (
	"context"
	"crypto/ed25519"
	"errors"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeOTPVerificationPageStorage(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	var ids []string
	for i := 0; i < 7; i++ {
		action := "identity.mfa.factor-update"
		if i%2 == 1 {
			action = "identity.mfa.disable"
		}
		ids = append(ids, insertUserAnonymizeOTPVerification(t, f, user, signup, action))
	}
	other, otherSignup := f.prepare(t, "identity.password.signup")
	foreign := insertUserAnonymizeOTPVerification(t, f, other, otherSignup, "identity.mfa.disable")
	used := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.mfa.factor-update")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.otp_factor_verifications SET used_command_id=$2,used_purpose='identity.mfa.factor-update',used_at='2026-01-01T00:02:00Z' WHERE proof_id=$1`, ids[0], used); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.otp_factor_verifications SET record=NULL WHERE proof_id=$1`, ids[1]); err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}
	source, err := NewOTPFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := source.Reauthentication(f.ctx, auth.ProofID(ids[0])); err != nil || got.CredentialID != ids[0] || len(got.Signature) != ed25519.SignatureSize {
		t.Fatal("original consumed proof was not available before disposal", err)
	}
	snapshot := func(tx pgx.Tx, material bool) []string {
		t.Helper()
		query := `SELECT (to_jsonb(v)-'record')::text FROM identity_mfa.otp_factor_verifications v ORDER BY proof_id`
		if material {
			query = `SELECT to_jsonb(v)::text FROM identity_mfa.otp_factor_verifications v ORDER BY proof_id`
		}
		rows, err := tx.Query(f.ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		values, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return values
	}
	run := func(commit bool) {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		history := snapshot(tx, false)
		var cursor string
		var examined, erased int
		for i := 0; i < 4; i++ {
			page, err := eraseUserAnonymizeOTPVerificationPage(f.ctx, tx, scope, UserAnonymizeOTPVerificationPage{AfterProofID: cursor, Limit: 2}, userAnonymizeOTPVerificationKeys())
			if err != nil || page.Held || page.Examined < 1 || page.Examined > 2 || page.NextProofID <= cursor {
				t.Fatal("bounded target page did not preserve ordered traversal", page, err)
			}
			examined, erased, cursor = examined+int(page.Examined), erased+int(page.Erased), page.NextProofID
			if !page.More {
				break
			}
		}
		if examined != 7 || erased != 6 || !reflect.DeepEqual(history, snapshot(tx, false)) {
			t.Fatal("disposal changed retained original history or selected the wrong cohort", examined, erased)
		}
		empty, err := eraseUserAnonymizeOTPVerificationPage(f.ctx, tx, scope, UserAnonymizeOTPVerificationPage{AfterProofID: cursor, Limit: 2}, userAnonymizeOTPVerificationKeys())
		if err != nil || empty != (UserAnonymizeOTPVerificationPageResult{}) {
			t.Fatal("empty tail did not terminate without a cursor", err)
		}
		cleared := snapshot(tx, true)
		replay, err := eraseUserAnonymizeOTPVerificationPage(f.ctx, tx, scope, UserAnonymizeOTPVerificationPage{Limit: 64}, userAnonymizeOTPVerificationKeys())
		if err != nil || replay.Examined != 7 || replay.Erased != 0 || !reflect.DeepEqual(cleared, snapshot(tx, true)) {
			t.Fatal("replay rewrote disposed history", err)
		}
		if commit {
			err = tx.Commit(f.ctx)
		} else {
			err = tx.Rollback(f.ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	run(false)
	if _, err := source.Reauthentication(f.ctx, auth.ProofID(ids[0])); err != nil {
		t.Fatal("caller rollback did not preserve original signed material", err)
	}
	run(true)
	// Treat the commit acknowledgement as lost: reconnect and retry from the
	// original cursor, proving durable reconciliation rather than an error flag.
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	page, err := eraseUserAnonymizeOTPVerificationPage(f.ctx, tx, scope, UserAnonymizeOTPVerificationPage{Limit: 64}, userAnonymizeOTPVerificationKeys())
	if err != nil || page.Examined != 7 || page.Erased != 0 || page.More {
		t.Fatal("durable disposal could not reconcile after lost acknowledgement", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		fresh, err := NewOTPFactorVerificationSource(f.pool, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := fresh.Reauthentication(f.ctx, auth.ProofID(id)); !errors.Is(err, auth.ErrInvalidProof) || !reflect.DeepEqual(got, auth.SignedReauthenticationRecord{}) {
			t.Fatal("fresh proof lookup returned disposed signed evidence", err)
		}
	}
	if got, err := source.Reauthentication(f.ctx, auth.ProofID(foreign)); err != nil || got.CredentialID != foreign {
		t.Fatal("target disposal changed another subject's original proof", err)
	}
}

func TestUserAnonymizeOTPVerificationDisposedHistoryCannotBeRemoved(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	id := insertUserAnonymizeOTPVerification(t, f, user, signup, "identity.mfa.factor-update")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.otp_factor_verifications SET record=NULL WHERE proof_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct{ name, statement string }{
		{"delete", `DELETE FROM identity_mfa.otp_factor_verifications WHERE proof_id=$1`},
		{"truncate", `TRUNCATE identity_mfa.otp_factor_verifications CASCADE`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			args := []any{id}
			if variant.name == "truncate" {
				args = nil
			}
			_, err = tx.Exec(f.ctx, variant.statement, args...)
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "mfa_otp_verification_erasure_guard" {
				t.Fatal("retained disposed verification history did not fail its native removal guard", err)
			}
		})
	}
	var present bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM identity_mfa.otp_factor_verifications WHERE proof_id=$1 AND record IS NULL)`, id).Scan(&present); err != nil || !present {
		t.Fatal("failed removal lost retained original history", err)
	}
}
