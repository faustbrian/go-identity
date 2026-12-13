//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeTOTPReplacementOutputMigrationPreservesEnrollmentDisposition(t *testing.T) {
	ctx, pool, scope, command := totpReplacementOutputDatabase(t)
	for _, source := range []migrations.Source{
		UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21},
		UserAnonymizeTOTPReplacementOutputMigrationSource{Version: 22, ValidationVersion: 23},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("append selected output histories", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	var key []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT created_command_id FROM identity_mfa.totp_factors
 WHERE tenant_id=$1 AND user_id=$2 AND created_purpose='identity.mfa.enable'`, string(scope.TenantID), string(scope.UserID)).Scan(&key); err != nil {
		t.Fatal(err)
	}
	original, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	contract := testUserAnonymizeContracts()[anonymizeFactorOwner]
	enrollment, err := StageUserAnonymizeTOTPEnrollmentOutputErasure(ctx, tx, scope, original,
		UserAnonymizeTOTPEnrollmentOutputSelection{Contract: contract, RetentionPolicyVersion: 7})
	if err != nil || enrollment.Status != UserAnonymizeTOTPEnrollmentOutputStaged {
		t.Fatal("new replacement schema disabled the selected enrollment transition", err)
	}
	spec, _ := command.Feature()
	replacement, err := StageUserAnonymizeTOTPReplacementOutputErasure(ctx, tx, scope, spec.Binding.CommandID,
		UserAnonymizeTOTPReplacementOutputSelection{Contract: contract, RetentionPolicyVersion: 7})
	if err != nil || replacement.Status != UserAnonymizeTOTPReplacementOutputStaged {
		t.Fatal("selected predecessor predicate disabled replacement disposition", err)
	}
}

func TestUserAnonymizeTOTPReplacementOutputDatabaseGuardRequiresLineageAndAdmission(t *testing.T) {
	ctx, pool, scope, command := totpReplacementOutputDatabase(t)
	history, err := (UserAnonymizeTOTPReplacementOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	for _, test := range []struct{ name, mutation string }{
		{"legal hold", `UPDATE identity.users SET legal_hold=true`},
		{"stale subject version", `UPDATE identity.users SET version=3`},
		{"rename action", `UPDATE identity_mfa.factor_update_effects SET action=1`},
		{"missing proof use", `UPDATE identity_mfa.factor_verifications SET used_command_id=NULL`},
		{"unrelated recovery origin", `UPDATE identity_mfa.recovery_sets SET created_purpose='identity.mfa.enable'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			if _, err := tx.Exec(ctx, test.mutation); err != nil {
				t.Fatal("set first-party denied fixture", err)
			}
			_, err = tx.Exec(ctx, eraseUserAnonymizeTOTPReplacementOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), "1")
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" {
				t.Fatal("database permitted disposal without native lineage/current admission", err)
			}
		})
	}
}
