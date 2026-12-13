//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func installOTPReplacementOutputHistory(t *testing.T, ctx context.Context, pool *database.Pool, source migrations.Source) {
	t.Helper()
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
			t.Fatal("append selected output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUserAnonymizeOTPReplacementOutputMigrationDoesNotRewritePopulatedCommands(t *testing.T) {
	ctx, pool, _, _ := otpReplacementOutputDatabase(t)
	history, err := (UserAnonymizeOTPReplacementOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	var before, after string
	var commands int
	if err := tx.QueryRow(ctx, `SELECT pg_relation_filenode('identity.commands'::regclass)::text,
 (SELECT count(*) FROM identity.commands)`).Scan(&before, &commands); err != nil || commands < 4 {
		t.Fatal("missing populated original-command fixture", commands, err)
	}
	if _, err := tx.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("expand populated original commands", err)
	}
	if err := tx.QueryRow(ctx, `SELECT pg_relation_filenode('identity.commands'::regclass)::text`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("OTP marker expansion rewrote populated identity.commands: filenode before=%s after=%s", before, after)
	}
}

func TestUserAnonymizeOTPReplacementOutputMigrationPreservesGenerationShape(t *testing.T) {
	ctx, pool, scope, command := otpReplacementOutputDatabase(t)
	installOTPReplacementOutputHistory(t, ctx, pool, UserAnonymizeOTPReplacementOutputMigrationSource{Version: 20, ValidationVersion: 21})
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	spec, _ := command.Feature()
	got, err := StageUserAnonymizeOTPReplacementOutputErasure(ctx, tx, scope, spec.Binding.CommandID,
		UserAnonymizeOTPReplacementOutputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7})
	if err != nil || got.Status != UserAnonymizeOTPReplacementOutputStaged {
		t.Fatal("stage original marker before checking its numeric shape", err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	// Copy the installed CHECKs and an admitted row, but not the custody triggers:
	// these cases must prove the shape constraint itself rejects invalid numbers.
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE otp_marker_generation_shape
 (LIKE identity.commands INCLUDING CONSTRAINTS) ON COMMIT DROP`); err != nil {
		t.Fatal("copy installed marker shape into transaction-owned fixture", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pg_temp.otp_marker_generation_shape
 SELECT * FROM identity.commands WHERE command_id=$1`, key); err != nil {
		t.Fatal("copy installed marker shape into transaction-owned fixture", err)
	}
	for _, test := range []struct {
		generation string
		valid      bool
	}{
		{"1", true}, {"18446744073709551615", true},
		{"0", false}, {"-1", false}, {"18446744073709551616", false},
		{"1.5", false}, {"1.0", false},
	} {
		t.Run(test.generation, func(t *testing.T) {
			probe, err := tx.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(probe) }()
			_, err = probe.Exec(ctx, `UPDATE pg_temp.otp_marker_generation_shape
 SET otp_replacement_output_erased_generation=$1::text::numeric`, test.generation)
			if test.valid {
				if err != nil {
					t.Fatal("valid original uint64 generation was rejected", err)
				}
				return
			}
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" || pgErr.ConstraintName != "identity_otp_replacement_output_disposition_shape" {
				t.Fatal("marker shape did not reject an invalid uint64 generation", err)
			}
		})
	}
}

func TestUserAnonymizeOTPReplacementOutputMigrationPreservesSelectedDispositions(t *testing.T) {
	ctx, pool, scope, command := otpReplacementOutputDatabase(t)
	for _, source := range []migrations.Source{
		UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21},
		UserAnonymizeOTPEnrollmentOutputMigrationSource{Version: 22, ValidationVersion: 23},
		UserAnonymizeTOTPReplacementOutputMigrationSource{Version: 24, ValidationVersion: 25},
	} {
		installOTPReplacementOutputHistory(t, ctx, pool, source)
	}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_functiondef('identity.guard_totp_replacement_output_disposition()'::regprocedure)`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	installOTPReplacementOutputHistory(t, ctx, pool, UserAnonymizeOTPReplacementOutputMigrationSource{Version: 26, ValidationVersion: 27})
	var after string
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_functiondef('identity.guard_totp_replacement_output_disposition()'::regprocedure)`).Scan(&after); err != nil || after != before {
		t.Fatal("OTP schema rewrote the delivered TOTP guard", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	contract := testUserAnonymizeContracts()[anonymizeFactorOwner]
	var key []byte
	if err := tx.QueryRow(ctx, `SELECT created_command_id FROM identity_mfa.totp_factors WHERE created_purpose='identity.mfa.enable'`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	enrollment, err := StageUserAnonymizeTOTPEnrollmentOutputErasure(ctx, tx, scope, identity.CommandID(base64.RawURLEncoding.EncodeToString(key)),
		UserAnonymizeTOTPEnrollmentOutputSelection{Contract: contract, RetentionPolicyVersion: 7})
	if err != nil || enrollment.Status != UserAnonymizeTOTPEnrollmentOutputStaged {
		t.Fatal("OTP schema disabled the earlier enrollment predicate", err)
	}
	if err := tx.QueryRow(ctx, `SELECT created_command_id FROM identity_mfa.totp_factors WHERE created_purpose='identity.mfa.factor-update'`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	originalTOTP := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	absent, err := StageUserAnonymizeOTPReplacementOutputErasure(ctx, tx, scope, originalTOTP,
		UserAnonymizeOTPReplacementOutputSelection{Contract: contract, RetentionPolicyVersion: 7})
	if err != nil || absent.Status != UserAnonymizeOTPReplacementOutputAbsent {
		t.Fatal("shared factor-update purpose was mistaken for OTP origin", err)
	}
	totp, err := StageUserAnonymizeTOTPReplacementOutputErasure(ctx, tx, scope, originalTOTP,
		UserAnonymizeTOTPReplacementOutputSelection{Contract: contract, RetentionPolicyVersion: 7})
	if err != nil || totp.Status != UserAnonymizeTOTPReplacementOutputStaged {
		t.Fatal("OTP schema disabled the existing TOTP replacement transition", err)
	}
	spec, _ := command.Feature()
	otp, err := StageUserAnonymizeOTPReplacementOutputErasure(ctx, tx, scope, spec.Binding.CommandID,
		UserAnonymizeOTPReplacementOutputSelection{Contract: contract, RetentionPolicyVersion: 7})
	if err != nil || otp.Status != UserAnonymizeOTPReplacementOutputStaged {
		t.Fatal("installed predecessor predicates disabled OTP disposition", err)
	}
}

func TestUserAnonymizeOTPReplacementOutputDatabaseGuardRequiresLineageAndAdmission(t *testing.T) {
	ctx, pool, scope, command := otpReplacementOutputDatabase(t)
	installOTPReplacementOutputHistory(t, ctx, pool, UserAnonymizeOTPReplacementOutputMigrationSource{Version: 20, ValidationVersion: 21})
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	for _, test := range []struct{ name, mutation string }{
		{"legal hold", `UPDATE identity.users SET legal_hold=true`},
		{"stale subject version", `UPDATE identity.users SET version=3`},
		{"rename action", `UPDATE identity_mfa.otp_factor_update_effects SET action=1`},
		{"missing proof use", `UPDATE identity_mfa.otp_factor_verifications SET used_command_id=NULL`},
		{"unrelated predecessor", `UPDATE identity_mfa.otp_factor_update_effects SET factor_id='other-predecessor'`},
		{"wrong recovery method", `UPDATE identity_mfa.recovery_sets SET factor_method='totp'`},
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
			_, err = tx.Exec(ctx, eraseUserAnonymizeOTPReplacementOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), "1")
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" {
				t.Fatal("database permitted disposal without native OTP lineage/current admission", err)
			}
		})
	}
}
