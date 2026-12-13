//go:build integration

package postgres

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeMFAOTPInputMigrationPreservesInstalledPreparationGuards(t *testing.T) {
	ctx, pool, _, _, _, _ := mfaOTPInputDatabase(t)
	// An existing optional native output exception must remain byte-identical.
	prior, err := (UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range prior {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install earlier optional output profile", err)
		}
	}
	read := func() string {
		t.Helper()
		var snapshot string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 pg_get_functiondef('identity.guard_command_preparation()'::regprocedure),
 pg_get_functiondef('identity.guard_preparation_declaration()'::regprocedure),
 (SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid='identity.commands'::regclass AND tgname='identity_command_preparation_immutable'),
 pg_get_functiondef('identity.guard_totp_enrollment_output_disposition()'::regprocedure),
 (SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid='identity.commands'::regclass AND tgname='identity_totp_enrollment_output_disposition_update'))::text`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	before := read()
	installMFAOTPInputMigration(t, ctx, pool)
	if read() != before {
		t.Fatal("OTP input migration changed an installed declaration function, counter/output guard or optional output exception")
	}
}

func TestUserAnonymizeMFAOTPInputMigrationRejectsUnauditedDeclarationGuard(t *testing.T) {
	ctx, pool, _, _, _, _ := mfaOTPInputDatabase(t)
	history, err := (UserAnonymizeMFAOTPInputMigrationSource{Version: 30, ValidationVersion: 31}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, mutation string }{
		{"disabled declaration guard", `ALTER TABLE identity.commands DISABLE TRIGGER identity_preparation_declaration_immutable`},
		{"replica-only declaration guard", `ALTER TABLE identity.commands ENABLE REPLICA TRIGGER identity_preparation_declaration_immutable`},
		{"changed declaration function", `CREATE OR REPLACE FUNCTION identity.guard_preparation_declaration() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$ BEGIN RETURN NEW; END $$`},
		{"narrower declaration trigger", `DROP TRIGGER identity_preparation_declaration_immutable ON identity.commands;
 CREATE TRIGGER identity_preparation_declaration_immutable BEFORE UPDATE OF preparation_declaration ON identity.commands
 FOR EACH ROW WHEN(OLD.purpose='identity.mfa.otp-verify') EXECUTE FUNCTION identity.guard_preparation_declaration()`},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			if _, err := tx.Exec(ctx, test.mutation); err != nil {
				t.Fatal("prepare unsupported installed guard", err)
			}
			_, err = tx.Exec(ctx, history[0].UpSQL())
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "55000" {
				t.Fatal("migration accepted unaudited declaration protection", err)
			}
		})
	}
}
