//go:build integration

package postgres

import (
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestMFAOTPReplacementSessionMigrationPreservesCleanAndRetainedPrefixPostgres(t *testing.T) {
	for _, retained := range []bool{false, true} {
		t.Run(fmt.Sprintf("retained-%t", retained), func(t *testing.T) {
			ctx, pool, _ := anonymousSessionDatabase(t)
			apply := func(source migrations.Source) {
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
						t.Fatal("native disposition migration", step.Name(), err)
					}
					if err := tx.Commit(ctx); err != nil {
						t.Fatal(err)
					}
					if selected, ok := source.(MFAOTPReplacementSessionMigrationSource); ok {
						var validated bool
						if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='session_store.mfa_recovery_dispositions'::regclass AND conname='mfa_recovery_dispositions_purpose_check'`).Scan(&validated); err != nil || validated != (step.Version() == selected.ValidationVersion) {
							t.Fatal("constraint scan was not separated from adding-lock transaction", step.Name(), err)
						}
					}
				}
			}
			for _, source := range []migrations.Source{
				MFARecoverySessionMigrationSource{Schema: "session_store", Version: 81},
				MFAFactorUpdateSessionMigrationSource{Schema: "session_store", Version: 82},
				MFADisableSessionMigrationSource{Schema: "session_store", Version: 83},
				MFATOTPReplacementSessionMigrationSource{Schema: "session_store", Version: 84},
			} {
				apply(source)
			}
			claim := func(purpose string) []byte {
				t.Helper()
				command, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				id := mustCommandBytes(t, command)
				if _, err := pool.Raw().Exec(ctx, `WITH claimed AS (
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
VALUES($1,'guest-tenant',$2,decode(repeat('01',32),'hex'),1,decode('a0','hex')) RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claimed`, id, purpose); err != nil {
					t.Fatal("retain native command claim", err)
				}
				return id
			}
			insert := func(id []byte, purpose string, count int) error {
				_, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.mfa_recovery_dispositions(
tenant_id,command_id,purpose,user_id,source_session_id,source_session_version,source_digest,before_factor_version,after_factor_version,revoked_count,effects_digest,binding_digest,result_digest)
VALUES('guest-tenant',$1,$2,'user-a','source-session',1,decode(repeat('01',32),'hex'),1,2,$3,decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'))`, id, purpose, count)
				return err
			}
			if retained {
				for _, purpose := range []string{"identity.mfa.recovery-regenerate", "identity.mfa.factor-update", "identity.mfa.disable", "identity.mfa.totp-verify"} {
					if err := insert(claim(purpose), purpose, 1); err != nil {
						t.Fatal("retain original disposition", purpose, err)
					}
				}
			}
			otp := claim("identity.mfa.otp-verify")
			assertPurposeDenied := func(err error) {
				t.Helper()
				var denied *pgconn.PgError
				if !errors.As(err, &denied) || denied.Code != "23514" || denied.ConstraintName != "mfa_recovery_dispositions_purpose_check" {
					t.Fatal("expected exact closed disposition-purpose denial", err)
				}
			}
			assertPurposeDenied(insert(otp, "identity.mfa.otp-verify", 1))
			const snapshot = `SELECT jsonb_build_object(
'effects',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY command_id),'[]'::jsonb) FROM session_store.mfa_recovery_dispositions d),
'commands',(SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY command_id),'[]'::jsonb) FROM identity.commands c),
'sessions',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY session_id),'[]'::jsonb) FROM session_store.sessions s),
'families',(SELECT coalesce(jsonb_agg(to_jsonb(f) ORDER BY family_id),'[]'::jsonb) FROM session_store.families f))::text,
pg_relation_filenode('session_store.mfa_recovery_dispositions'::regclass)`
			var before, after string
			var beforeFile, afterFile uint32
			if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&before, &beforeFile); err != nil {
				t.Fatal(err)
			}
			apply(MFAOTPReplacementSessionMigrationSource{Schema: "session_store", Version: 85, ValidationVersion: 86})
			if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&after, &afterFile); err != nil || before != after || beforeFile != afterFile {
				t.Fatal("forward extension rewrote retained commands, disposition evidence or sessions", err)
			}
			if err := insert(otp, "identity.mfa.otp-verify", 1); err != nil {
				t.Fatal("exact OTP confirmation disposition remains unavailable", err)
			}
			for _, purpose := range []string{"identity.mfa.otp-send", "identity.mfa.enable", "identity.mfa.otp-verify.extra"} {
				assertPurposeDenied(insert(claim(purpose), purpose, 1))
			}
			var denied *pgconn.PgError
			if err := insert(claim("identity.mfa.otp-verify"), "identity.mfa.otp-verify", 0); !errors.As(err, &denied) || denied.Code != "23514" {
				t.Fatal("OTP extension loosened whole-session disposition bounds", err)
			}
		})
	}
}
