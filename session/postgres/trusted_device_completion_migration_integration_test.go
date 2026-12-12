//go:build integration

package postgres

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestTrustedDeviceCompletionMigrationPreservesNativeOptionalHistoryPostgres(t *testing.T) {
	for _, optional := range []bool{false, true} {
		t.Run(fmt.Sprintf("optional-provider-history-%t", optional), func(t *testing.T) {
			ctx, pool, _ := anonymousSessionDatabase(t)
			const schema = "device_completion"
			applyNative := func(source migrations.Source) {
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
						t.Fatal("install actual native predecessor", step.Name(), err)
					}
					if err := tx.Commit(ctx); err != nil {
						t.Fatal(err)
					}
				}
			}
			applyNative(IssueMigrationSource{Base: RevocationMigrationSource{Base: MigrationSource{Schema: schema, Version: 20}, Version: 21}, Version: 22})
			for _, source := range []migrations.Source{
				CSRFMigrationSource{Schema: schema, Version: 23},
				OTPMigrationSource{Schema: schema, Version: 24},
				CredentialContinuationMigrationSource{Schema: schema, Version: 25},
				MagicLinkMigrationSource{Schema: schema, Version: 26},
				MFAMigrationSource{Schema: schema, Version: 27},
				PasswordMFAMigrationSource{Schema: schema, Version: 28},
				OTPIssueMigrationSource{Schema: schema, Version: 29},
				PasswordSigninMigrationSource{Schema: schema, Version: 30},
				PasswordSignupMigrationSource{Schema: schema, Version: 31},
				MagicLinkSigninMigrationSource{Schema: schema, Version: 32},
				MFASigninMigrationSource{Schema: schema, Version: 33},
				TrustedDeviceRecordMigrationSource{Schema: schema, Version: 1, PreviousConstraint: "session_record_binding_v7"},
			} {
				applyNative(source)
			}
			previous := "session_issuances_purpose_v6"
			purposes := []string{
				"identity.session.issue", "identity.otp.signin", "identity.password.signin", "identity.password.signup",
				"identity.magic-link.consume", "identity.mfa.totp-verify", "identity.mfa.otp-verify",
				"identity.mfa.recovery-use", "identity.mfa.security-key-assert-verify",
			}
			if optional {
				for _, source := range []migrations.Source{
					PasskeySigninMigrationSource{Schema: schema, Version: 40, PreviousConstraint: previous},
					PasskeySignupMigrationSource{Schema: schema, Version: 41, PreviousConstraint: "session_issuances_purpose_passkey_v1"},
					OAuthSigninMigrationSource{Schema: schema, Version: 42, ValidationVersion: 43, PreviousConstraint: "session_issuances_purpose_passkey_signup_v1"},
					SSOOIDCSigninMigrationSource{Schema: schema, Version: 44, ValidationVersion: 45, PreviousConstraint: "session_issuances_purpose_oauth_v1"},
					SSOOAuth2SigninMigrationSource{Schema: schema, Version: 46, ValidationVersion: 47},
					SSOSAMLSigninMigrationSource{Schema: schema, Version: 48, ValidationVersion: 49},
					SSOSAMLIDPSigninMigrationSource{Schema: schema, Version: 50, ValidationVersion: 51},
				} {
					applyNative(source)
				}
				previous = "session_issuances_purpose_sso_saml_idp_v1"
				purposes = append(purposes, "identity.passkey.signin-verify", "identity.passkey.register-verify", "identity.oauth.callback",
					"identity.sso.oidc-callback", "identity.sso.oauth-callback", "identity.sso.saml-acs", "identity.sso.saml-idp-init")
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-a','active',1)`); err != nil {
				t.Fatal(err)
			}
			original := trustedDeviceRecordFixture(t, true)
			spec, err := original.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			payload, expiry, err := encodeRecord(original)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO device_completion.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,$4,'active',$5)`, spec.TenantID, spec.FamilyID, spec.UserID, fmt.Sprint(spec.FamilyVersion), spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO device_completion.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10::jsonb)`, spec.TenantID, spec.SessionID, spec.UserID, spec.FamilyID, fmt.Sprint(spec.Version), fmt.Sprint(spec.FamilyVersion), int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, payload); err != nil {
				t.Fatal("persist original trusted-device record with native record history", err)
			}
			insertPurpose := func(purpose string) error {
				id, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				_, err = pool.Raw().Exec(ctx, `INSERT INTO device_completion.session_issuances(tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest) VALUES('tenant-a',$1,$2,'user-a',$3,'family-a',decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'))`, mustCommandBytes(t, id), purpose, string(id))
				return err
			}
			probePurpose := func(purpose, deniedBy string) {
				t.Helper()
				err := insertPurpose(purpose)
				if deniedBy == "" {
					if err != nil {
						t.Fatal("native issuance history rejected retained purpose", purpose, err)
					}
					return
				}
				var denied *pgconn.PgError
				if !errors.As(err, &denied) || denied.Code != "23514" || denied.ConstraintName != deniedBy {
					t.Fatal("expected exact native purpose constraint rejection", purpose, deniedBy, err)
				}
			}
			for _, purpose := range purposes {
				probePurpose(purpose, "")
			}
			probePurpose("identity.mfa.trusted-device-use", previous)
			probePurpose("identity.mfa.trusted-device-use.extra", previous)
			probePurpose("identity.mfa.trusted-device-revoke", previous)
			snapshot := func() string {
				t.Helper()
				var value string
				if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY command_id) FROM device_completion.session_issuances i),
'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM device_completion.sessions s),
'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY family_id) FROM device_completion.families f),
'constraints',(SELECT jsonb_agg(jsonb_build_object('table',conrelid::regclass::text,'name',conname,'definition',pg_get_constraintdef(oid),'validated',convalidated) ORDER BY conrelid,conname) FROM pg_catalog.pg_constraint WHERE connamespace='device_completion'::regnamespace AND conname NOT IN($1,'session_issuances_purpose_device_use_v1')))::text`, previous).Scan(&value); err != nil {
					t.Fatal(err)
				}
				return value
			}
			db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
			defer db.Close()
			backend, err := migrationdb.New(db)
			if err != nil {
				t.Fatal(err)
			}
			history, err := (TrustedDeviceCompletionMigrationSource{Schema: schema, Version: 1, PreviousConstraint: previous}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			apply := func(steps []migrations.Migration) {
				t.Helper()
				runner, err := migrations.NewRunner(fixtureSource(steps), backend)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := runner.Up(ctx); err != nil {
					t.Fatal("apply native trusted-device completion history", err)
				}
			}
			const replacement = "session_issuances_purpose_device_use_v1"
			for stage, step := range history {
				before := snapshot()
				apply(history[:stage+1])
				if snapshot() != before {
					t.Fatal("purpose migration changed retained issuance/session rows or unrelated native constraints")
				}
				var validated bool
				if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='device_completion.session_issuances'::regclass AND conname=$1`, replacement).Scan(&validated); err != nil || validated != (stage > 0) {
					t.Fatal("purpose validation did not stay in its separate native stage", stage, err)
				}
				var oldChecks int
				wantOldChecks := 1
				if stage == 2 {
					wantOldChecks = 0
				}
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid='device_completion.session_issuances'::regclass AND conname=$1`, previous).Scan(&oldChecks); err != nil || oldChecks != wantOldChecks {
					t.Fatal("original purpose check was not retained until native cutover", stage, err)
				}
				var name, checksum string
				if err := pool.Raw().QueryRow(ctx, `SELECT name,checksum FROM public.migrations WHERE version=$1 AND NOT dirty AND finished_at IS NOT NULL`, int64(stage+1)).Scan(&name, &checksum); err != nil || name != step.Name() || checksum != step.Checksum().String() {
					t.Fatal("actual catalog version did not record the exact native stage", stage+1, err)
				}
				for _, purpose := range purposes {
					probePurpose(purpose, "")
				}
				if stage < 2 {
					probePurpose("identity.mfa.trusted-device-use", previous)
				} else {
					probePurpose("identity.mfa.trusted-device-use", "")
				}
				probePurpose("identity.mfa.trusted-device-use.extra", replacement)
				probePurpose("identity.mfa.trusted-device-revoke", replacement)
			}
			beforeReplay := snapshot()
			apply(history)
			var versions []int64
			if err := pool.Raw().QueryRow(ctx, `SELECT array_agg(version ORDER BY version) FROM public.migrations WHERE NOT dirty`).Scan(&versions); err != nil || !reflect.DeepEqual(versions, []int64{1, 2, 3}) || snapshot() != beforeReplay {
				t.Fatal("runner replay changed native catalog or populated optional history", versions, err)
			}
		})
	}
}
