//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// This proves the populated in-place constraint extension, not authentication
// or a factor. The enclosing fixture owns the real kernel and MFA tables.
func testOAuthContinuationMigrationPostgres(t *testing.T, ctx context.Context, pool *database.Pool) {
	full := func() migrations.Source {
		var base migrations.Source = ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
		base = PasswordContinuationMigrationSource{Base: base, Version: 3}
		base = VerificationContinuationMigrationSource{Base: base, Version: 4}
		base = UsernameContinuationMigrationSource{Base: base, Version: 5, VerificationSignin: true}
		base = PhoneContinuationMigrationSource{Base: base, Version: 6, VerificationSignin: true, UsernameSignin: true}
		return PasskeyContinuationMigrationSource{Base: base, Version: 7, PasswordSignin: true, VerificationSignin: true, UsernameSignin: true, PhoneSignin: true}
	}
	for _, profile := range []struct {
		name    string
		base    migrations.Source
		origins []string
	}{
		{"magic-link-only", ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, []string{"identity.magic-link.consume"}},
		{"passkey-without-password", PasskeyContinuationMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 7}, []string{"identity.magic-link.consume", "identity.passkey.signin-verify"}},
		{"every-origin", PhoneOTPContinuationMigrationSource{Base: full(), Version: 8, ValidationVersion: 9}, []string{"identity.magic-link.consume", "identity.password.signin", "identity.email.verification-signin", "identity.username.signin", "identity.phone.password-signin", "identity.passkey.signin-verify", "identity.phone.signin"}},
	} {
		t.Run(profile.name, func(t *testing.T) {
			history, err := profile.base.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range history[1:] { // Factor authority is already installed by the enclosing fixture.
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("actual predecessor migration failed", step.Name(), err)
				}
			}
			t.Cleanup(func() {
				if _, err := pool.Raw().Exec(ctx, `DROP TABLE identity_mfa.continuations`); err != nil {
					t.Error("owned continuation table cleanup failed", err)
				}
			})
			insert := func(purpose string) (identity.CommandID, error) {
				id, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				raw := mustContinuationCommandBytes(string(id))
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, purpose); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, purpose); err != nil {
					t.Fatal(err)
				}
				now := time.Now().UTC().Truncate(time.Second)
				_, err = pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.continuations(tenant_id,continuation_id,user_id,source_preauth_id,origin_command_id,origin_purpose,origin_fingerprint,origin_generation,scope_digest,original_scope,state,version,max_attempts,attempts_remaining,issued_at,expires_at) VALUES('tenant-a',$1,'user-a',$1,$2,$3,decode(repeat('01',32),'hex'),1,decode(repeat('02',32),'hex'),decode('01','hex'),1,1,3,3,$4,$5)`, string(id), raw, purpose, now, now.Add(time.Minute))
				return id, err
			}
			var originals []string
			for _, origin := range profile.origins {
				id, err := insert(origin)
				if err != nil {
					t.Fatal("installed origin refused before expansion", origin, err)
				}
				var encoded string
				if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(c)::text FROM identity_mfa.continuations c WHERE continuation_id=$1`, string(id)).Scan(&encoded); err != nil {
					t.Fatal(err)
				}
				originals = append(originals, encoded)
			}
			// The declared origin list matches the installed CHECK exactly:
			// every declared origin was admitted above, and every other
			// declared native origin is refused.
			declaredOrigins := func(steps []migrations.Migration, want []string) {
				t.Helper()
				declared, ok := ContinuationOriginPurposes(steps)
				sorted := slices.Clone(want)
				slices.Sort(sorted)
				if !ok || !slices.Equal(declared, sorted) {
					t.Fatal("declared continuation origins differ from the installed CHECK", declared, sorted)
				}
				for _, origin := range everyDeclaredContinuationOrigin() {
					if slices.Contains(want, origin) {
						continue
					}
					if _, err := insert(origin); err == nil {
						t.Fatal("installed CHECK admits an undeclared origin", origin)
					}
				}
			}
			declaredOrigins(history, profile.origins)
			if _, err := insert(oauthSigninPurpose); err == nil {
				t.Fatal("predecessor accepted the OAuth origin")
			}
			if err := RequireOAuthContinuationSchema(ctx, pool); !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("readiness admitted OAuth MFA before its origin expansion", err)
			}
			updated, err := (OAuthContinuationMigrationSource{Base: migrationList(history), Version: 20, ValidationVersion: 21}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			expand, validate := updated[len(updated)-2], updated[len(updated)-1]
			var before string
			if err := pool.Raw().QueryRow(ctx, `SELECT string_agg(conname,',' ORDER BY conname) FROM pg_constraint WHERE conrelid='identity_mfa.continuations'::regclass AND contype='c' AND conname LIKE 'continuations_origin_purpose%'`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, expand.UpSQL()); err != nil {
				t.Fatal("actual OAuth expansion failed", err)
			}
			if _, err := pool.Raw().Exec(ctx, validate.UpSQL()); err != nil {
				t.Fatal("actual OAuth validation failed", err)
			}
			var after string
			var validated bool
			if err := pool.Raw().QueryRow(ctx, `SELECT string_agg(conname,',' ORDER BY conname), bool_and(convalidated) FROM pg_constraint WHERE conrelid='identity_mfa.continuations'::regclass AND contype='c' AND conname LIKE 'continuations_origin_purpose%'`).Scan(&after, &validated); err != nil {
				t.Fatal(err)
			}
			if after != before || !validated {
				t.Fatal("expansion renamed the installed constraint or left it unvalidated", before, after)
			}
			for _, original := range originals {
				var unchanged bool
				if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_mfa.continuations c WHERE to_jsonb(c)::text=$1)`, original).Scan(&unchanged); err != nil || !unchanged {
					t.Fatal("expansion changed retained custody", err)
				}
			}
			for _, origin := range append(profile.origins, oauthSigninPurpose) {
				if _, err := insert(origin); err != nil {
					t.Fatal("expansion lost an installed or the OAuth origin", origin, err)
				}
			}
			declaredOrigins(updated, append(slices.Clone(profile.origins), oauthSigninPurpose))
			// A second challenge for one signin reaches the unique origin and
			// affects no row, which persistence reports as ConflictError.
			signin, err := insert(oauthSigninPurpose)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			second, _ := identity.NewCommandID()
			duplicate, err := pool.Raw().Exec(ctx, continuationInsertSQL+` ON CONFLICT(tenant_id,origin_purpose,origin_command_id) DO NOTHING`, "tenant-a", string(second), "user-a", string(second), mustContinuationCommandBytes(string(signin)), oauthSigninPurpose, make([]byte, 32), "1", make([]byte, 32), []byte{1}, int32(3), int32(3), now, now.Add(time.Minute))
			if err != nil || duplicate.RowsAffected() != 0 {
				t.Fatal("second continuation for one OAuth signin was not a no-row conflict", err)
			}
			if _, err := insert("identity.unsupported"); err == nil {
				t.Fatal("expansion broadened unrelated origins")
			}
			if _, err := pool.Raw().Exec(ctx, expand.UpSQL()); err == nil {
				t.Fatal("a repeated expansion was accepted")
			}
			if err := RequireOAuthContinuationSchema(ctx, pool); err != nil {
				t.Fatal("readiness refused the installed OAuth origin", err)
			}
			// An out-of-band fixed-list replacement that drops the purpose must
			// stop startup rather than fail later at the first OAuth challenge.
			if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity_mfa.continuations WHERE origin_purpose<>'identity.magic-link.consume'`); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, "ALTER TABLE identity_mfa.continuations DROP CONSTRAINT "+after+", ADD CONSTRAINT "+after+" CHECK(origin_purpose IN('identity.magic-link.consume'))"); err != nil {
				t.Fatal(err)
			}
			if err := RequireOAuthContinuationSchema(ctx, pool); !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("readiness admitted a constraint that drops the OAuth origin", err)
			}
		})
	}
}
