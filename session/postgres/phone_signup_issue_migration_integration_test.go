//go:build integration

package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPhoneSignupIssuanceMigrationPreservesNativePopulatedHistory(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const schema = "phone_signup_sessions"
	apply := func(source migrations.Source) {
		t.Helper()
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("apply native issuance history", step.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	apply(IssueMigrationSource{Base: RevocationMigrationSource{Base: MigrationSource{Schema: schema, Version: 30}, Version: 31}, Version: 32})
	apply(OTPIssueMigrationSource{Schema: schema, Version: 33})
	apply(PasswordSigninMigrationSource{Schema: schema, Version: 34})
	apply(PhoneOTPSigninMigrationSource{Schema: schema, Version: 35, Predecessor: UsernameSigninAfterPassword})
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('guest-tenant','signup-user','active',1)`); err != nil {
		t.Fatal(err)
	}
	insert := func(purpose string) error {
		id, err := identity.NewCommandID()
		if err != nil {
			return err
		}
		_, err = pool.Raw().Exec(ctx, `INSERT INTO phone_signup_sessions.session_issuances(tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest) VALUES('guest-tenant',$1,$2,'signup-user',$3,'family',decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'))`, mustCommandBytes(t, id), purpose, string(id))
		return err
	}
	for _, purpose := range []string{"identity.session.issue", "identity.otp.signin", "identity.password.signin", "identity.phone.signin"} {
		if err := insert(purpose); err != nil {
			t.Fatal("installed native purpose rejected", purpose, err)
		}
	}
	var denied *pgconn.PgError
	if err := insert("identity.phone.verify"); !errors.As(err, &denied) || denied.ConstraintName != "session_issuances_purpose_phone_otp_v1" {
		t.Fatal("signup unexpectedly admitted before expansion", err)
	}
	apply(PhoneSignupIssuanceMigrationSource{Schema: schema, Version: 36, ValidationVersion: 37, PreviousConstraint: "session_issuances_purpose_phone_otp_v1"})
	for _, purpose := range []string{"identity.session.issue", "identity.otp.signin", "identity.password.signin", "identity.phone.signin", "identity.phone.verify"} {
		if err := insert(purpose); err != nil {
			t.Fatal("new native history changed valid purpose", purpose, err)
		}
	}
	var total int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM phone_signup_sessions.session_issuances`).Scan(&total); err != nil || total != 9 {
		t.Fatal("populated retained evidence changed", total, err)
	}
}
