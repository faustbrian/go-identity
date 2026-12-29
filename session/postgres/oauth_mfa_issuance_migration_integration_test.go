//go:build integration

package postgres

import (
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// A database already installed with the OAuth signin issuance history and
// populated rows gains the four MFA completion purposes in zero-downtime
// stages. New purposes stay refused until cutover, readiness refuses until
// then, and retained purposes and rows survive every stage.
func TestOAuthMFAIssuanceMigrationExtendsOAuthHistoryPostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const schema = "oauth_mfa_issuance"
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA `+schema+`; CREATE TABLE `+schema+`.session_issuances(purpose text NOT NULL,marker text NOT NULL,CONSTRAINT session_issuances_purpose_v4 CHECK(purpose IN('identity.session.issue','identity.password.signin'))); INSERT INTO `+schema+`.session_issuances VALUES('identity.password.signin','retained')`); err != nil {
		t.Fatal(err)
	}
	signin, err := (OAuthSigninMigrationSource{Schema: schema, Version: 81, ValidationVersion: 82, PreviousConstraint: "session_issuances_purpose_v4"}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := (OAuthMFAIssuanceMigrationSource{Schema: schema, Version: 83, ValidationVersion: 84, CutoverVersion: 85}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	purposes := []string{"identity.mfa.totp-verify", "identity.mfa.otp-verify", "identity.mfa.recovery-use", "identity.mfa.security-key-assert-verify"}
	insert := func(purpose string) error {
		_, err := pool.Raw().Exec(ctx, `INSERT INTO `+schema+`.session_issuances VALUES($1,'new')`, purpose)
		return err
	}
	refused := func(stage string) {
		t.Helper()
		for _, purpose := range purposes {
			if insert(purpose) == nil {
				t.Fatal("MFA purpose admitted", stage, purpose)
			}
		}
		if err := RequireOAuthMFAIssuanceSchema(ctx, pool, schema); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("readiness admitted OAuth MFA issuance", stage, err)
		}
	}
	// Without the OAuth signin history the expansion is refused unchanged.
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err == nil {
		t.Fatal("OAuth MFA issuance installed without the OAuth signin issuance history")
	}
	for _, step := range signin {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install OAuth signin issuance history", err)
		}
	}
	refused("installed without the issuance history")
	// Cutover before the superset exists is refused.
	if _, err := pool.Raw().Exec(ctx, steps[2].UpSQL()); err == nil {
		t.Fatal("cutover dropped the predecessor without a superset")
	}
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("metadata-only expansion", err)
	}
	var validated bool
	if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid=$1::regclass AND conname='session_issuances_purpose_oauth_mfa_v1'`, schema+".session_issuances").Scan(&validated); err != nil || validated {
		t.Fatal("expansion performed validation scan", err)
	}
	refused("after expansion")
	if _, err := pool.Raw().Exec(ctx, steps[2].UpSQL()); err == nil {
		t.Fatal("cutover dropped the predecessor before validation")
	}
	if _, err := pool.Raw().Exec(ctx, steps[1].UpSQL()); err != nil {
		t.Fatal("separate validation", err)
	}
	refused("after validation")
	if _, err := pool.Raw().Exec(ctx, steps[2].UpSQL()); err != nil {
		t.Fatal("cutover", err)
	}
	if err := RequireOAuthMFAIssuanceSchema(ctx, pool, schema); err != nil {
		t.Fatal("readiness refused the cut-over issuance schema", err)
	}
	for _, purpose := range append(purposes, "identity.oauth.callback", "identity.password.signin") {
		if err := insert(purpose); err != nil {
			t.Fatal("cut-over history refused a retained or MFA purpose", purpose, err)
		}
	}
	if insert("arbitrary-purpose") == nil {
		t.Fatal("expansion dropped purpose validation")
	}
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+schema+`.session_issuances WHERE marker='retained'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("populated history changed", err)
	}
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err == nil {
		t.Fatal("already expanded history expanded again")
	}
	// A second purpose constraint or an unvalidated predecessor is refused
	// without changing anything.
	for index, setup := range []string{
		`ALTER TABLE %[1]s.session_issuances ADD CONSTRAINT session_issuances_purpose_oauth_v1 CHECK(purpose IN('identity.oauth.callback')); ALTER TABLE %[1]s.session_issuances ADD CONSTRAINT session_issuances_purpose_v5 CHECK(purpose<>'x')`,
		`ALTER TABLE %[1]s.session_issuances ADD CONSTRAINT session_issuances_purpose_oauth_v1 CHECK(purpose IN('identity.oauth.callback')) NOT VALID`,
	} {
		drift := fmt.Sprintf("oauth_mfa_issuance_drift_%d", index)
		if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA `+drift+`; CREATE TABLE `+drift+`.session_issuances(purpose text NOT NULL); `+fmt.Sprintf(setup, drift)); err != nil {
			t.Fatal(err)
		}
		drifted, err := (OAuthMFAIssuanceMigrationSource{Schema: drift, Version: 83, ValidationVersion: 84, CutoverVersion: 85}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, drifted[0].UpSQL()); err == nil {
			t.Fatal("ambiguous or unvalidated predecessor adopted", index)
		}
		var retained int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid=$1::regclass AND conname='session_issuances_purpose_oauth_v1'`, drift+".session_issuances").Scan(&retained); err != nil || retained != 1 {
			t.Fatal("failed expansion changed predecessor", err)
		}
		if err := RequireOAuthMFAIssuanceSchema(ctx, pool, drift); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("readiness admitted a drifted issuance schema", index, err)
		}
	}
	// A graph whose native MFA issuance history already admits the purposes
	// beside the OAuth signin needs no expansion: readiness reads content.
	const native = "oauth_mfa_issuance_native"
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA `+native+`; CREATE TABLE `+native+`.session_issuances(purpose text NOT NULL,CONSTRAINT session_issuances_purpose_oauth_v1 CHECK(purpose IN('identity.oauth.callback','identity.mfa.totp-verify','identity.mfa.otp-verify','identity.mfa.recovery-use','identity.mfa.security-key-assert-verify')))`); err != nil {
		t.Fatal(err)
	}
	if err := RequireOAuthMFAIssuanceSchema(ctx, pool, native); err != nil {
		t.Fatal("readiness refused native MFA issuance history", err)
	}
	// Readiness fails closed: a negated or exclusion-shaped CHECK that names
	// every purpose is still schema-incompatible.
	all := `'identity.oauth.callback','identity.mfa.totp-verify','identity.mfa.otp-verify','identity.mfa.recovery-use','identity.mfa.security-key-assert-verify'`
	for index, check := range []string{
		`CHECK(purpose IN(` + all + `) AND purpose<>'identity.mfa.totp-verify')`,
		`CHECK(NOT (purpose IN('identity.session.issue')) OR purpose IN(` + all + `))`,
		`CHECK(purpose<>'identity.session.issue' OR purpose IN(` + all + `))`,
	} {
		shaped := fmt.Sprintf("oauth_mfa_issuance_shape_%d", index)
		if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA `+shaped+`; CREATE TABLE `+shaped+`.session_issuances(purpose text NOT NULL,CONSTRAINT session_issuances_purpose_oauth_mfa_v1 `+check+`)`); err != nil {
			t.Fatal(err)
		}
		if err := RequireOAuthMFAIssuanceSchema(ctx, pool, shaped); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("readiness admitted a negated or exclusion-shaped issuance CHECK", check, err)
		}
	}
}
