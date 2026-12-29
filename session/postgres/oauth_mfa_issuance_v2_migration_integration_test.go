//go:build integration

package postgres

import (
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Fixtures declare purpose text COLLATE "C" as the real session_issuances
// table does, so readiness parses the rendering the installed history gets.
// A database already installed with the OAuth signin issuance history and
// populated rows gains the four MFA completion purposes in zero-downtime
// stages. New purposes stay refused until cutover, readiness refuses until
// then, and retained purposes and rows survive every stage.
func TestOAuthMFAIssuanceV2MigrationExtendsOAuthHistoryPostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const schema = "oauth_mfa_issuance_v2"
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA `+schema+`; CREATE TABLE `+schema+`.session_issuances(purpose text COLLATE "C" NOT NULL,marker text NOT NULL,CONSTRAINT session_issuances_purpose_v4 CHECK(purpose IN('identity.session.issue','identity.password.signin'))); INSERT INTO `+schema+`.session_issuances VALUES('identity.password.signin','retained')`); err != nil {
		t.Fatal(err)
	}
	signin, err := (OAuthSigninMigrationSource{Schema: schema, Version: 81, ValidationVersion: 82, PreviousConstraint: "session_issuances_purpose_v4"}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := (OAuthMFAIssuanceV2MigrationSource{Schema: schema, Version: 83, ValidationVersion: 84, CutoverVersion: 85}).Load(ctx)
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
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err == nil {
		t.Fatal("OAuth MFA issuance installed without the OAuth signin issuance history")
	}
	for _, step := range signin {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install OAuth signin issuance history", err)
		}
	}
	refused("installed without the issuance history")
	if _, err := pool.Raw().Exec(ctx, steps[2].UpSQL()); err == nil {
		t.Fatal("cutover dropped the predecessor without a superset")
	}
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("metadata-only expansion", err)
	}
	var validated bool
	var recorded string
	if err := pool.Raw().QueryRow(ctx, `SELECT convalidated,obj_description(oid,'pg_constraint') FROM pg_constraint WHERE conrelid=$1::regclass AND conname='session_issuances_purpose_oauth_mfa_v2'`, schema+".session_issuances").Scan(&validated, &recorded); err != nil || validated || recorded != "identity.oauth-mfa-issuance.v2:session_issuances_purpose_oauth_v1" {
		t.Fatal("expansion validated or did not record its predecessor", recorded, err)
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
	for index, setup := range []string{
		`ALTER TABLE %[1]s.session_issuances ADD CONSTRAINT session_issuances_purpose_oauth_v1 CHECK(purpose IN('identity.oauth.callback')); ALTER TABLE %[1]s.session_issuances ADD CONSTRAINT session_issuances_purpose_v5 CHECK(purpose<>'x')`,
		`ALTER TABLE %[1]s.session_issuances ADD CONSTRAINT session_issuances_purpose_oauth_v1 CHECK(purpose IN('identity.oauth.callback')) NOT VALID`,
	} {
		drift := fmt.Sprintf("oauth_mfa_issuance_v2_drift_%d", index)
		if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA `+drift+`; CREATE TABLE `+drift+`.session_issuances(purpose text COLLATE "C" NOT NULL); `+fmt.Sprintf(setup, drift)); err != nil {
			t.Fatal(err)
		}
		drifted, err := (OAuthMFAIssuanceV2MigrationSource{Schema: drift, Version: 83, ValidationVersion: 84, CutoverVersion: 85}).Load(ctx)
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
	}
}

// A different superset that replaces the predecessor between expand and
// cutover is never dropped: cutover refuses and changes nothing.
func TestOAuthMFAIssuanceV2CutoverRefusesReplacedPredecessorPostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const schema = "oauth_mfa_issuance_v2_raced"
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA `+schema+`; CREATE TABLE `+schema+`.session_issuances(purpose text COLLATE "C" NOT NULL,CONSTRAINT session_issuances_purpose_oauth_v1 CHECK(purpose IN('identity.session.issue','identity.oauth.callback')))`); err != nil {
		t.Fatal(err)
	}
	steps, err := (OAuthMFAIssuanceV2MigrationSource{Schema: schema, Version: 83, ValidationVersion: 84, CutoverVersion: 85}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps[:2] {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("expand and validate", err)
		}
	}
	// The replacement keeps every purpose of the predecessor, so only the
	// recorded name, not the predicate, tells the two apart.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE `+schema+`.session_issuances DROP CONSTRAINT session_issuances_purpose_oauth_v1, ADD CONSTRAINT session_issuances_purpose_sso_oidc_v1 CHECK(purpose IN('identity.session.issue','identity.oauth.callback','identity.sso.oidc-callback'))`); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var state string
		if err := pool.Raw().QueryRow(ctx, `SELECT string_agg(conname||':'||convalidated||':'||pg_get_constraintdef(oid)||':'||coalesce(obj_description(oid,'pg_constraint'),''),'|' ORDER BY conname) FROM pg_constraint WHERE conrelid=$1::regclass`, schema+".session_issuances").Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := snapshot()
	if _, err := pool.Raw().Exec(ctx, steps[2].UpSQL()); err == nil {
		t.Fatal("cutover dropped a constraint installed after its expansion")
	}
	if after := snapshot(); after != before {
		t.Fatal("refused cutover changed constraints", before, after)
	}
	var replacement int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid=$1::regclass AND conname='session_issuances_purpose_sso_oidc_v1' AND convalidated`, schema+".session_issuances").Scan(&replacement); err != nil || replacement != 1 {
		t.Fatal("the later expansion's constraint was lost", err)
	}
}
