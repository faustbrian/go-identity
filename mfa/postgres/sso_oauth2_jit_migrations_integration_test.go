//go:build integration

package mfapostgres

import (
	"reflect"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSSOOAuth2JITFactorMigrationPostgres(t *testing.T) {
	for _, offline := range []bool{false, true} {
		name := "concurrent"
		if offline {
			name = "offline"
		}
		t.Run(name, func(t *testing.T) {
			base := ssoOAuth2JITFactorBase()
			fixture := newSSOOIDCJITFactorMigrationFixture(t, base)
			fixture.insertLegacy(t, "identity.password.signup", "18446744073709551615", 64)
			if _, _, err := fixture.insertProvenance(t, "identity.sso.oidc-callback", nil, "identity.sso.oidc-callback"); err != nil {
				t.Fatal(err)
			}
			before := ssoOAuth2JITFactorRows(t, fixture)
			constraints := fixture.constraints(t)
			source := SSOOAuth2JITFactorMigrationSource{Base: base, Version: 5, ValidationVersion: 6, IndexVersion: 7}
			load := source.Load
			if offline {
				load = source.LoadOffline
			}
			history, err := load(fixture.ctx)
			if err != nil {
				t.Fatal(err)
			}
			for i, step := range history[4:] {
				fixture.apply(t, step)
				if !reflect.DeepEqual(before, ssoOAuth2JITFactorRows(t, fixture)) {
					t.Fatal("OAuth2 provenance rewrote existing factor state")
				}
				current := fixture.constraints(t)
				for name, old := range constraints {
					if name != "factor_authorities_initialization_provenance_v1" && current[name] != old {
						t.Fatal("existing OIDC or legacy constraint changed", name)
					}
				}
				var total, valid int
				if err := fixture.pool.Raw().QueryRow(fixture.ctx, `SELECT count(*),count(*) FILTER(WHERE convalidated) FROM pg_constraint WHERE conrelid='identity_mfa.factor_authorities'::regclass AND conname IN('factor_authorities_initialization_provenance_v2','factor_authorities_sso_oauth2_command_fkey')`).Scan(&total, &valid); err != nil || total != 2 || i == 0 && valid != 0 || i > 0 && valid != 2 {
					t.Fatal("OAuth2 expansion/validation not separate", total, valid, err)
				}
			}
			var usable bool
			if err := fixture.pool.Raw().QueryRow(fixture.ctx, `SELECT indisvalid AND indisready AND indisunique FROM pg_index WHERE indexrelid='identity_mfa.factor_authorities_sso_oauth2_command_unique'::regclass`).Scan(&usable); err != nil || !usable {
				t.Fatal("OAuth2 command unique index unavailable", err)
			}
			_, original, err := insertSSOOAuth2JITFactorProvenance(t, fixture, "identity.sso.oauth-callback", nil, nil, "identity.sso.oauth-callback")
			if err != nil {
				t.Fatal("native OAuth2 provenance rejected", err)
			}
			fixture.insertLegacy(t, "identity.password.signup", "1", 0)
			if _, _, err := fixture.insertProvenance(t, "identity.sso.oidc-callback", nil, "identity.sso.oidc-callback"); err != nil {
				t.Fatal("OIDC provenance changed", err)
			}
			for _, invalid := range []struct {
				name, purpose       string
				legacy, oidc, oauth any
				code, constraint    string
			}{
				{"legacy-and-oauth2", "identity.sso.oauth-callback", "identity.password.signup", nil, "identity.sso.oauth-callback", "23514", "factor_authorities_initialization_provenance_v2"},
				{"oidc-and-oauth2", "identity.sso.oauth-callback", nil, "identity.sso.oidc-callback", "identity.sso.oauth-callback", "23514", "factor_authorities_initialization_provenance_v2"},
				{"neither", "identity.sso.oauth-callback", nil, nil, nil, "23514", "factor_authorities_initialization_provenance_v2"},
				{"wrong-purpose-spelling", "identity.sso.oauth2-callback", nil, nil, "identity.sso.oauth2-callback", "23514", "factor_authorities_initialization_provenance_v2"},
				{"wrong-command", "identity.password.signup", nil, nil, "identity.sso.oauth-callback", "23503", "factor_authorities_sso_oauth2_command_fkey"},
				{"oauth2-in-oidc", "identity.sso.oauth-callback", nil, "identity.sso.oauth-callback", nil, "23514", "factor_authorities_initialization_provenance_v2"},
				{"oauth2-in-legacy", "identity.sso.oauth-callback", "identity.sso.oauth-callback", nil, nil, "23514", "factor_authorities_initialized_purpose_check"},
			} {
				t.Run(invalid.name, func(t *testing.T) {
					_, _, err := insertSSOOAuth2JITFactorProvenance(t, fixture, invalid.purpose, invalid.legacy, invalid.oidc, invalid.oauth)
					requireSSOOIDCJITFactorPostgresError(t, err, invalid.code, invalid.constraint)
				})
			}
			user, _ := fixture.prepare(t, "identity.sso.oauth-callback")
			_, err = fixture.pool.Raw().Exec(fixture.ctx, ssoOAuth2JITFactorInsertSQL, "tenant-a", user, original, "identity.sso.oauth-callback")
			requireSSOOIDCJITFactorPostgresError(t, err, "23505", "factor_authorities_sso_oauth2_command_unique")
		})
	}
}

func TestSSOOAuth2JITFactorLegacySuffixCoexistencePostgres(t *testing.T) {
	base := SSOOAuth2JITFactorMigrationSource{Base: ssoOAuth2JITFactorBase(), Version: 5, ValidationVersion: 6, IndexVersion: 7}
	fixture := newSSOOIDCJITFactorMigrationFixture(t, base)
	if _, _, err := insertSSOOAuth2JITFactorProvenance(t, fixture, "identity.sso.oauth-callback", nil, nil, "identity.sso.oauth-callback"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fixture.insertProvenance(t, "identity.sso.oidc-callback", nil, "identity.sso.oidc-callback"); err != nil {
		t.Fatal(err)
	}
	magic := MagicLinkSignupMigrationSource{Base: base, Version: 8}
	username := UsernameSignupMigrationSource{Base: magic, Version: 9}
	passkey := PasskeySignupMigrationSource{Base: username, Version: 10}
	oauth := OAuthSignupMigrationSource{Base: passkey, Version: 11, ValidationVersion: 12}
	onetap := OneTapSignupMigrationSource{Base: oauth, Version: 13, ValidationVersion: 14}
	for _, selected := range []struct {
		source  migrations.Source
		purpose string
		steps   int
	}{
		{magic, "identity.magic-link.consume", 1}, {username, "identity.username.signup", 1}, {passkey, "identity.passkey.register-verify", 1}, {oauth, "identity.oauth.callback", 2}, {onetap, "identity.oauth.onetap-callback", 2},
	} {
		before := ssoOAuth2JITFactorRows(t, fixture)
		history, err := selected.source.Load(fixture.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history[len(history)-selected.steps:] {
			fixture.apply(t, step)
		}
		if !reflect.DeepEqual(before, ssoOAuth2JITFactorRows(t, fixture)) {
			t.Fatal("optional signup suffix rewrote native SSO provenance")
		}
		fixture.insertLegacy(t, selected.purpose, "1", 0)
		if _, _, err := insertSSOOAuth2JITFactorProvenance(t, fixture, "identity.sso.oauth-callback", nil, nil, "identity.sso.oauth-callback"); err != nil {
			t.Fatal("optional suffix rejected OAuth2 provenance", err)
		}
		if _, _, err := fixture.insertProvenance(t, "identity.sso.oidc-callback", nil, "identity.sso.oidc-callback"); err != nil {
			t.Fatal("optional suffix rejected OIDC provenance", err)
		}
	}
}

func insertSSOOAuth2JITFactorProvenance(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, purpose string, legacy, oidc, oauth any) (string, []byte, error) {
	t.Helper()
	user, command := f.prepare(t, purpose)
	_, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose,sso_oidc_initialized_purpose,sso_oauth2_initialized_purpose) VALUES('tenant-a',$1,1,0,$2,$3,$4,$5)`, user, command, legacy, oidc, oauth)
	return user, command, err
}

func ssoOAuth2JITFactorRows(t *testing.T, f *ssoOIDCJITFactorMigrationFixture) []string {
	t.Helper()
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT (to_jsonb(a)||jsonb_build_object('sso_oauth2_initialized_purpose',to_jsonb(a)->'sso_oauth2_initialized_purpose'))::text FROM identity_mfa.factor_authorities a ORDER BY tenant_id,user_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return values
}
