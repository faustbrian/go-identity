//go:build integration

package mfapostgres

import (
	"reflect"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSSOSAMLJITFactorMigrationPostgres(t *testing.T) {
	for _, offline := range []bool{false, true} {
		name := "concurrent"
		if offline {
			name = "offline"
		}
		t.Run(name, func(t *testing.T) {
			base := ssoSAMLJITFactorBase()
			fixture := newSSOOIDCJITFactorMigrationFixture(t, base)
			fixture.insertLegacy(t, "identity.password.signup", "18446744073709551615", 64)
			if _, _, err := fixture.insertProvenance(t, "identity.sso.oidc-callback", nil, "identity.sso.oidc-callback"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := insertSSOOAuth2JITFactorProvenance(t, fixture, "identity.sso.oauth-callback", nil, nil, "identity.sso.oauth-callback"); err != nil {
				t.Fatal(err)
			}
			_, _, err := insertSSOSAMLJITFactorProvenance(t, fixture, "identity.sso.saml-acs", nil, nil, "identity.sso.saml-acs")
			requireSSOOIDCJITFactorPostgresError(t, err, "42703", "")
			before := ssoSAMLJITFactorRows(t, fixture)
			constraints := fixture.constraints(t)
			source := SSOSAMLJITFactorMigrationSource{Base: base, Version: 8, ValidationVersion: 9, IndexVersion: 10}
			load := source.Load
			if offline {
				load = source.LoadOffline
			}
			history, err := load(fixture.ctx)
			if err != nil {
				t.Fatal(err)
			}
			for i, step := range history[7:] {
				fixture.apply(t, step)
				if !reflect.DeepEqual(before, ssoSAMLJITFactorRows(t, fixture)) {
					t.Fatal("SAML provenance rewrote existing factor state")
				}
				current := fixture.constraints(t)
				for name, old := range constraints {
					if name != "factor_authorities_initialization_provenance_v2" && current[name] != old {
						t.Fatal("existing OIDC or legacy constraint changed", name)
					}
				}
				var total, valid int
				if err := fixture.pool.Raw().QueryRow(fixture.ctx, `SELECT count(*),count(*) FILTER(WHERE convalidated) FROM pg_constraint WHERE conrelid='identity_mfa.factor_authorities'::regclass AND conname IN('factor_authorities_initialization_provenance_v3','factor_authorities_sso_saml_command_fkey')`).Scan(&total, &valid); err != nil || total != 2 || i == 0 && valid != 0 || i > 0 && valid != 2 {
					t.Fatal("SAML expansion/validation not separate", total, valid, err)
				}
			}
			var usable bool
			if err := fixture.pool.Raw().QueryRow(fixture.ctx, `SELECT indisvalid AND indisready AND indisunique FROM pg_index WHERE indexrelid='identity_mfa.factor_authorities_sso_saml_command_unique'::regclass`).Scan(&usable); err != nil || !usable {
				t.Fatal("SAML command unique index unavailable", err)
			}
			_, original, err := insertSSOSAMLJITFactorProvenance(t, fixture, "identity.sso.saml-acs", nil, nil, "identity.sso.saml-acs")
			if err != nil {
				t.Fatal("native SAML provenance rejected", err)
			}
			fixture.insertLegacy(t, "identity.password.signup", "1", 0)
			if _, _, err := fixture.insertProvenance(t, "identity.sso.oidc-callback", nil, "identity.sso.oidc-callback"); err != nil {
				t.Fatal("OIDC provenance changed", err)
			}
			for _, invalid := range []struct {
				name, purpose      string
				legacy, oidc, saml any
				code, constraint   string
			}{
				{"legacy-and-saml", "identity.sso.saml-acs", "identity.password.signup", nil, "identity.sso.saml-acs", "23514", "factor_authorities_initialization_provenance_v3"},
				{"oidc-and-saml", "identity.sso.saml-acs", nil, "identity.sso.oidc-callback", "identity.sso.saml-acs", "23514", "factor_authorities_initialization_provenance_v3"},
				{"neither", "identity.sso.saml-acs", nil, nil, nil, "23514", "factor_authorities_initialization_provenance_v3"},
				{"wrong-purpose-spelling", "identity.sso.saml-callback", nil, nil, "identity.sso.saml-callback", "23514", "factor_authorities_initialization_provenance_v3"},
				{"wrong-command", "identity.password.signup", nil, nil, "identity.sso.saml-acs", "23503", "factor_authorities_sso_saml_command_fkey"},
				{"saml-in-oidc", "identity.sso.saml-acs", nil, "identity.sso.saml-acs", nil, "23514", "factor_authorities_initialization_provenance_v3"},
				{"saml-in-legacy", "identity.sso.saml-acs", "identity.sso.saml-acs", nil, nil, "23514", "factor_authorities_initialized_purpose_check"},
			} {
				t.Run(invalid.name, func(t *testing.T) {
					_, _, err := insertSSOSAMLJITFactorProvenance(t, fixture, invalid.purpose, invalid.legacy, invalid.oidc, invalid.saml)
					requireSSOOIDCJITFactorPostgresError(t, err, invalid.code, invalid.constraint)
				})
			}
			user, mixed := fixture.prepare(t, "identity.sso.saml-acs")
			_, err = fixture.pool.Raw().Exec(fixture.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,sso_oauth2_initialized_purpose,sso_saml_initialized_purpose) VALUES('tenant-a',$1,1,0,$2,'identity.sso.oauth-callback','identity.sso.saml-acs')`, user, mixed)
			requireSSOOIDCJITFactorPostgresError(t, err, "23514", "factor_authorities_initialization_provenance_v3")
			user, _ = fixture.prepare(t, "identity.sso.saml-acs")
			_, err = fixture.pool.Raw().Exec(fixture.ctx, ssoSAMLJITFactorInsertSQL, "tenant-a", user, original, "identity.sso.saml-acs")
			requireSSOOIDCJITFactorPostgresError(t, err, "23505", "factor_authorities_sso_saml_command_unique")
		})
	}
}

func TestSSOSAMLJITFactorLegacySuffixCoexistencePostgres(t *testing.T) {
	base := SSOSAMLJITFactorMigrationSource{Base: ssoSAMLJITFactorBase(), Version: 8, ValidationVersion: 9, IndexVersion: 10}
	fixture := newSSOOIDCJITFactorMigrationFixture(t, base)
	if _, _, err := insertSSOSAMLJITFactorProvenance(t, fixture, "identity.sso.saml-acs", nil, nil, "identity.sso.saml-acs"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fixture.insertProvenance(t, "identity.sso.oidc-callback", nil, "identity.sso.oidc-callback"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := insertSSOOAuth2JITFactorProvenance(t, fixture, "identity.sso.oauth-callback", nil, nil, "identity.sso.oauth-callback"); err != nil {
		t.Fatal(err)
	}
	magic := MagicLinkSignupMigrationSource{Base: base, Version: 11}
	username := UsernameSignupMigrationSource{Base: magic, Version: 12}
	passkey := PasskeySignupMigrationSource{Base: username, Version: 13}
	oauth := OAuthSignupMigrationSource{Base: passkey, Version: 14, ValidationVersion: 15}
	onetap := OneTapSignupMigrationSource{Base: oauth, Version: 16, ValidationVersion: 17}
	for _, selected := range []struct {
		source  migrations.Source
		purpose string
		steps   int
	}{
		{magic, "identity.magic-link.consume", 1}, {username, "identity.username.signup", 1}, {passkey, "identity.passkey.register-verify", 1}, {oauth, "identity.oauth.callback", 2}, {onetap, "identity.oauth.onetap-callback", 2},
	} {
		before := ssoSAMLJITFactorRows(t, fixture)
		history, err := selected.source.Load(fixture.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history[len(history)-selected.steps:] {
			fixture.apply(t, step)
		}
		if !reflect.DeepEqual(before, ssoSAMLJITFactorRows(t, fixture)) {
			t.Fatal("optional signup suffix rewrote native SSO provenance")
		}
		fixture.insertLegacy(t, selected.purpose, "1", 0)
		if _, _, err := insertSSOSAMLJITFactorProvenance(t, fixture, "identity.sso.saml-acs", nil, nil, "identity.sso.saml-acs"); err != nil {
			t.Fatal("optional suffix rejected SAML provenance", err)
		}
		if _, _, err := fixture.insertProvenance(t, "identity.sso.oidc-callback", nil, "identity.sso.oidc-callback"); err != nil {
			t.Fatal("optional suffix rejected OIDC provenance", err)
		}
		if _, _, err := insertSSOOAuth2JITFactorProvenance(t, fixture, "identity.sso.oauth-callback", nil, nil, "identity.sso.oauth-callback"); err != nil {
			t.Fatal("optional suffix rejected OAuth2 provenance", err)
		}
	}
}

func insertSSOSAMLJITFactorProvenance(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, purpose string, legacy, oidc, saml any) (string, []byte, error) {
	t.Helper()
	user, command := f.prepare(t, purpose)
	_, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose,sso_oidc_initialized_purpose,sso_saml_initialized_purpose) VALUES('tenant-a',$1,1,0,$2,$3,$4,$5)`, user, command, legacy, oidc, saml)
	return user, command, err
}

func ssoSAMLJITFactorRows(t *testing.T, f *ssoOIDCJITFactorMigrationFixture) []string {
	t.Helper()
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT (to_jsonb(a)||jsonb_build_object('sso_saml_initialized_purpose',to_jsonb(a)->'sso_saml_initialized_purpose'))::text FROM identity_mfa.factor_authorities a ORDER BY tenant_id,user_id`)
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
