//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// Storage fixtures deliberately contain opaque token bytes, not provider proof.
// They prove the exact metadata statement and current native ownership fences;
// the composed consumer separately proves real cookie admission and policy.
func providerInfoMetadataFixture(t *testing.T, volume int) (context.Context, *pgx.Conn, kernel.ProviderAccountAdmission) {
	t.Helper()
	ctx, db := rpMigrationDatabase(t)
	accounts, err := (kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 30}, Version: 31}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range accounts {
		if migration.Version() > 9 {
			if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install account prerequisites", err)
			}
		}
	}
	rp, err := (MigrationSource{Schema: "oauth_rp", Version: 100}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := (TokenVaultMigrationSource{Schema: "oauth_rp", Version: 101}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range append(rp, vault...) {
		if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install existing RP/token metadata history", err)
		}
	}
	if volume < 1 || volume > 30000 {
		t.Fatal("unexpected bounded fixture volume")
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version)
 SELECT CASE WHEN n<=24000 THEN 'tenant' ELSE 'sparse-'||((n-24001)/100)::text END,
 'user-'||n::text,'active',1,13,17,19 FROM generate_series(1,$1::integer) n`, volume); err != nil {
		t.Fatal("seed scoped users", err)
	}
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id::text),'hex'),tenant_id,'identity.account.link-token',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM (SELECT DISTINCT tenant_id FROM identity.users) tenants`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims`,
		`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT tenant_id,user_id,'credential-'||substring(user_id::text FROM 6),3,'identity/oauth',11,true FROM identity.users`,
		`INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
 SELECT tenant_id,user_id,'account-'||substring(user_id::text FROM 6),'github','https://github.com',user_id,
 sha256(convert_to('6:github18:https://github.com'||octet_length(user_id)::text||':'||user_id::text,'UTF8')),5,7,true FROM identity.users`,
		`INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id)
 SELECT tenant_id,user_id,'credential-'||substring(user_id::text FROM 6),account_id FROM identity.accounts`,
		`INSERT INTO oauth_rp.token_sets(tenant_id,user_id,account_id,provider_id,issuer,client_id,configuration_version,account_version,social_link_version,version,social_connection_version,
 requested_scopes,granted_scopes,scope_reported,received_at_seconds,received_at_nanoseconds,access_expires_at_seconds,access_expires_at_nanoseconds,token_ciphertext,origin_operation,origin_command_id)
 SELECT tenant_id,user_id,account_id,provider,issuer,'registered-client',3,5,7,2,2,ARRAY['openid'],ARRAY['openid'],true,
 1794650400,0,1794650460,0,decode('010203','hex'),'identity.account.link-token',decode(md5(tenant_id::text),'hex') FROM identity.accounts`,
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			t.Fatal("seed installed provider metadata", err)
		}
	}
	return ctx, db, providerInfoMetadataSelection(1)
}

func providerInfoMetadataSelection(n int) kernel.ProviderAccountAdmission {
	id := strconv.Itoa(n)
	tenant := identity.TenantID("tenant")
	if n > 24000 {
		tenant = identity.TenantID("sparse-" + strconv.Itoa((n-24001)/100))
	}
	user := identity.UserID("user-" + id)
	return kernel.ProviderAccountAdmission{
		Account:           identity.Account{TenantID: tenant, UserID: user, ID: identity.AccountID("account-" + id), Provider: "github", Issuer: "https://github.com", Subject: string(user), Version: 5},
		SocialLinkVersion: 7,
		Credential: kernel.CredentialAdmission{Credential: identity.CredentialRef{TenantID: tenant, UserID: user, ID: identity.CredentialID("credential-" + id), Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: 11},
			UserAuthorityVersion: 13, IdentifierAuthorityVersion: 17, CredentialAuthorityVersion: 19},
	}
}

func TestProviderInfoMetadataRequiresExactCurrentAccountAndTokenTuple(t *testing.T) {
	ctx, db, selected := providerInfoMetadataFixture(t, 3)
	for name, change := range map[string]func(*kernel.ProviderAccountAdmission){
		"current":                func(*kernel.ProviderAccountAdmission) {},
		"foreign tenant":         func(p *kernel.ProviderAccountAdmission) { p.Account.TenantID = "other" },
		"foreign user":           func(p *kernel.ProviderAccountAdmission) { p.Account.UserID = "other" },
		"foreign account":        func(p *kernel.ProviderAccountAdmission) { p.Account.ID = "other" },
		"foreign provider":       func(p *kernel.ProviderAccountAdmission) { p.Account.Provider = "other" },
		"foreign issuer":         func(p *kernel.ProviderAccountAdmission) { p.Account.Issuer = "https://other.example" },
		"foreign subject":        func(p *kernel.ProviderAccountAdmission) { p.Account.Subject = "other" },
		"stale account":          func(p *kernel.ProviderAccountAdmission) { p.Account.Version++ },
		"stale link":             func(p *kernel.ProviderAccountAdmission) { p.SocialLinkVersion++ },
		"stale credential":       func(p *kernel.ProviderAccountAdmission) { p.Credential.Credential.Version++ },
		"stale user epoch":       func(p *kernel.ProviderAccountAdmission) { p.Credential.UserAuthorityVersion++ },
		"stale identifier epoch": func(p *kernel.ProviderAccountAdmission) { p.Credential.IdentifierAuthorityVersion++ },
		"stale credential epoch": func(p *kernel.ProviderAccountAdmission) { p.Credential.CredentialAuthorityVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			p := selected
			change(&p)
			var version string
			var at time.Time
			err := db.QueryRow(ctx, providerInfoMetadataSQL("oauth_rp"), providerInfoMetadataArgs(p)...).Scan(&version, &at)
			if name == "current" {
				if err != nil || version != "2" || at.IsZero() {
					t.Fatal("exact metadata read lost its version", err)
				}
			} else if !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("foreign or stale metadata remained visible", err)
			}
		})
	}
	for name, mutation := range map[string]string{
		"inactive user":                       `UPDATE identity.users SET status='banned' WHERE user_id='user-1'`,
		"unlinked account":                    `UPDATE identity.accounts SET linked=false WHERE account_id='account-1'`,
		"disabled credential":                 `UPDATE identity.credential_references SET enabled=false WHERE user_id='user-1'`,
		"expired credential":                  `UPDATE identity.credential_references SET expires_at=clock_timestamp()-interval '1 second' WHERE user_id='user-1'`,
		"missing association":                 `DELETE FROM identity.account_credentials WHERE user_id='user-1'`,
		"missing token row":                   `DELETE FROM oauth_rp.token_sets WHERE account_id='account-1'`,
		"mismatched token owner version":      `UPDATE oauth_rp.token_sets SET account_version=6 WHERE account_id='account-1'`,
		"mismatched token link version":       `UPDATE oauth_rp.token_sets SET social_link_version=8 WHERE account_id='account-1'`,
		"mismatched token connection version": `UPDATE oauth_rp.token_sets SET social_connection_version=3 WHERE account_id='account-1'`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, mutation); err != nil {
				t.Fatal("change scoped native fixture", err)
			}
			var version string
			var at time.Time
			if err := tx.QueryRow(ctx, providerInfoMetadataSQL("oauth_rp"), providerInfoMetadataArgs(selected)...).Scan(&version, &at); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("ineligible current state returned metadata", err)
			}
		})
	}
	if _, err := db.Exec(ctx, `UPDATE oauth_rp.token_sets SET version=18446744073709551615,social_connection_version=18446744073709551615 WHERE account_id='account-1'`); err != nil {
		t.Fatal(err)
	}
	var raw string
	var at time.Time
	if err := db.QueryRow(ctx, providerInfoMetadataSQL("oauth_rp"), providerInfoMetadataArgs(selected)...).Scan(&raw, &at); err != nil || raw != "18446744073709551615" {
		t.Fatal("read did not return latest exact stored version", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	err := db.QueryRow(cancelled, providerInfoMetadataSQL("oauth_rp"), providerInfoMetadataArgs(selected)...).Scan(&raw, &at)
	if !errors.Is(providerInfoReadError(cancelled, err), context.Canceled) {
		t.Fatal("metadata read lost cancellation")
	}
}
