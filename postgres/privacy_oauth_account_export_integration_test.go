//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
)

// Seed real relations, not contributor output. OAuth and SSO deliberately use
// the same provider label so the owning credential must classify the account.
// The positive has two disabled OAuth credentials but is still linked, and
// has no creation time to export.
func seedPrivacyOAuthPortableAccountFixture(t *testing.T, ctx context.Context, pool *database.Pool, primary string) {
	t.Helper()
	accounts := []string{"portable-oauth-owned", "portable-sso", "portable-oauth-unassociated", "portable-oauth-unlinked", "portable-oauth-foreign"}
	credentials := []string{"portable-oauth-disabled", "portable-oauth-second", "portable-sso-owner", "portable-oauth-unlinked-owner", "portable-oauth-foreign-owner"}
	_, err := pool.Raw().Exec(ctx, `WITH fixture(tenant_id,user_id,account_id,provider,issuer,subject,linked) AS (VALUES
($1::text,$1::text,$2::text,'oidc-portable','https://private.example.test','exact-private-provider-subject',true),
($1,$1,$3,'oidc-portable','https://sso-issuer.example.test','enterprise-private-subject',true),
($1,$1,$4,'oidc-portable','https://unassociated-issuer.example.test','unassociated-private-subject',true),
($1,$1,$5,'oidc-portable','https://unlinked-issuer.example.test','unlinked-private-subject',false),
('imported','01ARZ3NDEKTSV4RRFFQ69G5FAV',$6,'oidc-portable','https://foreign-issuer.example.test','foreign-private-subject',true))
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
SELECT tenant_id,user_id,account_id,provider,issuer,subject,
 sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),
 1,1,linked FROM fixture`, primary, accounts[0], accounts[1], accounts[2], accounts[3], accounts[4])
	if err != nil {
		t.Fatal("seed scoped linked account rows", err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		for _, statement := range []struct {
			query string
			ids   []string
		}{
			{`DELETE FROM identity.account_credentials WHERE credential_id=ANY($1::text[])`, credentials},
			{`DELETE FROM identity.credential_references WHERE credential_id=ANY($1::text[])`, credentials},
			{`DELETE FROM identity.accounts WHERE account_id=ANY($1::text[])`, accounts},
		} {
			if _, err := pool.Raw().Exec(cleanup, statement.query, statement.ids); err != nil {
				t.Error("clean up owned portable account fixtures", err)
			}
		}
	})
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
VALUES ($1,$1,$2,3,'identity/oauth',1,false),($1,$1,$3,3,'identity/oauth',1,false),($1,$1,$4,3,'sso',1,true),
($1,$1,$5,3,'identity/oauth',1,false),('imported','01ARZ3NDEKTSV4RRFFQ69G5FAV',$6,3,'identity/oauth',1,true)`,
		primary, credentials[0], credentials[1], credentials[2], credentials[3], credentials[4]); err != nil {
		t.Fatal("seed native credential ownership", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id)
VALUES ($1,$1,$2,$3),($1,$1,$4,$3),($1,$1,$5,$6),($1,$1,$7,$8),('imported','01ARZ3NDEKTSV4RRFFQ69G5FAV',$9,$10)`,
		primary, credentials[0], accounts[0], credentials[1], credentials[2], accounts[1], credentials[3], accounts[3], credentials[4], accounts[4]); err != nil {
		t.Fatal("associate exact scoped account and credential owners", err)
	}
}
