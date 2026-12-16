//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// This complete stored OAuth session proves native primary admission and CSRF,
// not provider callback issuance. It uses the native owner's closed projection.
func preferenceOAuthWriteCredentials(t *testing.T, ctx context.Context, pool *database.Pool, c PreferenceStoreConfig, password PreferenceCredentials) PreferenceCredentials {
	t.Helper()
	reader, err := sessionpg.NewSessionService(pool, c.Session)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(password.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := reader.Get(ctx, session.GetRequest{TenantID: "locale-tenant", Credential: credential})
	if err != nil || !observed.Authenticated {
		t.Fatal("native password fixture unavailable", err)
	}
	accounts := kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 32}
	for _, source := range []migrations.Source{accounts, mfapg.MigrationSource{Version: 33}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if step.Version() >= 32 {
				preferenceExec(t, ctx, pool, step.UpSQL())
			}
		}
	}
	preferenceExec(t, ctx, pool, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('01',16),'hex'),'locale-tenant','identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('01',16),'hex'),'locale-tenant','identity.password.signup');
INSERT INTO identity_mfa.factor_authorities VALUES('locale-tenant','locale-user',1,0,decode(repeat('01',16),'hex'),'identity.password.signup');
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES('locale-tenant','locale-user','oauth-provider',3,'identity/oauth',1,true);
WITH a AS (SELECT 'oidc'::text AS provider,'https://issuer.example'::text AS issuer,'opaque-subject'::text AS subject)
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
SELECT 'locale-tenant','locale-user','oauth-account',provider,issuer,subject,sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,true FROM a;
INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES('locale-tenant','locale-user','oauth-provider','oauth-account')`)
	spec, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	token, err = session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	spec.Lookup, err = token.Digest(c.Session.Validation.LookupKeys[0], string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	spec.SessionID = "locale-oauth-session"
	spec.Authentication.Proof.Method = "oauth"
	spec.Authentication.CredentialID = "oauth-provider"
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sessionpg.SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	factor, err := mfapg.FactorAuthorityKey(spec.TenantID, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	vector.Session = session.AuthorityBinding{ScopeKey: keys.Session, Version: 1}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factor, Version: 1}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := csrfToken.Digest(c.CSRFKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithCSRF(spec, csrf)
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := spec.Remember.Bindings()
	csrfSpec, _ := csrf.Bindings()
	payload, err := json.Marshal(struct {
		Schema                   uint32
		SessionID, FamilyID      string
		TenantID                 identity.TenantID
		UserID                   identity.UserID
		Audience                 string
		Version, FamilyVersion   uint64
		Remember                 session.RememberPolicySpec
		Authority                session.AuthoritySnapshotSpec
		Lookup                   session.TokenDigest
		Authentication           session.AuthenticationMetadata
		IssuedAt, LastActivityAt time.Time
		CSRF                     *session.CSRFStateSpec
	}{2, spec.SessionID, spec.FamilyID, spec.TenantID, spec.UserID, spec.Audience, spec.Version, spec.FamilyVersion, rp, vector, spec.Lookup, spec.Authentication, spec.IssuedAt, spec.LastActivityAt, &csrfSpec})
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(c.Clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO locale_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8)`, string(spec.TenantID), spec.SessionID, string(spec.UserID), spec.FamilyID, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], lifetime.ExpiresAt.Format("2006-01-02T15:04:05.000000000Z"), payload); err != nil {
		t.Fatal(err)
	}
	profile := c.Session.Profile
	profile.AuthenticationMethod, profile.CredentialKind, profile.CredentialOwner = "oauth", identity.CredentialProvider, "identity/oauth"
	native, err := sessionpg.NewSingleFactorSessionService(pool, sessionpg.SingleFactorSessionServiceConfig{Repository: c.Session.Repository, Validation: c.Session.Validation, Admission: sessionpg.SingleFactorSessionAdmissionConfig{OAuth: &profile}})
	if err != nil {
		t.Fatal(err)
	}
	credential, err = session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := native.Get(ctx, session.GetRequest{TenantID: spec.TenantID, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(c.Clock.Now()) != nil {
		t.Fatal("complete stored OAuth fixture was not admitted by native owner", err)
	}
	return PreferenceCredentials{Bearer: authentication.NewBearerCredential(wire), CSRF: csrfToken}
}
