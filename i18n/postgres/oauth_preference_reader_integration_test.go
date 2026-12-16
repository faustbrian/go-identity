//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// The complete stored OAuth session exercises native primary admission, not
// provider callback issuance. No password authority is selected by this reader.
func TestOAuthPreferenceReaderUsesNativeScopedReadOnlyAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, c, password := preferenceFixture(t, ctx)
	bearer := preferenceOAuthStoredSession(t, ctx, pool, c, password)
	profile := c.Session.Profile
	profile.AuthenticationMethod, profile.CredentialKind, profile.CredentialOwner = "oauth", identity.CredentialProvider, "identity/oauth"
	config := OAuthPreferenceReaderConfig{Session: sessionpg.SessionServiceConfig{Repository: c.Session.Repository, Validation: c.Session.Validation, Profile: profile}, Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second}
	reader, err := NewOAuthPreferenceReader(pool, config)
	if err != nil {
		t.Fatal("construct native OAuth-only reader", err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM locale_sessions.sessions WHERE session_id='locale-oauth-session'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceNotFoundError)) {
		t.Fatal("OAuth reader did not disclose exact absence", err)
	}
	assertExpired := func(t *testing.T) {
		t.Helper()
		changed := config
		now := c.Clock.Now()
		changed.Session.Validation.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now}}
		deadline := now.Add(20*time.Second - c.Session.Validation.ClockUncertainty)
		changed.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now, now, deadline}}
		current, err := NewOAuthPreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("lookup disclosed a result at the original exclusive deadline", err)
		}
	}
	t.Run("original deadline with absence", assertExpired)
	writer, err := NewPreferenceStore(pool, c, password)
	if err != nil {
		t.Fatal(err)
	}
	want, err := writer.SetPreference(ctx, i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"})
	if err != nil {
		t.Fatal("persist original authenticated preference", err)
	}
	if got, err := reader.Read(ctx, bearer, key); err != nil || got != want {
		t.Fatal("OAuth reader did not return exact saved preference", err)
	}
	t.Run("original deadline with preference", assertExpired)
	t.Run("reconstructed reader", func(t *testing.T) {
		restarted, err := NewOAuthPreferenceReader(pool, config)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := restarted.Read(ctx, bearer, key); err != nil || got != want {
			t.Fatal("reconstructed reader lost durable preference", err)
		}
	})
	t.Run("password is unselected", func(t *testing.T) {
		if got, err := reader.Read(ctx, password.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("OAuth-only reader fell back to password", err)
		}
	})
	t.Run("password credential is not OAuth authority", func(t *testing.T) {
		preferenceExec(t, ctx, pool, `UPDATE identity.credential_references SET enabled=false WHERE credential_id='password'`)
		defer preferenceExec(t, ctx, pool, `UPDATE identity.credential_references SET enabled=true WHERE credential_id='password'`)
		if got, err := reader.Read(ctx, bearer, key); err != nil || got != want {
			t.Fatal("OAuth locale depended on a password credential", err)
		}
	})
	for name, invalidate := range map[string]func(*OAuthPreferenceReaderConfig){
		"missing policy":     func(c *OAuthPreferenceReaderConfig) { c.Authorization = nil },
		"missing clock":      func(c *OAuthPreferenceReaderConfig) { c.Clock = nil },
		"missing revision":   func(c *OAuthPreferenceReaderConfig) { c.PolicyVersion = 0 },
		"unbounded duration": func(c *OAuthPreferenceReaderConfig) { c.MaximumDuration = 0 },
		"excessive duration": func(c *OAuthPreferenceReaderConfig) { c.MaximumDuration = 6 * time.Second },
		"password method":    func(c *OAuthPreferenceReaderConfig) { c.Session.Profile.AuthenticationMethod = "password" },
		"password owner":     func(c *OAuthPreferenceReaderConfig) { c.Session.Profile.CredentialOwner = "identity/password" },
		"password kind":      func(c *OAuthPreferenceReaderConfig) { c.Session.Profile.CredentialKind = identity.CredentialPassword },
		"foreign audience":   func(c *OAuthPreferenceReaderConfig) { c.Session.Profile.Audience = "foreign" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := config
			invalidate(&invalid)
			if got, err := NewOAuthPreferenceReader(pool, invalid); got != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
				t.Fatal("invalid OAuth-only composition accepted", err)
			}
		})
	}
	for name, target := range map[string]i18n.PreferenceKey{"foreign tenant": {TenantID: "foreign", SubjectID: key.SubjectID}, "foreign subject": {TenantID: key.TenantID, SubjectID: "foreign"}, "invalid key": {}} {
		t.Run(name, func(t *testing.T) {
			if got, err := reader.Read(ctx, bearer, target); got != (i18n.Preference{}) || err == nil {
				t.Fatal("foreign or invalid scope disclosed preference", err)
			}
		})
	}
	t.Run("canceled caller", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		stop()
		if got, err := reader.Read(canceled, bearer, key); got != (i18n.Preference{}) || !errors.Is(err, context.Canceled) {
			t.Fatal("canceled caller disclosed preference", err)
		}
	})
	t.Run("nil context", func(t *testing.T) {
		if got, err := reader.Read(nil, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceInputError)) {
			t.Fatal("nil context reached native read", err)
		}
	})
	t.Run("malformed bearer", func(t *testing.T) {
		if got, err := reader.Read(ctx, authentication.NewBearerCredential("invalid"), key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("malformed bearer disclosed preference", err)
		}
	})
	t.Run("policy revision mismatch", func(t *testing.T) {
		changed := config
		changed.PolicyVersion++
		current, err := NewOAuthPreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Read(ctx, bearer, key); got != (i18n.Preference{}) || err == nil {
			t.Fatal("stale policy revision disclosed preference", err)
		}
	})
	for name, change := range map[string]struct{ deny, reset string }{
		"session":              {`UPDATE locale_sessions.sessions SET state='revoked' WHERE session_id='locale-oauth-session'`, `UPDATE locale_sessions.sessions SET state='active' WHERE session_id='locale-oauth-session'`},
		"family":               {`UPDATE locale_sessions.families SET version=2 WHERE family_id='locale-family'`, `UPDATE locale_sessions.families SET version=1 WHERE family_id='locale-family'`},
		"original credential":  {`UPDATE identity.credential_references SET enabled=false WHERE credential_id='oauth-provider'`, `UPDATE identity.credential_references SET enabled=true WHERE credential_id='oauth-provider'`},
		"original account":     {`UPDATE identity.accounts SET linked=false`, `UPDATE identity.accounts SET linked=true`},
		"original association": {`DELETE FROM identity.account_credentials WHERE credential_id='oauth-provider'`, `INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES('locale-tenant','locale-user','oauth-provider','oauth-account')`},
		"expired credential":   {`UPDATE identity.credential_references SET expires_at=clock_timestamp()-interval '1 second' WHERE credential_id='oauth-provider'`, `UPDATE identity.credential_references SET expires_at=NULL WHERE credential_id='oauth-provider'`},
		"global authority":     {`UPDATE identity.global_authorities SET version=2`, `UPDATE identity.global_authorities SET version=1`},
		"tenant authority":     {`UPDATE identity.tenant_authorities SET enabled=false`, `UPDATE identity.tenant_authorities SET enabled=true`},
		"factor generation":    {`UPDATE identity_mfa.factor_authorities SET version=2`, `UPDATE identity_mfa.factor_authorities SET version=1`},
		"factor enrolled":      {`UPDATE identity_mfa.factor_authorities SET active_factors=1`, `UPDATE identity_mfa.factor_authorities SET active_factors=0`},
		"credential epoch":     {`UPDATE identity.users SET credential_version=2`, `UPDATE identity.users SET credential_version=1`},
		"identifier epoch":     {`UPDATE identity.users SET identifier_version=2`, `UPDATE identity.users SET identifier_version=1`},
		"policy authority":     {`UPDATE authorization_subject_authorities SET version=2`, `UPDATE authorization_subject_authorities SET version=1`},
		"user":                 {`UPDATE identity.users SET status='deleted'`, `UPDATE identity.users SET status='active'`},
		"closed preference":    {`UPDATE identity_i18n.preferences SET closed=true`, `UPDATE identity_i18n.preferences SET closed=false`},
	} {
		t.Run(name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, change.deny)
			defer preferenceExec(t, ctx, pool, change.reset)
			if got, err := reader.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("withdrawn original OAuth authority disclosed preference", err)
			}
		})
	}
	var after string
	var updates, audits, outbox int
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text,(SELECT count(*) FROM identity_i18n.preference_updates),(SELECT count(*) FROM preference_test_audits),(SELECT count(*) FROM preference_test_outbox) FROM locale_sessions.sessions WHERE session_id='locale-oauth-session'`).Scan(&after, &updates, &audits, &outbox); err != nil || after != before || updates != 1 || audits != 1 || outbox != 1 {
		t.Fatal("read modified original session or preference history", err)
	}
}

func preferenceOAuthStoredSession(t *testing.T, ctx context.Context, pool *database.Pool, c PreferenceStoreConfig, password PreferenceCredentials) authentication.BearerCredential {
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
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := spec.Remember.Bindings()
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
	}{1, spec.SessionID, spec.FamilyID, spec.TenantID, spec.UserID, spec.Audience, spec.Version, spec.FamilyVersion, rp, vector, spec.Lookup, spec.Authentication, spec.IssuedAt, spec.LastActivityAt})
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
	return authentication.NewBearerCredential(wire)
}
