//go:build integration

package postgres

import (
	"bytes"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	policy "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Reading an OAuth MFA session: the explicit OAuthMFA selection admits it
// under the linked provider credential and its recorded factor; any later
// factor epoch bump (another enrolment, recovery regeneration, an admin
// reset) makes it unauthenticated, as for every other MFA primary.
// newOAuthMFASessionFixture installs the session record chain with the
// OAuth MFA expansion and the self-logout history, an enrolled TOTP factor,
// a linked provider account and one CSRF-bearing OAuth MFA session. Its
// reader selects OAuthMFA.
func newOAuthMFASessionFixture(t *testing.T) ssoSessionAccessFixture {
	t.Helper()
	ctx, pool, _ := anonymousSessionDatabase(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, sql, args...); err != nil {
			t.Fatal(sql, err)
		}
	}
	install := func(source migrations.Source, from migrations.Version) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if step.Version() >= from {
				exec(step.UpSQL())
			}
		}
	}
	install(kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 30}, 30)
	install(mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 34}, Version: 35}, Version: 36}, 34)
	const schema = "session_store"
	for _, source := range []migrations.Source{
		CSRFMigrationSource{Schema: schema, Version: 38},
		OTPMigrationSource{Schema: schema, Version: 39},
		CredentialContinuationMigrationSource{Schema: schema, Version: 40},
		MagicLinkMigrationSource{Schema: schema, Version: 41},
		MFAMigrationSource{Schema: schema, Version: 42},
		PasswordMFAMigrationSource{Schema: schema, Version: 43},
		MFARecoveryMigrationSource{Schema: schema, Version: 44},
		MFAOTPRecordMigrationSource{Schema: schema, Version: 45},
		OAuthMFAMigrationSource{Schema: schema, Version: 46, ValidationVersion: 47},
	} {
		install(source, 0)
	}
	revocation, err := (RevokeOneMigrationSource{Base: RevocationMigrationSource{Base: MigrationSource{Schema: schema, Version: 20}, Version: 21}, Version: 48}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(revocation[len(revocation)-1].UpSQL())
	if err := RequireOAuthMFASessionSchema(ctx, pool, schema); err != nil {
		t.Fatal("OAuth MFA session schema not ready", err)
	}
	exec(`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('guest-tenant','social-user','active',1);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('01',16),'hex'),'guest-tenant','identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('01',16),'hex'),'guest-tenant','identity.password.signup');
INSERT INTO identity_mfa.factor_authorities VALUES('guest-tenant','social-user',1,1,decode(repeat('01',16),'hex'),'identity.password.signup');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('02',16),'hex'),'guest-tenant','identity.mfa.enable',decode(repeat('02',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('02',16),'hex'),'guest-tenant','identity.mfa.enable');
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at) VALUES('guest-tenant','social-user','AwMDAwMDAwMDAwMDAwMDAw',2,1,1,'SHA1',6,30,1,'fixture',decode(repeat('01',64),'hex'),decode(repeat('02',16),'hex'),'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',clock_timestamp());
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES('guest-tenant','social-user','social-credential',3,'identity/oauth',1,true);
WITH a AS (SELECT 'generic'::text AS provider,'https://issuer.example'::text AS issuer,'social-subject'::text AS subject)
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
SELECT 'guest-tenant','social-user','social-account',provider,issuer,subject,sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,true FROM a;
INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES('guest-tenant','social-user','social-credential','social-account')`)
	profile := IdentifierAdmissionConfig{GlobalAuthorityID: "guest-deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}
	scope := policy.AuthorityScope{TenantID: "guest-tenant", PolicyNamespace: "users", SubjectID: "social-user"}
	if _, err := policy.InitializeAuthority(ctx, pool.Raw(), scope, time.Second); err != nil {
		t.Fatal(err)
	}
	installSSOOIDCSessionAccessEffects(t, ctx, pool)
	key, err := session.NewDigestKey(1, bytes.Repeat([]byte{83}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	signin, _ := identity.NewCommandID()
	completion, _ := identity.NewCommandID()
	continuation, _ := identity.NewCommandID()
	now := time.Now().UTC().Truncate(time.Microsecond)
	spec, _ := testSession(t).Bindings()
	spec.TenantID, spec.UserID, spec.SessionID, spec.FamilyID = "guest-tenant", "social-user", "social-mfa", "social-mfa-family"
	spec.Version, spec.FamilyVersion, spec.IssuedAt, spec.LastActivityAt = 1, 1, now, now
	spec.Audience = profile.Audience
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: auth.Proof{ID: auth.ProofID(signin), Tenant: string(spec.TenantID), Subject: string(spec.UserID), Method: "oauth", Assurance: auth.AssuranceSingleFactor, Purpose: session.OAuthMFAPrimaryPurpose, Audience: profile.Audience, IssuedAt: now.Add(-2 * time.Second), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "social-credential", CredentialVersion: 1}
	if spec.Lookup, err = token.Digest(key, string(spec.TenantID)); err != nil {
		t.Fatal(err)
	}
	kernelKeys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: spec.TenantID}, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	sessionKeys, err := SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := scope.Key()
	if err != nil {
		t.Fatal(err)
	}
	factorKey, err := mfapg.FactorAuthorityKey(spec.TenantID, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	bind := func(key string, version uint64) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: key, Version: version}
	}
	spec.Authority, err = session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind(kernelKeys.Global, 1), Tenant: bind(kernelKeys.Tenant, 1), User: bind(kernelKeys.User, 1), Identifier: bind(kernelKeys.Identifier, 1), Credential: bind(kernelKeys.Credential, 1), Session: bind(sessionKeys.Session, 1), SessionFamily: bind(sessionKeys.Family, 1), Authorization: bind(policyKey, 1), Factor: session.OptionalAuthorityBinding{Present: true, Binding: bind(factorKey, 1)}})
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := spec.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: completion, PrimaryCommandID: signin, ContinuationID: continuation, ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "AwMDAwMDAwMDAwMDAwMDAw", EnrollmentVersion: 1, FactorAuthorityVersion: 1, ContinuationVersion: 1, Remember: remember, VerifiedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(7, bytes.Repeat([]byte{84}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfState, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithOAuthMFAAndCSRF(spec, factor, csrfState)
	if err != nil {
		t.Fatal(err)
	}
	wire, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(spec.TenantID), spec.FamilyID, string(spec.UserID), now.Format(storedTimeLayout))
	exec(`INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8::jsonb)`, string(spec.TenantID), spec.SessionID, string(spec.UserID), spec.FamilyID, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, wire)
	config := Config{Schema: schema, MaximumDuration: time.Second}
	validation := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: profile.Audience, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	social := profile
	reader, err := NewSelectedSessionService(pool, SelectedSessionServiceConfig{Repository: config, Validation: validation, Admission: SelectedSessionAdmissionConfig{SingleFactor: SingleFactorSessionAdmissionConfig{OAuth: &social, OAuthMFA: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return ssoSessionAccessFixture{ctx: ctx, pool: pool, profile: profile, repository: config, validation: validation, reader: reader, csrfKey: csrfKey, request: session.GetRequest{TenantID: spec.TenantID, Credential: credential}, csrf: csrf, record: record}
}

// Reading an OAuth MFA session: the explicit OAuthMFA selection admits it
// under the linked provider credential and its recorded factor; any later
// factor epoch bump (another enrolment, recovery regeneration, an admin
// reset) makes it unauthenticated, as for every other MFA primary.
func TestOAuthMFAReaderFollowsTheFactorEpoch(t *testing.T) {
	f := newOAuthMFASessionFixture(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(f.ctx, sql); err != nil {
			t.Fatal(sql, err)
		}
	}
	read := func(selection SingleFactorSessionAdmissionConfig) bool {
		t.Helper()
		reader, err := NewSelectedSessionService(f.pool, SelectedSessionServiceConfig{Repository: f.repository, Validation: f.validation, Admission: SelectedSessionAdmissionConfig{SingleFactor: selection}})
		if err != nil {
			t.Fatal(err)
		}
		caller, err := reader.Get(f.ctx, f.request)
		return err == nil && caller.Authenticated
	}
	social := f.profile
	if read(SingleFactorSessionAdmissionConfig{OAuth: &social}) {
		t.Fatal("the single-factor OAuth profile authenticated an OAuth MFA session")
	}
	selected := SingleFactorSessionAdmissionConfig{OAuth: &social, OAuthMFA: true}
	if !read(selected) {
		t.Fatal("the OAuth MFA selection did not authenticate its session")
	}
	// A factor epoch bump with the factor still active.
	exec(`UPDATE identity_mfa.factor_authorities SET version=2 WHERE tenant_id='guest-tenant' AND user_id='social-user' AND active_factors=1`)
	if read(selected) {
		t.Fatal("an OAuth MFA session stayed authenticated after its factor epoch moved")
	}
	exec(`UPDATE identity_mfa.factor_authorities SET version=1 WHERE tenant_id='guest-tenant' AND user_id='social-user'`)
	if !read(selected) {
		t.Fatal("restored factor epoch did not authenticate")
	}
	// A provider credential change: unlinking the account also denies.
	exec(`UPDATE identity.accounts SET linked=false WHERE tenant_id='guest-tenant' AND account_id='social-account'`)
	if read(selected) {
		t.Fatal("an OAuth MFA session stayed authenticated after its provider account was unlinked")
	}
}
