//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	policy "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// The identity/oauth logout-start effect inside the actual coordinator: it
// revokes exactly the original oauth session with its CSRF, fences the
// original factor generation, retains every earlier logout purpose and votes
// from the retained journal without replaying the revocation.
func TestOAuthLogoutEffectRevokesOnlyTheOriginalSessionWithCSRF(t *testing.T) {
	assertOAuthLogoutEffect(t, enterpriseLogoutSessionTestProfile{
		method: "oauth", auditAction: "identity.oauth.start_logout", operation: kernel.OAuthLogoutStartOperation(), descriptor: kernel.OAuthLogoutStartDescriptor(), fields: OAuthLogoutFields,
		effect: func(f ssoSessionAccessFixture) (enterpriseLogoutSessionEffect, error) {
			return NewOAuthLogoutEffect(f.repository, f.profile)
		},
		history: func(ctx context.Context, schema, previous string) ([]migrations.Migration, error) {
			return (OAuthLogoutMigrationSource{Schema: schema, Version: 100, ValidationVersion: 101, PreviousConstraint: previous}).Load(ctx)
		},
	})
}

func assertOAuthLogoutEffect(t *testing.T, profile enterpriseLogoutSessionTestProfile) {
	t.Helper()
	modes := []string{"wrong-csrf", "late-factor-generation", "commit", "commit-with-issuer-predecessor", "commit-with-admin-predecessor", "commit-with-enterprise-predecessors", "recover-absent", "recover-matching", "recover-mismatch"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			f := newOAuthLogoutSessionFixture(t)
			predecessor := "session_revocations_purpose_check"
			if mode == "commit-with-issuer-predecessor" {
				issuerHistory, err := (OIDCEndSessionMigrationSource{Schema: f.repository.Schema, Version: 99}).Load(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.pool.Raw().Exec(f.ctx, issuerHistory[0].UpSQL()); err != nil {
					t.Fatal("install previous issuer logout purpose", err)
				}
				predecessor = "session_revocations_purpose_oidc_v1"
			}
			if mode == "commit-with-admin-predecessor" {
				// The administrative expansion retains the base name; the
				// oauth expansion then selects it with an empty selector.
				admin, err := (AdminRevokeMigrationSource{Schema: f.repository.Schema, Version: 96, ValidationVersion: 97, PreviousConstraint: predecessor}).Load(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range admin {
					if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
						t.Fatal("install the administrative revocation purpose", err)
					}
				}
				predecessor = ""
			}
			if mode == "commit-with-enterprise-predecessors" {
				oidc, err := (SSOOIDCLogoutMigrationSource{Schema: f.repository.Schema, Version: 94, ValidationVersion: 95, PreviousConstraint: predecessor}).Load(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				saml, err := (SSOSAMLLogoutStartMigrationSource{Schema: f.repository.Schema, Version: 96, ValidationVersion: 97, PreviousConstraint: ssoOIDCLogoutRevocationConstraint}).Load(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range append(oidc, saml...) {
					if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
						t.Fatal("install the enterprise logout purposes", err)
					}
				}
				predecessor = ssoSAMLLogoutStartRevocationConstraint
			}
			var priorJournalPurpose string
			if strings.HasPrefix(mode, "commit") {
				priorJournalPurpose = "identity.session.revoke-one"
				if mode == "commit-with-issuer-predecessor" {
					priorJournalPurpose = "identity.oauth-server.end-session"
				}
				seedOAuthLogoutPredecessorJournal(t, f, priorJournalPurpose)
			}
			history, err := profile.history(f.ctx, f.repository.Schema, predecessor)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range history {
				if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
					t.Fatal("install logout-specific journal purpose", err)
				}
			}
			if priorJournalPurpose != "" {
				var original bool
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT purpose=$1 AND before_version=5 AND after_version=6
				 AND binding_digest=decode(repeat('02',32),'hex') AND record_digest=decode(repeat('03',32),'hex')
				 FROM session_store.session_revocations WHERE tenant_id='guest-tenant' AND session_id='earlier-session'`, priorJournalPurpose).Scan(&original); err != nil || !original {
					t.Fatal("upgrading retained history changed the original revocation", err)
				}
			}
			observed, err := f.reader.Get(f.ctx, f.request)
			if err != nil || !observed.Authenticated {
				t.Fatal("admit actual original session", err)
			}
			s, _ := observed.Session.Bindings()
			fields, err := profile.fields(observed.Session, observed.ValidUntil().Truncate(time.Microsecond))
			if err != nil {
				t.Fatal("freeze original provider session and cutoff", err)
			}
			op := profile.operation
			b := revokeBinding()
			b.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			b.TenantID, b.UserID, b.ActorID, b.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
			b.ActorKind, b.OperationID, b.SchemaID, b.SchemaVersion = authorization.SubjectUser, op.OperationID, op.SchemaID, op.SchemaVersion
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
			if err != nil {
				t.Fatal(err)
			}
			effect, err := profile.effect(f)
			if err != nil {
				t.Fatal(err)
			}
			p := &enterpriseLogoutEffectTestOwner{effect: effect, profile: profile, command: command, csrf: f.csrf, key: f.csrfKey, source: observed.Session,
				advanceMFA: mode == "late-factor-generation"}
			if mode == "wrong-csrf" {
				p.csrf, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			}
			coordinator, plan := prepareEnterpriseLogoutEffectTest(t, f, p, b, op, s.Version)
			reservation, _, err := coordinator.ReserveCommand(f.ctx, b, command, plan)
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(mode, "recover-") {
				assertEnterpriseLogoutEffectRecovery(t, f, p, coordinator, b, s.Version, mode)
				return
			}
			w, err := coordinator.Begin(f.ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			defer coordinator.Abort(w, identity.UnavailableError{})
			candidate, applyErr := coordinator.ApplyFeature(f.ctx, w, command)
			var terminal identity.CommandResult
			if applyErr != nil {
				terminal, err = coordinator.Abort(w, applyErr)
			} else {
				terminal, err = coordinator.Commit(w, candidate)
			}
			committed := strings.HasPrefix(mode, "commit")
			if p.applied != (mode != "wrong-csrf") || (terminal.Outcome == identity.CommitOutcomeCommitted) != committed || committed && err != nil {
				t.Fatal("logout accepted wrong authority or lost the original effect", terminal.Outcome, applyErr, err)
			}
			observed, err = f.reader.Get(f.ctx, f.request)
			if committed && observed.Authenticated || !committed && (err != nil || !observed.Authenticated) {
				t.Fatal("cookie validity does not match durable outcome", err)
			}
			var revocations, audits, lifecycleEvents int
			var familyState string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
			 (SELECT count(*) FROM session_store.session_revocations WHERE tenant_id=$1 AND session_id=$2 AND purpose=$3),
			 (SELECT state FROM session_store.families WHERE tenant_id=$1 AND family_id=$4),
			 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$5 AND r.outcome=$6),
			 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$5)`, string(s.TenantID), s.SessionID, op.OperationID, s.FamilyID,
				mustCommandBytes(t, b.CommandID), int64(audit.OutcomeSucceeded)).Scan(&revocations, &familyState, &audits, &lifecycleEvents); err != nil {
				t.Fatal(err)
			}
			want := 0
			if committed {
				want = 1
			}
			if familyState != "active" || revocations != want || audits != want || lifecycleEvents != want {
				t.Fatal("unexpected revocation scope or non-atomic evidence", familyState, revocations, audits, lifecycleEvents)
			}
		})
	}
}

func seedOAuthLogoutPredecessorJournal(t *testing.T, f ssoSessionAccessFixture, purpose string) {
	t.Helper()
	for _, query := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('03',16),'hex'),'guest-tenant',$1,decode(repeat('01',32),'hex'),1,decode('01','hex'))`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('03',16),'hex'),'guest-tenant',$1)`,
		`INSERT INTO session_store.session_revocations(tenant_id,command_id,purpose,user_id,session_id,before_version,after_version,binding_digest,record_digest) VALUES('guest-tenant',decode(repeat('03',16),'hex'),$1,'social-user','earlier-session',5,6,decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'))`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, query, purpose); err != nil {
			t.Fatal("seed a retained native revocation before migration", err)
		}
	}
}

func newOAuthLogoutSessionFixture(t *testing.T) ssoSessionAccessFixture {
	t.Helper()
	ctx, pool, _ := anonymousSessionDatabase(t)
	accountHistory, err := (kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 30}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range accountHistory {
		if step.Version() >= 30 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("actual linked account history", err)
			}
		}
	}
	for _, source := range []migrations.Source{mfapg.MigrationSource{Version: 34}, CSRFMigrationSource{Schema: "session_store", Version: 38}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("factor and synchronizer-token history", err)
			}
		}
	}
	history, err := (RevokeOneMigrationSource{Base: RevocationMigrationSource{Base: MigrationSource{Schema: "session_store", Version: 20}, Version: 21}, Version: 39}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("terminal self-logout history", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('guest-tenant','social-user','active',1);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('01',16),'hex'),'guest-tenant','identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('01',16),'hex'),'guest-tenant','identity.password.signup');
INSERT INTO identity_mfa.factor_authorities VALUES('guest-tenant','social-user',1,0,decode(repeat('01',16),'hex'),'identity.password.signup');
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES('guest-tenant','social-user','social-credential',3,'identity/oauth',1,true);
WITH a AS (SELECT 'generic'::text AS provider,'https://issuer.example'::text AS issuer,'social-subject'::text AS subject)
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
SELECT 'guest-tenant','social-user','social-account',provider,issuer,subject,sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,true FROM a;
INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES('guest-tenant','social-user','social-credential','social-account')`); err != nil {
		t.Fatal("real identity, factor and provider link rows", err)
	}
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
	csrfKey, err := session.NewCSRFKey(7, bytes.Repeat([]byte{84}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	rawToken, tokenErr := token.Reveal()
	rawCSRF, csrfErr := csrf.Reveal()
	if tokenErr != nil || csrfErr != nil || rawToken == "" || rawCSRF == "" || rawToken == rawCSRF {
		t.Fatal("real independent token primitives did not produce opaque custody")
	}
	proofID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	spec, _ := testSession(t).Bindings()
	spec.TenantID, spec.UserID, spec.SessionID, spec.FamilyID = "guest-tenant", "social-user", "social-access", "social-family"
	spec.Version, spec.FamilyVersion, spec.IssuedAt, spec.LastActivityAt = 1, 1, now, now
	spec.Audience = profile.Audience
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: auth.Proof{ID: auth.ProofID(proofID), Tenant: string(spec.TenantID), Subject: string(spec.UserID), Method: "oauth", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: profile.Audience, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "social-credential", CredentialVersion: 1}
	spec.Lookup, err = token.Digest(key, string(spec.TenantID))
	if err != nil {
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
	csrfState, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithCSRF(spec, csrfState)
	if err != nil {
		t.Fatal(err)
	}
	wire, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(spec.TenantID), spec.FamilyID, string(spec.UserID), now.Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8::jsonb)`, string(spec.TenantID), spec.SessionID, string(spec.UserID), spec.FamilyID, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, wire); err != nil {
		t.Fatal("actual opaque session persistence", err)
	}
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	validation := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: profile.Audience, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}
	social := profile
	reader, err := NewSelectedSessionService(pool, SelectedSessionServiceConfig{Repository: config, Validation: validation, Admission: SelectedSessionAdmissionConfig{SingleFactor: SingleFactorSessionAdmissionConfig{OAuth: &social}}})
	if err != nil {
		t.Fatal("explicit identity/oauth session reader", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	return ssoSessionAccessFixture{ctx: ctx, pool: pool, profile: profile, repository: config, validation: validation, reader: reader, csrfKey: csrfKey, request: session.GetRequest{TenantID: spec.TenantID, Credential: credential}, csrf: csrf, record: record}
}

// Regression: the ordinary cookie revoke-one of an identity/oauth session is
// unchanged by the logout-start dispatch; it still commits through the
// existing known-empty factor guard.
func TestOAuthSessionCookieRevokeOneStillCommits(t *testing.T) {
	f := newOAuthLogoutSessionFixture(t)
	for _, step := range mustLoad(t, OAuthLogoutMigrationSource{Schema: f.repository.Schema, Version: 100, ValidationVersion: 101}) {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install the oauth logout purpose beside revoke-one", err)
		}
	}
	caller, err := f.reader.Get(f.ctx, f.request)
	if err != nil || !caller.Authenticated {
		t.Fatal("admit actual original session", err)
	}
	spec, _ := caller.Session.Bindings()
	password := f.profile
	password.AuthenticationMethod, password.CredentialKind, password.CredentialOwner = "password", identity.CredentialPassword, "identity/password"
	social := f.profile
	execution := IssueExecutorConfig{Repository: f.repository, Profile: IssueAdmissionConfig(password), Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: revokeQueryPolicy{}, Clock: clock.System{}, PolicyID: revokeBinding().PolicyID, PolicyVersion: 1, AuditRetentionVersion: 1}
	executor, err := NewCookieRevokeOneExecutor(f.pool, RevokeOneExecutorConfig{Execution: execution, Sessions: f.reader, Admission: &SingleFactorSessionAdmissionConfig{Verified: &password, OAuth: &social}}, []session.CSRFKey{f.csrfKey})
	if err != nil {
		t.Fatal(err)
	}
	b := revokeBinding()
	op := session.RevokeOneOperation()
	b.OperationID, b.SchemaID, b.RecordID = op.OperationID, op.SchemaID, spec.SessionID
	b.TenantID, b.UserID, b.ActorID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID)
	b.CommandID, _ = identity.NewCommandID()
	command, err := session.NewRevokeOneCommand(b, caller.Session)
	if err != nil {
		t.Fatal(err)
	}
	request, err := f.reader.PrepareRevokeOneWithCSRF(caller, command, f.csrf, f.csrfKey)
	if err != nil {
		t.Fatal(err)
	}
	result, err := executor.ExecuteRevokeOneWithCSRF(f.ctx, request)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("ordinary revoke-one of an oauth session no longer commits", result.Outcome, err)
	}
	if after, err := f.reader.Get(f.ctx, f.request); err != nil || after.Authenticated {
		t.Fatal("revoked oauth session still authenticates", err)
	}
	var purpose string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT purpose FROM session_store.session_revocations WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID).Scan(&purpose); err != nil || purpose != op.OperationID {
		t.Fatal("revoke-one journal purpose changed", purpose, err)
	}
}

func mustLoad(t *testing.T, source migrations.Source) []migrations.Migration {
	t.Helper()
	history, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return history
}

// An OAuth MFA session logs out only through the explicit MFA selection,
// guarded by its linked provider credential and recorded factor: the
// single-factor effect refuses it, and a factor generation that moves before
// the final check aborts the logout without effects.
func TestOAuthLogoutEffectRevokesOAuthMFASessions(t *testing.T) {
	for _, mode := range []string{"commit", "single-factor-effect", "late-factor-generation", "unlinked-account", "factor-before-apply", "unlink-at-check"} {
		t.Run(mode, func(t *testing.T) {
			f := newOAuthMFASessionFixture(t)
			history, err := (OAuthLogoutMigrationSource{Schema: f.repository.Schema, Version: 100, ValidationVersion: 101, PreviousConstraint: "session_revocations_purpose_check"}).Load(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range history {
				if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
					t.Fatal("install the oauth logout purpose", err)
				}
			}
			observed, err := f.reader.Get(f.ctx, f.request)
			if err != nil || !observed.Authenticated {
				t.Fatal("admit the actual OAuth MFA session", err)
			}
			s, _ := observed.Session.Bindings()
			fields, err := OAuthLogoutFields(observed.Session, observed.ValidUntil().Truncate(time.Microsecond))
			if err != nil {
				t.Fatal("freeze the OAuth MFA session and cutoff", err)
			}
			op := kernel.OAuthLogoutStartOperation()
			b := revokeBinding()
			if b.CommandID, err = identity.NewCommandID(); err != nil {
				t.Fatal(err)
			}
			b.TenantID, b.UserID, b.ActorID, b.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
			b.ActorKind, b.OperationID, b.SchemaID, b.SchemaVersion = authorization.SubjectUser, op.OperationID, op.SchemaID, op.SchemaVersion
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
			if err != nil {
				t.Fatal(err)
			}
			effect, err := NewOAuthLogoutEffectWithMFA(f.repository, f.profile)
			if mode == "single-factor-effect" {
				effect, err = NewOAuthLogoutEffect(f.repository, f.profile)
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "unlinked-account" {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.accounts SET linked=false WHERE tenant_id='guest-tenant' AND account_id='social-account'`); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "factor-before-apply" {
				// The session was read under the original epoch; an active
				// factor moves before the logout Work applies.
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id='guest-tenant' AND user_id='social-user' AND active_factors>0`); err != nil {
					t.Fatal(err)
				}
			}
			profile := enterpriseLogoutSessionTestProfile{method: "oauth", auditAction: "identity.oauth.start_logout", operation: op, descriptor: kernel.OAuthLogoutStartDescriptor(), fields: OAuthLogoutFields}
			p := &enterpriseLogoutEffectTestOwner{effect: effect, profile: profile, command: command, csrf: f.csrf, key: f.csrfKey, source: observed.Session, advanceEnrolledMFA: mode == "late-factor-generation", unlinkProvider: mode == "unlink-at-check"}
			coordinator, plan := prepareEnterpriseLogoutEffectTest(t, f, p, b, op, s.Version)
			reservation, _, err := coordinator.ReserveCommand(f.ctx, b, command, plan)
			if err != nil {
				t.Fatal(err)
			}
			w, err := coordinator.Begin(f.ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			//glippy:ignore discarded-error -- safety net for early returns; after Commit it only reports closed Work.
			defer coordinator.Abort(w, identity.UnavailableError{})
			candidate, applyErr := coordinator.ApplyFeature(f.ctx, w, command)
			var terminal identity.CommandResult
			if applyErr != nil {
				terminal, err = coordinator.Abort(w, applyErr)
			} else {
				terminal, err = coordinator.Commit(w, candidate)
			}
			committed := mode == "commit"
			if (terminal.Outcome == identity.CommitOutcomeCommitted) != committed || committed && err != nil {
				t.Fatal("OAuth MFA logout outcome wrong", mode, terminal.Outcome, applyErr, err)
			}
			if !committed {
				// Every refusal is a definite authority denial, never an
				// unknown or unavailable outcome.
				if terminal.Outcome != identity.CommitOutcomeNotCommitted || !errors.As(err, new(identity.ForbiddenError)) {
					t.Fatal("OAuth MFA logout refusal was not Forbidden", mode, terminal.Outcome, applyErr, err)
				}
			}
			var revocations int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM session_store.session_revocations WHERE tenant_id=$1 AND session_id=$2 AND purpose=$3`, string(s.TenantID), s.SessionID, op.OperationID).Scan(&revocations); err != nil {
				t.Fatal(err)
			}
			if want := map[bool]int{true: 1, false: 0}[committed]; revocations != want {
				t.Fatal("unexpected revocation effects", mode, revocations)
			}
		})
	}
}
