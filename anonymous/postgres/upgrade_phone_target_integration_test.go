//go:build integration

package anonymouspostgres_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	email "github.com/faustbrian/go-identity/email"
	password "github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
)

const phoneUpgradeSessionSchema = "phone_upgrade_sessions"
const phoneUpgradeNumber = "+12025550123"

// The existing fixture selects anonymous-only issuance. This independent native
// session history selects both login methods before the anonymous suffix, as
// required by AnonymousSigninMigrationSource's installed-predecessor contract.
func newPhoneUpgradeFixture(t *testing.T) publicAnonymousFixture {
	t.Helper()
	f := newPublicAnonymousFixture(t)
	base := sessionpg.IssueMigrationSource{Base: sessionpg.RevocationMigrationSource{Base: sessionpg.MigrationSource{Schema: phoneUpgradeSessionSchema, Version: 1}, Version: 2}, Version: 3}
	anonymousHistory := sessionpg.AnonymousSigninMigrationSource{Schema: phoneUpgradeSessionSchema, Version: 7, Predecessor: sessionpg.AnonymousAfterPassword, PhonePasswordSignin: true}
	for _, source := range []migrations.Source{
		base,
		sessionpg.OTPIssueMigrationSource{Schema: phoneUpgradeSessionSchema, Version: 4},
		sessionpg.PasswordSigninMigrationSource{Schema: phoneUpgradeSessionSchema, Version: 5},
		sessionpg.PhonePasswordSigninMigrationSource{Schema: phoneUpgradeSessionSchema, Version: 6, Predecessor: sessionpg.UsernameSigninAfterPassword},
		anonymousHistory,
		sessionpg.AnonymousDisposalMigrationSource{Schema: phoneUpgradeSessionSchema, Version: 8},
		sessionpg.AnonymousUpgradeMigrationSource{AnonymousSignin: anonymousHistory, Version: 9},
		sessionpg.PreAuthMigrationSource{Schema: phoneUpgradeSessionSchema, Version: 10},
		sessionpg.PreAuthIssueMigrationSource{Schema: phoneUpgradeSessionSchema, Version: 11},
		sessionpg.CSRFMigrationSource{Schema: phoneUpgradeSessionSchema, Version: 12},
	} {
		history, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal("combined native session history", err)
		}
		for _, step := range history {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("combined native session migration", err)
			}
		}
	}
	f.config.Sessions.Schema = phoneUpgradeSessionSchema
	var err error
	f.service, err = anonymouspg.NewSigninService(f.pool, f.config, f.keys)
	if err != nil {
		t.Fatal("combined native guest signin", err)
	}
	return f
}

func phoneUpgradeCaller(tenant identity.TenantID, action string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "public-ingress"}, Action: authorization.Action(action), Resource: authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(action)}}}
}

func issuePhoneUpgradePreAuth(t *testing.T, f publicAnonymousFixture, action, policyID string, remember session.RememberPolicy, identifierBinding [32]byte) (identity.PreAuthTransactionID, auth.BearerCredential) {
	t.Helper()
	const tenant identity.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ"
	executor, err := sessionpg.NewPreAuthIssueExecutor(f.pool, sessionpg.PreAuthIssueExecutorConfig{Repository: f.config.Sessions, Coordinator: f.config.Coordinator, Authorization: anonymousPolicy{}, Clock: f.config.Issuer.Clock, ActorID: "public-ingress", Action: action, Origin: "https://example.test", PolicyID: policyID, PolicyVersion: 1, AuditRetentionVersion: 1})
	if err != nil {
		t.Fatal("native login initiation executor", err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := session.NewPreAuthIssuer(executor, session.PreAuthIssuerConfig{ActorID: "public-ingress", Action: action, Origin: "https://example.test", PolicyID: policyID, PolicyVersion: 1, Clock: f.config.Issuer.Clock, MaximumDuration: 2 * time.Second, FlowTTL: 5 * time.Minute, LookupKey: f.config.FlowKeys[0], TokenSize: 32, Cookie: cookie})
	if err != nil {
		t.Fatal("native login initiation issuer", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.Prepare(session.PreAuthPrepareInput{CommandID: id, TenantID: tenant, CorrelationID: string(id), Remember: remember, IdentifierBinding: identifierBinding})
	if err != nil {
		t.Fatal(err)
	}
	out, err := issuer.Issue(f.ctx, prepared)
	if err != nil || out.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("native login initiation commit", err)
	}
	flow, err := out.Flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := out.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return flow.Binding.ID, auth.NewBearerCredential(wire)
}

// Only the pre-existing account, verified phone, credential and known-empty
// factor authority are fixture data. No target session, signin proof or upgrade
// proof is seeded: their native owners must create and authenticate them.
func signinPhoneUpgradeTarget(t *testing.T, f publicAnonymousFixture, remember session.RememberPolicy) anonymousUpgradeTarget {
	t.Helper()
	installUpgradeTargetHistory(t, f)
	history, err := (passwordpg.PhonePasswordSigninMigrationSource{Base: passwordpg.MigrationSource{}, Version: 13, UsernameSignin: true}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() == 13 {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("native phone signin password history", err)
			}
		}
	}
	const tenant identity.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ"
	numbers, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: f.config.Profile.GlobalAuthorityID, PolicyNamespace: "users", Audience: f.config.Profile.Audience, AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	for _, sql := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`,
		`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'password',1,'identity/password',1,true)`,
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(md5($1::text||':'||$2::text),'hex'),$1::text,'identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex'))`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(md5($1::text||':'||$2::text),'hex'),$1::text,'identity.password.signup')`,
		`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1::text,$2::text,1,0,decode(md5($1::text||':'||$2::text),'hex'),'identity.password.signup')`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, sql, string(tenant), string(upgradeTargetID)); err != nil {
			t.Fatal("pre-existing phone account fixture", err)
		}
	}
	numberProfile := numbers.Profile()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at,normalization_profile,normalization_version) VALUES($1,$2,'existing-phone','phone',$3,true,true,1,2,1,clock_timestamp(),$4,$5)`, string(tenant), string(upgradeTargetID), phoneUpgradeNumber, numberProfile.ID, int64(numberProfile.Version)); err != nil {
		t.Fatal("pre-existing verified phone fixture", err)
	}
	if _, err := authority.InitializeAuthority(f.ctx, f.pool.Raw(), authority.AuthorityScope{TenantID: authorization.TenantID(tenant), PolicyNamespace: profile.PolicyNamespace, SubjectID: authorization.SubjectID(upgradeTargetID)}, time.Second); err != nil {
		t.Fatal(err)
	}
	crypto, err := primitive.New(primitive.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	hash, err := crypto.Hash(f.ctx, []byte(upgradeFixturePassword))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash) VALUES($1,$2,'password',1,'argon2id',$3)`, string(tenant), string(upgradeTargetID), hash.String()); err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	signing, err := passwordpg.NewSigninSigningKey("phone-target-signin", private)
	if err != nil {
		t.Fatal(err)
	}
	normalization, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "unused-phone-target-email", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, MaximumBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	identifierKey := bytes.Repeat([]byte{106}, 32)
	custody := f.config.Risk
	custody.ConfigurationID = "phone-target-signin-risk"
	verifier := password.VerifierConfig{Primitive: crypto, MaximumBytes: 128, Timeout: 2 * time.Second, DummyHash: hash, Now: time.Now}
	service, err := passwordpg.NewSigninService(f.pool, passwordpg.SigninConfig{Phone: numbers, Repository: passwordpg.Config{MaximumDuration: 3 * time.Second, HashPolicy: primitive.DefaultPolicy()}, Verifier: verifier, Session: f.config.Sessions, Profile: profile, Address: email.AddressPolicy{MaximumBytes: 512, Canonicalization: normalization}, FlowKeys: f.config.FlowKeys, Issuance: f.config.Issuer, CSRFKey: f.csrfKey, Risk: custody, Coordinator: f.config.Coordinator, SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{"phone-target-signin": private.Public().(ed25519.PublicKey)}, Issuer: "anonymous-native-test", Environment: "isolated", PolicyID: "phone-target-signin", ProofTTL: 5 * time.Minute, IdentifierKey: identifierKey, Origins: f.config.Origins, CallbackURLs: f.config.CallbackURLs})
	if err != nil {
		t.Fatal("native phone password signin composition", err)
	}
	number, err := numbers.Canonicalize(f.ctx, phoneUpgradeNumber)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := phone.PasswordSigninIdentifierBinding(number, tenant, identifierKey)
	if err != nil {
		t.Fatal(err)
	}
	flow, cookie := issuePhoneUpgradePreAuth(t, f, "identity.phone.password-signin", "phone-target-signin", remember, commitment)
	secret, err := primitive.NewSecret([]byte(upgradeFixturePassword))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	out, err := service.Signin(f.ctx, password.SigninRequest{TenantID: tenant, PreAuthID: flow, Cookie: cookie, Identifier: phoneUpgradeNumber, Password: secret, Remember: remember, Origin: "https://example.test", Caller: phoneUpgradeCaller(tenant, "identity.phone.password-signin"), Network: "192.0.2.1", Device: "phone-target"})
	if err != nil || out.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || out.Issuance.Token == (session.Token{}) || out.CSRFToken == (session.CSRFToken{}) {
		t.Fatal("real phone/password signin did not deliver target session", err)
	}
	bindings, err := out.Issuance.Session.Bindings()
	if err != nil || bindings.UserID != upgradeTargetID || bindings.Authentication.Kind != session.AuthenticationVerified || bindings.Authentication.Proof.Method != "password" || bindings.Authentication.Proof.Purpose != "session-issue" {
		t.Fatal("phone signin lost permanent password authority", err)
	}
	wire, err := out.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	proofKey, err := passwordpg.NewReauthenticationSigningKey("phone-target-upgrade", private)
	if err != nil {
		t.Fatal(err)
	}
	custody.ConfigurationID = "phone-target-upgrade-proof"
	proofs, err := passwordpg.NewReauthenticationService(f.pool, passwordpg.ReauthenticationConfig{Repository: passwordpg.Config{MaximumDuration: 3 * time.Second, HashPolicy: primitive.DefaultPolicy()}, Verifier: verifier, Session: f.config.Sessions, Profile: profile, LookupKeys: []session.DigestKey{f.lookupKey}, Risk: custody, Coordinator: f.config.Coordinator, SigningKey: proofKey, VerificationKeys: map[string]ed25519.PublicKey{"phone-target-upgrade": private.Public().(ed25519.PublicKey)}, Issuer: "anonymous-native-test", Environment: "isolated", Targets: []passwordpg.ReauthenticationTarget{{Purpose: "identity.password.verify", Action: "identity.anonymous.upgrade", Audience: upgradeProofAudience}}, TTL: 5 * time.Minute, IdentifierKey: bytes.Repeat([]byte{107}, 32)})
	if err != nil {
		t.Fatal("native target fresh proof composition", err)
	}
	primary, err := passwordpg.NewActionPrimarySource(proofs, passwordpg.ActionPrimaryConfig{Action: "identity.anonymous.upgrade", Audience: upgradeProofAudience, MaximumAge: 15 * time.Minute, Transport: session.CredentialCookie, CSRFKeys: []session.CSRFKey{f.csrfKey}})
	if err != nil {
		t.Fatal(err)
	}
	return anonymousUpgradeTarget{record: out.Issuance.Session, bearer: auth.NewBearerCredential(wire), csrf: out.CSRFToken, profile: profile, proofs: proofs, primary: primary}
}

func TestNativeAnonymousUpgradeIntoPhonePasswordAccount(t *testing.T) {
	f := newPhoneUpgradeFixture(t)
	const tenant identity.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ"
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: 24 * time.Hour, IdleTTL: time.Hour, RefreshAfter: 15 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	flow, cookie := issuePhoneUpgradePreAuth(t, f, "identity.anonymous.signin", f.config.PolicyID, remember, [32]byte{})
	key, err := identity.NewIdempotencyKey([]byte(flow))
	if err != nil {
		t.Fatal(err)
	}
	guestResult, err := f.service.Signin(f.ctx, anonymous.SigninRequest{TenantID: tenant, PreAuthID: flow, Cookie: cookie, Remember: remember, Origin: "https://example.test", Network: "192.0.2.1", Device: "guest-browser", IdempotencyKey: key, Caller: phoneUpgradeCaller(tenant, "identity.anonymous.signin")})
	if err != nil || guestResult.Outcome != identity.CommitOutcomeCommitted || guestResult.Session.Token == (session.Token{}) || guestResult.CSRFToken == (session.CSRFToken{}) {
		t.Fatal("native guest signin failed", err)
	}
	guest, err := guestResult.Session.Session.Bindings()
	if err != nil || guest.Authentication.Kind != session.AuthenticationAnonymous || guest.UserID == upgradeTargetID {
		t.Fatal("guest signin gained permanent authority", err)
	}
	target := signinPhoneUpgradeTarget(t, f, remember)
	proof := target.verify(t, f)
	original, err := target.record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	config := anonymousUpgradeConfiguration(t, f, target)
	reader, err := sessionpg.NewSessionService(f.pool, config.Target)
	if err != nil {
		t.Fatal(err)
	}
	targetToken, err := session.ParseToken(target.bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	targetCredential, err := session.NewCredential(session.CredentialCookie, targetToken)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Get(f.ctx, session.GetRequest{TenantID: tenant, Credential: targetCredential}); err != nil || !got.Authenticated {
		t.Fatal("real phone signin target cannot authenticate", err)
	}
	guestReader, err := anonymouspg.NewSessionService(f.pool, anonymouspg.SessionServiceConfig{Repository: f.config.Repository, Sessions: f.config.Sessions, Profile: f.config.Profile, Validation: config.Guest.Validation})
	if err != nil {
		t.Fatal(err)
	}
	guestCredential, err := session.NewCredential(session.CredentialCookie, guestResult.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := guestReader.Get(f.ctx, session.GetRequest{TenantID: tenant, Credential: guestCredential}); err != nil || !got.Recognized {
		t.Fatal("native guest cannot authenticate before upgrade", err)
	}
	repository, err := anonymouspg.NewRepository(f.pool, f.config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	source, err := repository.Read(f.ctx, anonymous.SubjectQuery{TenantID: tenant, UserID: guest.UserID})
	if err != nil {
		t.Fatal(err)
	}
	upgradeKey, err := identity.NewIdempotencyKey([]byte("native-phone-target-upgrade"))
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(upgradeTargetID)}, Action: "identity.anonymous.upgrade", Resource: authorization.Resource{Type: "anonymous", ID: authorization.ResourceID(guest.UserID)}}}
	request := anonymous.UpgradeRequest{TenantID: tenant, TargetSession: target.bearer, TargetProof: proof, TargetCSRF: target.csrf, Guest: guestCredential, GuestCSRF: guestResult.CSRFToken, Plan: anonymous.MergePlan{Source: source, Target: identity.SubjectID(upgradeTargetID)}, Remember: remember, Caller: caller, Origin: "https://example.test", Network: "192.0.2.1", Device: "guest-browser", IdempotencyKey: upgradeKey}
	service, err := anonymouspg.NewUpgradeService(f.pool, config, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.Upgrade(f.ctx, request)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Replayed || out.Session.Token == (session.Token{}) || out.CSRFToken == (session.CSRFToken{}) {
		t.Fatal("native upgrade into phone account did not commit", err)
	}
	permanent, err := out.Session.Session.Bindings()
	if err != nil || permanent.UserID != upgradeTargetID || permanent.UserID == guest.UserID || permanent.Authentication != original.Authentication || permanent.Remember != remember || permanent.SessionID == original.SessionID || permanent.FamilyID == original.FamilyID {
		t.Fatal("upgrade replaced phone target or authentication provenance", err)
	}
	beforeAuthority, err := original.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	afterAuthority, err := permanent.Authority.Bindings()
	if err != nil || afterAuthority.User != beforeAuthority.User || afterAuthority.Identifier != beforeAuthority.Identifier || afterAuthority.Credential != beforeAuthority.Credential || afterAuthority.Authorization != beforeAuthority.Authorization {
		t.Fatal("upgrade rewrote permanent identity authorities", err)
	}
	guestAuthority, err := guest.Authority.Bindings()
	if err != nil || guestAuthority.User.ScopeKey == afterAuthority.User.ScopeKey || guestAuthority.Identifier.ScopeKey == afterAuthority.Identifier.ScopeKey || guestAuthority.Credential.ScopeKey == afterAuthority.Credential.ScopeKey || guestAuthority.Authorization.ScopeKey == afterAuthority.Authorization.ScopeKey {
		t.Fatal("upgrade collapsed guest and permanent authorities", err)
	}
	newCredential, err := session.NewCredential(session.CredentialCookie, out.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Get(f.ctx, session.GetRequest{TenantID: tenant, Credential: newCredential}); err != nil || !got.Authenticated {
		t.Fatal("upgraded permanent session cannot authenticate", err)
	}
	if got, err := reader.Get(f.ctx, session.GetRequest{TenantID: tenant, Credential: targetCredential}); err != nil || !got.Authenticated {
		t.Fatal("upgrade revoked the existing permanent login", err)
	}
	if got, err := guestReader.Get(f.ctx, session.GetRequest{TenantID: tenant, Credential: guestCredential}); err != nil || got.Recognized {
		t.Fatal("upgrade left guest bearer usable", err)
	}
	assertPhoneUpgradeDurableOutcome(t, f, guest.UserID)
	fresh, err := anonymouspg.NewUpgradeService(f.pool, config, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := fresh.RecoverUpgrade(f.ctx, anonymous.UpgradeRecoveryRequest{Preparation: out.Preparation, Recovery: out.Recovery, TargetSession: request.TargetSession, TargetCSRF: request.TargetCSRF, Guest: request.Guest, GuestCSRF: request.GuestCSRF, Origin: request.Origin, Network: request.Network, Device: request.Device})
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.Session.Token != (session.Token{}) || recovered.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("fresh native recovery repeated phone upgrade or disclosed bearer", err)
	}
	replayed, err := fresh.Upgrade(f.ctx, request)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Replayed || replayed.Preparation != out.Preparation || replayed.Recovery != out.Recovery || replayed.Session.Token != (session.Token{}) || replayed.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("exact native replay repeated phone upgrade or disclosed bearer", err)
	}
	assertPhoneUpgradeDurableOutcome(t, f, guest.UserID)
}

func assertPhoneUpgradeDurableOutcome(t *testing.T, f publicAnonymousFixture, guest identity.UserID) {
	t.Helper()
	var users, identifiers, phones, credentialReferences, originalCredentialReferences, passwordRows, originalPasswordRows int
	var signinProofs, consumedProofs, sessions, families, targetSessions, guestSessions, guestFamilies, finalized, uses int
	var targetStatus, targetVersion string
	var guestState int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.users WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='phone' AND canonical_value=$4 AND verified AND verification_state=2 AND version=1),
 (SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND credential_id='password' AND kind=1 AND owner='identity/password' AND version=1 AND enabled),
 (SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$1),
 (SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2 AND credential_id='password' AND version=1),
 (SELECT count(*) FROM identity_password.signin_records WHERE tenant_id=$1 AND user_id=$2 AND purpose='identity.phone.password-signin'),
 (SELECT count(*) FROM identity_password.reauthentication_records WHERE tenant_id=$1 AND user_id=$2 AND consumed_purpose='identity.anonymous.upgrade' AND consumed_command_id IS NOT NULL),
 (SELECT count(*) FROM phone_upgrade_sessions.sessions WHERE tenant_id=$1),
 (SELECT count(*) FROM phone_upgrade_sessions.families WHERE tenant_id=$1),
 (SELECT count(*) FROM phone_upgrade_sessions.sessions WHERE tenant_id=$1 AND user_id=$2 AND state='active'),
 (SELECT count(*) FROM phone_upgrade_sessions.sessions WHERE tenant_id=$1 AND user_id=$3 AND state='revoked'),
 (SELECT count(*) FROM phone_upgrade_sessions.families WHERE tenant_id=$1 AND user_id=$3 AND state='revoked'),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.anonymous.upgrade' AND state='finalized'),
 (SELECT coalesce(sum(uses),0) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.anonymous.upgrade'),
 (SELECT state FROM anonymous_store.subjects WHERE tenant_id=$1 AND user_id=$3),u.status,u.version::text
 FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2`, "AAAAAAAAAAAAAAAAAAAAAQ", string(upgradeTargetID), string(guest), phoneUpgradeNumber).Scan(
		&users, &identifiers, &phones, &credentialReferences, &originalCredentialReferences, &passwordRows, &originalPasswordRows,
		&signinProofs, &consumedProofs, &sessions, &families, &targetSessions, &guestSessions, &guestFamilies,
		&finalized, &uses, &guestState, &targetStatus, &targetVersion,
	); err != nil {
		t.Fatal("durable native phone upgrade outcome", err)
	}
	if identifiers != 1 || phones != 1 || credentialReferences != 1 || originalCredentialReferences != 1 || passwordRows != 1 || originalPasswordRows != 1 || targetStatus != "active" || targetVersion != "1" {
		t.Fatal("native upgrade changed the permanent account's identifier or credentials", identifiers, phones, credentialReferences, originalCredentialReferences, passwordRows, originalPasswordRows, targetStatus, targetVersion)
	}
	if users != 2 || signinProofs != 1 || consumedProofs != 1 || sessions != 3 || families != 3 || targetSessions != 2 || guestSessions != 1 || guestFamilies != 1 || finalized != 1 || uses != 1 || guestState != int(anonymous.StateUpgraded) {
		t.Fatal("native phone upgrade duplicated effects or failed to revoke the guest", users, signinProofs, consumedProofs, sessions, families, targetSessions, guestSessions, guestFamilies, finalized, uses, guestState)
	}
}
