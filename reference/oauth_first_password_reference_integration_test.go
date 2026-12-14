//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

const referenceOAuthFirstPasswordUser identity.UserID = "AAAAAAAAAAAAAAAAAAAAeQ"

// This is an existing-account consumer, not a signup/link journey. Only the
// pre-existing passwordless user/account is fixture state. Original browser,
// S256 signin, source session, reauthentication proof and password effects are
// issued by the selected graph's genuine native owners.
func TestReferencePostgresOAuthFirstPasswordComposition(t *testing.T) {
	testReferencePostgresOAuthFirstPassword(t, false)
}

func TestReferencePostgresOAuthFirstPasswordHTTPS(t *testing.T) {
	testReferencePostgresOAuthFirstPassword(t, true)
}

func testReferencePostgresOAuthFirstPassword(t *testing.T, https bool) {
	t.Helper()
	for _, selected := range []bool{false, true} {
		name := "unselected"
		if selected {
			name = "selected"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referenceOAuthFirstPasswordFixture{selected: selected, https: https}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true,
				oauthFirstPassword: fixture,
			}, true)
			if !fixture.proven {
				t.Fatal("existing-account OAuth first-password composition was not exercised")
			}
		})
	}
}

type referenceOAuthFirstPasswordFixture struct {
	selected      bool
	https         bool
	proven        bool
	screens       *atomic.Int32
	toolkitBinary string
}

// The finite consumer policy supplies ordinary self/action authorization only.
// It supplies neither a session, a proof verdict nor passwordless authority.
type referenceOAuthFirstPasswordPolicy struct{ original authorization.Service }

func (p *referenceOAuthFirstPasswordPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	if dc.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == authorization.SubjectID(referenceOAuthFirstPasswordUser) {
		self := r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(referenceOAuthFirstPasswordUser)
		admission := r.Resource.Type == "identity.request-admission" && (r.Resource.ID == "identity.oauth.reauthentication-start" || r.Resource.ID == "identity.password.set")
		command := r.Resource.Type == "identity.command"
		operation := r.Action == "identity.oauth.reauthentication-start" || r.Action == "identity.oauth.reauthenticate" || r.Action == "identity.password.set" || r.Action == "identity.password.set.recover"
		if operation && (self || admission || command) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return p.original.Decide(ctx, dc)
}

func (f *referenceOAuthFirstPasswordFixture) configure(t *testing.T, c *reference.StoreConfiguration, _ *reference.ReferenceDependencies) {
	t.Helper()
	// The supported HTTPS source issues the original OAuth session. Use the
	// public Go graph for proof production in both submission profiles.
	configureReferenceSocialSigninHTTP(t, c)
	if !f.selected {
		return
	}
	query := c.OTP.RequestKeys.Policy
	query.Authorization = &referenceOAuthFirstPasswordPolicy{original: query.Authorization}
	bind := func(coordinator *kernel.CoordinatorConfig) {
		coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	}
	c.OTP.RequestKeys.Policy = query
	bind(&c.OTP.Coordinator)
	bind(&c.OTP.Signin.Coordinator)
	bind(&c.PasswordSignin.Native.Coordinator)
	bind(&c.PasswordSignup.Native.Coordinator)
	c.PasswordSignup.Native.RequestKeys.Policy = query
	// The shared protected fixture also selects ordinary password verification
	// and change. Keep those existing owners on the same delegated root policy;
	// only the new account's finite OAuth/set actions are added by the wrapper.
	if c.PasswordVerification != nil {
		bind(&c.PasswordVerification.Native.Coordinator)
	}
	if c.PasswordChange != nil {
		c.PasswordChange.Keyed.RequestKeys.Policy = query
	}
	bind(&c.Session.Native.Execution.Coordinator)
	c.Session.Native.Execution.Authorization = query.Authorization
	bind(&c.SocialOAuth.Coordinator)
	if c.MagicLink != nil {
		bind(&c.MagicLink.Request.Coordinator)
		c.MagicLink.Request.RequestKeys.Policy = query
	}

	requestKeys, err := kernel.NewRequestKeyConfig("reference-oauth-first-password", [32]byte{0x76}, query)
	if err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x77}, ed25519.SeedSize))
	public := bytes.Clone(private[ed25519.SeedSize:])
	signing, err := oauthpg.NewReauthenticationSigningKey("reference-oauth-first-password", private)
	clear(private)
	if err != nil {
		t.Fatal(err)
	}
	screening := c.PasswordSignup.Native.Screening
	policyConfig := registrationRiskPolicyConfig(3, false)
	policyConfig.HIBP = risk.HIBPPolicy{CacheTTL: time.Hour, Operations: []risk.Action{"identity.password.set"}}
	screening.Policy, err = risk.NewPolicy(policyConfig)
	if err != nil {
		t.Fatal(err)
	}
	screening.Collect, f.screens = registrationScreening(t, screening.Policy, "identity.password.set")
	screening.Now = nil
	counters := c.SocialOAuth.Counters
	commandCounters := *counters.CommandCounters
	commandCounters.Policy = c.DurableAdmission.Policy
	counters.CommandCounters = &commandCounters
	admission, err := commandCounters.Policy.Admit("identity.password.set")
	if err != nil {
		t.Fatal(err)
	}
	counters.PolicyVersion = admission.PolicyVersion
	// Ordinary linking retains its existing counter/command revision contract.
	// The new password owner selects the graph's independent durable risk
	// revision without changing that already-enabled source workflow.
	c.OAuthFirstPassword = &reference.OAuthFirstPasswordConfiguration{
		SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{"reference-oauth-first-password": public},
		Issuer: "reference.example.invalid", Environment: "integration", Screening: screening,
		CredentialID: "password", PolicyID: "reference-oauth-first-password", MaximumAge: time.Minute,
		RequestKeys: requestKeys, IntentKey: [32]byte{0x78}, ActiveEnvelopeKeyID: c.PasswordSignup.Native.ActiveEnvelopeKeyID,
		Counters: counters,
	}
	if f.https {
		c.HTTPOAuthFirstPassword = &reference.HTTPOAuthFirstPasswordConfiguration{RateNamespace: "reference-oauth-first-password-http", RateKey: [32]byte{0x79}}
	}
}

func referenceOAuthFirstPasswordCaller(action string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 9, CorrelationID: "reference-oauth-first-password", Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(referenceOAuthFirstPasswordUser)},
		Action: authorization.Action(action), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(referenceOAuthFirstPasswordUser)},
	}}
}

func referenceOAuthFirstPasswordExistingAccount(t *testing.T, ctx context.Context, f liveStores, provider *referenceSocialOIDCIssuer) {
	t.Helper()
	// Match the accepted native existing-account fixture contract. These rows
	// describe an already-provisioned passwordless account, not proof production
	// or a supported public import API. No session/password/proof row is seeded.
	insert := func(statement string, args ...any) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, statement, args...); err != nil {
			t.Fatal("prepare existing passwordless user state", err)
		}
	}
	insert(`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, otpTenant, string(referenceOAuthFirstPasswordUser))
	insert(`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('79',16),'hex'),$1,'identity.password.signup',decode(repeat('79',32),'hex'),1,decode('01','hex'))`, otpTenant)
	insert(`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('79',16),'hex'),$1,'identity.password.signup')`, otpTenant)
	insert(`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,$2,1,0,decode(repeat('79',16),'hex'),'identity.password.signup')`, otpTenant, string(referenceOAuthFirstPasswordUser))
	insert(`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'existing-oauth-credential',3,'identity/oauth',1,true)`, otpTenant, string(referenceOAuthFirstPasswordUser))
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{TenantID: otpTenant, PolicyNamespace: f.config.SocialOAuth.Signin.Completion.PolicyNamespace, SubjectID: authorization.SubjectID(referenceOAuthFirstPasswordUser)}, time.Second); err != nil {
		t.Fatal("initialize existing user authorization epoch", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `WITH a AS(SELECT 'reference-oidc'::text provider,$3::text issuer,'existing-passwordless-subject'::text subject)
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
SELECT $1,$2,'existing-oauth-account',provider,issuer,subject,sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,true FROM a`, otpTenant, string(referenceOAuthFirstPasswordUser), provider.server.URL); err != nil {
		t.Fatal("prepare existing linked provider account", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES($1,$2,'existing-oauth-credential','existing-oauth-account')`, otpTenant, string(referenceOAuthFirstPasswordUser)); err != nil {
		t.Fatal("bind existing provider credential", err)
	}
	repository, err := passwordpg.NewRepository(f.pool, f.config.PasswordSignin.Native.Repository)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: otpTenant, SubjectID: referenceOAuthFirstPasswordUser}); !errors.Is(err, password.ErrCredentialAbsent) {
		t.Fatal("existing-account fixture did not establish genuine password absence", err)
	}
	var material, references int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2),(SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND kind=1)`, otpTenant, string(referenceOAuthFirstPasswordUser)).Scan(&material, &references); err != nil || material != 0 || references != 0 {
		t.Fatal("existing-account fixture already contained password material or references", err)
	}
}

// Authorization still runs through the controlled provider's genuine S256 code
// endpoint and ES256 signature verifier. Only its external account selection is
// set here, before the one real token exchange.
func referenceOAuthFirstPasswordProviderCallback(t *testing.T, ctx context.Context, provider *referenceSocialOIDCIssuer, authorizationURL string) *url.URL {
	t.Helper()
	client := *provider.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, authorizationURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("controlled provider authorization", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatal("controlled provider did not return authorization code", response.StatusCode)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	referenceOAuthFirstPasswordSelectSubject(t, provider, location.String())
	return location
}

func referenceOAuthFirstPasswordSelectSubject(t *testing.T, provider *referenceSocialOIDCIssuer, callbackURL string) {
	t.Helper()
	location, err := url.Parse(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	code := location.Query().Get("code")
	provider.mu.Lock()
	grant, exists := provider.grants[code]
	if exists {
		grant.subject = "existing-passwordless-subject"
		provider.grants[code] = grant
	}
	provider.mu.Unlock()
	if !exists {
		t.Fatal("controlled provider lost original S256 authorization grant")
	}
}

type referenceOAuthFirstPasswordSource struct {
	session session.Session
	bearer  bearer.BearerCredential
	csrf    session.CSRFToken
}

func referenceOAuthFirstPasswordCapture(t *testing.T, ctx context.Context, features reference.FeatureSet, cookie *http.Cookie, synchronizer string) referenceOAuthFirstPasswordSource {
	t.Helper()
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal("original OAuth cookie is not native possession", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	read, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("graph rejected its original generic OAuth cookie", err)
	}
	spec, err := read.Session.Bindings()
	if err != nil || spec.UserID != referenceOAuthFirstPasswordUser || spec.Authentication.Proof.Method != "oauth" || spec.Authentication.CredentialID != "existing-oauth-credential" {
		t.Fatal("original browser did not authenticate the pre-existing linked passwordless account", err)
	}
	csrf, err := session.ParseCSRFToken(synchronizer)
	if err != nil {
		t.Fatal("original OAuth synchronizer unavailable", err)
	}
	return referenceOAuthFirstPasswordSource{session: read.Session, bearer: bearer.NewBearerCredential(cookie.Value), csrf: csrf}
}

func (fixture *referenceOAuthFirstPasswordFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, _ reference.ReferenceDependencies, origin string, provider *referenceSocialOIDCIssuer, client *http.Client, endpoint string) {
	t.Helper()
	if fixture.proven {
		t.Fatal("OAuth first-password fixture invoked twice")
	}
	referenceOAuthFirstPasswordExistingAccount(t, ctx, f, provider)
	authorized := func(callbackURL string) { referenceOAuthFirstPasswordSelectSubject(t, provider, callbackURL) }
	proveReferenceSocialSigninHTTPWithSource(t, ctx, client, endpoint, origin, provider, referenceOAuthFirstPasswordUser, false, false,
		func(_ *http.Client, cookie *http.Cookie, csrf string) func() {
			original := referenceOAuthFirstPasswordCapture(t, ctx, features, cookie, csrf)
			proveReferenceSocialSigninHTTPWithSource(t, ctx, client, endpoint, origin, provider, referenceOAuthFirstPasswordUser, false, false,
				func(_ *http.Client, siblingCookie *http.Cookie, siblingCSRF string) func() {
					sibling := referenceOAuthFirstPasswordCapture(t, ctx, features, siblingCookie, siblingCSRF)
					if !fixture.https && fixture.selected {
						proveReferenceOAuthFirstPasswordHTTPS(t, ctx, client, endpoint, origin, false, original, sibling, cookie, siblingCookie, "", "unused candidate", "reference-oauth-first-password-native-only")
					}
					var browser *referenceOAuthFirstPasswordBrowser
					if fixture.https {
						browser = &referenceOAuthFirstPasswordBrowser{client: client, endpoint: endpoint, original: cookie, sibling: siblingCookie}
					}
					fixture.proveSet(t, ctx, f, features, origin, provider, original, sibling, browser)
					referenceOAuthFirstPasswordCapture(t, ctx, features, cookie, csrf)
					referenceOAuthFirstPasswordCapture(t, ctx, features, siblingCookie, siblingCSRF)
					return nil
				}, authorized, "reference-oauth-first-password-sibling")
			return nil
		}, authorized, "reference-oauth-first-password-original")
}

type referenceOAuthFirstPasswordBrowser struct {
	client            *http.Client
	endpoint          string
	original, sibling *http.Cookie
}

func (fixture *referenceOAuthFirstPasswordFixture) proveSet(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, origin string, provider *referenceSocialOIDCIssuer, original, sibling referenceOAuthFirstPasswordSource, browser *referenceOAuthFirstPasswordBrowser) {
	t.Helper()
	originalSpec, err := original.session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	siblingSpec, err := sibling.session.Bindings()
	if err != nil || siblingSpec.UserID != originalSpec.UserID || siblingSpec.SessionID == originalSpec.SessionID {
		t.Fatal("graph did not issue distinct real same-user OAuth sessions", err)
	}
	before := referenceOAuthFirstPasswordSessionSnapshot(t, ctx, f)
	owner, err := features.OAuthFirstPassword()
	const candidateBytes = " original Reference OAuth first password "
	const setKeyText = "reference-oauth-first-password-keyed-set"
	if !fixture.selected {
		if owner != nil || err == nil || f.config.OAuthFirstPassword != nil {
			t.Fatal("unselected graph exposed OAuth first-password")
		}
		if browser != nil {
			proveReferenceOAuthFirstPasswordHTTPS(t, ctx, browser.client, browser.endpoint, origin, false, original, sibling, browser.original, browser.sibling, "", candidateBytes, setKeyText)
		}
		firstPasswordKeyedVerifier(t, ctx, f, referenceOAuthFirstPasswordUser, false)
		fixture.proven = true
		return
	}
	if err != nil || owner == nil || fixture.screens == nil {
		t.Fatal("selected graph omitted actual OAuth first-password owner", err)
	}
	authority, err := oauthpg.NewProviderAuthority(f.pool, f.config.SocialOAuth.Schema, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := oauthpg.NewProviderAuthorityOperator(authority, f.config.SocialOAuth.Signin.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	profile := f.config.SocialOAuth.Providers[0].Profile()
	registration := oauthpg.ProviderAuthorityChange{Key: oauthpg.ProviderAuthorityKey{TenantID: otpTenant, ProviderID: profile.ID},
		Next: oauthpg.ProviderAuthorityState{Version: 1, ProfileVersion: profile.Version, Enabled: true}, CommandID: commandIDForReference(t)}
	current, err := operator.Apply(ctx, registration)
	if err != nil || current != registration.Next {
		t.Fatal("real operator did not register selected provider configuration", err)
	}
	observed, err := authority.Current(ctx, registration.Key)
	if err != nil || observed != current {
		t.Fatal("native current provider authority differs from operator registration", err)
	}
	possession := original.bearer
	startKey, err := identity.NewIdempotencyKey([]byte("reference-oauth-first-password-reauthentication"))
	if err != nil {
		t.Fatal(err)
	}
	started, err := owner.Start(ctx, oauthpg.ReauthenticationStartRequest{
		TenantID: otpTenant, AccountID: "existing-oauth-account", Session: possession, CSRFToken: original.csrf,
		IdempotencyKey: startKey, Caller: referenceOAuthFirstPasswordCaller("identity.oauth.reauthentication-start"), Origin: origin, Network: "192.0.2.19",
	})
	if err != nil || started.TransactionID == "" {
		t.Fatal("graph did not start original fresh OAuth reauthentication", err)
	}
	authorizationURL, err := url.Parse(started.Authorization.URL())
	if err != nil || authorizationURL.Query().Get("max_age") != "0" || authorizationURL.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("graph reauthentication lost fresh S256 provider requirements", err)
	}
	location := referenceOAuthFirstPasswordProviderCallback(t, ctx, provider, started.Authorization.URL())
	input, err := identity.NewOAuthCallbackInput([]byte(location.Query().Get("code")), location.Query().Get("state"), identity.OAuthCallbackLimits{MaxCodeBytes: 256, StateBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer input.Destroy()
	callback := oauthpg.ReauthenticationCallbackRequest{TenantID: otpTenant, Input: input, Session: possession, CSRFToken: original.csrf,
		Caller: referenceOAuthFirstPasswordCaller("identity.oauth.reauthenticate"), Origin: origin, Network: "192.0.2.19"}
	// Like the accepted native fresh-provider fixture, wait for a real whole
	// second before exchange. The issuer reports auth_time in seconds; native
	// reauthentication must reject an event rounded before its subsecond start.
	freshEvent := time.NewTimer(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	defer freshEvent.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("original context expired before the real fresh provider event", ctx.Err())
	case <-freshEvent.C:
	}
	exchanges := provider.exchanges.Load()
	proof, err := owner.Callback(ctx, callback)
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted || provider.exchanges.Load() != exchanges+1 || proof.Proof.SessionID != originalSpec.SessionID || proof.Proof.Action != "identity.password.set" || proof.Proof.Proof.Method != "oauth" {
		referenceOAuthFirstPasswordObserveCallbackFailure(t, ctx, f, proof, err, exchanges, provider.exchanges.Load())
		t.Fatal("graph did not produce original committed OAuth password-set proof", err)
	}
	exchanges++
	proofReplay, err := owner.Callback(ctx, callback)
	if err != nil || proofReplay != proof || provider.exchanges.Load() != exchanges {
		t.Fatal("graph proof replay replaced its original result or repeated exchange", err)
	}
	proofQuery := identity.RecoveryQuery{CommandID: proof.CommandID, TenantID: otpTenant, UserID: referenceOAuthFirstPasswordUser,
		ActorID: identity.ActorID(referenceOAuthFirstPasswordUser), ActorKind: authorization.SubjectUser,
		OperationID: "identity.oauth.reauthenticate", RecordID: string(proof.CommandID)}
	proofHistory, err := owner.RecoverReauthentication(ctx, proofQuery, callback.Caller)
	if err != nil || proofHistory != proof || provider.exchanges.Load() != exchanges {
		t.Fatal("graph secret-free proof recovery changed the original or re-exchanged", err)
	}
	candidate, err := primitive.NewSecret([]byte(candidateBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Destroy()
	setKey, err := identity.NewIdempotencyKey([]byte(setKeyText))
	if err != nil {
		t.Fatal(err)
	}
	request := password.KeyedOAuthFirstPasswordRequest{
		TenantID: otpTenant, UserID: referenceOAuthFirstPasswordUser, Session: possession, CSRFToken: original.csrf,
		Proof: proof.Proof, Password: candidate, Caller: referenceOAuthFirstPasswordCaller("identity.password.set"), Origin: origin, Network: "192.0.2.19", IdempotencyKey: setKey,
	}
	var transport password.KeyedOAuthFirstPasswordService = owner
	var result password.OAuthFirstPasswordResult
	if browser != nil && fixture.toolkitBinary != "" {
		originalCSRF, csrfErr := original.csrf.Reveal()
		if csrfErr != nil {
			t.Fatal("original browser synchronizer unavailable for toolkit and native retry")
		}
		committed := proveReferenceOAuthFirstPasswordHTTPToolkit(t, ctx, fixture.toolkitBinary, browser.client,
			browser.endpoint, origin, browser.original, originalCSRF, proof.Proof.Proof.ID, candidate, setKeyText)
		response, native := invokeReferenceOAuthFirstPasswordHTTPS(t, ctx, browser.client, browser.endpoint,
			origin, browser.original, originalCSRF, proof.Proof.Proof.ID, candidateBytes, setKeyText)
		if response.StatusCode != http.StatusOK || native != committed {
			t.Fatal("native retry after toolkit submission did not return the same durable result", response.StatusCode)
		}
		command, commandErr := identity.ParseCommandID(string(committed.CommandID))
		if commandErr != nil {
			t.Fatal("toolkit response omitted the original command")
		}
		result = password.OAuthFirstPasswordResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted, CredentialVersion: committed.CredentialVersion}
	} else if browser != nil {
		result = proveReferenceOAuthFirstPasswordHTTPS(t, ctx, browser.client, browser.endpoint, origin, true, original, sibling, browser.original, browser.sibling, proof.Proof.Proof.ID, candidateBytes, setKeyText)
	} else {
		result, err = transport.Set(ctx, request)
	}
	if err != nil || result.CommandID == "" || result.Outcome != identity.CommitOutcomeCommitted || result.CredentialVersion != 1 || fixture.screens.Load() != 1 || provider.exchanges.Load() != exchanges {
		t.Fatal("portable graph Set did not commit one HIBP-screened initial password", err, result.Outcome)
	}
	referenceOAuthFirstPasswordAssertEffects(t, ctx, f, string(proof.Proof.Proof.ID), result.CommandID)
	if browser == nil {
		repeated, err := transport.Set(ctx, request)
		if err != nil || repeated != result || fixture.screens.Load() != 1 || provider.exchanges.Load() != exchanges {
			t.Fatal("portable exact retry changed receipt or repeated screening/provider exchange", err)
		}
	}
	query := identity.RecoveryQuery{CommandID: result.CommandID, TenantID: otpTenant, UserID: referenceOAuthFirstPasswordUser, RecordID: "password",
		ActorID: identity.ActorID(referenceOAuthFirstPasswordUser), ActorKind: authorization.SubjectUser, OperationID: "identity.password.set"}
	recovered, err := transport.Recover(ctx, query, request.Caller)
	if err != nil || recovered != result || fixture.screens.Load() != 1 || provider.exchanges.Load() != exchanges {
		t.Fatal("portable metadata recovery repeated original protected/provider work", err)
	}
	repository, err := passwordpg.NewRepository(f.pool, f.config.PasswordSignin.Native.Repository)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: otpTenant, SubjectID: referenceOAuthFirstPasswordUser})
	if err != nil || stored.Authority().Credential.Version != 1 {
		t.Fatal("native persisted initial verifier unavailable", err)
	}
	verified, err := f.config.OAuthFirstPassword.Screening.Primitive.Verify(ctx, []byte(candidateBytes), stored.EncodedHash().String())
	if err != nil || !verified.Match() {
		t.Fatal("real persisted version-one verifier rejected exact candidate", err)
	}
	referenceOAuthFirstPasswordAssertEffects(t, ctx, f, string(proof.Proof.Proof.ID), result.CommandID)
	if referenceOAuthFirstPasswordSessionSnapshot(t, ctx, f) != before {
		t.Fatal("graph proof or initial password changed original/sibling sessions, families or security epochs")
	}
	fixture.proven = true
}

func referenceOAuthFirstPasswordObserveCallbackFailure(t *testing.T, ctx context.Context, f liveStores, result oauthpg.ReauthenticationResult, callbackErr error, before, after int64) {
	t.Helper()
	command, canonicalErr := identity.ParseCommandID(string(result.CommandID))
	if canonicalErr != nil {
		t.Logf("OAuth callback failure: canonical_command=false error_type=%T outcome=%v provider_exchanges_before=%d provider_exchanges_after=%d", callbackErr, result.Outcome, before, after)
		return
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
	if err != nil {
		t.Logf("OAuth callback failure: command=%s error_type=%T observation_error_type=%T", command, callbackErr, err)
		return
	}
	observation, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	var present, pending, committed, aborted, generated, retained, attached, targetProof bool
	err = f.pool.Raw().QueryRow(observation, `SELECT
EXISTS(SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2),
EXISTS(SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND state='pending'),
EXISTS(SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND state='committed'),
EXISTS(SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND state='aborted'),
EXISTS(SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND preparation_started_generation IS NOT NULL),
EXISTS(SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND preparation_ciphertext IS NOT NULL),
EXISTS(SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND command_plan IS NOT NULL),
EXISTS(SELECT 1 FROM identity_social.reauthentication_records WHERE tenant_id=$1 AND command_id=$2 AND user_id=$3 AND purpose='identity.oauth.reauthenticate')`, otpTenant, raw, string(referenceOAuthFirstPasswordUser)).Scan(&present, &pending, &committed, &aborted, &generated, &retained, &attached, &targetProof)
	t.Logf("OAuth callback failure: command=%s error_type=%T outcome=%v provider_exchanges_before=%d provider_exchanges_after=%d durable=%t pending=%t committed=%t aborted=%t generation_started=%t retained=%t attached=%t target_proof=%t observation_error_type=%T",
		command, callbackErr, result.Outcome, before, after, present, pending, committed, aborted, generated, retained, attached, targetProof, err)
}

func referenceOAuthFirstPasswordSessionSnapshot(t *testing.T, ctx context.Context, f liveStores) [3]string {
	t.Helper()
	if f.config.Session.Native.Execution.Repository.Schema != "session_store" {
		t.Fatal("OAuth first-password witness requires its exact shared native session fixture")
	}
	var snapshot [3]string
	var active int
	err := f.pool.Raw().QueryRow(ctx, `SELECT
(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id)::text FROM session_store.sessions s WHERE tenant_id=$1 AND user_id=$2),
(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.family_id)::text FROM session_store.families f WHERE tenant_id=$1 AND user_id=$2),
(SELECT jsonb_build_array(version,authority_version,identifier_version,credential_version)::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2 AND state='active')`, otpTenant, string(referenceOAuthFirstPasswordUser)).Scan(&snapshot[0], &snapshot[1], &snapshot[2], &active)
	if err != nil || active != 2 {
		t.Fatal("genuine original/sibling OAuth session snapshot unavailable", active, err)
	}
	return snapshot
}

func referenceOAuthFirstPasswordAssertEffects(t *testing.T, ctx context.Context, f liveStores, proof string, command identity.CommandID) {
	t.Helper()
	if f.config.SocialOAuth.Schema != "identity_social" {
		t.Fatal("OAuth first-password witness requires its exact native social fixture")
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var marks, audits, events int
	err = f.pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM identity_social.reauthentication_records WHERE proof_id=$1 AND consumed_command_id=$2 AND consumed_purpose='identity.password.set' AND consumed_at IS NOT NULL),
(SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$3 AND command_id=$2),
(SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$3 AND b.command_id=$2 AND m.topic='password.set.v1')`, proof, id, otpTenant).Scan(&marks, &audits, &events)
	if err != nil || marks != 1 || audits != 1 || events != 1 {
		t.Fatal("composed proof consumption, initial-password audit and lifecycle did not commit exactly once", marks, audits, events, err)
	}
	firstPasswordAssertMaterial(t, ctx, f, referenceOAuthFirstPasswordUser, true)
}
