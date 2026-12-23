//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// Only the upstream HTTPS provider and its signing key are synthetic. Initial
// preauth, generic OIDC code verification, original OAuth session, RP request
// custody, capability, counters, audit, proof commit and recovery are native.
func TestReauthenticationNativeSignedProofAndSecretFreeRecovery(t *testing.T) {
	fixture := reauthenticationNativeFixture(t)
	ctx, s := fixture.ctx, fixture.service
	before := fixture.source
	request := fixture.startRequest(t, "native-reauthentication-original")
	// A wrong synchronizer is the owner's definite denial, not the kernel's
	// redacted outage, and reaches no provider.
	wrongCSRF := fixture.startRequest(t, "native-reauthentication-wrong-csrf")
	var csrfErr error
	wrongCSRF.CSRFToken, csrfErr = session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if csrfErr != nil {
		t.Fatal(csrfErr)
	}
	calls := fixture.provider.calls.Load()
	if _, err := s.Start(ctx, wrongCSRF); err != (identity.ProofDeniedError{}) || fixture.provider.calls.Load() != calls {
		t.Fatal("wrong synchronizer was not a definite denial", err)
	}
	first, err := s.Start(ctx, request)
	if err != nil {
		t.Fatal("original authenticated RP start", err)
	}
	redirect, _ := url.Parse(first.Authorization.URL())
	if redirect.Query().Get("max_age") != "0" || redirect.Query().Get("nonce") == "" || redirect.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("fresh authorization omitted original protocol requirements")
	}
	callback := fixture.callback(t, first, "fresh")
	defer callback.Input.Destroy()
	foreign := callback
	foreign.Session = bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{199}, 32)))
	count := fixture.provider.calls.Load()
	if out, err := s.Callback(ctx, foreign); err == nil || out.Proof != (auth.ReauthenticationProof{}) || fixture.provider.calls.Load() != count {
		t.Fatal("foreign source session reached provider or obtained proof")
	}
	result, err := s.Callback(ctx, callback)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.CommandID == "" {
		t.Fatal("original fresh native code did not commit", result.Outcome, err)
	}
	p := result.Proof
	if p.Proof.Method != "oauth" || p.Proof.Purpose != "identity.password.set" || p.Action != "identity.password.set" || p.Proof.Tenant != string(before.TenantID) || p.Proof.Subject != string(before.UserID) || p.SessionID != before.SessionID || p.SessionVersion != before.Version || p.Proof.Audience != "identity" || p.Proof.ExpiresAt.After(first.ExpiresAt) {
		t.Fatal("signed proof lost original protected scope")
	}
	record, err := s.Reauthentication(ctx, p.Proof.ID)
	if err != nil || record.CredentialID != "generic-credential" || record.CredentialVersion != 1 || s.verifyRecord(record) != nil {
		t.Fatal("committed signed original not retrievable", err)
	}
	restarted, err := NewReauthenticationService(fixture.pool, fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	q := identity.RecoveryQuery{CommandID: result.CommandID, TenantID: before.TenantID, UserID: before.UserID, ActorID: identity.ActorID(before.UserID), ActorKind: authorization.SubjectUser, OperationID: "identity.oauth.reauthenticate", RecordID: string(result.CommandID)}
	recovered, err := restarted.Recover(ctx, q, callback.Caller)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Proof != p {
		t.Fatal("secret-free restarted recovery changed original proof", err)
	}
	replayed, err := restarted.Callback(ctx, callback)
	if err != nil || replayed.Proof != p || fixture.provider.calls.Load() != count+1 {
		t.Fatal("original retry exchanged again or changed signed expiry", err)
	}
	fixture.assertUnchangedSource(t)
	var records, settled int
	if err := fixture.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM onetap_oauth.reauthentication_records),(SELECT count(*) FROM onetap_oauth.transactions WHERE operation='identity.oauth.reauthentication-start' AND version=2 AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL)`).Scan(&records, &settled); err != nil || records != 1 || settled != 1 {
		t.Fatal("proof and original exchange erasure did not commit once", records, settled, err)
	}
	if strings.Contains(fmtReauthenticationJSON(t, record), "synthetic-provider-") {
		t.Fatal("signed output retained provider tokens")
	}
}

// Authority-epoch drift on the session user's own account is stale state,
// not a credential mismatch, so the keyed start stays retryable. Session
// validation already refuses the drifted session; the owner's own split of
// credential identity from admission drift covers the race after it.
func TestReauthenticationNativeOwnCredentialDriftStaysRetryable(t *testing.T) {
	f := reauthenticationNativeFixture(t)
	changed, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET identifier_version=identifier_version+1 WHERE tenant_id=$1 AND user_id='onetap-user'`, oneTapStartTenant)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("owned credential drift fixture", err)
	}
	calls := f.provider.calls.Load()
	_, err = f.service.Start(f.ctx, f.startRequest(t, "native-reauthentication-credential-drift"))
	if err == nil || err == (identity.ProofDeniedError{}) || f.provider.calls.Load() != calls {
		t.Fatal("own credential drift was not a retryable refusal", err)
	}
}

func TestReauthenticationNativeUnknownNeverReexchangesAndDisabledProviderStopsEarly(t *testing.T) {
	f := reauthenticationNativeFixture(t)
	start, err := f.service.Start(f.ctx, f.startRequest(t, "native-reauthentication-unknown"))
	if err != nil {
		t.Fatal(err)
	}
	callback := f.callback(t, start, "unknown")
	defer callback.Input.Destroy()
	count := f.provider.calls.Load()
	result, err := f.service.Callback(f.ctx, callback)
	if err == nil || result.Proof != (auth.ReauthenticationProof{}) || f.provider.calls.Load() != count+1 {
		t.Fatal("unknown provider response fabricated proof")
	}
	if retried, err := f.service.Callback(f.ctx, callback); err == nil || retried.Proof != (auth.ReauthenticationProof{}) || f.provider.calls.Load() != count+1 {
		t.Fatal("uncertain code was re-exchanged")
	}
	q := identity.RecoveryQuery{CommandID: result.CommandID, TenantID: f.source.TenantID, UserID: f.source.UserID, ActorID: identity.ActorID(f.source.UserID), ActorKind: authorization.SubjectUser, OperationID: "identity.oauth.reauthenticate", RecordID: string(result.CommandID)}
	if recovered, err := f.service.Recover(f.ctx, q, callback.Caller); err == nil && recovered.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("uncertain exchange became committed without signed output")
	}
	if f.provider.calls.Load() != count+1 {
		t.Fatal("historical recovery contacted provider")
	}
	other, err := f.service.Start(f.ctx, f.startRequest(t, "native-reauthentication-disabled"))
	if err != nil {
		t.Fatal(err)
	}
	denied := f.callback(t, other, "fresh")
	defer denied.Input.Destroy()
	id, _ := identity.NewCommandID()
	if _, err := f.operator.Apply(f.ctx, ProviderAuthorityChange{Key: ProviderAuthorityKey{TenantID: f.source.TenantID, ProviderID: "generic"}, ExpectedVersion: 1, Next: ProviderAuthorityState{Version: 2, ProfileVersion: 7, Enabled: false}, CommandID: id}); err != nil {
		t.Fatal("real provider disable", err)
	}
	if out, err := f.service.Callback(f.ctx, denied); err == nil || out.Proof != (auth.ReauthenticationProof{}) || f.provider.calls.Load() != count+1 {
		t.Fatal("changed provider authority reached exchange")
	}
	f.assertUnchangedSource(t)
}

type reauthenticationNative struct {
	ctx      context.Context
	pool     *database.Pool
	config   ReauthenticationConfig
	service  *ReauthenticationService
	operator *ProviderAuthorityOperator
	provider *reauthenticationProviderFixture
	source   session.SessionSpec
	bearer   bearerauth.BearerCredential
	csrf     session.CSRFToken
}

func (f *reauthenticationNative) caller(action string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 9, CorrelationID: "reauthentication-fixture", Request: authorization.Request{Tenant: authorization.TenantID(f.source.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(f.source.UserID)}, Action: authorization.Action(action), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(f.source.UserID)}}}
}
func (f *reauthenticationNative) startRequest(t *testing.T, key string) ReauthenticationStartRequest {
	t.Helper()
	id, err := identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return ReauthenticationStartRequest{TenantID: f.source.TenantID, AccountID: "generic-account", Session: f.bearer, CSRFToken: f.csrf, IdempotencyKey: id, Caller: f.caller("identity.oauth.reauthentication-start"), Origin: oneTapStartOrigin, Network: "192.0.2.19"}
}
func (f *reauthenticationNative) callback(t *testing.T, started ReauthenticationStartResult, mode string) ReauthenticationCallbackRequest {
	t.Helper()
	input := f.provider.input(t, started.Authorization.URL(), mode)
	return ReauthenticationCallbackRequest{TenantID: f.source.TenantID, Input: input, Session: f.bearer, CSRFToken: f.csrf, Caller: f.caller("identity.oauth.reauthenticate"), Origin: oneTapStartOrigin, Network: "192.0.2.19"}
}
func (f *reauthenticationNative) assertUnchangedSource(t *testing.T) {
	t.Helper()
	repository, err := sessionpg.NewRepository(f.pool, f.config.Session.Repository)
	if err != nil {
		t.Fatal(err)
	}
	record, err := repository.Get(f.ctx, f.source.TenantID, f.source.SessionID)
	if err != nil || record.Revoked || record.FamilyRevoked || record.CurrentFamilyVersion != f.source.FamilyVersion {
		t.Fatal("proof production mutated source session/family", err)
	}
	spec, err := record.Session.Bindings()
	if err != nil || !reflect.DeepEqual(spec, f.source) {
		t.Fatal("original source session changed", err)
	}
}

// A finite application policy runs through the actual authorization service.
// It names only the original fixture service actor/user and selected operations;
// it grants no proof, native owner, linked credential or provider authority.
type reauthenticationApplicationPolicy struct{}

// denyNativeSigninFlow makes the fixture policy deny only the sign-in start
// decision on the browser flow, leaving request admission allowed.
var denyNativeSigninFlow atomic.Bool

func (reauthenticationApplicationPolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	allow := false
	if r.Tenant == oneTapStartTenant {
		if r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == oneTapStartActor {
			allow = (r.Action == "identity.session.preauth-issue" || r.Action == "identity.oauth.signin-start" || r.Action == "identity.oauth.callback") && (r.Resource.Type == "identity.anonymous-flow" || r.Resource.Type == "identity.request-admission" || r.Resource.Type == "identity.command")
			// OAuth logout completion acts for the original user.
			allow = allow || r.Action == "identity.oauth.logout-complete" && (r.Resource.Type == "identity.user" && r.Resource.ID == "onetap-user" || r.Resource.Type == "identity.command")
			if denyNativeSigninFlow.Load() && r.Action == "identity.oauth.signin-start" && r.Resource.Type == "identity.anonymous-flow" {
				allow = false
			}
		}
		if r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == "onetap-user" {
			allow = (r.Action == "identity.oauth.reauthentication-start" || r.Action == "identity.oauth.reauthenticate") && (r.Resource.Type == "identity.user" && r.Resource.ID == "onetap-user" || r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.oauth.reauthentication-start" || r.Resource.Type == "identity.command")
			allow = allow || r.Action == "identity.oauth.logout-start" && (r.Resource.Type == "identity.user" && r.Resource.ID == "onetap-user" || r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.oauth.logout-start" || r.Resource.Type == "identity.command")
		}
	}
	if allow {
		return authorization.Decision{Outcome: authorization.Allow}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny}, nil
}

func reauthenticationNativeFixture(t *testing.T) *reauthenticationNative {
	t.Helper()
	// This helper supplies migrated native owners and an existing account/user;
	// no Google authorization or callback is invoked. The source below is obtained
	// exclusively through the generic native code flow with a distinct account.
	ctx, pool, c, _ := oneTapStartIntegrationFixture(t)
	accounts := kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 50}, Version: 51}, Version: 52}
	for _, source := range []migrations.Source{
		kernel.OAuthRPPreparationErasureMigrationSource{Base: accounts, Version: 53}, mfapg.MigrationSource{Version: 54},
		sessionpg.IssueMigrationSource{Base: sessionpg.RevocationMigrationSource{Base: sessionpg.MigrationSource{Schema: c.Session.Schema, Version: 30}, Version: 55}, Version: 56},
		sessionpg.CSRFMigrationSource{Schema: c.Session.Schema, Version: 57},
		sessionpg.OAuthSigninMigrationSource{Schema: c.Session.Schema, Version: 58, ValidationVersion: 59, PreviousConstraint: "session_issuances_purpose_check"},
	} {
		reauthenticationInstall(t, ctx, pool, source, 50)
	}
	authorityHistory, err := authoritypg.AuthoritySchemaMigration(60)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, authorityHistory.Up); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,'onetap-user','active',1)`,
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('01',16),'hex'),$1,'identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex'))`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('01',16),'hex'),$1,'identity.password.signup')`,
		`INSERT INTO identity_mfa.factor_authorities VALUES($1,'onetap-user',1,0,decode(repeat('01',16),'hex'),'identity.password.signup')`,
	} {
		if _, err := pool.Raw().Exec(ctx, statement, oneTapStartTenant); err != nil {
			t.Fatal("existing account authority fixture", err)
		}
	}
	if _, err := authoritypg.InitializeAuthority(ctx, pool.Raw(), authoritypg.AuthorityScope{TenantID: oneTapStartTenant, PolicyNamespace: "users", SubjectID: "onetap-user"}, time.Second); err != nil {
		t.Fatal(err)
	}
	signing, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := session.NewDigestKey(1, bytes.Repeat([]byte{121}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(1, bytes.Repeat([]byte{122}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cookiePolicy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	sourceConfig := SigninCompletionConfig{Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: fixtureStepDeadline, LookupKey: lookup, TokenSize: 32, Cookie: cookiePolicy}, CSRF: csrfKey}
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides, authorization.PolicyDefinition{ID: oneTapStartPolicy, Revision: 9, Evaluator: reauthenticationApplicationPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	authorize, err := authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	query := kernel.CommandQueryPolicy{Authorization: authorize, Clock: clock.System{}, PolicyVersion: 9}
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &query
	provider := newReauthenticationProviderFixture(t, signing)
	for _, statement := range []string{
		`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,'onetap-user','generic-credential',3,'identity/oauth',1,true)`,
		`WITH a AS(SELECT 'generic'::text provider,'https://generic.example'::text issuer,'generic-subject'::text subject) INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked) SELECT $1,'onetap-user','generic-account',provider,issuer,subject,sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,true FROM a`,
		`INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES($1,'onetap-user','generic-credential','generic-account')`,
	} {
		if _, err := pool.Raw().Exec(ctx, statement, oneTapStartTenant); err != nil {
			t.Fatal("existing generic account fixture", err)
		}
	}
	riskPolicy, custody, keys := reauthenticationRiskFixture(t, pool)
	riskBase := riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: "reauthentication_risk", Version: 90}, Version: 91}, Version: 92}
	for _, source := range []migrations.Source{
		riskpg.CounterMigrationSource{Base: riskBase, Version: 93}, riskpg.CounterKeyVersionMigrationSource{Schema: "reauthentication_risk", Version: 94},
		ProviderAuthorityMigrationSource{Schema: c.Schema, Version: 95}, ReauthenticationMigrationSource{Schema: c.Schema, Version: 96, ValidationVersion: 97},
		kernel.OAuthReauthenticationPreparationErasureMigrationSource{Base: kernel.MigrationSource{}, Version: 99},
	} {
		reauthenticationInstall(t, ctx, pool, source, 90)
	}
	owner, err := NewSigninService(pool, SigninServiceConfig{Schema: c.Schema, ConfigurationID: "generic-source", PolicyID: oneTapStartPolicy, GlobalAuthorityID: c.GlobalAuthorityID, Origin: oneTapStartOrigin, Providers: []oauth.Provider{provider.provider}, CallbackAllowlist: []string{oneTapStartOrigin + "/complete", oneTapStartOrigin + "/failed"}, Session: c.Session, FlowKeys: []session.DigestKey{c.Issuance.LookupKey}, Risk: custody, Coordinator: c.Coordinator, Capability: c.Capability, CapabilityPreparation: c.CapabilityPreparation, MaximumDuration: fixtureServiceDeadline, StateLifetime: 5 * time.Minute, AuditRetentionPolicyVersion: 1, IntentKey: [32]byte{101}, CurrentStateKeyVersion: 1, StateKeys: map[uint32][32]byte{1: {102}}, CurrentPKCEKeyVersion: 1, PKCECommitmentKeys: map[uint32][32]byte{1: {103}}, CurrentEnvelopeKey: c.CurrentEnvelopeKey, EnvelopeKeys: c.EnvelopeKeys})
	if err != nil {
		t.Fatal("actual generic native RP owner", err)
	}
	completion, err := NewSigninCompletionService(owner, SigninCompletionConfig{ConfigurationID: "generic-source-session", PolicyNamespace: "users", Audience: "identity", Issuer: sourceConfig.Issuer, CSRF: sourceConfig.CSRF})
	if err != nil {
		t.Fatal(err)
	}
	flowConfig := c.Issuance
	flowConfig.Action = "identity.oauth.callback"
	flowConfig.CallbackURL = oneTapStartOrigin + "/complete"
	executor, err := sessionpg.NewPreAuthIssueExecutor(pool, sessionpg.PreAuthIssueExecutorConfig{Repository: c.Session, Coordinator: c.Coordinator, Authorization: authorize, Clock: clock.System{}, ActorID: flowConfig.ActorID, Action: flowConfig.Action, Origin: flowConfig.Origin, CallbackURL: flowConfig.CallbackURL, PolicyID: flowConfig.PolicyID, PolicyVersion: flowConfig.PolicyVersion, AuditRetentionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := session.NewPreAuthIssuer(executor, flowConfig)
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.PersistentSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	prepared, err := issuer.Prepare(session.PreAuthPrepareInput{CommandID: id, TenantID: oneTapStartTenant, CorrelationID: string(id), Remember: remember})
	if err != nil {
		t.Fatal(err)
	}
	browser, err := issuer.Issue(ctx, prepared)
	if err != nil || browser.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual original generic browser", err)
	}
	flow, _ := browser.Flow.Bindings()
	cookie, err := browser.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.NewIdempotencyKey([]byte("generic-source-original"))
	callback, _ := oauth.NewValidatedCallbackURL(flowConfig.CallbackURL, owner.config.CallbackAllowlist)
	failure, _ := oauth.NewValidatedCallbackURL(oneTapStartOrigin+"/failed", owner.config.CallbackAllowlist)
	scopes, _ := oauth.NewScopeSet(provider.provider.Profile().Scopes)
	sourceCaller := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: string(id), Request: authorization.Request{Tenant: oneTapStartTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: oneTapStartActor}, Action: "identity.oauth.signin-start", Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flow.Binding.ID)}}}
	request := oauth.SigninStartRequest{TenantID: oneTapStartTenant, FlowID: flow.Binding.ID, FlowCookie: bearerauth.NewBearerCredential(cookie), Provider: "generic", Callback: callback, ErrorCallback: failure, Scopes: scopes, SignupDisabled: true, IdempotencyKey: key, Remember: remember, Caller: sourceCaller, Origin: oneTapStartOrigin, Network: "192.0.2.19", Device: "native-generic-device"}
	// An explicit policy Deny of the browser flow is the sign-in start owner's
	// definite denial, not the kernel's redacted outage.
	denied := request
	denied.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("generic-source-denied"))
	denyNativeSigninFlow.Store(true)
	_, deniedErr := owner.SigninStart(ctx, denied)
	denyNativeSigninFlow.Store(false)
	if deniedErr != (identity.ProofDeniedError{}) {
		t.Fatal("policy Deny of sign-in start was not a definite denial", deniedErr)
	}
	started, err := owner.SigninStart(ctx, request)
	if err != nil {
		t.Fatal("genuine source start", err)
	}
	input := provider.input(t, started.RedirectURI.String(), "source")
	defer input.Destroy()
	providerProfile := provider.provider.Profile()
	var rawQuery string
	if err := input.Use(ctx, func(_ context.Context, code, state []byte) error {
		rawQuery = url.Values{"code": {string(code)}, "state": {string(state)}, "iss": {providerProfile.Issuer}}.Encode()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	parsed, err := oauth.ParseQueryCallback(ctx, rawQuery, providerProfile)
	if err != nil {
		t.Fatal("parse genuine generic source callback", err)
	}
	defer parsed.Destroy()
	signedIn, err := completion.Callback(ctx, oauth.SigninCallbackRequest{TenantID: request.TenantID, FlowCookie: request.FlowCookie, Callback: parsed, Origin: request.Origin, Network: request.Network, Device: request.Device})
	if err != nil || signedIn.Session.CommitOutcome != identity.CommitOutcomeCommitted {
		var generated, retained, attached bool
		id, _ := base64.RawURLEncoding.Strict().DecodeString(string(signedIn.Session.CommandID))
		observation := pool.Raw().QueryRow(ctx, `SELECT preparation_started_generation IS NOT NULL,
 preparation_ciphertext IS NOT NULL, command_plan IS NOT NULL
 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, string(request.TenantID), id).Scan(&generated, &retained, &attached)
		t.Fatalf("genuine generic source session: %v (provider calls=%d generation=%t retained=%t attached=%t observation=%v)",
			err, provider.calls.Load(), generated, retained, attached, observation)
	}
	source, err := signedIn.Session.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := signedIn.Session.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	csrf := signedIn.CSRFToken
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{111}, 32))
	signer, err := NewReauthenticationSigningKey("native-evidence", private)
	if err != nil {
		t.Fatal(err)
	}
	public := bytes.Clone(private[32:])
	clear(private)
	configuration := ReauthenticationConfig{Schema: c.Schema, ConfigurationID: "generic-reauthentication", PolicyID: oneTapStartPolicy, Origin: oneTapStartOrigin, Providers: []*oauth.OIDCProvider{provider.provider}, Session: sessionpg.SessionServiceConfig{Repository: c.Session, Profile: sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: c.GlobalAuthorityID, PolicyNamespace: "users", Audience: "identity", AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity", Clock: clock.System{}, MaximumDuration: fixtureSessionDeadline, LookupKeys: []session.DigestKey{sourceConfig.Issuer.LookupKey}}}, CSRFKeys: []session.CSRFKey{sourceConfig.CSRF}, Coordinator: c.Coordinator, Counters: riskpg.Config{Schema: "reauthentication_risk", PolicyVersion: 3, CommandCounters: &risk.CommandCounterPolicyConfig{Policy: riskPolicy, Keys: keys}}, Capability: c.Capability, CapabilityPreparation: c.CapabilityPreparation, MaximumDuration: fixtureServiceDeadline, StateLifetime: 5 * time.Minute, AuditRetentionPolicyVersion: 1, IntentKey: [32]byte{112}, CurrentStateKeyVersion: 1, StateKeys: map[uint32][32]byte{1: {113}}, CurrentPKCEKeyVersion: 1, PKCECommitmentKeys: map[uint32][32]byte{1: {114}}, CurrentEnvelopeKey: c.CurrentEnvelopeKey, EnvelopeKeys: c.EnvelopeKeys, SigningKey: signer, VerificationKeys: map[string]ed25519.PublicKey{"native-evidence": public}, Issuer: "identity.example", Environment: "test", Audience: "identity"}
	configuration.Session.Validation.ClockUncertainty = time.Millisecond
	configuration.Counters.EvidenceKeys = custody.Keys
	configuration.Counters.CurrentEnvelopeKey = c.CurrentEnvelopeKey
	configuration.Counters.EnvelopeKeys = c.EnvelopeKeys
	service, err := NewReauthenticationService(pool, configuration)
	if err != nil {
		t.Fatal("actual reauthentication native owner", err)
	}
	authority, err := NewProviderAuthority(pool, c.Schema, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := NewProviderAuthorityOperator(authority, c.Issuance.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	command, _ := identity.NewCommandID()
	if _, err := operator.Apply(ctx, ProviderAuthorityChange{Key: ProviderAuthorityKey{TenantID: oneTapStartTenant, ProviderID: "generic"}, Next: ProviderAuthorityState{Version: 1, ProfileVersion: 7, Enabled: true}, CommandID: command}); err != nil {
		t.Fatal(err)
	}
	return &reauthenticationNative{ctx: ctx, pool: pool, config: configuration, service: service, operator: operator, provider: provider, source: source, bearer: bearerauth.NewBearerCredential(bearer), csrf: csrf}
}

func reauthenticationInstall(t *testing.T, ctx context.Context, pool *database.Pool, source migrations.Source, minimum migrations.Version) {
	t.Helper()
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range history {
		if m.Version() < minimum {
			continue
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, m.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install producer prerequisite", m.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func reauthenticationRiskFixture(t *testing.T, pool *database.Pool) (risk.Policy, risk.AuthenticationAdmissionCustodyConfig, []risk.CounterDigestKey) {
	t.Helper()
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, OAuthProviderDiscovery: true, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "velocity"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	policy, err = policy.WithOAuthReauthentication()
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{123}, 32))
	if err != nil {
		t.Fatal(err)
	}
	keys := []risk.CounterDigestKey{key}
	counted, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: keys, Store: &oneTapStartCounterBoundary{}, Clock: time.Now, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Clock: time.Now, Timeout: fixtureStepDeadline, Counters: &counted, Sources: []risk.Source{{Name: "status", Version: "generic-native-fixture-v1", Timeout: time.Second, Read: func(_ context.Context, c risk.Context) (risk.Signal, error) {
		return risk.Signal{Tenant: c.Tenant, Operation: c.Operation, Attempt: c.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: c.Now, ExpiresAt: c.Now.Add(30 * time.Second)}, nil
	}}}, DecisionAudit: &risk.DecisionAuditConfig{PolicyID: oneTapStartPolicy, Timeout: fixtureAuditDeadline, Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, OnLoss: func(ctx context.Context, lost risk.DecisionDelivery) error {
		_, err := sink.Append(ctx, lost.Record())
		return err
	}}})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{124}, 32), bytes.Repeat([]byte{125}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return policy, risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluation, ConfigurationID: "generic-reauthentication-risk", Keys: []risk.EvidenceKey{evidence}}, keys
}

func fmtReauthenticationJSON(t *testing.T, v any) string {
	t.Helper()
	wire, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(wire)
}

type reauthenticationProviderCode struct{ nonce, challenge, mode string }
type reauthenticationProviderFixture struct {
	provider *oauth.OIDCProvider
	mu       sync.Mutex
	codes    map[string]reauthenticationProviderCode
	calls    atomic.Int32
}

func newReauthenticationProviderFixture(t *testing.T, key *rsa.PrivateKey) *reauthenticationProviderFixture {
	t.Helper()
	f := &reauthenticationProviderFixture{codes: map[string]reauthenticationProviderCode{}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if r.Method != "POST" || r.URL.Path != "/token" || r.ParseForm() != nil {
			t.Error("unexpected provider request")
			w.WriteHeader(400)
			return
		}
		f.mu.Lock()
		original, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		f.mu.Unlock()
		d := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(d[:]) != original.challenge || r.Form.Get("redirect_uri") != oneTapStartOrigin+"/generic-callback" {
			t.Error("code exchange lost original S256/redirect")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if original.mode == "refused" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		if original.mode == "unknown" {
			w.WriteHeader(503)
			_, _ = io.WriteString(w, `{"error":"temporarily_unavailable"}`)
			return
		}
		// Providers report whole seconds. A genuine fresh event must occur at
		// or after the exact subsecond native start, never rounded backwards.
		if original.mode != "source" {
			timer := time.NewTimer(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
			defer timer.Stop()
			select {
			case <-r.Context().Done():
				return
			case <-timer.C:
			}
		}
		now := time.Now().UTC()
		claims := map[string]any{"iss": "https://generic.example", "sub": "generic-subject", "aud": "generic-client", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": original.nonce, "auth_time": now.Unix()}
		body, err := json.Marshal(claims)
		if err != nil {
			t.Error(err)
			return
		}
		message := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"native-test"}`)) + "." + base64.RawURLEncoding.EncodeToString(body)
		digest := sha256.Sum256([]byte(message))
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Error(err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": message + "." + base64.RawURLEncoding.EncodeToString(signature), "access_token": "synthetic-provider-access", "refresh_token": "synthetic-provider-refresh", "token_type": "Bearer", "expires_in": 60})
	}))
	t.Cleanup(server.Close)
	provider, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: "generic", Version: 7, Issuer: "https://generic.example", AuthorizationEndpoint: server.URL + "/authorize", TokenEndpoint: server.URL + "/token", RedirectURI: oneTapStartOrigin + "/generic-callback", ClientID: "generic-client", ClientSecret: []byte("fixture-only-client-secret"), ClientAuthentication: oauth.ClientSecretPost, Scopes: []string{"openid"}, Algorithms: []string{"RS256"}, KeySet: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, HTTPClient: server.Client(), Clock: clock.System{}, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	f.provider = provider
	return f
}
func (f *reauthenticationProviderFixture) input(t *testing.T, authorizationURL, mode string) identity.OAuthCallbackInput {
	t.Helper()
	u, err := url.Parse(authorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	id, _ := identity.NewCommandID()
	code := "fixture-original-code-" + string(id)
	f.mu.Lock()
	f.codes[code] = reauthenticationProviderCode{q.Get("nonce"), q.Get("code_challenge"), mode}
	f.mu.Unlock()
	input, err := identity.NewOAuthCallbackInput([]byte(code), q.Get("state"), identity.OAuthCallbackLimits{MaxCodeBytes: 256, StateBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	return input
}
