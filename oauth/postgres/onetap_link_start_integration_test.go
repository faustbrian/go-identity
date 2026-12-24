//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	policy "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// oneTapLinkSignedIn is a real password session for oneTapLinkUser and
// a link-enabled start owner over the same stores.
type oneTapLinkSignedIn struct {
	ctx    context.Context
	pool   *database.Pool
	signin *OneTapStartService
	// signinCompletion completes only anonymous sign-in flows.
	signinCompletion *OneTapCompletionService
	link             *OneTapStartService
	completion       OneTapCompletionConfig
	start            OneTapStartConfig
	signing          *rsa.PrivateKey
	bearer           string
	csrf             session.CSRFToken
	// other is a second user's own signed-in session.
	other oneTapLinkTestSession
}

func oneTapLinkSignedInFixture(t *testing.T) oneTapLinkSignedIn {
	t.Helper()
	return oneTapLinkSignedInFixtureWith(t, nil)
}

// oneTapLinkSignedInFixtureWith lets a test adjust the start configuration,
// such as its provider authority, before the link owner is built.
func oneTapLinkSignedInFixtureWith(t *testing.T, prepare func(context.Context, *database.Pool, *OneTapStartConfig)) oneTapLinkSignedIn {
	t.Helper()
	return oneTapLinkSignedInFixtureOn(t, prepare, clock.System{})
}

// oneTapLinkSignedInFixtureOn issues the password sessions and validates them
// in the link start on app, the application clock of the host that signed the
// user in, which may run ahead of or behind PostgreSQL.
func oneTapLinkSignedInFixtureOn(t *testing.T, prepare func(context.Context, *database.Pool, *OneTapStartConfig), app clock.Clock) oneTapLinkSignedIn {
	t.Helper()
	ctx, pool, start, signinCompletion, config, signing, c := oneTapNativeCallbackFixtureWithStart(t, true)
	if prepare != nil {
		prepare(ctx, pool, &c)
	}
	sessions, lookup, csrfKey := oneTapLinkPasswordSessions(t, ctx, pool, c, app)
	config.CSRF, config.Issuer.LookupKey = csrfKey, lookup
	link, err := NewAssertionOneTapLinkStartService(pool, oneTapLinkStartConfigOn(c, config, app))
	if err != nil {
		t.Fatal("configure link start", err)
	}
	return oneTapLinkSignedIn{ctx: ctx, pool: pool, signin: start, signinCompletion: signinCompletion, link: link, completion: config, start: c, signing: signing, bearer: sessions[0].bearer, csrf: sessions[0].csrf, other: sessions[1]}
}

// oneTapLinkUser has an opaque ID, as the risk and audit attribution of a
// signed-in actor requires.
const (
	oneTapLinkUser      = "AAAAAAAAAAAAAAAAAAAAEw"
	oneTapLinkOtherUser = "AAAAAAAAAAAAAAAAAAAAFA"
)

var oneTapLinkTestUsers = []struct{ user, email string }{{oneTapLinkUser, "linker@example.test"}, {oneTapLinkOtherUser, "other@example.test"}}

type oneTapLinkTestSession struct {
	user   identity.UserID
	bearer string
	csrf   session.CSRFToken
}

type oneTapLinkAllowPolicy struct{}

func (oneTapLinkAllowPolicy) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision}, nil
}

type oneTapLinkPoolTx struct{ pool *database.Pool }

func (t oneTapLinkPoolTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return t.pool.Raw().Query(ctx, sql, args...)
}

func (t oneTapLinkPoolTx) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	tag, err := t.pool.Raw().Exec(ctx, sql, args...)
	return tag.RowsAffected(), err
}

// oneTapLinkPasswordSessions signs each test user in with a real password
// through the native password owner and returns the sessions' bearers and CSRF
// tokens and the keys that verify them.
func oneTapLinkPasswordSessions(t *testing.T, ctx context.Context, pool *database.Pool, c OneTapStartConfig, app clock.Clock) ([]oneTapLinkTestSession, session.DigestKey, session.CSRFKey) {
	t.Helper()
	for _, source := range []migrations.Source{passwordpg.MigrationSource{}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install password history", step.Name(), err)
			}
		}
	}
	// Admit password sign-in beside the One Tap session purposes already
	// installed in this disposable schema.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE onetap_sessions.session_issuances DROP CONSTRAINT session_issuances_purpose_onetap_v1;
ALTER TABLE onetap_sessions.session_issuances ADD CONSTRAINT session_issuances_purpose_link_test CHECK(purpose IN('identity.session.issue','identity.oauth.onetap-callback','identity.password.signin'))`); err != nil {
		t.Fatal("admit password sessions", err)
	}
	limits := primitive.Limits{PasswordBytes: 128, EncodedHashBytes: 256, Argon2Time: 2, MemoryKiB: 16, Parallelism: 1, SaltBytes: 16, OutputBytes: 32, BcryptCost: 4, Concurrent: 2, Queue: 2}
	hashPolicy, err := primitive.NewPolicy(primitive.PolicyConfig{Algorithm: primitive.Argon2id, Argon2id: primitive.Argon2idParameters{Version: 19, Time: 1, MemoryKiB: 8, Parallelism: 1, SaltLength: 8, OutputLength: 16}, Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := primitive.New(hashPolicy)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := crypto.Hash(ctx, []byte("link-password"))
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range oneTapLinkTestUsers {
		claim := fmt.Sprintf("%02x", 0x13+i)
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, []any{u.user}},
			{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat($2,16),'hex'),$1,'identity.password.signup',decode(repeat($2,32),'hex'),1,decode('01','hex'))`, []any{claim}},
			{`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat($2,16),'hex'),$1,'identity.password.signup')`, []any{claim}},
			{`INSERT INTO identity_mfa.factor_authorities VALUES($1,$2,1,0,decode(repeat($3,16),'hex'),'identity.password.signup')`, []any{u.user, claim}},
			{`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'password',1,'identity/password',7,true)`, []any{u.user}},
			{`INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES($1,$2,$4,'email',$3,true,true,1,2,1,clock_timestamp())`, []any{u.user, u.email, "email-" + claim}},
			{`INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash) VALUES($1,$2,'password',7,'argon2id',$3)`, []any{u.user, hash.String()}},
		} {
			if _, err := pool.Raw().Exec(ctx, statement.sql, append([]any{oneTapStartTenant}, statement.args...)...); err != nil {
				t.Fatal("seed the password account", err)
			}
		}
		if _, err := policy.InitializeAuthority(ctx, pool.Raw(), policy.AuthorityScope{TenantID: oneTapStartTenant, PolicyNamespace: "users", SubjectID: authorization.SubjectID(u.user)}, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	normalization, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "link-email", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, MaximumBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := passwordpg.NewSigninSigningKey("link-signin", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, 32)).Public().(ed25519.PublicKey)
	lookup, _ := session.NewDigestKey(1, bytes.Repeat([]byte{92}, 32))
	flowKey, _ := session.NewDigestKey(1, bytes.Repeat([]byte{93}, 32))
	csrfKey, _ := session.NewCSRFKey(1, bytes.Repeat([]byte{94}, 32))
	cookies, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	query := kernel.CommandQueryPolicy{Authorization: oneTapLinkAllowPolicy{}, Clock: clock.System{}, PolicyVersion: 3}
	profile := oneTapLinkPasswordProfile(c)
	sc := passwordpg.SigninConfig{Repository: passwordpg.Config{MaximumDuration: fixtureStepDeadline, HashPolicy: hashPolicy},
		Verifier: password.VerifierConfig{Primitive: crypto, MaximumBytes: 128, Timeout: time.Second, DummyHash: hash, Now: time.Now}, Session: c.Session, Profile: profile,
		Address: email.AddressPolicy{MaximumBytes: 512, Canonicalization: normalization}, FlowKeys: []session.DigestKey{flowKey},
		Issuance: session.IssuerConfig{Clock: app, MaximumDuration: fixtureStepDeadline, LookupKey: lookup, TokenSize: 32, Cookie: cookies}, CSRFKey: csrfKey,
		Risk:        oneTapStartIntegrationRisk(t, pool, &oneTapStartCounterBoundary{}),
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: fixtureCoordinatorDeadline, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {95}}, QueryPolicy: &query, AdmissionPolicy: &query},
		SigningKey:  signer, VerificationKeys: map[string]ed25519.PublicKey{"link-signin": public}, Issuer: "issuer", Environment: "test", ProofTTL: time.Minute, PolicyID: "login",
		IdentifierKey: bytes.Repeat([]byte{96}, 32), Origins: []string{oneTapStartOrigin}, CallbackURLs: []string{oneTapStartOrigin + "/after"}}
	signin, err := passwordpg.NewSigninService(pool, sc)
	if err != nil {
		t.Fatal("compose password sign-in", err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.PersistentSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	var out []oneTapLinkTestSession
	for i, u := range oneTapLinkTestUsers {
		flowCookie := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(97 + i)}, 32))
		id, err := identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		b := session.PreAuthBinding{ID: id, Intent: session.PreAuthIntent{TenantID: oneTapStartTenant, Action: "identity.password.signin", Origin: oneTapStartOrigin, CallbackURL: oneTapStartOrigin + "/after", Nonce: [32]byte{98}, Remember: remember, PolicyID: "login", PolicyVersion: 3}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
		token, _ := session.ParseToken(flowCookie)
		digest, err := token.PreAuthDigest(flowKey, b)
		if err != nil {
			t.Fatal(err)
		}
		flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := sessionpg.InsertPreAuth(ctx, oneTapLinkPoolTx{pool}, c.Session, flow); err != nil {
			t.Fatal(err)
		}
		secret, err := primitive.NewSecret([]byte("link-password"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(secret.Destroy)
		result, err := signin.Signin(ctx, password.SigninRequest{TenantID: oneTapStartTenant, PreAuthID: id, Cookie: auth.NewBearerCredential(flowCookie), Identifier: identifier.Input(u.email),
			Password: secret, Remember: remember, Origin: oneTapStartOrigin, CallbackURL: oneTapStartOrigin + "/after", Network: "192.0.2.19", Device: "trusted-onetap-browser",
			Caller: authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: oneTapStartTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "ingress"},
				Action: "identity.password.signin", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.signin"}}}})
		if err != nil || result.State != authproof.SignInStateAuthenticated {
			t.Fatal("password sign-in of the linking user", err)
		}
		bearer, err := result.Issuance.Token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, oneTapLinkTestSession{user: identity.UserID(u.user), bearer: bearer, csrf: result.CSRFToken})
	}
	return out, lookup, csrfKey
}

func oneTapLinkPasswordProfile(c OneTapStartConfig) sessionpg.IdentifierAdmissionConfig {
	return sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: c.GlobalAuthorityID, PolicyNamespace: "users", Audience: "identity", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
}

func oneTapLinkStartConfig(c OneTapStartConfig, completion OneTapCompletionConfig) OneTapLinkStartConfig {
	return oneTapLinkStartConfigOn(c, completion, clock.System{})
}

// oneTapLinkStartConfigOn validates the original session on app.
func oneTapLinkStartConfigOn(c OneTapStartConfig, completion OneTapCompletionConfig, app clock.Clock) OneTapLinkStartConfig {
	return OneTapLinkStartConfig{Start: c, CSRFKeys: []session.CSRFKey{completion.CSRF}, Session: sessionpg.SessionServiceConfig{Repository: c.Session,
		Profile:    oneTapLinkPasswordProfile(c),
		Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity", Clock: app, MaximumDuration: fixtureSessionDeadline, ClockUncertainty: 100 * time.Millisecond, LookupKeys: []session.DigestKey{completion.Issuer.LookupKey}}}}
}

func (f oneTapLinkSignedIn) request(t *testing.T, key string) OneTapLinkStartRequest {
	t.Helper()
	_, browser := oneTapStartIntegrationRequest(t, key)
	return OneTapLinkStartRequest{Browser: browser, Session: auth.NewBearerCredential(f.bearer), CSRFToken: f.csrf}
}

func oneTapLinkStartCounts(t *testing.T, f oneTapLinkSignedIn) (flows, grants, linkGrants int) {
	t.Helper()
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM onetap_sessions.preauth_transactions),
 (SELECT count(*) FROM onetap_oauth.onetap_callback_grants),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.oauth.onetap-link-callback')`).Scan(&flows, &grants, &linkGrants); err != nil {
		t.Fatal(err)
	}
	return flows, grants, linkGrants
}

// The link start authenticates the original session and its CSRF token and
// commits a flow and link grant bound to that session's own user only.
func TestOneTapLinkStartBindsFlowToSignedInUser(t *testing.T) {
	f := oneTapLinkSignedInFixture(t)
	ctx := f.ctx
	flowsBefore, grantsBefore, _ := oneTapLinkStartCounts(t, f)
	if _, err := f.signin.StartLink(ctx, f.request(t, "link-on-signin-service")); err == nil {
		t.Fatal("a sign-in start owner accepted a link start")
	}
	_, browser := oneTapStartIntegrationRequest(t, "anonymous-on-link-service")
	if _, err := f.link.Start(ctx, browser); err == nil {
		t.Fatal("a link start owner accepted an anonymous start")
	}
	foreignCSRF := f.request(t, "link-foreign-csrf")
	foreignCSRF.CSRFToken = session.CSRFToken{}
	if _, err := f.link.StartLink(ctx, foreignCSRF); err == nil {
		t.Fatal("a link start without the session's CSRF token committed")
	}
	other, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	otherWire, err := other.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	foreignBearer := f.request(t, "link-foreign-bearer")
	foreignBearer.Session = auth.NewBearerCredential(otherWire)
	var forbidden identity.ForbiddenError
	if _, err := f.link.StartLink(ctx, foreignBearer); !errors.As(err, &forbidden) {
		t.Fatal("an unknown session bearer was not refused", err)
	}
	// A user with enrolled MFA cannot add a single-factor provider login.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=1 WHERE tenant_id=$1 AND user_id='AAAAAAAAAAAAAAAAAAAAEw'`, oneTapStartTenant); err != nil {
		t.Fatal(err)
	}
	//glippy:ignore error-comparison -- the kernel passes only the bare denial; a wrapped one must fail here.
	if _, err := f.link.StartLink(ctx, f.request(t, "link-mfa-enrolled")); err != (identity.ProofDeniedError{}) {
		t.Fatal("an MFA-enrolled user's link start was not a bare definite denial", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=0 WHERE tenant_id=$1 AND user_id='AAAAAAAAAAAAAAAAAAAAEw'`, oneTapStartTenant); err != nil {
		t.Fatal(err)
	}
	if flows, grants, linkGrants := oneTapLinkStartCounts(t, f); flows != flowsBefore || grants != grantsBefore || linkGrants != 0 {
		t.Fatal("a refused link start left effects", flows, grants, linkGrants)
	}

	started, err := f.link.StartLink(ctx, f.request(t, "link-original"))
	flow, delivered := started.Browser()
	if err != nil || started.Outcome != identity.CommitOutcomeCommitted || started.Replayed || !delivered {
		t.Fatal("the signed-in link start did not commit and deliver", err)
	}
	if _, err := flow.Token.Reveal(); err != nil {
		t.Fatal("the link start withheld its flow cookie", err)
	}
	stored, err := sessionpg.ReadProviderPreAuth(ctx, f.pool.Raw(), f.start.Session, oneTapStartTenant, flow.FlowID, f.link.selected)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := stored.ProviderBindings()
	want := session.OneTapLinkSubjectCommitment(oneTapStartTenant, oneTapLinkUser, flow.FlowID)
	if err != nil || bound.Transaction.Binding.Intent.InitiatingSubject != want {
		t.Fatal("the link flow is not bound to its signed-in user", err)
	}
	flowID, err := base64.RawURLEncoding.Strict().DecodeString(string(flow.FlowID))
	if err != nil {
		t.Fatal(err)
	}
	var linkGrants, custody, commands int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.oauth.onetap-link-callback' AND subject_id='AAAAAAAAAAAAAAAAAAAAEw' AND state='issued' AND uses=0 AND max_uses=1),
 (SELECT count(*) FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$2 AND proof_ciphertext IS NOT NULL),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.oauth.onetap-start' AND state='committed' AND preparation_ciphertext IS NULL)`, oneTapStartTenant, flowID).
		Scan(&linkGrants, &custody, &commands); err != nil || linkGrants != 1 || custody != 1 || commands != 1 {
		t.Fatal("the link start did not commit its own user-scoped grant and custody", linkGrants, custody, commands, err)
	}

	replay, err := f.link.StartLink(ctx, f.request(t, "link-original"))
	if _, again := replay.Browser(); err != nil || !replay.Replayed || again || replay.CommandID != started.CommandID {
		t.Fatal("the exact link retry was not a tokenless replay", err)
	}
	if flows, _, linkGrants := oneTapLinkStartCounts(t, f); flows != flowsBefore+1 || linkGrants != 1 {
		t.Fatal("the link retry duplicated effects", flows, linkGrants)
	}

	// A missing MFA authority row is permanent and equally a definite denial.
	if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, oneTapStartTenant, oneTapLinkUser); err != nil {
		t.Fatal(err)
	}
	//glippy:ignore error-comparison -- the kernel passes only the bare denial; a wrapped one must fail here.
	if _, err := f.link.StartLink(ctx, f.request(t, "link-mfa-absent")); err != (identity.ProofDeniedError{}) {
		t.Fatal("a link start without MFA authority was not a bare definite denial", err)
	}
	if flows, _, linkGrants := oneTapLinkStartCounts(t, f); flows != flowsBefore+1 || linkGrants != 1 {
		t.Fatal("a link start without MFA authority left effects", flows, linkGrants)
	}
}

// A committed link start's outcome is recovered from the initiating user's
// own command, the exact query PreAuthIssuer.Recover sends; another user's
// query for the same command is refused.
func TestOneTapLinkStartRecoversThroughTheInitiatingUser(t *testing.T) {
	f := oneTapLinkSignedInFixture(t)
	ctx := f.ctx
	started, err := f.link.StartLink(ctx, f.request(t, "link-start-recovery"))
	flow, delivered := started.Browser()
	if err != nil || !delivered {
		t.Fatal("start the link flow", err)
	}
	op := kernel.OneTapLinkStartOperation()
	q := identity.RecoveryQuery{CommandID: started.CommandID, TenantID: oneTapStartTenant, UserID: oneTapLinkUser, ActorID: oneTapLinkUser,
		ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: string(flow.FlowID)}
	p := &oneTapStartPhase{service: f.link, link: &oneTapLinkStart{user: oneTapLinkUser}}
	// End to end: the session issuer's own Recover sends the user-bound query.
	stored, err := sessionpg.ReadProviderPreAuth(ctx, f.pool.Raw(), f.start.Session, oneTapStartTenant, flow.FlowID, f.link.selected)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := f.link.newSessionIssuer(p)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Recover(ctx, session.PreAuthIssueCommand{CommandID: started.CommandID, CorrelationID: string(started.CommandID), Record: stored, UserID: oneTapLinkUser})
	if err != nil || issued.CommitOutcome != identity.CommitOutcomeCommitted || !issued.Replayed {
		t.Fatal("PreAuthIssuer.Recover did not recover the committed link start", err)
	}
	if _, err := issued.Token.Reveal(); err == nil {
		t.Fatal("link start recovery disclosed the flow cookie")
	}
	recovered, err := p.RecoverPreAuthIssue(ctx, q)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Binding.CommandID != started.CommandID || recovered.Binding.UserID != oneTapLinkUser {
		t.Fatal("the committed link start was not recovered for its user", err)
	}
	foreign := q
	foreign.UserID, foreign.ActorID = oneTapLinkOtherUser, oneTapLinkOtherUser
	var forbidden identity.ForbiddenError
	if other, err := p.RecoverPreAuthIssue(ctx, foreign); !errors.As(err, &forbidden) || other.Binding.CommandID != "" {
		t.Fatal("another user's query recovered the link start", err)
	}
	anonymous := q
	anonymous.UserID, anonymous.AnonymousFlowID = "", string(flow.FlowID)
	if _, err := p.RecoverPreAuthIssue(ctx, anonymous); !errors.As(err, &forbidden) {
		t.Fatal("an anonymous-scope query reached the link start", err)
	}
}
