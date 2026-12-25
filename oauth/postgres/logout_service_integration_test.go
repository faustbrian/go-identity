//go:build integration

package postgres

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const (
	logoutTestEndpoint = "https://generic.example/logout"
	logoutTestCallback = oneTapStartOrigin + "/oauth/logout-complete"
	logoutTestFinal    = oneTapStartOrigin + "/signed-out"
)

type logoutFixture struct {
	*reauthenticationNative
	service *LogoutService
	config  LogoutServiceConfig
}

type logoutFixtureOptions struct {
	endpoint bool
	version  uint64 // provider profile version; the session was issued by 7
	oauthMFA bool
	clock    session.IssuerClock // the logout service's session clock; nil keeps the fixture's
}

// newLogoutFixture signs in through the native generic OIDC flow, then
// selects logout for the same provider ID and profile version, with or
// without an end-session endpoint.
func newLogoutFixture(t *testing.T, endpoint bool) *logoutFixture {
	t.Helper()
	return newLogoutFixtureWith(t, logoutFixtureOptions{endpoint: endpoint, version: 7})
}

func newLogoutFixtureWith(t *testing.T, o logoutFixtureOptions) *logoutFixture {
	t.Helper()
	f := reauthenticationNativeFixture(t)
	sessionSchema := f.config.Session.Repository.Schema
	for _, source := range []migrations.Source{
		sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{Base: sessionpg.MigrationSource{Schema: sessionSchema, Version: 30}, Version: 55}, Version: 120},
		sessionpg.OAuthLogoutMigrationSource{Schema: sessionSchema, Version: 121, ValidationVersion: 122},
		LogoutMigrationSource{Schema: f.config.Schema, Version: 123},
	} {
		reauthenticationInstall(t, f.ctx, f.pool, source, 120)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	config := oauth.OIDCConfig{ID: "generic", Version: o.version, Issuer: "https://generic.example", AuthorizationEndpoint: "https://generic.example/authorize",
		TokenEndpoint: "https://generic.example/token", RedirectURI: oneTapStartOrigin + "/generic-callback", ClientID: "generic-client",
		ClientSecret: []byte("fixture-only-client-secret"), ClientAuthentication: oauth.ClientSecretPost, Scopes: []string{"openid"}, Algorithms: []string{"RS256"},
		KeySet: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, HTTPClient: &http.Client{}, Clock: clock.System{}, Timeout: 3 * time.Second}
	if o.endpoint {
		config.EndSessionEndpoint = logoutTestEndpoint
		config.PostLogoutRedirectURIs = []string{logoutTestCallback}
	}
	provider, err := oauth.NewOIDCProvider(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	// A second provider with the same profile version that did not issue the
	// session: the session's own linked credential must refuse it.
	otherConfig := config
	otherConfig.ID, otherConfig.Issuer, otherConfig.RedirectURI, otherConfig.ClientID = "other", "https://other.example", oneTapStartOrigin+"/other-callback", "other-client"
	otherConfig.AuthorizationEndpoint, otherConfig.TokenEndpoint = "https://other.example/authorize", "https://other.example/token"
	otherConfig.EndSessionEndpoint, otherConfig.PostLogoutRedirectURIs = "https://other.example/logout", []string{logoutTestCallback}
	other, err := oauth.NewOIDCProvider(otherConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	authority, err := NewProviderAuthority(f.pool, f.config.Schema, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	selection := LogoutServiceConfig{Schema: f.config.Schema, ConfigurationID: "generic-logout", PolicyID: oneTapStartPolicy,
		Origin: oneTapStartOrigin, CallbackURI: logoutTestCallback, FinalRedirectAllowlist: []string{logoutTestFinal}, Providers: []oauth.Provider{provider, other},
		ProviderAuthority: authority, Session: f.config.Session, CSRFKeys: f.config.CSRFKeys, Coordinator: f.config.Coordinator, ActorID: oneTapStartActor,
		MaximumDuration: fixtureServiceDeadline, StateLifetime: 5 * time.Minute, AuditRetentionPolicyVersion: 1, IntentKey: [32]byte{131},
		CurrentStateKeyVersion: 1, StateKeys: map[uint32][32]byte{1: {132}}, CurrentEnvelopeKey: f.config.CurrentEnvelopeKey, EnvelopeKeys: f.config.EnvelopeKeys, OAuthMFA: o.oauthMFA}
	if o.clock != nil {
		selection.Session.Validation.Clock = o.clock
	}
	service, err := NewLogoutService(f.pool, selection)
	if err != nil {
		t.Fatal("logout owner", err)
	}
	return &logoutFixture{reauthenticationNative: f, service: service, config: selection}
}

func (f *logoutFixture) start(t *testing.T, key, final string, csrf session.CSRFToken) (LogoutResult, error) {
	t.Helper()
	return f.startFor(t, "generic", key, final, csrf)
}

func (f *logoutFixture) startFor(t *testing.T, provider, key, final string, csrf session.CSRFToken) (LogoutResult, error) {
	t.Helper()
	idempotency, err := identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return f.service.Start(f.ctx, LogoutStartRequest{TenantID: f.source.TenantID, ProviderID: provider, IdempotencyKey: idempotency, FinalRedirect: final},
		LogoutBrowser{Session: f.bearer, CSRF: csrf, Origin: oneTapStartOrigin})
}

func (f *logoutFixture) authenticated(t *testing.T) bool {
	t.Helper()
	token, err := session.ParseToken(f.bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := f.service.sessions.Get(f.ctx, session.GetRequest{TenantID: f.source.TenantID, Credential: credential})
	if err != nil {
		t.Fatal("session read", err)
	}
	return observed.Authenticated
}

func (f *logoutFixture) rows(t *testing.T) (total, completed int) {
	t.Helper()
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(completed_at) FROM `+f.service.table()).Scan(&total, &completed); err != nil {
		t.Fatal(err)
	}
	return total, completed
}

func (f *logoutFixture) complete(origin, query string) (LogoutResult, error) {
	return f.service.Complete(f.ctx, LogoutCompleteRequest{TenantID: f.source.TenantID, Origin: origin, RawQuery: query})
}

// logoutState returns the state of an exact provider redirect, after checking
// that it carries exactly client_id, state and the registered callback.
func logoutState(t *testing.T, result LogoutResult) string {
	t.Helper()
	if result.Outcome != LogoutProviderRedirect || !strings.HasPrefix(result.Redirect(), logoutTestEndpoint+"?") {
		t.Fatalf("not a provider redirect: outcome=%d", result.Outcome)
	}
	target, err := url.Parse(result.Redirect())
	if err != nil {
		t.Fatal(err)
	}
	q := target.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"client_id", "post_logout_redirect_uri", "state"}) || q.Get("client_id") != "generic-client" || q.Get("post_logout_redirect_uri") != logoutTestCallback {
		t.Fatalf("unexpected logout parameters %v", keys)
	}
	return q.Get("state")
}

func TestLogoutStartRedirectsOnceAndCompletesOnTheBoundOrigin(t *testing.T) {
	f := newLogoutFixture(t, true)
	// An unregistered final page is refused before any write.
	for _, final := range []string{oneTapStartOrigin + "/signed-out/", "https://evil.example/signed-out", "//evil.example"} {
		_, err := f.start(t, "logout-bad-target", final, f.csrf)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) {
			t.Fatalf("unregistered final redirect %q: %v", final, err)
		}
	}
	if _, err := f.start(t, "logout-bad-csrf", logoutTestFinal, session.CSRFToken{}); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("wrong CSRF", err)
	}
	// The provider link comes from the session's own credential: naming a
	// provider that did not issue the session is refused before revocation.
	if _, err := f.startFor(t, "other", "logout-other-provider", logoutTestFinal, f.csrf); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("provider that did not issue the session", err)
	}
	if total, _ := f.rows(t); total != 0 || !f.authenticated(t) {
		t.Fatal("refused starts wrote custody or revoked the session")
	}
	started, err := f.start(t, "logout-1", logoutTestFinal, f.csrf)
	if err != nil || started.Result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("logout start", err)
	}
	state := logoutState(t, started)
	if f.authenticated(t) {
		t.Fatal("session survived logout start")
	}
	// The revoked cookie can only replay its original keyed request.
	replayed, err := f.start(t, "logout-1", logoutTestFinal, f.csrf)
	if err != nil || replayed.Redirect() != started.Redirect() {
		t.Fatal("keyed replay changed the redirect", err)
	}
	if _, err := f.start(t, "logout-2", logoutTestFinal, f.csrf); err == nil {
		t.Fatal("revoked cookie started a new logout")
	}
	// The rate source attributes the pending transaction without consuming it.
	source, err := f.service.CompleteRateSource(f.ctx, LogoutCompleteRequest{TenantID: f.source.TenantID, Origin: oneTapStartOrigin, RawQuery: "state=" + state})
	if err != nil || source.ProviderID != "generic" || source.TransactionID != string(started.Result.Binding.CommandID) || source.Lifetime != 5*time.Minute {
		t.Fatal("rate source", source, err)
	}
	if _, err := f.service.CompleteRateSource(f.ctx, LogoutCompleteRequest{TenantID: f.source.TenantID, Origin: "https://other.example", RawQuery: "state=" + state}); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("wrong-origin rate source", err)
	}
	// A wrong origin consumes nothing; the right origin then completes.
	if _, err := f.complete("https://other.example", "state="+state); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("wrong-origin completion", err)
	}
	if total, completed := f.rows(t); total != 1 || completed != 0 {
		t.Fatal("wrong-origin completion burned the state", total, completed)
	}
	unknown := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if _, err := f.complete(oneTapStartOrigin, "state="+unknown); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("unknown state", err)
	}
	done, err := f.complete(oneTapStartOrigin, "state="+state)
	if err != nil || done.Outcome != LogoutRedirect || done.Redirect() != logoutTestFinal {
		t.Fatalf("completion: outcome=%d err=%v", done.Outcome, err)
	}
	var kind string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT completion_kind FROM `+f.service.table()).Scan(&kind); err != nil || kind != logoutCompleteKind {
		t.Fatal("stored completion", kind, err)
	}
	if again, err := f.complete(oneTapStartOrigin, "state="+state); !errors.Is(err, identity.ForbiddenError{}) || again.Redirect() != "" {
		t.Fatal("replayed completion", err)
	}
	if _, err := f.service.CompleteRateSource(f.ctx, LogoutCompleteRequest{TenantID: f.source.TenantID, Origin: oneTapStartOrigin, RawQuery: "state=" + state}); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("rate source after completion", err)
	}
}

func TestLogoutCompleteProviderErrorAndTimeoutNeverRedirect(t *testing.T) {
	f := newLogoutFixture(t, true)
	started, err := f.start(t, "logout-error", logoutTestFinal, f.csrf)
	if err != nil {
		t.Fatal(err)
	}
	state := logoutState(t, started)
	failed, err := f.complete(oneTapStartOrigin, url.Values{"state": {state}, "error": {"server_error"}, "error_description": {"<b>see https://evil.example</b>"}, "error_uri": {"https://evil.example/why"}}.Encode())
	if err != nil || failed.Outcome != LogoutProviderError || failed.Redirect() != "" {
		t.Fatalf("provider error: outcome=%d err=%v", failed.Outcome, err)
	}
	// A different provider result for the consumed state is a conflict; the
	// same result again is a replay.
	if again, err := f.complete(oneTapStartOrigin, "state="+state); !errors.As(err, new(identity.ConflictError)) || again.Redirect() != "" {
		t.Fatal("different result after provider error", err)
	}
	if _, err := f.complete(oneTapStartOrigin, url.Values{"state": {state}, "error": {"access_denied"}}.Encode()); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("provider error replay", err)
	}
	if _, err := f.service.CompleteRateSource(f.ctx, LogoutCompleteRequest{TenantID: f.source.TenantID, Origin: oneTapStartOrigin, RawQuery: "state=" + state}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("rate source for a different result", err)
	}
	if _, err := f.complete("https://other.example", "state="+state); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("foreign origin for a consumed state", err)
	}
	if _, err := f.complete(oneTapStartOrigin, "state="+state+"&state="+state); err == nil {
		t.Fatal("duplicate state accepted")
	}
}

func TestLogoutCompleteAfterExpiryIsTimeout(t *testing.T) {
	f := newLogoutFixture(t, true)
	started, err := f.start(t, "logout-timeout", logoutTestFinal, f.csrf)
	if err != nil {
		t.Fatal(err)
	}
	state := logoutState(t, started)
	// Move the transaction into the past and reseal its binding for the new
	// row, as an expired original transaction would be.
	var row logoutRow
	var version int64
	var digest, command, wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT tenant_id,state_key_version,state_digest,start_command_id,callback_origin,issued_at,expires_at,binding_envelope FROM `+f.service.table()).
		Scan(&row.TenantID, &version, &digest, &command, &row.CallbackOrigin, &row.IssuedAt, &row.ExpiresAt, &wire); err != nil {
		t.Fatal(err)
	}
	row.StateKeyVersion, row.StateDigest = uint32(version), [32]byte(digest)
	row.StartCommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(command))
	row.IssuedAt, row.ExpiresAt = row.IssuedAt.UTC(), row.ExpiresAt.UTC()
	bound, err := f.service.envelope.open(f.ctx, row, wire)
	if err != nil {
		t.Fatal(err)
	}
	row.IssuedAt, row.ExpiresAt = row.IssuedAt.Add(-30*time.Minute), row.ExpiresAt.Add(-30*time.Minute)
	resealed, err := f.service.envelope.seal(f.ctx, row, bound)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE `+f.service.table()+` SET issued_at=$1,expires_at=$2,binding_envelope=$3`, row.IssuedAt, row.ExpiresAt, resealed); err != nil {
		t.Fatal(err)
	}
	late, err := f.complete(oneTapStartOrigin, "state="+state)
	if err != nil || late.Outcome != LogoutTimeout || late.Redirect() != "" {
		t.Fatalf("late completion: outcome=%d err=%v", late.Outcome, err)
	}
	if _, err := f.complete(oneTapStartOrigin, "state="+state); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("timed-out state was retryable", err)
	}
	if _, err := f.complete(oneTapStartOrigin, "state="+state+"&error=server_error"); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("a timeout records no provider result to conflict with", err)
	}
}

func TestLogoutWithoutProviderLogoutIsLocalOnly(t *testing.T) {
	f := newLogoutFixture(t, false)
	result, err := f.start(t, "logout-local", "", f.csrf)
	if err != nil || result.Outcome != LogoutLocalOnly || result.Redirect() != "" {
		t.Fatalf("local-only logout: outcome=%d err=%v", result.Outcome, err)
	}
	if total, _ := f.rows(t); total != 0 || f.authenticated(t) {
		t.Fatal("local-only logout wrote custody or kept the session")
	}
}

// The OAuth MFA selection widens the reader and the revoke admission; it must
// still log out an ordinary single-factor OAuth session through the provider.
func TestLogoutWithOAuthMFASelectionStillRevokesSingleFactorSessions(t *testing.T) {
	f := newLogoutFixtureWith(t, logoutFixtureOptions{endpoint: true, version: 7, oauthMFA: true})
	if !f.authenticated(t) {
		t.Fatal("the OAuth MFA reader refused the single-factor session")
	}
	// This fixture installs no OAuth MFA session schema: readiness must stop
	// startup, and a single-factor selection has no MFA readiness to check.
	if err := f.service.CheckMFAReadiness(f.ctx); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("OAuth MFA readiness without its schema", err)
	}
	plain := newLogoutFixture(t, false)
	if err := plain.service.CheckMFAReadiness(plain.ctx); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("OAuth MFA readiness without the selection", err)
	}
	result, err := f.start(t, "logout-mfa-selection", logoutTestFinal, f.csrf)
	if err != nil {
		t.Fatal("logout start", err)
	}
	state := logoutState(t, result)
	if total, completed := f.rows(t); total != 1 || completed != 0 || f.authenticated(t) {
		t.Fatal("logout start kept the session or wrote the wrong custody")
	}
	done, err := f.complete(oneTapStartOrigin, "state="+url.QueryEscape(state))
	if err != nil || done.Outcome != LogoutRedirect || done.Redirect() != logoutTestFinal {
		t.Fatalf("logout completion: outcome=%d err=%v", done.Outcome, err)
	}
}

func TestLogoutForDisabledProviderIsLocalOnlyAndStillRevokes(t *testing.T) {
	f := newLogoutFixture(t, true)
	command, _ := identity.NewCommandID()
	if _, err := f.operator.Apply(f.ctx, ProviderAuthorityChange{Key: ProviderAuthorityKey{TenantID: oneTapStartTenant, ProviderID: "generic"}, ExpectedVersion: 1,
		Next: ProviderAuthorityState{Version: 2, ProfileVersion: 7, Enabled: false}, CommandID: command}); err != nil {
		t.Fatal(err)
	}
	result, err := f.start(t, "logout-disabled", logoutTestFinal, f.csrf)
	if err != nil || result.Outcome != LogoutLocalOnly || result.Redirect() != "" {
		t.Fatalf("disabled provider logout: outcome=%d err=%v", result.Outcome, err)
	}
	if total, _ := f.rows(t); total != 0 || f.authenticated(t) {
		t.Fatal("disabled provider logout wrote custody or kept the session")
	}
}

func TestLogoutForReprofiledProviderIsLocalOnlyAndStillRevokes(t *testing.T) {
	f := newLogoutFixtureWith(t, logoutFixtureOptions{endpoint: true, version: 8})
	// The operator has enabled the new profile, so only the session's own
	// proof version keeps its state away from the new endpoint.
	command, _ := identity.NewCommandID()
	if _, err := f.operator.Apply(f.ctx, ProviderAuthorityChange{Key: ProviderAuthorityKey{TenantID: oneTapStartTenant, ProviderID: "generic"}, ExpectedVersion: 1,
		Next: ProviderAuthorityState{Version: 2, ProfileVersion: 8, Enabled: true}, CommandID: command}); err != nil {
		t.Fatal(err)
	}
	result, err := f.start(t, "logout-reprofiled", logoutTestFinal, f.csrf)
	if err != nil || result.Outcome != LogoutLocalOnly || result.Redirect() != "" {
		t.Fatalf("re-profiled provider logout: outcome=%d err=%v", result.Outcome, err)
	}
	if total, _ := f.rows(t); total != 0 || f.authenticated(t) {
		t.Fatal("re-profiled provider logout wrote custody or kept the session")
	}
	replayed, err := f.start(t, "logout-reprofiled", logoutTestFinal, f.csrf)
	if err != nil || replayed.Outcome != LogoutLocalOnly {
		t.Fatalf("re-profiled keyed replay: outcome=%d err=%v", replayed.Outcome, err)
	}
}

func TestLogoutConfigurationRefusesAnUnregisteredCallback(t *testing.T) {
	f := newLogoutFixture(t, true)
	if got := f.service.FinalRedirectAllowlist(); !slices.Equal(got, []string{logoutTestFinal}) {
		t.Fatal("final allowlist", got)
	} else {
		got[0] = "https://evil.example/"
		if f.service.FinalRedirectAllowlist()[0] != logoutTestFinal {
			t.Fatal("final allowlist shares storage")
		}
	}
	for _, callback := range []string{oneTapStartOrigin + "/oauth/other-complete", "https://other.example/oauth/logout-complete", logoutTestCallback + "?x=1", "http://identity.example/oauth/logout-complete"} {
		selection := f.config
		selection.CallbackURI = callback
		if _, err := NewLogoutService(f.pool, selection); err == nil {
			t.Fatalf("callback %q accepted", callback)
		}
	}
}

func TestLogoutCompleteDropsAFinalTargetRemovedFromTheAllowlist(t *testing.T) {
	f := newLogoutFixture(t, true)
	started, err := f.start(t, "logout-removed-target", logoutTestFinal, f.csrf)
	if err != nil {
		t.Fatal(err)
	}
	state := logoutState(t, started)
	selection := f.config
	selection.FinalRedirectAllowlist = nil
	narrowed, err := NewLogoutService(f.pool, selection)
	if err != nil {
		t.Fatal(err)
	}
	done, err := narrowed.Complete(f.ctx, LogoutCompleteRequest{TenantID: f.source.TenantID, Origin: oneTapStartOrigin, RawQuery: "state=" + state})
	if err != nil || done.Outcome != LogoutProviderComplete || done.Redirect() != "" {
		t.Fatalf("removed target: outcome=%d err=%v", done.Outcome, err)
	}
}

func TestLogoutConcurrentDuplicateCompletionRedirectsOnce(t *testing.T) {
	f := newLogoutFixture(t, true)
	started, err := f.start(t, "logout-concurrent", logoutTestFinal, f.csrf)
	if err != nil {
		t.Fatal(err)
	}
	state := logoutState(t, started)
	type outcome struct {
		result LogoutResult
		err    error
	}
	results := make(chan outcome, 2)
	gate := make(chan struct{})
	for range 2 {
		go func() {
			<-gate
			result, err := f.complete(oneTapStartOrigin, "state="+state)
			results <- outcome{result, err}
		}()
	}
	close(gate)
	redirects := 0
	for range 2 {
		got := <-results
		if got.err == nil && got.result.Outcome == LogoutRedirect && got.result.Redirect() == logoutTestFinal {
			redirects++
			continue
		}
		if got.result.Redirect() != "" || got.err == nil && got.result.Outcome != LogoutUnknownReconciliation {
			t.Fatalf("duplicate completion: outcome=%d err=%v", got.result.Outcome, got.err)
		}
	}
	if total, completed := f.rows(t); redirects != 1 || total != 1 || completed != 1 {
		t.Fatal("concurrent completion", redirects, total, completed)
	}
}

// preparationExpiryClock reads the real time except inside one armed call from
// the named request-key preparation, where it answers a day later (the session
// admitted moments earlier has expired by then) or the selected fault.
type preparationExpiryClock struct {
	armed  atomic.Bool
	caller string
	// answer replaces the armed reading; nil answers a day later.
	answer func(time.Time) time.Time
}

func (c *preparationExpiryClock) Now() time.Time {
	now := time.Now()
	pc, _, _, ok := runtime.Caller(1)
	if ok && c.armed.Load() && strings.HasSuffix(runtime.FuncForPC(pc).Name(), c.caller) && c.armed.CompareAndSwap(true, false) {
		if c.answer != nil {
			return c.answer(now)
		}
		return now.Add(24 * time.Hour)
	}
	return now
}

// A session that expires between admission and request-key preparation is a
// definite denial: the start keeps the preparation's ForbiddenError (HTTP 403),
// never the kernel's redacted outage.
func TestLogoutStartDeniesASessionExpiredBeforePreparation(t *testing.T) {
	clock := &preparationExpiryClock{caller: "(*logoutStartPhase).PrepareRequestKey"}
	f := newLogoutFixtureWith(t, logoutFixtureOptions{endpoint: true, version: 7, clock: clock})
	clock.armed.Store(true)
	if _, err := f.start(t, "logout-expired-before-preparation", logoutTestFinal, f.csrf); err != (identity.ForbiddenError{}) {
		t.Fatal("a session expired before preparation was not denied", err)
	}
	if clock.armed.Load() {
		t.Fatal("preparation never read the session clock")
	}
	if total, _ := f.rows(t); total != 0 {
		t.Fatal("a denied start recorded a logout transaction")
	}
	if !f.authenticated(t) {
		t.Fatal("a denied start revoked the session")
	}
}

// A clock outside the native range during preparation is an integrity fault:
// it stays the kernel's redacted outage (HTTP 503), never a definite denial.
func TestLogoutStartKeepsAPreparationClockFaultUnavailable(t *testing.T) {
	clock := &preparationExpiryClock{caller: "(*logoutStartPhase).PrepareRequestKey", answer: func(time.Time) time.Time { return time.Unix(0, 0) }}
	f := newLogoutFixtureWith(t, logoutFixtureOptions{endpoint: true, version: 7, clock: clock})
	clock.armed.Store(true)
	if _, err := f.start(t, "logout-clock-fault", logoutTestFinal, f.csrf); err != (identity.UnavailableError{}) {
		t.Fatal("a preparation clock fault was not unavailable", err)
	}
	if clock.armed.Load() {
		t.Fatal("preparation never read the session clock")
	}
	if total, _ := f.rows(t); total != 0 || !f.authenticated(t) {
		t.Fatal("a clock fault recorded a transaction or revoked the session")
	}
}
