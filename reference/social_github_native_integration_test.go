//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/oauth/providers"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/jackc/pgx/v5"
)

const referenceGitHubLinkedSubject int64 = 9007199254740993

func TestReferenceNativeGitHubExistingAccountOAuth(t *testing.T) {
	for _, test := range []struct {
		name          string
		signinSubject int64
	}{
		{"linked account session and callback retry", referenceGitHubLinkedSubject},
		{"unlinked subject with matching email fails closed without signup", referenceGitHubLinkedSubject + 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := &referenceSocialGitHubFixture{signinSubject: test.signinSubject}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true,
				socialNativeTokenOptionalExpiry: true, socialNativeWitness: fixture.prove,
			}, true)
		})
	}
}

type referenceSocialGitHubGrant struct {
	challenge, redirect string
	subject             int64
}

// Only GitHub's HTTPS boundary is controlled. The published provider and real
// PostgreSQL/password/preauth/link/session owners implement the local journey;
// this synthetic fixture is not live GitHub interoperability evidence.
type referenceSocialGitHubFixture struct {
	provider                                *oauth.OAuth2UserInfoProvider
	client                                  *http.Client
	redirect                                string
	signinSubject                           int64
	mu                                      sync.Mutex
	grants                                  map[string]referenceSocialGitHubGrant
	access                                  map[string]int64
	authorizations, exchanges, currentUsers int
}

func (f *referenceSocialGitHubFixture) configure(t *testing.T, origin string) {
	t.Helper()
	f.redirect = origin + "/social/github/callback"
	f.grants = make(map[string]referenceSocialGitHubGrant)
	f.access = make(map[string]int64)
	f.client = referenceSocialProviderTLS(t, "github.com", http.HandlerFunc(f.serve), "api.github.com")
	configuration := providers.GitHubConfig{
		Version: 1, ClientID: "reference-github-client", ClientSecret: []byte("synthetic-github-client-secret"),
		RedirectURI: f.redirect, HTTPClient: f.client, Timeout: 2 * time.Second,
	}
	provider, err := providers.NewGitHub(configuration)
	clear(configuration.ClientSecret)
	if err != nil {
		t.Fatal("construct pinned built-in GitHub provider", err)
	}
	f.provider = provider
	t.Cleanup(provider.Close)
}

func (f *referenceSocialGitHubFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Host == "github.com" && r.Method == http.MethodGet && r.URL.Path == "/login/oauth/authorize":
		if len(r.URL.RawQuery) > 4096 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || query.Get("client_id") != "reference-github-client" || query.Get("redirect_uri") != f.redirect ||
			query.Get("response_type") != "code" || query.Get("response_mode") != "query" || query.Get("scope") != "read:user user:email" ||
			query.Get("code_challenge_method") != "S256" || len(query.Get("code_challenge")) != 43 || len(query.Get("state")) != 43 || query.Has("nonce") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		code, err := referenceDiscordOpaqueValue()
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f.mu.Lock()
		if f.authorizations >= 2 {
			f.mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		subject := referenceGitHubLinkedSubject
		if f.authorizations == 1 {
			subject = f.signinSubject
		}
		f.authorizations++
		f.grants[code] = referenceSocialGitHubGrant{challenge: query.Get("code_challenge"), redirect: f.redirect, subject: subject}
		f.mu.Unlock()
		callback := f.redirect + "?" + (url.Values{"code": {code}, "state": {query.Get("state")}}).Encode()
		http.Redirect(w, r, callback, http.StatusSeeOther)
	case r.Host == "github.com" && r.Method == http.MethodPost && r.URL.Path == "/login/oauth/access_token":
		f.mu.Lock()
		f.exchanges++
		f.mu.Unlock()
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if r.ParseForm() != nil || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" ||
			r.PostForm.Get("client_id") != "reference-github-client" || r.PostForm.Get("client_secret") != "synthetic-github-client-secret" ||
			r.PostForm.Get("grant_type") != "authorization_code" || len(r.PostForm.Get("code_verifier")) < 43 || len(r.PostForm.Get("code_verifier")) > 128 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		grant, ok := f.grants[r.PostForm.Get("code")]
		delete(f.grants, r.PostForm.Get("code"))
		f.mu.Unlock()
		digest := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || r.PostForm.Get("redirect_uri") != grant.redirect || base64.RawURLEncoding.EncodeToString(digest[:]) != grant.challenge {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		access, err := referenceDiscordOpaqueValue()
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f.mu.Lock()
		f.access[access] = grant.subject
		f.mu.Unlock()
		// Ordinary GitHub OAuth-app responses omit expires_in. The selected
		// native vault must retain absence instead of inventing a lifetime.
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "scope": "read:user,user:email"})
	case r.Host == "api.github.com" && r.Method == http.MethodGet && r.URL.Path == "/user":
		f.mu.Lock()
		f.currentUsers++
		subject, ok := f.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		f.mu.Unlock()
		if !ok || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.URL.RawQuery != "" || r.Header.Get("User-Agent") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": subject, "login": "mutable-github-login", "email": "registered@example.invalid",
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *referenceSocialGitHubFixture) callback(t *testing.T, ctx context.Context, authorization url.URL) oauth.QueryCallback {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, authorization.String(), nil)
	if err != nil {
		t.Fatal("controlled GitHub authorization request", err)
	}
	response, err := f.client.Do(request)
	if err != nil {
		t.Fatal("controlled GitHub authorization", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatal("controlled GitHub authorization did not issue code", response.StatusCode)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil || location.Scheme+"://"+location.Host+location.Path != f.redirect {
		t.Fatal("controlled GitHub authorization changed distinct trusted callback")
	}
	callback, err := oauth.ParseOAuth2QueryCallbackWithPolicy(ctx, location.RawQuery, f.redirect, f.provider.OAuth2Profile(), f.provider.OAuth2TokenPolicy())
	if err != nil {
		t.Fatal("parse exact distinct-route GitHub callback without issuer claim", err)
	}
	return callback
}

func (f *referenceSocialGitHubFixture) assertProviderCalls(t *testing.T, want int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authorizations != want || f.exchanges != want || f.currentUsers != want || len(f.grants) != 0 {
		t.Fatal("GitHub authorization/code/UserInfo were not consumed exactly once", f.authorizations, f.exchanges, f.currentUsers, len(f.grants))
	}
}

func (f *referenceSocialGitHubFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, origin string, user identity.UserID, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	if c.SocialOAuth == nil || len(cookies) != 1 {
		t.Fatal("GitHub witness requires genuine configured graph and password session")
	}
	f.configure(t, origin)
	n := *c.SocialOAuth
	n.Providers = []oauth.Provider{f.provider}
	c.SocialOAuth = &n
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	link, err := oauthpg.NewLinkService(d.PostgreSQL, oauthpg.LinkServiceConfig{
		Schema: n.Schema, ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID, Origin: n.Origin,
		Providers: n.Providers, CallbackAllowlist: n.CallbackAllowlist,
		Session:  sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation},
		CSRFKeys: c.Session.CSRFKeys, Coordinator: n.Coordinator, Counters: n.Counters,
		Capability: n.Issuer, CapabilityPreparation: c.PasswordSignup.Preparation,
		MaximumDuration: n.MaximumDuration, StateLifetime: n.StateLifetime,
		AuditRetentionPolicyVersion: c.Session.Native.Execution.AuditRetentionVersion,
		IntentKey:                   n.IntentKey, CurrentStateKeyVersion: n.CurrentStateKeyVersion, StateKeys: n.StateKeys,
		CurrentPKCEKeyVersion: n.CurrentPKCEKeyVersion, PKCECommitmentKeys: n.PKCECommitmentKeys,
		CurrentEnvelopeKey: n.CurrentEnvelopeKey, EnvelopeKeys: n.EnvelopeKeys,
	})
	if err != nil {
		t.Fatal("construct native GitHub link owner", err)
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal("genuine password synchronizer", err)
	}
	callbackURL, err := oauth.NewValidatedCallbackURL(n.CallbackAllowlist[0], n.CallbackAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	failureURL, err := oauth.NewValidatedCallbackURL(n.CallbackAllowlist[1], n.CallbackAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeSet([]string{"read:user", "user:email"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-github-explicit-link"))
	if err != nil {
		t.Fatal(err)
	}
	bearer := auth.NewBearerCredential(cookies[0].Value)
	// A wrong synchronizer is the link start owner's definite denial, not the
	// kernel's redacted outage.
	wrongCSRF, err := session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	deniedKey, err := identity.NewIdempotencyKey([]byte("reference-github-explicit-link-wrong-csrf"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := link.LinkStart(ctx, oauth.LinkStartRequest{
		TenantID: otpTenant, Provider: "github", Callback: callbackURL, ErrorCallback: failureURL,
		Scopes: scopes, SignupDisabled: true, IdempotencyKey: deniedKey, Session: bearer, CSRFToken: wrongCSRF,
		Origin: origin, Network: "127.0.0.1",
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
			Action: "identity.account.link-start", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
			Environment: authorization.Environment{Time: time.Now().UTC()},
		}},
	}); err != (identity.ProofDeniedError{}) {
		t.Fatal("wrong synchronizer link start was not a definite denial", err)
	}
	start, err := link.LinkStart(ctx, oauth.LinkStartRequest{
		TenantID: otpTenant, Provider: "github", Callback: callbackURL, ErrorCallback: failureURL,
		Scopes: scopes, SignupDisabled: true, IdempotencyKey: key, Session: bearer, CSRFToken: csrf,
		Origin: origin, Network: "127.0.0.1",
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
			Action: "identity.account.link-start", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
			Environment: authorization.Environment{Time: time.Now().UTC()},
		}},
	})
	if err != nil {
		t.Fatal("genuine password-session GitHub explicit link start", err)
	}
	parsed := f.callback(t, ctx, start.RedirectURI)
	defer parsed.Destroy()
	request := oauth.CallbackRequest{Callback: parsed, TenantID: otpTenant, Session: bearer, Origin: origin, Network: "127.0.0.1"}
	linked, err := link.Callback(ctx, request)
	account, ok := linked.Outcome.Identity()
	if err != nil || !ok || account.UserID != user || account.AccountID == "" || account.ProviderID != "github" || account.ProviderSubject != strconv.FormatInt(referenceGitHubLinkedSubject, 10) || account.Outcome != "link" {
		t.Fatal("native GitHub callback did not link exact positive integer subject to existing user", err)
	}
	repeated, err := link.Callback(ctx, request)
	repeatedAccount, repeatedOK := repeated.Outcome.Identity()
	if err != nil || !repeatedOK || repeatedAccount != account {
		t.Fatal("exact native GitHub link callback retry changed original account", err)
	}
	var rows, absentExpiry int
	query := `SELECT count(*),count(*) FILTER (WHERE access_expires_at_seconds IS NULL AND access_expires_at_nanoseconds IS NULL) FROM ` + pgx.Identifier{n.Schema}.Sanitize() + `.token_sets WHERE tenant_id=$1 AND account_id=$2 AND provider_id='github'`
	if err := d.PostgreSQL.Raw().QueryRow(ctx, query, otpTenant, account.AccountID).Scan(&rows, &absentExpiry); err != nil || rows != 1 || absentExpiry != 1 {
		t.Fatal("ordinary GitHub token response did not retain honest paired NULL expiry", err)
	}
	f.assertProviderCalls(t, 1)
	proveNativeSocialSignin(t, ctx, c, d, origin, "complete", &nativeSigninCompletionFixture{
		afterStart: func(t *testing.T, ctx context.Context, configuration reference.StoreConfiguration, dependencies reference.ReferenceDependencies, owner *oauthpg.SigninService, request oauth.SigninStartRequest, start oauth.SigninStartResult) {
			f.proveSession(t, ctx, configuration, dependencies, owner, request, start, account)
		},
	})
}

func (f *referenceSocialGitHubFixture) proveSession(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, owner *oauthpg.SigninService, request oauth.SigninStartRequest, start oauth.SigninStartResult, account oauth.IdentityResult) {
	t.Helper()
	schema := c.Session.Native.Execution.Repository.Schema
	var previous string
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT conname FROM pg_constraint WHERE conrelid=$1::regclass AND contype='c' AND conname LIKE 'session_issuances_purpose%'`, schema+".session_issuances").Scan(&previous); err != nil {
		t.Fatal("installed native issuance purpose", err)
	}
	steps, err := (sessionpg.OAuthSigninMigrationSource{Schema: schema, Version: 101, ValidationVersion: 102, PreviousConstraint: previous}).Load(ctx)
	if err != nil {
		t.Fatal("native OAuth session expansion history", err)
	}
	for _, step := range steps {
		if _, err := d.PostgreSQL.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("native OAuth session expansion", err)
		}
	}
	n := c.PasswordSignin.Native
	service, err := oauthpg.NewSigninCompletionService(owner, oauthpg.SigninCompletionConfig{
		ConfigurationID: "reference-github-signin-v1", PolicyNamespace: n.Profile.PolicyNamespace,
		Audience: n.Profile.Audience, Issuer: n.Issuance, CSRF: n.CSRFKey,
	})
	if err != nil {
		t.Fatal("construct native GitHub signin completion", err)
	}
	counts := func() [4]int {
		var result [4]int
		query := `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.accounts WHERE provider='github'),(SELECT count(*) FROM ` + pgx.Identifier{schema}.Sanitize() + `.sessions),(SELECT count(*) FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_issuances WHERE purpose='identity.oauth.callback')`
		if err := d.PostgreSQL.Raw().QueryRow(ctx, query).Scan(&result[0], &result[1], &result[2], &result[3]); err != nil {
			t.Fatal("native GitHub state observation", err)
		}
		return result
	}
	before := counts()
	if before[0] != 1 || before[1] != 1 || before[3] != 0 {
		t.Fatal("GitHub signin did not begin with one genuine user and explicit link", before)
	}
	parsed := f.callback(t, ctx, start.RedirectURI)
	defer parsed.Destroy()
	callbackRequest := oauth.SigninCallbackRequest{Callback: parsed, TenantID: request.TenantID, FlowCookie: request.FlowCookie, Origin: request.Origin, Network: request.Network, Device: request.Device}
	result, err := service.Callback(ctx, callbackRequest)
	if f.signinSubject != referenceGitHubLinkedSubject {
		// The same mutable login and local email cannot authorize another
		// subject. After exchange, retain the native non-issuing command rather
		// than telling a caller that the original code is reusable.
		var unknown identity.UnknownCommitError
		if !errors.As(err, &unknown) || unknown.CommandID == "" || unknown.CommandID != result.Session.CommandID ||
			result.Session.CommitOutcome != identity.CommitOutcomeUnknown || result.Session.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) {
			t.Fatal("post-exchange missing GitHub account returned an unsafe outcome", err)
		}
		if _, ok := result.Outcome.Identity(); ok || counts() != before {
			t.Fatal("unlinked GitHub subject with matching email created or selected local identity/session")
		}
		retry, err := service.Callback(ctx, callbackRequest)
		if err != nil || retry.Session.CommandID != unknown.CommandID || retry.Session.CommitOutcome != identity.CommitOutcomeInProgress ||
			retry.Session.Token != (session.Token{}) || retry.CSRFToken != (session.CSRFToken{}) || counts() != before {
			t.Fatal("unlinked GitHub retry did not retain the non-issuing original command", err)
		}
		f.assertProviderCalls(t, 2)
		return
	}
	selected, ok := result.Outcome.Identity()
	if err != nil || !ok || selected.UserID != account.UserID || selected.AccountID != account.AccountID || selected.ProviderID != "github" || selected.ProviderSubject != strconv.FormatInt(referenceGitHubLinkedSubject, 10) || selected.Outcome != "signin" ||
		result.Session.CommitOutcome != identity.CommitOutcomeCommitted || result.Session.Replayed || result.Session.Token == (session.Token{}) || result.CSRFToken == (session.CSRFToken{}) {
		t.Fatal("linked GitHub subject did not issue committed original session", err)
	}
	bindings, err := result.Session.Session.Bindings()
	if err != nil || bindings.UserID != account.UserID || bindings.Authentication.Proof.Method != "oauth" || bindings.Authentication.CredentialID == "" {
		t.Fatal("GitHub session lost genuine provider credential provenance", err)
	}
	profile := sessionpg.IdentifierAdmissionConfig{
		GlobalAuthorityID: c.OTP.Store.GlobalAuthorityID, PolicyNamespace: n.Profile.PolicyNamespace, Audience: n.Profile.Audience,
		AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth",
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	reader, err := sessionpg.NewSessionService(d.PostgreSQL, sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: profile, Validation: validation})
	if err != nil {
		t.Fatal("native GitHub session reader", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, result.Session.Token)
	if err != nil {
		t.Fatal("native GitHub session credential", err)
	}
	read, err := reader.Get(ctx, session.GetRequest{TenantID: request.TenantID, Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("GitHub session was not readable by actual native session owner", err)
	}
	retried, err := service.Callback(ctx, callbackRequest)
	retriedIdentity, retriedOK := retried.Outcome.Identity()
	if err != nil || !retriedOK || retriedIdentity != selected || !retried.Session.Replayed || retried.Session.CommandID != result.Session.CommandID || retried.Session.Token != (session.Token{}) || retried.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("exact GitHub signin callback retry duplicated or redisclosed session", err)
	}
	want := before
	want[2]++
	want[3]++
	if after := counts(); after != want {
		t.Fatal("GitHub callback retry changed user/account cardinality or duplicated session", after, want)
	}
	f.assertProviderCalls(t, 2)
}
