//go:build integration

package reference_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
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

const (
	referenceAuth0Domain        = "reference-native.us.auth0.com"
	referenceAuth0Issuer        = "https://" + referenceAuth0Domain + "/"
	referenceAuth0LinkedSubject = "auth0|reference-existing-account"
)

func TestReferenceNativeAuth0ExistingAccountOIDC(t *testing.T) {
	for _, test := range []struct{ name, signinSubject string }{
		{"linked account session and callback retry", referenceAuth0LinkedSubject},
		{"unlinked subject fails closed without signup", "auth0|reference-unlinked-account"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := &referenceSocialAuth0Fixture{signinSubject: test.signinSubject}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true,
				socialNativeWitness: fixture.prove,
			}, true)
		})
	}
}

type referenceSocialAuth0Grant struct{ nonce, challenge, redirect, subject string }

// Only the tenant's HTTPS boundary is controlled. Local identity, original
// password session, explicit link and subsequent session use native owners.
type referenceSocialAuth0Fixture struct {
	provider                  oauth.Provider
	client                    *http.Client
	key                       *rsa.PrivateKey
	redirect, signinSubject   string
	mu                        sync.Mutex
	grants                    map[string]referenceSocialAuth0Grant
	authorizations, exchanges int
}

func (f *referenceSocialAuth0Fixture) configure(t *testing.T, origin string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("create independent tenant signing key")
	}
	f.key = key
	f.redirect = origin + "/social/auth0/callback"
	f.grants = make(map[string]referenceSocialAuth0Grant)
	f.client = referenceSocialProviderTLS(t, referenceAuth0Domain, http.HandlerFunc(f.serve))
	// This conditional synthetic metadata exercises local composition, not a
	// discovery document retrieved from an Auth0 tenant or live interoperability.
	metadata, err := json.Marshal(map[string]any{
		"issuer":                                         referenceAuth0Issuer,
		"authorization_endpoint":                         referenceAuth0Issuer + "authorize",
		"token_endpoint":                                 referenceAuth0Issuer + "oauth/token",
		"userinfo_endpoint":                              referenceAuth0Issuer + "userinfo",
		"jwks_uri":                                       referenceAuth0Issuer + ".well-known/jwks.json",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{"RS256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic"},
		"code_challenge_methods_supported":               []string{"S256"},
		"scopes_supported":                               []string{"openid", "profile", "email"},
		"authorization_response_iss_parameter_supported": true,
	})
	if err != nil {
		t.Fatal("encode selected tenant discovery fixture", err)
	}
	configuration := providers.Auth0Config{
		Domain: referenceAuth0Domain, Issuer: referenceAuth0Issuer, Version: 1,
		ClientID: "reference-auth0-client", ClientSecret: []byte("synthetic-auth0-client:+ & secret"),
		RedirectURI: f.redirect, Metadata: metadata, MetadataSHA256: sha256.Sum256(metadata),
		KeySet: f, HTTPClient: f.client, Timeout: 2 * time.Second,
	}
	provider, err := providers.NewAuth0(configuration)
	clear(configuration.ClientSecret)
	if err != nil {
		t.Fatal("construct pinned built-in Auth0 provider", err)
	}
	f.provider = provider
	t.Cleanup(provider.Close)
}

func (f *referenceSocialAuth0Fixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Host != referenceAuth0Domain {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/authorize":
		if len(r.URL.RawQuery) > 4096 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || query.Get("client_id") != "reference-auth0-client" || query.Get("redirect_uri") != f.redirect ||
			query.Get("response_type") != "code" || query.Get("response_mode") != "query" || query.Get("scope") != "openid profile email" ||
			query.Get("code_challenge_method") != "S256" || len(query.Get("code_challenge")) != 43 || len(query.Get("state")) != 43 || len(query.Get("nonce")) != 43 {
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
		subject := referenceAuth0LinkedSubject
		if f.authorizations == 1 {
			subject = f.signinSubject
		}
		f.authorizations++
		f.grants[code] = referenceSocialAuth0Grant{nonce: query.Get("nonce"), challenge: query.Get("code_challenge"), redirect: f.redirect, subject: subject}
		f.mu.Unlock()
		callback := f.redirect + "?" + (url.Values{"code": {code}, "state": {query.Get("state")}, "iss": {referenceAuth0Issuer}}).Encode()
		http.Redirect(w, r, callback, http.StatusSeeOther)
	case r.Method == http.MethodPost && r.URL.Path == "/oauth/token":
		f.mu.Lock()
		f.exchanges++
		f.mu.Unlock()
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		clientID, secret, basic := r.BasicAuth()
		if r.ParseForm() != nil || r.URL.RawQuery != "" || !basic || clientID != url.QueryEscape("reference-auth0-client") || secret != url.QueryEscape("synthetic-auth0-client:+ & secret") ||
			r.PostForm.Has("client_secret") || r.PostForm.Has("client_id") || r.PostForm.Get("grant_type") != "authorization_code" ||
			len(r.PostForm.Get("code_verifier")) < 43 || len(r.PostForm.Get("code_verifier")) > 128 {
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
		now := time.Now().UTC()
		claims, err := json.Marshal(map[string]any{
			"iss": referenceAuth0Issuer, "aud": "reference-auth0-client", "sub": grant.subject, "nonce": grant.nonce,
			"iat": now.Unix(), "auth_time": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		})
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"reference-auth0-tenant-key"}`))
		input := header + "." + base64.RawURLEncoding.EncodeToString(claims)
		hash := sha256.Sum256([]byte(input))
		signature, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, hash[:])
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "synthetic-auth0-access", "token_type": "Bearer", "expires_in": 300,
			"scope": "openid profile email", "id_token": input + "." + base64.RawURLEncoding.EncodeToString(signature),
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *referenceSocialAuth0Fixture) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invalid := errors.New("controlled tenant signature invalid")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalid
	}
	header, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil || string(header) != `{"alg":"RS256","kid":"reference-auth0-tenant-key"}` {
		return nil, invalid
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return nil, invalid
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&f.key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
		return nil, invalid
	}
	return base64.RawURLEncoding.Strict().DecodeString(parts[1])
}

func (f *referenceSocialAuth0Fixture) callback(t *testing.T, ctx context.Context, authorization url.URL) oauth.QueryCallback {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, authorization.String(), nil)
	if err != nil {
		t.Fatal("controlled Auth0 authorization request", err)
	}
	response, err := f.client.Do(request)
	if err != nil {
		t.Fatal("controlled Auth0 authorization", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatal("controlled Auth0 tenant did not issue code", response.StatusCode)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil || location.Scheme+"://"+location.Host+location.Path != f.redirect {
		t.Fatal("controlled Auth0 tenant changed trusted callback")
	}
	callback, err := oauth.ParseQueryCallback(ctx, location.RawQuery, f.provider.Profile())
	if err != nil {
		t.Fatal("parse exact tenant-issuer Auth0 callback", err)
	}
	return callback
}

func (f *referenceSocialAuth0Fixture) assertProviderCalls(t *testing.T, want int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authorizations != want || f.exchanges != want || len(f.grants) != 0 {
		t.Fatal("Auth0 authorization/code were not consumed exactly once", f.authorizations, f.exchanges, len(f.grants))
	}
}

func (f *referenceSocialAuth0Fixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, origin string, user identity.UserID, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	if c.SocialOAuth == nil || len(cookies) != 1 {
		t.Fatal("Auth0 witness requires genuine configured graph and password session")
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
		t.Fatal("construct native Auth0 link owner", err)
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
	scopes, err := oauth.NewScopeSet([]string{"openid", "profile", "email"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-auth0-explicit-link"))
	if err != nil {
		t.Fatal(err)
	}
	bearer := auth.NewBearerCredential(cookies[0].Value)
	start, err := link.LinkStart(ctx, oauth.LinkStartRequest{
		TenantID: otpTenant, Provider: "auth0", Callback: callbackURL, ErrorCallback: failureURL,
		Scopes: scopes, SignupDisabled: true, IdempotencyKey: key, Session: bearer, CSRFToken: csrf,
		Origin: origin, Network: "127.0.0.1",
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
			Action: "identity.account.link-start", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
			Environment: authorization.Environment{Time: time.Now().UTC()},
		}},
	})
	if err != nil {
		t.Fatal("genuine password-session Auth0 explicit link start", err)
	}
	parsed := f.callback(t, ctx, start.RedirectURI)
	defer parsed.Destroy()
	request := oauth.CallbackRequest{Callback: parsed, TenantID: otpTenant, Session: bearer, Origin: origin, Network: "127.0.0.1"}
	linked, err := link.Callback(ctx, request)
	account, ok := linked.Outcome.Identity()
	if err != nil || !ok || account.UserID != user || account.AccountID == "" || account.ProviderID != "auth0" || account.ProviderSubject != referenceAuth0LinkedSubject || account.Outcome != "link" {
		t.Fatal("native Auth0 callback did not link exact tenant subject to existing user", err)
	}
	repeated, err := link.Callback(ctx, request)
	repeatedAccount, repeatedOK := repeated.Outcome.Identity()
	if err != nil || !repeatedOK || repeatedAccount != account {
		t.Fatal("exact native Auth0 link callback retry changed original account", err)
	}
	f.assertProviderCalls(t, 1)
	proveNativeSocialSignin(t, ctx, c, d, origin, "complete", &nativeSigninCompletionFixture{
		afterStart: func(t *testing.T, ctx context.Context, configuration reference.StoreConfiguration, dependencies reference.ReferenceDependencies, owner *oauthpg.SigninService, request oauth.SigninStartRequest, start oauth.SigninStartResult) {
			f.proveSession(t, ctx, configuration, dependencies, owner, request, start, account)
		},
	})
}

func (f *referenceSocialAuth0Fixture) proveSession(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, owner *oauthpg.SigninService, request oauth.SigninStartRequest, start oauth.SigninStartResult, account oauth.IdentityResult) {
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
		ConfigurationID: "reference-auth0-signin-v1", PolicyNamespace: n.Profile.PolicyNamespace,
		Audience: n.Profile.Audience, Issuer: n.Issuance, CSRF: n.CSRFKey,
	})
	if err != nil {
		t.Fatal("construct native Auth0 signin completion", err)
	}
	counts := func() [4]int {
		var result [4]int
		query := `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.accounts WHERE provider='auth0'),(SELECT count(*) FROM ` + pgx.Identifier{schema}.Sanitize() + `.sessions),(SELECT count(*) FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_issuances WHERE purpose='identity.oauth.callback')`
		if err := d.PostgreSQL.Raw().QueryRow(ctx, query).Scan(&result[0], &result[1], &result[2], &result[3]); err != nil {
			t.Fatal("native Auth0 state observation", err)
		}
		return result
	}
	before := counts()
	if before[0] != 1 || before[1] != 1 || before[3] != 0 {
		t.Fatal("Auth0 signin did not begin with one genuine user and explicit link", before)
	}
	parsed := f.callback(t, ctx, start.RedirectURI)
	defer parsed.Destroy()
	callbackRequest := oauth.SigninCallbackRequest{Callback: parsed, TenantID: request.TenantID, FlowCookie: request.FlowCookie, Origin: request.Origin, Network: request.Network, Device: request.Device}
	result, err := service.Callback(ctx, callbackRequest)
	if f.signinSubject != referenceAuth0LinkedSubject {
		// Code exchange already happened; a missing local link must neither
		// create a user/session nor make that original code reusable.
		var unknown identity.UnknownCommitError
		if !errors.As(err, &unknown) || unknown.CommandID == "" || unknown.CommandID != result.Session.CommandID ||
			result.Session.CommitOutcome != identity.CommitOutcomeUnknown || result.Session.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) {
			t.Fatal("post-exchange missing Auth0 account returned an unsafe outcome", err)
		}
		if _, ok := result.Outcome.Identity(); ok || counts() != before {
			t.Fatal("unlinked Auth0 subject created or selected local identity/session")
		}
		retry, err := service.Callback(ctx, callbackRequest)
		if err != nil || retry.Session.CommandID != unknown.CommandID || retry.Session.CommitOutcome != identity.CommitOutcomeInProgress ||
			retry.Session.Token != (session.Token{}) || retry.CSRFToken != (session.CSRFToken{}) || counts() != before {
			t.Fatal("unlinked Auth0 retry did not retain the non-issuing original command", err)
		}
		f.assertProviderCalls(t, 2)
		return
	}
	selected, ok := result.Outcome.Identity()
	if err != nil || !ok || selected.UserID != account.UserID || selected.AccountID != account.AccountID || selected.ProviderID != "auth0" || selected.ProviderSubject != referenceAuth0LinkedSubject || selected.Outcome != "signin" ||
		result.Session.CommitOutcome != identity.CommitOutcomeCommitted || result.Session.Replayed || result.Session.Token == (session.Token{}) || result.CSRFToken == (session.CSRFToken{}) {
		t.Fatal("linked Auth0 subject did not issue committed original session", err)
	}
	bindings, err := result.Session.Session.Bindings()
	if err != nil || bindings.UserID != account.UserID || bindings.Authentication.Proof.Method != "oauth" || bindings.Authentication.CredentialID == "" {
		t.Fatal("Auth0 session lost genuine provider credential provenance", err)
	}
	profile := sessionpg.IdentifierAdmissionConfig{
		GlobalAuthorityID: c.OTP.Store.GlobalAuthorityID, PolicyNamespace: n.Profile.PolicyNamespace, Audience: n.Profile.Audience,
		AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth",
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	reader, err := sessionpg.NewSessionService(d.PostgreSQL, sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: profile, Validation: validation})
	if err != nil {
		t.Fatal("native Auth0 session reader", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, result.Session.Token)
	if err != nil {
		t.Fatal("native Auth0 session credential", err)
	}
	read, err := reader.Get(ctx, session.GetRequest{TenantID: request.TenantID, Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("Auth0 session was not readable by actual native session owner", err)
	}
	retried, err := service.Callback(ctx, callbackRequest)
	retriedIdentity, retriedOK := retried.Outcome.Identity()
	if err != nil || !retriedOK || retriedIdentity != selected || !retried.Session.Replayed || retried.Session.CommandID != result.Session.CommandID || retried.Session.Token != (session.Token{}) || retried.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("exact Auth0 signin callback retry duplicated or redisclosed session", err)
	}
	want := before
	want[2]++
	want[3]++
	if after := counts(); after != want {
		t.Fatal("Auth0 callback retry changed user/account cardinality or duplicated session", after, want)
	}
	f.assertProviderCalls(t, 2)
}
