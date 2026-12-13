//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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

const referenceDiscordLinkedSubject = "18446744073709551615"

func TestReferenceNativeDiscordExistingAccountOAuth(t *testing.T) {
	for _, test := range []struct{ name, signinSubject string }{
		{"linked account session and callback retry", referenceDiscordLinkedSubject},
		{"unlinked subject fails closed without signup", "18446744073709551614"},
	} {
		t.Run(test.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true,
				socialDiscord: &referenceSocialDiscordFixture{signinSubject: test.signinSubject},
			}, true)
		})
	}
}

type referenceSocialDiscordGrant struct{ challenge, redirect, subject string }

// Only Discord's external HTTPS endpoints are controlled. Registration,
// password authentication, original preauth, linking and sessions use the
// existing PostgreSQL graph and native public owners.
type referenceSocialDiscordFixture struct {
	provider                                *oauth.OAuth2UserInfoProvider
	client                                  *http.Client
	redirect                                string
	signinSubject                           string
	organizationRead                        func(context.Context, reference.StoreConfiguration, reference.ReferenceDependencies, session.Credential, identity.UserID)
	mu                                      sync.Mutex
	grants                                  map[string]referenceSocialDiscordGrant
	access                                  map[string]string
	authorizations, exchanges, currentUsers int
}

func configureReferenceSocialDiscord(t *testing.T, c *reference.StoreConfiguration, origin string, f *referenceSocialDiscordFixture) {
	t.Helper()
	if c.SocialOAuth == nil || f == nil {
		t.Fatal("existing native social graph required for Discord consumer")
	}
	f.redirect = origin + "/social/discord/callback"
	f.grants = make(map[string]referenceSocialDiscordGrant)
	f.access = make(map[string]string)
	f.client = referenceDiscordTLS(t, http.HandlerFunc(f.serve))
	configuration := providers.DiscordConfig{
		Version: 1, ClientID: "reference-discord-client", ClientSecret: []byte("synthetic-discord-client-secret"),
		RedirectURI: f.redirect, HTTPClient: f.client, Timeout: 2 * time.Second,
	}
	provider, err := providers.NewDiscord(configuration)
	clear(configuration.ClientSecret)
	if err != nil {
		t.Fatal("construct built-in Discord provider", err)
	}
	f.provider = provider
	t.Cleanup(provider.Close)
}

func referenceDiscordTLS(t *testing.T, handler http.Handler) *http.Client {
	t.Helper()
	return referenceSocialProviderTLS(t, "discord.com", handler)
}

func referenceSocialProviderTLS(t *testing.T, host string, handler http.Handler, additionalHosts ...string) *http.Client {
	t.Helper()
	hosts := append([]string{host}, additionalHosts...)
	peers := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		peers[host+":443"] = true
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("create controlled provider TLS key")
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: hosts,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal("create controlled provider TLS certificate")
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("parse controlled provider TLS certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if !peers[address] {
				return nil, errors.New("unexpected controlled provider fixture host")
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func referenceDiscordOpaqueValue() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func (f *referenceSocialDiscordFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Host != "discord.com" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/oauth2/authorize":
		if len(r.URL.RawQuery) > 4096 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || query.Get("client_id") != "reference-discord-client" || query.Get("redirect_uri") != f.redirect ||
			query.Get("response_type") != "code" || query.Get("response_mode") != "query" || query.Get("scope") != "identify" ||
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
		subject := referenceDiscordLinkedSubject
		if f.authorizations == 1 {
			subject = f.signinSubject
		}
		f.authorizations++
		f.grants[code] = referenceSocialDiscordGrant{challenge: query.Get("code_challenge"), redirect: f.redirect, subject: subject}
		f.mu.Unlock()
		callback := f.redirect + "?" + (url.Values{"code": {code}, "state": {query.Get("state")}, "iss": {"https://discord.com"}}).Encode()
		http.Redirect(w, r, callback, http.StatusSeeOther)
	case r.Method == http.MethodPost && r.URL.Path == "/api/oauth2/token":
		f.mu.Lock()
		f.exchanges++
		f.mu.Unlock()
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if r.ParseForm() != nil || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" ||
			r.PostForm.Get("client_id") != "reference-discord-client" || r.PostForm.Get("client_secret") != "synthetic-discord-client-secret" ||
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
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 600, "scope": "identify"})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v10/users/@me":
		f.mu.Lock()
		f.currentUsers++
		subject, ok := f.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		f.mu.Unlock()
		if !ok || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id": subject, "username": "controlled-discord-user"})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *referenceSocialDiscordFixture) callback(t *testing.T, ctx context.Context, authorization url.URL) oauth.QueryCallback {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, authorization.String(), nil)
	if err != nil {
		t.Fatal("controlled Discord authorization request", err)
	}
	response, err := f.client.Do(request)
	if err != nil {
		t.Fatal("controlled Discord authorization", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatal("controlled Discord authorization did not issue code", response.StatusCode)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil || location.Scheme+"://"+location.Host+location.Path != f.redirect {
		t.Fatal("controlled Discord authorization changed trusted callback")
	}
	callback, err := oauth.ParseOAuth2QueryCallbackWithPolicy(ctx, location.RawQuery, f.redirect, f.provider.OAuth2Profile(), f.provider.OAuth2TokenPolicy())
	if err != nil {
		t.Fatal("parse issuer-bound distinct Discord callback", err)
	}
	return callback
}

func (f *referenceSocialDiscordFixture) assertProviderCalls(t *testing.T, want int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authorizations != want || f.exchanges != want || f.currentUsers != want || len(f.grants) != 0 {
		t.Fatal("Discord authorization/code/UserInfo were not consumed exactly once", f.authorizations, f.exchanges, f.currentUsers, len(f.grants))
	}
}

func proveReferenceSocialDiscord(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, origin string, f *referenceSocialDiscordFixture, user identity.UserID, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	if c.SocialOAuth == nil || f == nil || f.provider == nil || len(cookies) != 1 {
		t.Fatal("Discord proof requires genuine configured graph and password session")
	}
	// The OIDC startup graph supplies only native schema and authorization.
	// This separate immutable owner configuration selects the built-in Discord
	// profile, never an inbound callback/provider parameter or a protocol shim.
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
		t.Fatal("construct native Discord link owner", err)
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
	scopes, err := oauth.NewScopeSet([]string{"identify"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-discord-explicit-link"))
	if err != nil {
		t.Fatal(err)
	}
	bearer := auth.NewBearerCredential(cookies[0].Value)
	start, err := link.LinkStart(ctx, oauth.LinkStartRequest{
		TenantID: otpTenant, Provider: "discord", Callback: callbackURL, ErrorCallback: failureURL,
		Scopes: scopes, SignupDisabled: true, IdempotencyKey: key, Session: bearer, CSRFToken: csrf,
		Origin: origin, Network: "127.0.0.1",
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
			Action: "identity.account.link-start", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
			Environment: authorization.Environment{Time: time.Now().UTC()},
		}},
	})
	if err != nil {
		t.Fatal("genuine password-session Discord explicit link start", err)
	}
	parsed := f.callback(t, ctx, start.RedirectURI)
	defer parsed.Destroy()
	request := oauth.CallbackRequest{Callback: parsed, TenantID: otpTenant, Session: bearer, Origin: origin, Network: "127.0.0.1"}
	linked, err := link.Callback(ctx, request)
	account, ok := linked.Outcome.Identity()
	if err != nil || !ok || account.UserID != user || account.AccountID == "" || account.ProviderID != "discord" || account.ProviderSubject != referenceDiscordLinkedSubject || account.Outcome != "link" {
		t.Fatal("native Discord callback did not link exact string Snowflake to existing user", err)
	}
	repeated, err := link.Callback(ctx, request)
	repeatedAccount, repeatedOK := repeated.Outcome.Identity()
	if err != nil || !repeatedOK || repeatedAccount != account {
		t.Fatal("exact native Discord link callback retry changed original account", err)
	}
	f.assertProviderCalls(t, 1)
	proveNativeSocialSignin(t, ctx, c, d, origin, "complete", &nativeSigninCompletionFixture{
		afterStart: func(t *testing.T, ctx context.Context, configuration reference.StoreConfiguration, dependencies reference.ReferenceDependencies, owner *oauthpg.SigninService, request oauth.SigninStartRequest, start oauth.SigninStartResult) {
			proveReferenceDiscordSession(t, ctx, configuration, dependencies, owner, request, start, f, account)
		},
	})
}

func proveReferenceDiscordSession(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, owner *oauthpg.SigninService, request oauth.SigninStartRequest, start oauth.SigninStartResult, f *referenceSocialDiscordFixture, account oauth.IdentityResult) {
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
		ConfigurationID: "reference-discord-signin-v1", PolicyNamespace: n.Profile.PolicyNamespace,
		Audience: n.Profile.Audience, Issuer: n.Issuance, CSRF: n.CSRFKey,
	})
	if err != nil {
		t.Fatal("construct native Discord signin completion", err)
	}
	counts := func() [4]int {
		var result [4]int
		query := `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.accounts WHERE provider='discord'),(SELECT count(*) FROM ` + pgx.Identifier{schema}.Sanitize() + `.sessions),(SELECT count(*) FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_issuances WHERE purpose='identity.oauth.callback')`
		if err := d.PostgreSQL.Raw().QueryRow(ctx, query).Scan(&result[0], &result[1], &result[2], &result[3]); err != nil {
			t.Fatal("native Discord state observation", err)
		}
		return result
	}
	before := counts()
	if before[0] != 1 || before[1] != 1 || before[3] != 0 {
		t.Fatal("Discord signin did not begin with one genuine user and explicit link", before)
	}
	parsed := f.callback(t, ctx, start.RedirectURI)
	defer parsed.Destroy()
	callbackRequest := oauth.SigninCallbackRequest{Callback: parsed, TenantID: request.TenantID, FlowCookie: request.FlowCookie, Origin: request.Origin, Network: request.Network, Device: request.Device}
	result, err := service.Callback(ctx, callbackRequest)
	if f.signinSubject != referenceDiscordLinkedSubject {
		// Provider exchange consumed the original code before account lookup
		// found no link. The native coordinator leaves that preparation under
		// reconciliation instead of saying the same code is safe to exchange.
		var unknown identity.UnknownCommitError
		if !errors.As(err, &unknown) || unknown.CommandID == "" || unknown.CommandID != result.Session.CommandID ||
			result.Session.CommitOutcome != identity.CommitOutcomeUnknown || result.Session.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) {
			t.Fatal("post-exchange missing account returned an unsafe outcome", err)
		}
		if _, ok := result.Outcome.Identity(); ok || counts() != before {
			t.Fatal("unlinked Discord subject created or selected local identity/session")
		}
		retry, err := service.Callback(ctx, callbackRequest)
		if err != nil || retry.Session.CommandID != unknown.CommandID || retry.Session.CommitOutcome != identity.CommitOutcomeInProgress ||
			retry.Session.Token != (session.Token{}) || retry.CSRFToken != (session.CSRFToken{}) || counts() != before {
			t.Fatal("unlinked Discord retry did not retain the non-issuing original command", err)
		}
		f.assertProviderCalls(t, 2)
		return
	}
	selected, ok := result.Outcome.Identity()
	if err != nil || !ok || selected.UserID != account.UserID || selected.AccountID != account.AccountID || selected.ProviderSubject != referenceDiscordLinkedSubject || selected.Outcome != "signin" ||
		result.Session.CommitOutcome != identity.CommitOutcomeCommitted || result.Session.Replayed || result.Session.Token == (session.Token{}) || result.CSRFToken == (session.CSRFToken{}) {
		t.Fatal("linked Discord subject did not issue committed original session", err)
	}
	bindings, err := result.Session.Session.Bindings()
	if err != nil || bindings.UserID != account.UserID || bindings.Authentication.Proof.Method != "oauth" || bindings.Authentication.CredentialID == "" {
		t.Fatal("Discord session lost genuine provider credential provenance", err)
	}
	profile := sessionpg.IdentifierAdmissionConfig{
		GlobalAuthorityID: c.OTP.Store.GlobalAuthorityID, PolicyNamespace: n.Profile.PolicyNamespace, Audience: n.Profile.Audience,
		AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth",
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	reader, err := sessionpg.NewSessionService(d.PostgreSQL, sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: profile, Validation: validation})
	if err != nil {
		t.Fatal("native Discord session reader", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, result.Session.Token)
	if err != nil {
		t.Fatal("native Discord session credential", err)
	}
	read, err := reader.Get(ctx, session.GetRequest{TenantID: request.TenantID, Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("Discord session was not readable by actual native session owner", err)
	}
	retried, err := service.Callback(ctx, callbackRequest)
	retriedIdentity, retriedOK := retried.Outcome.Identity()
	if err != nil || !retriedOK || retriedIdentity != selected || !retried.Session.Replayed || retried.Session.CommandID != result.Session.CommandID || retried.Session.Token != (session.Token{}) || retried.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("exact Discord signin callback retry duplicated or redisclosed session", err)
	}
	want := before
	want[2]++
	want[3]++
	if after := counts(); after != want {
		t.Fatal("Discord callback retry changed user/account cardinality or duplicated session", after, want)
	}
	f.assertProviderCalls(t, 2)
	if f.organizationRead != nil {
		f.organizationRead(ctx, c, d, credential, account.UserID)
	}
}
