package oauthserverhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authv3 "github.com/faustbrian/go-authentication/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
	password "github.com/faustbrian/go-password/v2"
)

type humanSessionReader struct{ observed session.SessionObservation }

func (s *humanSessionReader) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	return s.observed, nil
}

type humanOIDCPolicy struct{ oauth.OIDCExtension }

func (humanOIDCPolicy) Scopes() oauth.ScopeCatalog {
	scopes, _ := oauth.NewOIDCScopeCatalog([]string{"openid"})
	return scopes
}

func (humanOIDCPolicy) ValidateAuthorization(_ context.Context, in oauth.OIDCAuthorizationInput) (oauth.OIDCAuthorizationProjection, error) {
	if in.Request.Prompt != "consent" {
		return oauth.OIDCAuthorizationProjection{}, oauth.ErrInvalidRequest
	}
	mode := oauth.OIDCAuthenticationCurrent
	if in.Request.MaxAge != nil && *in.Request.MaxAge == 0 {
		mode = oauth.OIDCAuthenticationFresh
	}
	return oauth.OIDCAuthorizationProjection{Accepted: true, Authentication: mode}, nil
}

// These storage seams exercise native request/session/CSRF/output custody, not
// durable consent, one-use code persistence or OIDC policy. A real PostgreSQL
// consumer must independently prove those effects and the resulting tokens.
type humanAuthorizationStore struct {
	*wireStore
	request        oauth.AuthorizationRequest
	continuation   string
	mode           string
	authorizations int
	continuations  int
	csrfState      session.CSRFState
	csrfKey        session.CSRFKey
	csrfBinding    session.CSRFBinding
}

func (s *humanAuthorizationStore) Token(ctx context.Context, c oauth.TokenCommand) (oauth.TokenResult, error) {
	return (&confidentialCodeStore{wireStore: s.wireStore}).Token(ctx, c)
}

func (s *humanAuthorizationStore) Authorize(ctx context.Context, c oauth.AuthorizationCommand) (oauth.AuthorizeResult, error) {
	s.authorizations++
	if _, ok := ctx.Deadline(); !ok || c.Network != "198.51.100.7" || c.Session.ValidateAt(s.clock.Now()) != nil || c.Request.Prompt != "consent" {
		return oauth.AuthorizeResult{}, oauth.ErrInvalidRequest
	}
	s.request = c.Request
	if s.mode == "unknown" {
		return oauth.AuthorizeResult{Outcome: oauth.AuthorizationUnknown}, nil
	}
	if s.mode == "historical" {
		return oauth.AuthorizeResult{Outcome: oauth.AuthorizationHistorical}, nil
	}
	material, err := oauth.NewToken()
	if err != nil {
		return oauth.AuthorizeResult{}, err
	}
	s.continuation, err = material.Reveal()
	if err != nil {
		return oauth.AuthorizeResult{}, err
	}
	continuation, err := oauth.ParseToken(s.continuation)
	out := oauth.AuthorizeResult{Outcome: oauth.ConsentRequired, Request: c.Request, Continuation: continuation, ExpiresAt: s.clock.Now().Add(time.Minute)}
	if s.mode == "fresh" {
		out.Outcome = oauth.FreshAuthenticationRequired
	}
	if s.mode == "expired" {
		out.ExpiresAt = s.clock.Now()
	}
	if s.mode == "spent" {
		_, _ = out.Continuation.Reveal()
	}
	return out, err
}

func (s *humanAuthorizationStore) Continue(ctx context.Context, c oauth.ContinuationCommand) (oauth.AuthorizeResult, error) {
	s.continuations++
	if c.Request.Continuation != s.continuation || c.Request.TenantID != "tenant" || c.Request.Network != "198.51.100.7" || c.Request.Origin != "https://issuer.example" || c.Session.ValidateAt(s.clock.Now()) != nil || s.csrfState.Check(s.csrfBinding, c.Request.CSRF, s.csrfKey) != nil {
		return oauth.AuthorizeResult{}, oauth.ErrAccessDenied
	}
	if _, err := c.OIDC(ctx, oauth.OIDCAuthorizationInput{Request: s.request, Client: c.Client, Session: c.Session}); err != nil {
		return oauth.AuthorizeResult{}, err
	}
	if s.mode == "unknown" {
		return oauth.AuthorizeResult{Outcome: oauth.AuthorizationUnknown}, nil
	}
	if s.mode == "historical" {
		return oauth.AuthorizeResult{Outcome: oauth.AuthorizationHistorical}, nil
	}
	if !c.Request.Approve {
		return oauth.AuthorizeResult{Outcome: oauth.AuthorizationDenied, Request: s.request}, nil
	}
	code, err := oauth.NewToken()
	return oauth.AuthorizeResult{Outcome: oauth.AuthorizationRedirect, Request: s.request, Code: code, ExpiresAt: s.clock.Now().Add(time.Minute)}, err
}

func humanAuthorizationFixture(t *testing.T, changes ...func(*oauth.Config)) (FeatureConfig, HumanAuthorizationConfig, *humanAuthorizationStore, *humanSessionReader, string, string) {
	t.Helper()
	c, wire, _ := featureFixture(t)
	now := c.Now()
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	token, _ := session.NewToken(32)
	browser, _ := token.Reveal()
	digest, _ := token.Digest(key, "tenant")
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{
		Global: session.AuthorityBinding{ScopeKey: "global", Version: 1}, Tenant: session.AuthorityBinding{ScopeKey: "tenant", Version: 1}, User: session.AuthorityBinding{ScopeKey: "user", Version: 1}, Identifier: session.AuthorityBinding{ScopeKey: "identifier", Version: 1}, Credential: session.AuthorityBinding{ScopeKey: "credential", Version: 1}, SessionFamily: session.AuthorityBinding{ScopeKey: "family", Version: 1}, Session: session.AuthorityBinding{ScopeKey: "session", Version: 1}, Authorization: session.AuthorityBinding{ScopeKey: "authorization", Version: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSession(session.SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: snapshot, Lookup: digest, IssuedAt: now, LastActivityAt: now,
		Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authv3.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant", Subject: "user", Method: "password", Assurance: authv3.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity-service", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	reader := &humanSessionReader{session.SessionObservation{Session: record, Current: snapshot, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: wire.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	csrf, _ := session.NewCSRFToken()
	csrfKey, _ := session.NewCSRFKey(1, make([]byte, 32))
	binding := session.CSRFBinding{TenantID: "tenant", SessionID: "session", SessionVersion: 1}
	csrfState, err := csrf.Digest(csrfKey, binding)
	if err != nil {
		t.Fatal(err)
	}
	csrfWire, _ := csrf.Reveal()
	store := &humanAuthorizationStore{wireStore: wire, csrfState: csrfState, csrfKey: csrfKey, csrfBinding: binding}
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read"})
	secret, _ := password.NewSecret([]byte(strings.Repeat("A", 43)))
	verifier, err := oauth.NewClientSecretVerifier("web-client", 1, secret)
	secret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	config := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "test", Resource: "https://resource.example", Scopes: scopes, OIDCScopes: humanOIDCPolicy{}.Scopes(),
		Clients: []oauth.Client{{ID: "web-client", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Redirects: []string{"https://client.example/cb"}, Scopes: scopes.Scopes(), Resource: "https://resource.example"}}, ClientSecrets: []oauth.ClientSecretVerifier{verifier}, OwningClientIntrospection: true,
		Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke", IntrospectionEndpoint: issuer.String() + "/oauth2/introspect"},
		Clock:     wire.clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: 5 * time.Minute, RefreshTTL: time.Hour}
	for _, change := range changes {
		change(&config)
	}
	c.Service, err = oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store, OIDC: humanOIDCPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	c.Network.PublicHosts = nil
	c.Network.TenantHosts = []identityhttp.TenantHost{{Host: "issuer.example", TenantID: "tenant"}}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	return c, HumanAuthorizationConfig{SessionCookie: cookie}, store, reader, browser, csrfWire
}

func humanAuthorizationRequest(browser string) *http.Request {
	q := url.Values{"response_type": {"code"}, "client_id": {"web-client"}, "redirect_uri": {"https://client.example/cb"}, "resource": {"https://resource.example"}, "scope": {"identity:read"}, "state": {"original-state"}, "code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}, "prompt": {"consent"}}
	r := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?"+q.Encode(), nil)
	r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", &tls.ConnectionState{}
	if browser != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-session", Value: browser})
	}
	return r
}

func humanContinueRequest(browser, csrf, continuation string, approve bool) *http.Request {
	body, _ := json.Marshal(map[string]any{"client_id": "web-client", "continuation": continuation, "approve": approve})
	r := httptest.NewRequest(http.MethodPost, "/oauth2/continue", strings.NewReader(string(body)))
	r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://issuer.example")
	r.Header.Set("X-CSRF-Token", csrf)
	r.AddCookie(&http.Cookie{Name: "__Host-session", Value: browser})
	return r
}

func humanAuthorizationRouter(t *testing.T, c FeatureConfig, selected HumanAuthorizationConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	f, err := NewFeatureWithHumanAuthorization(t.Context(), c, selected)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Human authorization", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h, doc
}

func TestHumanAuthorizationHTTPConsentAndExactNativeRedirect(t *testing.T) {
	for _, approve := range []bool{false, true} {
		c, selected, store, _, browser, csrf := humanAuthorizationFixture(t)
		h, doc := humanAuthorizationRouter(t, c, selected)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, humanAuthorizationRequest(browser))
		var interaction struct{ Outcome, Continuation, ExpiresAt string }
		if json.Unmarshal(w.Body.Bytes(), &interaction) != nil || w.Code != 200 || interaction.Outcome != "consent_required" || interaction.Continuation != store.continuation || store.authorizations != 1 || w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("navigation did not retain explicit native consent", w.Code)
		}
		assertHumanAuthorizationInteractionSchema(t, doc, w)
		w = httptest.NewRecorder()
		h.ServeHTTP(w, humanContinueRequest(browser, csrf, interaction.Continuation, approve))
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != http.StatusSeeOther || location.Scheme+"://"+location.Host+location.Path != "https://client.example/cb" || location.Query().Get("state") != "original-state" || location.Query().Get("iss") != "https://issuer.example" || store.continuations != 1 || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("protected native continuation did not return exact RP redirect", w.Code)
		}
		if approve && len(location.Query().Get("code")) != 43 || !approve && location.Query().Get("error") != "access_denied" {
			t.Fatal("native approval/denial location changed")
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatal("browser authorization widened CORS")
		}
		w = httptest.NewRecorder()
		basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("web-client:"+strings.Repeat("A", 43)))
		h.ServeHTTP(w, wireRequest("token", confidentialCodeForm(oauth.AuthorizationCodeGrant).Encode(), basic))
		if w.Code != 200 {
			t.Fatal("browser composition changed the confidential token operation", w.Code)
		}
	}
}

func TestHumanAuthorizationHTTPAbsentAndInactiveSessionRequireLogin(t *testing.T) {
	for _, inactive := range []bool{false, true} {
		c, selected, store, reader, browser, _ := humanAuthorizationFixture(t)
		if inactive {
			reader.observed.Active = false
		} else {
			browser = ""
		}
		h, doc := humanAuthorizationRouter(t, c, selected)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, humanAuthorizationRequest(browser))
		if w.Code != 200 || w.Body.String() != `{"outcome":"login_required"}` || store.authorizations != 0 || w.Header().Get("Location") != "" {
			t.Fatal("missing current session became authorization", w.Code)
		}
		assertHumanAuthorizationInteractionSchema(t, doc, w)
	}
}

func TestHumanAuthorizationHTTPClosedProfileAndExpectedDenials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"missing explicit consent", func(r *http.Request) { q := r.URL.Query(); q.Del("prompt"); r.URL.RawQuery = q.Encode() }},
		{"unselected silent prompt", func(r *http.Request) { q := r.URL.Query(); q.Set("prompt", "none"); r.URL.RawQuery = q.Encode() }},
		{"foreign supplied origin", func(r *http.Request) { r.Header.Set("Origin", "https://client.example") }},
		{"foreign redirect", func(r *http.Request) {
			q := r.URL.Query()
			q.Set("redirect_uri", "https://other.example/cb")
			r.URL.RawQuery = q.Encode()
		}},
		{"plaintext", func(r *http.Request) { r.TLS = nil }},
		{"proprietary retry", func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-selected") }},
		{"alternate bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, selected, store, _, browser, _ := humanAuthorizationFixture(t)
			h, _ := humanAuthorizationRouter(t, c, selected)
			r := humanAuthorizationRequest(browser)
			tc.mutate(r)
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code < 400 || store.authorizations != 0 || w.Header().Get("Location") != "" {
				t.Fatal("unselected request reached native authorization", w.Code)
			}
		})
	}
	for _, header := range []string{"Origin", "X-CSRF-Token", "Cookie"} {
		c, selected, store, _, browser, csrf := humanAuthorizationFixture(t)
		h, _ := humanAuthorizationRouter(t, c, selected)
		r := humanContinueRequest(browser, csrf, strings.Repeat("A", 43), true)
		r.Header.Del(header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code < 400 || store.continuations != 0 || w.Header().Get("Location") != "" {
			t.Fatal("missing required continuation custody reached native work", header, w.Code)
		}
	}
}

func TestHumanAuthorizationHTTPSelectionAndNonfreshOutcomes(t *testing.T) {
	c, selected, store, _, browser, _ := humanAuthorizationFixture(t)
	ordinary, err := NewFeatureWithConfidentialCode(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{ordinary}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, humanAuthorizationRequest(browser))
	if w.Code != 404 {
		t.Fatal("ordinary token profile selected browser routes", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, humanContinueRequest(browser, strings.Repeat("A", 43), strings.Repeat("A", 43), false))
	if w.Code != 404 {
		t.Fatal("ordinary token profile selected continuation", w.Code)
	}
	for _, mode := range []string{"unknown", "historical", "expired", "spent"} {
		store.mode = mode
		h, _ := humanAuthorizationRouter(t, c, selected)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, humanAuthorizationRequest(browser))
		if w.Code != 503 || strings.Contains(w.Body.String(), "continuation") || strings.Contains(w.Body.String(), "command") || w.Header().Get("Location") != "" {
			t.Fatal("nonfresh native result disclosed interaction custody", mode, w.Code)
		}
	}
	c.Token = false
	if _, err := NewFeatureWithHumanAuthorization(t.Context(), c, selected); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("browser constructor implicitly selected Token", err)
	}
	c.Token = true
	c.Network.TenantHosts = nil
	c.Network.PublicHosts = []string{"issuer.example"}
	if _, err := NewFeatureWithHumanAuthorization(t.Context(), c, selected); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("browser constructor had no trusted tenant", err)
	}
	withoutOIDC, _, _ := confidentialCodeFixture(t, false)
	withoutOIDC.Network.PublicHosts = nil
	withoutOIDC.Network.TenantHosts = []identityhttp.TenantHost{{Host: "issuer.example", TenantID: "tenant"}}
	if _, err := NewFeatureWithHumanAuthorization(t.Context(), withoutOIDC, selected); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("explicit consent selected without native OIDC capability", err)
	}
	mixed, browserConfig, _, _, _, _ := humanAuthorizationFixture(t, func(config *oauth.Config) {
		public := config.Clients[0]
		public.ID, public.Public, public.AuthenticationMethod = "public-client", true, "none"
		config.Clients = append(config.Clients, public)
	})
	if _, err := NewFeatureWithHumanAuthorization(t.Context(), mixed, browserConfig); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("confidential browser profile selected public-none clients", err)
	}
}

func TestHumanAuthorizationHTTPFreshAndContinuationNonfreshProjection(t *testing.T) {
	c, selected, store, _, browser, csrf := humanAuthorizationFixture(t)
	h, doc := humanAuthorizationRouter(t, c, selected)
	store.mode = "fresh"
	r := humanAuthorizationRequest(browser)
	query := r.URL.Query()
	query.Set("max_age", "0")
	r.URL.RawQuery = query.Encode()
	r.RequestURI = r.URL.RequestURI()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var interaction map[string]any
	if json.Unmarshal(w.Body.Bytes(), &interaction) != nil || w.Code != 200 || interaction["outcome"] != "fresh_authentication_required" || len(interaction) != 3 || w.Header().Get("Location") != "" {
		t.Fatal("fresh native interaction was not a closed no-store projection", w.Code)
	}
	assertHumanAuthorizationInteractionSchema(t, doc, w)
	for _, mode := range []string{"unknown", "historical"} {
		store.mode = ""
		w = httptest.NewRecorder()
		h.ServeHTTP(w, humanAuthorizationRequest(browser))
		if w.Code != 200 {
			t.Fatal("ordinary consent interaction unavailable", w.Code)
		}
		store.mode = mode
		w = httptest.NewRecorder()
		h.ServeHTTP(w, humanContinueRequest(browser, csrf, store.continuation, true))
		if w.Code != 503 || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "continuation") || strings.Contains(w.Body.String(), "command") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("nonfresh continuation result disclosed fresh material", mode, w.Code)
		}
	}
}

func TestHumanAuthorizationHTTPContinuationSchemaAndClosedBody(t *testing.T) {
	c, selected, store, _, browser, csrf := humanAuthorizationFixture(t)
	f, err := NewFeatureWithHumanAuthorization(t.Context(), c, selected)
	if err != nil {
		t.Fatal(err)
	}
	var continuation identityhttp.OperationDescriptor
	for _, op := range f.Operations() {
		if op.Record.OperationID == "identity.oauth-server.continue" {
			continuation = op
		}
	}
	if continuation.Handler == nil {
		t.Fatal("selected continuation absent")
	}
	for _, body := range []struct {
		json  string
		valid bool
	}{
		{`{"client_id":"web-client","continuation":"` + strings.Repeat("A", 43) + `","approve":false}`, true},
		{`{"client_id":"web-client","continuation":"` + strings.Repeat("A", 43) + `","approve":true,"scopes":["identity:read"]}`, true},
		{`{"client_id":"web-client","continuation":"` + strings.Repeat("A", 43) + `"}`, false},
		{`{"client_id":"web-client","continuation":"` + strings.Repeat("A", 43) + `","approve":true,"tenant_id":"other"}`, false},
		{`{"client_id":"web-client","continuation":"` + strings.Repeat("A", 43) + `","approve":true,"scopes":null}`, false},
	} {
		deviceWireInstance(t, continuation.Wire, []string{"requestBody", "content", "application/json", "schema"}, []byte(body.json), validate.DirectionRequest, body.valid)
		if body.valid {
			continue
		}
		r := humanContinueRequest(browser, csrf, strings.Repeat("A", 43), true)
		r.Body = io.NopCloser(strings.NewReader(body.json))
		r.ContentLength = int64(len(body.json))
		w := httptest.NewRecorder()
		continuation.Handler.ServeHTTP(w, r)
		if w.Code != 400 || store.continuations != 0 || w.Header().Get("Location") != "" {
			t.Fatal("unselected continuation body reached native work", w.Code)
		}
	}
}

func assertHumanAuthorizationInteractionSchema(t *testing.T, doc identityhttp.OpenAPIDocument, w *httptest.ResponseRecorder) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Raw()
	for _, name := range []string{"paths", "/oauth2/authorize", "get", "responses", "200", "content", "application/json", "schema"} {
		var found bool
		schema, found = schema.Lookup(name)
		if !found {
			t.Fatal("actual interaction has no composed GET wire schema", name)
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(w.Body.Bytes()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
	if err != nil || !report.Valid() {
		t.Fatal("actual interaction violates composed GET schema", err)
	}
}
