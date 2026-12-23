package oauthserverhttp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthserverbase "github.com/faustbrian/go-identity/http/oauthserver/base"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/faustbrian/go-openapi/v2/validate"
	password "github.com/faustbrian/go-password/v2"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// This adapter observes the HTTP/native boundary only. Durable human source,
// lineage and current owner/actor authority require Reference composition.
type humanExchangeStore struct {
	*wireStore
	request oauth.TokenRequest
}

func (s *humanExchangeStore) Token(ctx context.Context, c oauth.TokenCommand) (oauth.TokenResult, error) {
	s.calls++
	s.request = c.Request
	if _, ok := ctx.Deadline(); !ok || c.Request.Network != "198.51.100.7" || c.Client.Workload != nil || !c.Client.HumanCodeExchange {
		return oauth.TokenResult{}, oauth.ErrInvalidRequest
	}
	switch s.mode {
	case "unknown":
		return oauth.TokenResult{Outcome: identity.CommitOutcomeUnknown}, nil
	case "replayed":
		return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, Replayed: true}, nil
	case "denied":
		return oauth.TokenResult{}, oauth.ErrInvalidGrant
	}
	access, err := oauth.NewToken()
	if err != nil {
		return oauth.TokenResult{}, err
	}
	out := oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: access,
		Resource: c.Client.Resource, Scopes: []string{"identity:read"}, ExpiresAt: s.clock.Now().Add(30 * time.Second)}
	if c.Request.GrantType == oauth.TokenExchangeGrant {
		out.IssuedTokenType = oauth.AccessTokenType
	} else {
		out.RefreshToken, err = oauth.NewToken()
	}
	return out, err
}

func humanExchangeFixture(t *testing.T, changes ...func(*oauth.Config)) (FeatureConfig, *humanExchangeStore, string) {
	t.Helper()
	c, wire, _ := featureFixture(t)
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read"})
	const testSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	secret, err := password.NewSecret([]byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier("web-client", 1, secret)
	secret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(unusedAPIKeySessionReader{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque,
		Audience: "identity-service", Clock: wire.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	config := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "test", Resource: "https://resource.example", Scopes: scopes,
		Clients: []oauth.Client{{ID: "web-client", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Redirects: []string{"https://client.example/cb"},
			Scopes: scopes.Scopes(), Resource: "https://resource.example", HumanCodeExchange: true}}, ClientSecrets: []oauth.ClientSecretVerifier{verifier}, OwningClientIntrospection: true,
		HumanCodeExchange: &oauth.HumanCodeExchangePolicy{MaximumDepth: 4, ClockUncertainty: time.Second},
		Discovery:         oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke", IntrospectionEndpoint: issuer.String() + "/oauth2/introspect"},
		Clock:             wire.clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: 5 * time.Minute, RefreshTTL: time.Hour}
	for _, change := range changes {
		change(&config)
	}
	store := &humanExchangeStore{wireStore: wire}
	deps := oauth.Dependencies{Sessions: sessions, Store: store}
	if len(config.OIDCScopes.Scopes()) != 0 {
		deps.OIDC = confidentialCodeOIDC{}
	}
	c.Service, err = oauth.NewService(config, deps)
	if err != nil {
		t.Fatal(err)
	}
	return c, store, "Basic " + base64.StdEncoding.EncodeToString([]byte("web-client:"+testSecret))
}

func humanExchangeForm(target string) url.Values {
	return url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {strings.Repeat("A", 43)},
		"subject_token_type": {oauth.AccessTokenType}, "requested_token_type": {oauth.AccessTokenType}, target: {"https://resource.example"}, "scope": {"identity:read"}}
}

func TestHumanExchangeHTTPRequiresExplicitNativeSelection(t *testing.T) {
	for _, fixture := range []func(*testing.T) FeatureConfig{
		func(t *testing.T) FeatureConfig { c, _, _ := featureFixture(t); return c },
		func(t *testing.T) FeatureConfig { c, _, _ := confidentialCodeFixture(t, false); return c },
		func(t *testing.T) FeatureConfig { c, _, _ := humanExchangeFixture(t); c.Token = false; return c },
		func(t *testing.T) FeatureConfig { c, _, _ := humanExchangeFixture(t); c.Service = nil; return c },
	} {
		c := fixture(t)
		if _, err := NewFeatureWithConfidentialCodeAndHumanExchange(t.Context(), c); err == nil {
			t.Fatal("facade selected human exchange without its native policy and Token")
		}
		if _, err := oauthserverbase.NewFeatureWithConfidentialCodeAndHumanExchange(t.Context(), baseConfig(c)); err == nil {
			t.Fatal("base selected human exchange without its native policy and Token")
		}
	}
	// An issuer may support this exchange while a different HTTP profile does not.
	c, store, basic := humanExchangeFixture(t)
	ordinary, err := NewFeatureWithConfidentialCode(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	baseTokenOperation(t, ordinary).Handler.ServeHTTP(w, wireRequest("token", humanExchangeForm("resource").Encode(), basic))
	if w.Code != http.StatusBadRequest || store.calls != 0 {
		t.Fatal("ordinary code selection admitted exchange", w.Code)
	}
}

func TestHumanExchangeHTTPFreshResponseAndSelectedSchema(t *testing.T) {
	for _, target := range []string{"resource", "audience"} {
		t.Run(target, func(t *testing.T) {
			c, store, basic := humanExchangeFixture(t)
			base, err := oauthserverbase.NewFeatureWithConfidentialCodeAndHumanExchange(t.Context(), baseConfig(c))
			if err != nil {
				t.Fatal(err)
			}
			facade, err := NewFeatureWithConfidentialCodeAndHumanExchange(t.Context(), c)
			if err != nil || !bytes.Equal(baseTokenOperation(t, base).Wire.Definition, baseTokenOperation(t, facade).Wire.Definition) {
				t.Fatal("base and facade human exchange contracts differ", err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{base}})
			if err != nil {
				t.Fatal(err)
			}
			h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration,
				Document: identityhttp.DocumentConfig{Title: "Human access exchange", Version: "1"}}, ops, nil)
			if err != nil {
				t.Fatal(err)
			}
			form := humanExchangeForm(target)
			input := map[string]string{}
			for name := range form {
				input[name] = form.Get(name)
			}
			body, _ := json.Marshal(input)
			deviceWireInstance(t, baseTokenOperation(t, base).Wire, []string{"requestBody", "content", "application/x-www-form-urlencoded", "schema"}, body, validate.DirectionRequest, true)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, wireRequest("token", form.Encode(), basic))
			var out map[string]any
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != 200 || store.calls != 1 || len(out) != 5 || out["issued_token_type"] != oauth.AccessTokenType || out["token_type"] != "Bearer" || out["expires_in"] != float64(30) || out["scope"] != "identity:read" {
				t.Fatal("fresh human exchange did not return the standard access-only response", w.Code)
			}
			access, ok := out["access_token"].(string)
			if !ok || len(access) != 43 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" || store.request.SubjectToken != form.Get("subject_token") || store.request.SubjectTokenType != oauth.AccessTokenType || store.request.ClientID != "web-client" {
				t.Fatal("human exchange lost request custody or no-store response")
			}
			assertDocumentedResponse(t, doc, "token", w)
			for _, action := range []string{"introspect", "revoke"} {
				w = httptest.NewRecorder()
				h.ServeHTTP(w, wireRequest(action, "token="+access, basic))
				if w.Code != 200 {
					t.Fatal("selected client operation changed", action, w.Code)
				}
			}
		})
	}
}

func TestHumanExchangeHTTPExpectedDenialsAndNonfreshOutcomes(t *testing.T) {
	for _, mode := range []string{"unknown", "replayed", "denied"} {
		t.Run(mode, func(t *testing.T) {
			c, store, basic := humanExchangeFixture(t)
			store.mode = mode
			f, err := NewFeatureWithConfidentialCodeAndHumanExchange(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			baseTokenOperation(t, f).Handler.ServeHTTP(w, wireRequest("token", humanExchangeForm("resource").Encode(), basic))
			want := http.StatusServiceUnavailable
			if mode == "denied" {
				want = http.StatusBadRequest
			}
			if w.Code != want || store.calls != 1 || bytes.Contains(w.Body.Bytes(), []byte("access_token")) {
				t.Fatal("nonfresh or denied human exchange disclosed custody", w.Code)
			}
		})
	}
	for _, grant := range []oauth.GrantType{oauth.AuthorizationCodeGrant, oauth.RefreshTokenGrant} {
		t.Run(string(grant), func(t *testing.T) {
			c, store, basic := humanExchangeFixture(t)
			f, err := NewFeatureWithConfidentialCodeAndHumanExchange(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			form := confidentialCodeForm(grant)
			w := httptest.NewRecorder()
			baseTokenOperation(t, f).Handler.ServeHTTP(w, wireRequest("token", form.Encode(), basic))
			var out map[string]any
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != http.StatusOK || store.calls != 1 || store.request.GrantType != grant || len(out) != 5 || out["refresh_token"] == nil || out["issued_token_type"] != nil {
				t.Fatal("selected human exchange lost ordinary code/refresh on the same endpoint", w.Code)
			}
		})
	}
}

func TestHumanExchangeHTTPUsesExistingAdmission(t *testing.T) {
	c, store, basic := humanExchangeFixture(t)
	_, backend := rateFixture(t)
	c.Rate.Shared = backend
	f, err := NewFeatureWithConfidentialCodeAndHumanExchange(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	backend.err = ratelimit.ErrUnavailable
	w := httptest.NewRecorder()
	baseTokenOperation(t, f).Handler.ServeHTTP(w, wireRequest("token", humanExchangeForm("resource").Encode(), basic))
	if w.Code != http.StatusServiceUnavailable || store.calls != 0 {
		t.Fatal("rate outage admitted human exchange", w.Code)
	}
}

func TestHumanExchangeHTTPKeepsBasicTLSAndNativeScopeAdmission(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*http.Request)
		form func(url.Values)
		want int
	}{
		{name: "missing Basic", edit: func(r *http.Request) { r.Header.Del("Authorization") }, want: http.StatusUnauthorized},
		{name: "HTTPS required", edit: func(r *http.Request) { r.TLS = nil }, want: http.StatusMisdirectedRequest},
		{name: "scope outside client allowance", form: func(f url.Values) { f.Set("scope", "other:read") }, want: http.StatusBadRequest},
		{name: "workload grant not selected", form: func(f url.Values) { clear(f); f.Set("grant_type", string(oauth.ClientCredentialsGrant)) }, want: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, store, basic := humanExchangeFixture(t)
			f, err := NewFeatureWithConfidentialCodeAndHumanExchange(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			form := humanExchangeForm("resource")
			if tc.form != nil {
				tc.form(form)
			}
			r := wireRequest("token", form.Encode(), basic)
			if tc.edit != nil {
				tc.edit(r)
			}
			w := httptest.NewRecorder()
			baseTokenOperation(t, f).Handler.ServeHTTP(w, r)
			if w.Code != tc.want || store.calls != 0 {
				t.Fatal("existing request admission did not deny before native effects", w.Code)
			}
		})
	}
}

func TestHumanExchangeHTTPBrowserCompositionKeepsAllSelectedTokenGrants(t *testing.T) {
	c, store, basic := humanExchangeFixture(t, func(config *oauth.Config) {
		config.OIDCScopes = confidentialCodeOIDC{}.Scopes()
	})
	c.Network.PublicHosts = nil
	c.Network.TenantHosts = []identityhttp.TenantHost{{Host: "issuer.example", TenantID: "tenant"}}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	f, err := NewFeatureWithHumanAuthorizationAndExchange(t.Context(), c, HumanAuthorizationConfig{SessionCookie: cookie})
	if err != nil {
		t.Fatal(err)
	}
	for i, grant := range []oauth.GrantType{oauth.AuthorizationCodeGrant, oauth.RefreshTokenGrant, oauth.TokenExchangeGrant} {
		form := confidentialCodeForm(grant)
		if grant == oauth.TokenExchangeGrant {
			form = humanExchangeForm("resource")
		}
		w := httptest.NewRecorder()
		baseTokenOperation(t, f).Handler.ServeHTTP(w, wireRequest("token", form.Encode(), basic))
		if w.Code != http.StatusOK || store.calls != i+1 || store.request.GrantType != grant {
			t.Fatal("browser composition lost a selected token grant", grant, w.Code)
		}
	}
}

func TestHumanExchangeHTTPDoesNotSelectOtherConfiguredNativeClients(t *testing.T) {
	for _, profile := range []string{"workload", "api-key"} {
		t.Run(profile, func(t *testing.T) {
			c, store, _ := humanExchangeFixture(t, func(config *oauth.Config) {
				other := config.Clients[0]
				other.ID, other.HumanCodeExchange = "other-client", false
				if profile == "workload" {
					config.WorkloadExchange = &oauth.WorkloadExchangePolicy{}
					var err error
					other.Workload, err = oauth.NewWorkload("tenant", "worker", 30*time.Second)
					if err != nil {
						t.Fatal(err)
					}
					other.Redirects = nil
				} else {
					config.APIKeyExchange = &oauth.APIKeyExchangePolicy{}
					other.APIKeyExchange = true
				}
				secret, err := password.NewSecret([]byte(strings.Repeat("A", 43)))
				if err != nil {
					t.Fatal(err)
				}
				verifier, err := oauth.NewClientSecretVerifier(other.ID, other.Version, secret)
				secret.Destroy()
				if err != nil {
					t.Fatal(err)
				}
				config.Clients = append(config.Clients, other)
				config.ClientSecrets = append(config.ClientSecrets, verifier)
			})
			f, err := NewFeatureWithConfidentialCodeAndHumanExchange(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("other-client:"+strings.Repeat("A", 43)))
			w := httptest.NewRecorder()
			baseTokenOperation(t, f).Handler.ServeHTTP(w, wireRequest("token", humanExchangeForm("resource").Encode(), basic))
			if w.Code != http.StatusBadRequest || store.calls != 0 || strings.TrimSpace(w.Body.String()) != `{"error":"unsupported_grant_type"}` {
				t.Fatal("human transport selected a different configured native client profile", w.Code)
			}
		})
	}
}
