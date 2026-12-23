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
)

// This adapter observes the HTTP/native boundary, not durable code consumption,
// PKCE verification, refresh rotation or ID-token signing. Native consumers own
// those proofs; transport must preserve their request and fresh output custody.
type confidentialCodeStore struct {
	*wireStore
	request oauth.TokenRequest
	oidc    bool
}

func (s *confidentialCodeStore) Token(ctx context.Context, c oauth.TokenCommand) (oauth.TokenResult, error) {
	s.calls++
	s.request = c.Request
	if _, ok := ctx.Deadline(); !ok || c.Request.Network != "198.51.100.7" || c.Client.Workload != nil {
		return oauth.TokenResult{}, oauth.ErrInvalidRequest
	}
	if s.mode == "unknown" {
		return oauth.TokenResult{Outcome: identity.CommitOutcomeUnknown}, nil
	}
	if s.mode == "replayed" {
		return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, Replayed: true}, nil
	}
	if s.mode == "denied" {
		return oauth.TokenResult{}, oauth.ErrInvalidGrant
	}
	access, err := oauth.NewToken()
	if err != nil {
		return oauth.TokenResult{}, err
	}
	out := oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: access,
		Resource: c.Client.Resource, Scopes: []string{"identity:read"}, ExpiresAt: s.clock.Now().Add(5 * time.Minute)}
	if s.mode != "access-only" {
		out.RefreshToken, err = oauth.NewToken()
		if err != nil {
			return oauth.TokenResult{}, err
		}
	}
	if s.oidc {
		out.Scopes = append(out.Scopes, "openid")
		if c.Request.GrantType == oauth.AuthorizationCodeGrant {
			out.IDToken, err = oauth.ParseIDToken("header.payload.signature")
			if err != nil {
				return oauth.TokenResult{}, err
			}
		}
	}
	if s.mode == "spent-refresh" {
		_, _ = out.RefreshToken.Reveal()
	}
	if s.mode == "spent-id" {
		_, _ = out.IDToken.Reveal()
	}
	return out, nil
}

type confidentialCodeOIDC struct{ oauth.OIDCExtension }

func (confidentialCodeOIDC) Scopes() oauth.ScopeCatalog {
	scopes, _ := oauth.NewOIDCScopeCatalog([]string{"openid"})
	return scopes
}

func confidentialCodeFixture(t *testing.T, oidc bool) (FeatureConfig, *confidentialCodeStore, string) {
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
			Scopes: scopes.Scopes(), Resource: "https://resource.example"}}, ClientSecrets: []oauth.ClientSecretVerifier{verifier}, OwningClientIntrospection: true,
		Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke", IntrospectionEndpoint: issuer.String() + "/oauth2/introspect"},
		Clock:     wire.clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: 5 * time.Minute, RefreshTTL: time.Hour}
	store := &confidentialCodeStore{wireStore: wire, oidc: oidc}
	deps := oauth.Dependencies{Sessions: sessions, Store: store}
	if oidc {
		config.OIDCScopes = confidentialCodeOIDC{}.Scopes()
		config.Clients[0].Scopes = append(config.Clients[0].Scopes, "openid")
		deps.OIDC = confidentialCodeOIDC{}
	}
	c.Service, err = oauth.NewService(config, deps)
	if err != nil {
		t.Fatal(err)
	}
	return c, store, "Basic " + base64.StdEncoding.EncodeToString([]byte("web-client:"+testSecret))
}

func confidentialCodeForm(grant oauth.GrantType) url.Values {
	form := url.Values{"grant_type": {string(grant)}, "resource": {"https://resource.example"}}
	if grant == oauth.AuthorizationCodeGrant {
		form.Set("code", strings.Repeat("A", 43))
		form.Set("redirect_uri", "https://client.example/cb")
		form.Set("code_verifier", strings.Repeat("v", 43))
	} else {
		form.Set("refresh_token", strings.Repeat("A", 43))
	}
	return form
}

func TestConfidentialCodeHTTPNativeFreshResponsesAndSchema(t *testing.T) {
	for _, oidc := range []bool{false, true} {
		profile := "oauth"
		if oidc {
			profile = "oidc"
		}
		for _, grant := range []oauth.GrantType{oauth.AuthorizationCodeGrant, oauth.RefreshTokenGrant} {
			t.Run(string(grant)+"/"+profile, func(t *testing.T) {
				c, store, basic := confidentialCodeFixture(t, oidc)
				base, err := oauthserverbase.NewFeatureWithConfidentialCode(t.Context(), baseConfig(c))
				if err != nil {
					t.Fatal("human-only issuer must not require workload discovery", err)
				}
				facade, err := NewFeatureWithConfidentialCode(t.Context(), c)
				if err != nil || !bytes.Equal(baseTokenOperation(t, base).Wire.Definition, baseTokenOperation(t, facade).Wire.Definition) {
					t.Fatal("base and facade confidential code contracts differ", err)
				}
				ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{base}})
				if err != nil {
					t.Fatal(err)
				}
				h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration,
					Document: identityhttp.DocumentConfig{Title: "Confidential code", Version: "1"}}, ops, nil)
				if err != nil {
					t.Fatal(err)
				}
				form := confidentialCodeForm(grant)
				input := map[string]string{}
				for name := range form {
					input[name] = form.Get(name)
				}
				body, _ := json.Marshal(input)
				deviceWireInstance(t, baseTokenOperation(t, base).Wire, []string{"requestBody", "content", "application/x-www-form-urlencoded", "schema"}, body, validate.DirectionRequest, true)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, wireRequest("token", form.Encode(), basic))
				var out map[string]any
				if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != 200 || store.calls != 1 || out["token_type"] != "Bearer" || out["expires_in"] != float64(300) || len(out["access_token"].(string)) != 43 || len(out["refresh_token"].(string)) != 43 {
					t.Fatal("fresh native human issuance was not projected", w.Code)
				}
				wantFields := 5
				if oidc && grant == oauth.AuthorizationCodeGrant {
					wantFields++
					if out["id_token"] != "header.payload.signature" {
						t.Fatal("selected native ID-token custody was lost")
					}
				}
				if len(out) != wantFields || store.request.GrantType != grant || store.request.Code != form.Get("code") || store.request.RefreshToken != form.Get("refresh_token") || store.request.RedirectURI != form.Get("redirect_uri") || store.request.CodeVerifier != form.Get("code_verifier") || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
					t.Fatal("selected request/output custody or no-store changed")
				}
				assertDocumentedResponse(t, doc, "token", w)
				for _, action := range []string{"introspect", "revoke"} {
					w = httptest.NewRecorder()
					h.ServeHTTP(w, wireRequest(action, "token="+out["access_token"].(string), basic))
					if w.Code != 200 {
						t.Fatal("ordinary configured-client operation changed", action, w.Code)
					}
				}
			})
		}
	}
}

func TestConfidentialCodeHTTPSelectionAndExpectedDenials(t *testing.T) {
	workload, _, _ := featureFixture(t)
	if _, err := NewFeatureWithConfidentialCode(t.Context(), workload); err == nil {
		t.Fatal("workload-only issuer selected human code/refresh")
	}
	c, _, _ := confidentialCodeFixture(t, false)
	c.Token = false
	if _, err := NewFeatureWithConfidentialCode(t.Context(), c); err == nil {
		t.Fatal("constructor implicitly enabled Token")
	}
	for _, tc := range []struct {
		name, field, value string
		change             func(*http.Request)
	}{
		{name: "code scope", field: "scope", value: "identity:read"},
		{name: "mixed grant fields", field: "refresh_token", value: strings.Repeat("A", 43)},
		{name: "missing verifier", field: "code_verifier", value: ""},
		{name: "body client", field: "client_id", value: "web-client"},
		{name: "other grant", field: "grant_type", value: "client_credentials"},
		{name: "missing Basic", change: func(r *http.Request) { r.Header.Del("Authorization") }},
		{name: "wrong method", change: func(r *http.Request) { r.Method = http.MethodGet }},
		{name: "Bearer instead of Basic", change: func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43)) }},
		{name: "wrong Basic", change: func(r *http.Request) {
			r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("web-client:"+strings.Repeat("w", 43))))
		}},
		{name: "duplicate Basic", change: func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) }},
		{name: "proprietary retry", change: func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-selected") }},
		{name: "plaintext", change: func(r *http.Request) { r.TLS = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, store, basic := confidentialCodeFixture(t, false)
			f, err := NewFeatureWithConfidentialCode(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			form := confidentialCodeForm(oauth.AuthorizationCodeGrant)
			if tc.field != "" {
				form.Set(tc.field, tc.value)
			}
			r := wireRequest("token", form.Encode(), basic)
			if tc.change != nil {
				tc.change(r)
			}
			w := httptest.NewRecorder()
			baseTokenOperation(t, f).Handler.ServeHTTP(w, r)
			if w.Code < 400 || store.calls != 0 || bytes.Contains(w.Body.Bytes(), []byte("access_token")) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("unselected input reached issuance or disclosed custody", w.Code)
			}
		})
	}
}

func TestConfidentialCodeHTTPDoesNotPartiallyDiscloseNonfreshOrSpentCustody(t *testing.T) {
	for _, mode := range []string{"unknown", "replayed", "denied", "spent-refresh", "spent-id", "access-only"} {
		t.Run(mode, func(t *testing.T) {
			c, store, basic := confidentialCodeFixture(t, mode == "spent-id")
			store.mode = mode
			f, err := NewFeatureWithConfidentialCode(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			baseTokenOperation(t, f).Handler.ServeHTTP(w, wireRequest("token", confidentialCodeForm(oauth.AuthorizationCodeGrant).Encode(), basic))
			if mode == "access-only" {
				if w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("refresh_token")) || bytes.Contains(w.Body.Bytes(), []byte("id_token")) {
					t.Fatal("optional native custody was required", w.Code)
				}
				return
			}
			wantStatus := http.StatusServiceUnavailable
			if mode == "denied" {
				wantStatus = http.StatusBadRequest
			}
			if w.Code != wantStatus || bytes.Contains(w.Body.Bytes(), []byte("access_token")) || bytes.Contains(w.Body.Bytes(), []byte("refresh_token")) || bytes.Contains(w.Body.Bytes(), []byte("id_token")) || bytes.Contains(w.Body.Bytes(), []byte("command")) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("nonfresh or failed reveal partially disclosed custody", w.Code)
			}
		})
	}
}

func TestConfidentialCodeHTTPClosedGrantVariantsMatchSchema(t *testing.T) {
	code := confidentialCodeForm(oauth.AuthorizationCodeGrant)
	refresh := confidentialCodeForm(oauth.RefreshTokenGrant)
	for _, tc := range []struct {
		name, field, value string
		form               url.Values
		valid              bool
	}{
		{name: "code without resource", form: code, field: "resource", valid: true},
		{name: "refresh without resource", form: refresh, field: "resource", valid: true},
		{name: "narrowed refresh", form: refresh, field: "scope", value: "identity:read", valid: true},
		{name: "missing code", form: code, field: "code"},
		{name: "missing redirect", form: code, field: "redirect_uri"},
		{name: "missing verifier", form: code, field: "code_verifier"},
		{name: "code with scope", form: code, field: "scope", value: "identity:read"},
		{name: "refresh with code", form: refresh, field: "code", value: strings.Repeat("A", 43)},
		{name: "refresh with redirect", form: refresh, field: "redirect_uri", value: "https://client.example/cb"},
		{name: "refresh with verifier", form: refresh, field: "code_verifier", value: strings.Repeat("v", 43)},
		{name: "client credentials", form: url.Values{"grant_type": {"client_credentials"}}},
		{name: "workload exchange", form: url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {strings.Repeat("A", 43)}, "subject_token_type": {oauth.AccessTokenType}, "resource": {"https://resource.example"}}},
		{name: "USER-key exchange", form: url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {"idk_" + strings.Repeat("A", 43)}, "subject_token_type": {oauth.APIKeyTokenType}, "resource": {"https://resource.example"}}},
		{name: "device grant", form: url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {strings.Repeat("A", 43)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, store, basic := confidentialCodeFixture(t, false)
			f, err := NewFeatureWithConfidentialCode(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			form, err := url.ParseQuery(tc.form.Encode())
			if err != nil {
				t.Fatal(err)
			}
			if tc.field != "" {
				if tc.value == "" {
					form.Del(tc.field)
				} else {
					form.Set(tc.field, tc.value)
				}
			}
			input := map[string]string{}
			for name := range form {
				input[name] = form.Get(name)
			}
			body, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			op := baseTokenOperation(t, f)
			deviceWireInstance(t, op.Wire, []string{"requestBody", "content", "application/x-www-form-urlencoded", "schema"}, body, validate.DirectionRequest, tc.valid)
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, wireRequest("token", form.Encode(), basic))
			if tc.valid {
				if w.Code != 200 || store.calls != 1 {
					t.Fatal("selected native variant was rejected", w.Code)
				}
			} else if w.Code != 400 || store.calls != 0 {
				t.Fatal("unselected grant/field set reached issuance", w.Code)
			}
		})
	}
}

func TestConfidentialCodeHTTPRetainsAuthenticatedClientBudget(t *testing.T) {
	c, store, basic := confidentialCodeFixture(t, false)
	f, err := NewFeatureWithConfidentialCode(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	h := baseTokenOperation(t, f).Handler
	form := confidentialCodeForm(oauth.AuthorizationCodeGrant).Encode()
	wrong := "Basic " + base64.StdEncoding.EncodeToString([]byte("web-client:"+strings.Repeat("w", 43)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, wireRequest("token", form, wrong))
	if w.Code != 401 || w.Header().Get("WWW-Authenticate") != `Basic realm="oauth2"` || store.calls != 0 {
		t.Fatal("incorrect Basic custody did not fail before native effects", w.Code)
	}
	for range 60 {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, wireRequest("token", form, basic))
		if w.Code != 200 {
			t.Fatal("incorrect Basic custody consumed authenticated budget", w.Code)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, wireRequest("token", form, basic))
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || w.Header().Get("Cache-Control") != "no-store" || store.calls != 60 || bytes.Contains(w.Body.Bytes(), []byte("access_token")) {
		t.Fatal("human code selection bypassed existing client admission", w.Code)
	}
}
