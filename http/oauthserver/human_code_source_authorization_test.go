package oauthserverhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

// The real core, session admission, OIDC child and HTTP pipeline are composed.
// This store only projects an ordinary consent decision: it is not evidence of
// durable consent, one-use codes, exchange lineage or PostgreSQL effects.
type humanCodeSourceStore struct {
	*humanAuthorizationStore
}

func (s *humanCodeSourceStore) Authorize(ctx context.Context, c oauth.AuthorizationCommand) (oauth.AuthorizeResult, error) {
	s.authorizations++
	if _, bounded := ctx.Deadline(); !bounded || c.Network != "198.51.100.7" || c.Session.ValidateAt(s.clock.Now()) != nil || c.Client.ID != "web-client" || !c.Client.HumanCodeExchange {
		return oauth.AuthorizeResult{}, oauth.ErrInvalidRequest
	}
	openid := slices.Contains(c.Request.Scopes, "openid")
	if !openid && (c.Request.Prompt != "" || c.Request.Nonce != "" || c.Request.MaxAge != nil || c.OIDC != nil || c.SubjectCandidate != nil) {
		return oauth.AuthorizeResult{}, oauth.ErrInvalidRequest
	}
	if openid {
		if c.OIDC == nil {
			return oauth.AuthorizeResult{}, oauth.ErrInvalidRequest
		}
		if _, err := c.OIDC(ctx, oauth.OIDCAuthorizationInput{Client: c.Client, Request: c.Request, Session: c.Session}); err != nil {
			return oauth.AuthorizeResult{}, err
		}
	}
	s.request = c.Request
	material, err := oauth.NewToken()
	if err != nil {
		return oauth.AuthorizeResult{}, err
	}
	s.continuation, err = material.Reveal()
	if err != nil {
		return oauth.AuthorizeResult{}, err
	}
	continuation, err := oauth.ParseToken(s.continuation)
	return oauth.AuthorizeResult{Outcome: oauth.ConsentRequired, Request: c.Request, Continuation: continuation, ExpiresAt: s.clock.Now().Add(time.Minute)}, err
}

func (s *humanCodeSourceStore) Continue(ctx context.Context, c oauth.ContinuationCommand) (oauth.AuthorizeResult, error) {
	s.continuations++
	if _, bounded := ctx.Deadline(); !bounded || c.Request.Continuation != s.continuation || c.Request.ClientID != "web-client" || c.Request.TenantID != "tenant" || c.Request.Network != "198.51.100.7" || c.Request.Origin != "https://issuer.example" || c.Session.ValidateAt(s.clock.Now()) != nil || s.csrfState.Check(s.csrfBinding, c.Request.CSRF, s.csrfKey) != nil {
		return oauth.AuthorizeResult{}, oauth.ErrAccessDenied
	}
	// An installed OIDC child does not own a pure OAuth consent transition.
	if slices.Contains(s.request.Scopes, "openid") {
		if c.OIDC == nil {
			return oauth.AuthorizeResult{}, oauth.ErrInvalidRequest
		}
		if _, err := c.OIDC(ctx, oauth.OIDCAuthorizationInput{Request: s.request, Client: c.Client, Session: c.Session}); err != nil {
			return oauth.AuthorizeResult{}, err
		}
	}
	if !c.Request.Approve {
		return oauth.AuthorizeResult{Outcome: oauth.AuthorizationDenied, Request: s.request}, nil
	}
	code, err := oauth.NewToken()
	return oauth.AuthorizeResult{Outcome: oauth.AuthorizationRedirect, Request: s.request, Code: code, ExpiresAt: s.clock.Now().Add(time.Minute)}, err
}

func humanCodeSourceFixture(t *testing.T) (FeatureConfig, HumanAuthorizationConfig, *humanCodeSourceStore, string, string) {
	t.Helper()
	var native oauth.Config
	c, selected, original, reader, browser, csrf := humanAuthorizationFixture(t, func(config *oauth.Config) {
		config.Clients[0].Scopes = []string{"identity:read", "openid"}
		config.Clients[0].HumanCodeExchange = true
		config.HumanCodeExchange = &oauth.HumanCodeExchangePolicy{MaximumDepth: 4, ClockUncertainty: time.Second}
		native = *config
	})
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: original.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	store := &humanCodeSourceStore{humanAuthorizationStore: original}
	core, err := oauth.NewService(native, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := oauth.NewSigningAuthority(original.clock, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := oauth.NewSigningService(authority, &oidcReadSigning{})
	if err != nil {
		t.Fatal(err)
	}
	child, err := oidc.NewService(oidc.Config{Issuer: native.Issuer, JWKSURI: native.Issuer.String() + "/.well-known/jwks.json", UserInfoEndpoint: native.Issuer.String() + "/oauth2/userinfo", Signing: signing, SubjectKey: [32]byte{1}, Clock: original.clock, MaximumDuration: time.Second}, core)
	if err != nil {
		t.Fatal(err)
	}
	c.Service, err = core.WithOIDC(child)
	if err != nil {
		t.Fatal(err)
	}
	return c, selected, store, browser, csrf
}

func humanCodeSourceRouter(t *testing.T, c FeatureConfig, selected HumanAuthorizationConfig) (http.Handler, identityhttp.OpenAPIDocument, identityhttp.Feature) {
	t.Helper()
	feature, err := NewFeatureWithHumanAuthorizationAndExchange(t.Context(), c, selected)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Configured human code source", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	return handler, doc, feature
}

func TestHumanCodeSourceHTTPConfiguredOAuthRequiresConsentBeforeRedirect(t *testing.T) {
	for _, approve := range []bool{false, true} {
		name := "deny"
		if approve {
			name = "approve"
		}
		t.Run(name, func(t *testing.T) {
			c, selected, store, browser, csrf := humanCodeSourceFixture(t)
			handler, doc, _ := humanCodeSourceRouter(t, c, selected)
			request := humanAuthorizationRequest(browser)
			query := request.URL.Query()
			query.Del("prompt")
			request.URL.RawQuery = query.Encode()
			request.RequestURI = request.URL.RequestURI()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, request)
			var interaction struct {
				Outcome, Continuation string
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &interaction) != nil || interaction.Outcome != "consent_required" || interaction.Continuation == "" || interaction.Continuation != store.continuation || store.authorizations != 1 {
				t.Fatalf("configured pure OAuth navigation did not reach ordinary native consent: status=%d native_calls=%d", w.Code, store.authorizations)
			}
			if w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("initial consent response redirected, created a session or became cacheable")
			}
			if store.request.Prompt != "" || store.request.Nonce != "" || store.request.MaxAge != nil || !slices.Equal(store.request.Scopes, []string{"identity:read"}) {
				t.Fatal("transport changed the pure OAuth request into an OIDC request")
			}
			assertHumanAuthorizationInteractionSchema(t, doc, w)
			w = httptest.NewRecorder()
			handler.ServeHTTP(w, humanContinueRequest(browser, csrf, interaction.Continuation, approve))
			location, err := url.Parse(w.Header().Get("Location"))
			if err != nil || w.Code != http.StatusSeeOther || location.Scheme+"://"+location.Host+location.Path != "https://client.example/cb" || location.Query().Get("state") != "original-state" || location.Query().Get("iss") != "https://issuer.example" || store.continuations != 1 {
				t.Fatalf("original protected consent did not produce the native RP result: status=%d native_calls=%d", w.Code, store.continuations)
			}
			if approve && (len(location.Query().Get("code")) != 43 || location.Query().Get("error") != "") || !approve && (location.Query().Get("error") != "access_denied" || location.Query().Get("code") != "") {
				t.Fatal("native approval/denial result changed")
			}
			if w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("consent redirect rendered content, became cacheable or replaced the original session")
			}
		})
	}
}

func TestHumanCodeSourceHTTPPreservesOpenIDExplicitConsent(t *testing.T) {
	c, selected, store, browser, csrf := humanCodeSourceFixture(t)
	handler, doc, _ := humanCodeSourceRouter(t, c, selected)
	request := humanAuthorizationRequest(browser)
	query := request.URL.Query()
	query.Set("scope", "openid")
	request.URL.RawQuery = query.Encode()
	request.RequestURI = request.URL.RequestURI()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	var interaction struct{ Outcome, Continuation string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &interaction) != nil || interaction.Outcome != "consent_required" || interaction.Continuation != store.continuation || store.authorizations != 1 || w.Header().Get("Location") != "" {
		t.Fatal("explicit human-exchange profile lost real native OpenID consent", w.Code)
	}
	assertHumanAuthorizationInteractionSchema(t, doc, w)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, humanContinueRequest(browser, csrf, interaction.Continuation, true))
	if w.Code != http.StatusSeeOther || store.continuations != 1 {
		t.Fatal("original OpenID consent could not resume through its real OIDC child", w.Code)
	}
}

func TestHumanCodeSourceHTTPPromptOptionalOnlyOnExplicitProfile(t *testing.T) {
	c, selected, _, _, _ := humanCodeSourceFixture(t)
	_, _, explicit := humanCodeSourceRouter(t, c, selected)
	ordinary, err := NewFeatureWithHumanAuthorization(t.Context(), c, selected)
	if err != nil {
		t.Fatal(err)
	}
	publicConfig, publicSelected, _ := publicSilentAuthorizationFixture(t)
	public, err := NewFeatureWithPublicHumanAuthorization(t.Context(), publicConfig, publicSelected)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []struct {
		name     string
		feature  identityhttp.Feature
		required bool
	}{{"explicit human source", explicit, false}, {"ordinary confidential", ordinary, true}, {"ordinary public", public, true}} {
		t.Run(profile.name, func(t *testing.T) {
			for _, op := range profile.feature.Operations() {
				if op.Record.OperationID != "identity.oauth-server.authorize" {
					continue
				}
				var wire struct {
					Parameters []struct {
						Name     string
						Required bool
					}
				}
				if json.Unmarshal(op.Wire.Definition, &wire) != nil {
					t.Fatal("authorization wire is not JSON")
				}
				for _, parameter := range wire.Parameters {
					if parameter.Name == "prompt" {
						if parameter.Required != profile.required {
							t.Fatal("prompt requirement does not match the explicitly selected profile")
						}
						return
					}
				}
				t.Fatal("prompt parameter missing")
			}
			t.Fatal("authorization operation missing")
		})
	}
}

func TestHumanCodeSourceHTTPKeepsOrdinaryConstructorsUnchanged(t *testing.T) {
	for _, profile := range []struct {
		name   string
		build  func(context.Context, FeatureConfig, HumanAuthorizationConfig) (identityhttp.Feature, error)
		status int
	}{
		{"default", func(ctx context.Context, c FeatureConfig, _ HumanAuthorizationConfig) (identityhttp.Feature, error) {
			// Default token selection requires workload client_credentials;
			// this human issuer selects only its compatible introspect/revoke.
			c.Token = false
			return NewFeature(ctx, c)
		}, http.StatusNotFound},
		{"ordinary confidential", NewFeatureWithHumanAuthorization, http.StatusBadRequest},
	} {
		t.Run(profile.name, func(t *testing.T) {
			c, selected, store, browser, _ := humanCodeSourceFixture(t)
			feature, err := profile.build(t.Context(), c, selected)
			if err != nil {
				t.Fatal(err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			handler, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Ordinary authorization", Version: "1"}}, ops, nil)
			if err != nil {
				t.Fatal(err)
			}
			request := humanAuthorizationRequest(browser)
			query := request.URL.Query()
			query.Del("prompt")
			request.URL.RawQuery = query.Encode()
			request.RequestURI = request.URL.RequestURI()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, request)
			if w.Code != profile.status || store.authorizations != 0 || w.Header().Get("Location") != "" {
				t.Fatal("ordinary constructor silently selected pure OAuth human-source authorization", w.Code)
			}
		})
	}
	t.Run("ordinary public", func(t *testing.T) {
		c, selected, store := publicSilentAuthorizationFixture(t)
		feature, err := NewFeatureWithPublicHumanAuthorization(t.Context(), c, selected)
		if err != nil {
			t.Fatal(err)
		}
		request := humanAuthorizationRequest("")
		query := request.URL.Query()
		query.Set("client_id", "public-client")
		query.Set("scope", "openid")
		query.Del("prompt")
		request.URL.RawQuery = query.Encode()
		request.RequestURI = request.URL.RequestURI()
		for _, op := range feature.Operations() {
			if op.Record.OperationID != "identity.oauth-server.authorize" {
				continue
			}
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, request)
			if w.Code != http.StatusBadRequest || store.authorizations != 0 || w.Header().Get("Location") != "" {
				t.Fatal("ordinary public constructor lost its explicit-consent requirement", w.Code)
			}
			return
		}
		t.Fatal("ordinary public authorization operation missing")
	})
}

func TestHumanCodeSourceHTTPContinuationWireRetainsClosedProtectedDecision(t *testing.T) {
	c, selected, _, _, _ := humanCodeSourceFixture(t)
	_, _, feature := humanCodeSourceRouter(t, c, selected)
	for _, op := range feature.Operations() {
		if op.Record.OperationID != "identity.oauth-server.continue" {
			continue
		}
		var wire struct {
			Parameters []struct {
				Name     string
				Required bool
			}
			RequestBody struct {
				Required bool
				Content  map[string]struct {
					Schema struct {
						AdditionalProperties bool `json:"additionalProperties"`
						Required             []string
						Properties           map[string]json.RawMessage
					}
				}
			}
		}
		if json.Unmarshal(op.Wire.Definition, &wire) != nil {
			t.Fatal("continuation wire is not JSON")
		}
		for _, name := range []string{"Origin", "X-CSRF-Token"} {
			if !slices.ContainsFunc(wire.Parameters, func(parameter struct {
				Name     string
				Required bool
			}) bool {
				return parameter.Name == name && parameter.Required
			}) {
				t.Fatal("continuation lost its required origin or session synchronizer")
			}
		}
		body := wire.RequestBody.Content["application/json"].Schema
		if !wire.RequestBody.Required || body.AdditionalProperties || !slices.Equal(body.Required, []string{"client_id", "continuation", "approve"}) || len(body.Properties) != 4 {
			t.Fatal("continuation no longer describes the original closed native consent decision")
		}
		return
	}
	t.Fatal("continuation operation missing")
}
