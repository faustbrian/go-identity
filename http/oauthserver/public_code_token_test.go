package oauthserverhttp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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

type publicCodeRateRecorder struct {
	ratelimit.StrictBackend
	policies []string
}

func (r *publicCodeRateRecorder) AdmitStrict(ctx context.Context, req ratelimit.Request) (ratelimit.Decision, error) {
	r.policies = append(r.policies, req.Policy.ID())
	return r.StrictBackend.AdmitStrict(ctx, req)
}

// This consumer double observes the real HTTP/native request boundary. Native
// tests own durable code consumption, S256 verification and refresh rotation.
type publicCodeStore struct {
	*wireStore
	tokens      []oauth.TokenCommand
	revocations []oauth.RevocationCommand
}

func (s *publicCodeStore) Token(_ context.Context, command oauth.TokenCommand) (oauth.TokenResult, error) {
	s.tokens = append(s.tokens, command)
	access, err := oauth.NewToken()
	if err != nil {
		return oauth.TokenResult{}, err
	}
	refresh, err := oauth.NewToken()
	if err != nil {
		return oauth.TokenResult{}, err
	}
	return oauth.TokenResult{
		Outcome: identity.CommitOutcomeCommitted, AccessToken: access, RefreshToken: refresh,
		ExpiresAt: s.clock.Now().Add(5 * time.Minute), Resource: command.Client.Resource,
		Scopes: []string{"identity:read"},
	}, nil
}

func (s *publicCodeStore) Revoke(_ context.Context, command oauth.RevocationCommand) (oauth.RevokeResult, error) {
	s.revocations = append(s.revocations, command)
	return oauth.RevokeResult{Outcome: identity.CommitOutcomeCommitted}, nil
}

func publicCodeFixture(t *testing.T) (FeatureConfig, *publicCodeStore, string) {
	t.Helper()
	c, wire, _ := featureFixture(t)
	c.Introspect = false
	store := &publicCodeStore{wireStore: wire}
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read"})
	material, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	secretWire, err := material.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := password.NewSecret([]byte(secretWire))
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
	sessions, err := session.NewSessionService(unusedAPIKeySessionReader{}, session.ServiceConfig{
		Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: wire.clock,
		MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, 
		Issuer: issuer, Environment: "test", Resource: "https://resource.example", Scopes: scopes,
		Clients: []oauth.Client{
			{ID: "public-client", Owner: owner, Version: 1, Public: true, AuthenticationMethod: "none",
				Redirects: []string{"https://client.example/cb"}, Scopes: scopes.Scopes(), Resource: "https://resource.example"},
			{ID: "web-client", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic",
				Redirects: []string{"https://client.example/cb"}, Scopes: scopes.Scopes(), Resource: "https://resource.example"},
		},
		ClientSecrets: []oauth.ClientSecretVerifier{verifier},
		Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize",
			TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke"},
		Clock: wire.clock, MaximumDuration: time.Second, CodeTTL: time.Minute,
		ContinuationTTL: time.Minute, AccessTTL: 5 * time.Minute, RefreshTTL: time.Hour,
	}
	c.Service, err = oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	return c, store, "Basic " + base64.StdEncoding.EncodeToString([]byte("web-client:"+secretWire))
}

func TestPublicCodeHTTPOrdinaryCodeRefreshAndRevocation(t *testing.T) {
	for _, method := range []string{"none", "client_secret_basic"} {
		t.Run(method, func(t *testing.T) {
			c, store, basic := publicCodeFixture(t)
			admission := &publicCodeRateRecorder{StrictBackend: c.Rate.Shared}
			c.Rate.Shared = admission
			feature, err := NewFeatureWithPublicCode(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			base, err := oauthserverbase.NewFeatureWithPublicCode(t.Context(), baseConfig(c))
			if err != nil || !bytes.Equal(baseTokenOperation(t, base).Wire.Definition, baseTokenOperation(t, feature).Wire.Definition) {
				t.Fatal("device-free and facade public code contracts differ", err)
			}
			operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
				Network: c.Network, HandlerTimeout: c.MaximumDuration,
				Document: identityhttp.DocumentConfig{Title: "Public code", Version: "1"},
			}, operations, nil)
			if err != nil {
				t.Fatal(err)
			}
			clientID, authorization := "web-client", basic
			if method == "none" {
				clientID, authorization = "public-client", ""
			}
			var refresh string
			var access string
			for index, grant := range []oauth.GrantType{oauth.AuthorizationCodeGrant, oauth.RefreshTokenGrant} {
				form := confidentialCodeForm(grant)
				if grant == oauth.RefreshTokenGrant {
					form.Set("refresh_token", refresh)
				}
				if method == "none" {
					form.Set("client_id", clientID)
				}
				input := make(map[string]string, len(form))
				for name := range form {
					input[name] = form.Get(name)
				}
				body, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				deviceWireInstance(t, baseTokenOperation(t, feature).Wire,
					[]string{"requestBody", "content", "application/x-www-form-urlencoded", "schema"}, body, validate.DirectionRequest, true)
				request := wireRequest("token", form.Encode(), authorization)
				if request.Header.Get("Authorization") != authorization || (form.Get("client_id") != "") != (method == "none") {
					t.Fatal("request did not preserve the selected exclusive credential channel")
				}
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				var output struct {
					AccessToken  string `json:"access_token"`
					RefreshToken string `json:"refresh_token"`
					TokenType    string `json:"token_type"`
					ExpiresIn    int    `json:"expires_in"`
					Scope        string `json:"scope"`
				}
				if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &output) != nil || len(store.tokens) != index+1 {
					t.Fatal("ordinary grant did not reach native issuance", grant, response.Code)
				}
				if len(output.AccessToken) != 43 || len(output.RefreshToken) != 43 || output.TokenType != "Bearer" || output.ExpiresIn != 300 || output.Scope != "identity:read" {
					t.Fatal("fresh native token response custody changed", grant)
				}
				command := store.tokens[index]
				native := command.Request
				if command.Client.ID != clientID || command.Client.Public != (method == "none") || command.Client.AuthenticationMethod != method || native.ClientID != clientID || native.ClientAuthentication.Method() != method ||
					native.GrantType != grant || native.Code != form.Get("code") || native.RedirectURI != form.Get("redirect_uri") || native.CodeVerifier != form.Get("code_verifier") ||
					native.RefreshToken != form.Get("refresh_token") || native.Resource != form.Get("resource") || native.Network != "198.51.100.7" {
					t.Fatal("selected client authentication or grant request custody changed", grant)
				}
				if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Pragma") != "no-cache" {
					t.Fatal("token response lost no-store policy")
				}
				assertDocumentedResponse(t, document, "token", response)
				access, refresh = output.AccessToken, output.RefreshToken
			}
			form := url.Values{"token": {access}, "token_type_hint": {"access_token"}}
			if method == "none" {
				form.Set("client_id", clientID)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, wireRequest("revoke", form.Encode(), authorization))
			if response.Code != http.StatusOK || response.Body.Len() != 0 || len(store.revocations) != 1 {
				t.Fatal("ordinary selected revocation did not reach native service", response.Code)
			}
			command := store.revocations[0]
			if command.Client.ID != clientID || command.Client.AuthenticationMethod != method || command.Request.ClientID != clientID || command.Request.ClientAuthentication.Method() != method ||
				command.Request.Token != access || command.Request.Hint != oauth.TokenAccess || command.Request.Network != "198.51.100.7" {
				t.Fatal("revocation client authentication or token custody changed")
			}
			want := []string{"oauth-token-ip", "oauth-token-ip", "oauth-protocol-ip"}
			if method == "client_secret_basic" {
				want = []string{"oauth-token-ip", "oauth-token-client", "oauth-token-ip", "oauth-token-client", "oauth-protocol-ip", "oauth-protocol-client"}
			}
			if !slices.Equal(admission.policies, want) {
				t.Fatalf("admission policies = %v; want %v", admission.policies, want)
			}
		})
	}
}
