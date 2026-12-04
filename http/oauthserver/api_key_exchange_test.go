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

// Persistence and source-key authority are proved by the real native consumer.
// This seam checks transport dispatch and native root admission/output rules.
type modernAPIKeyTransportStore struct{ *wireStore }

func (modernAPIKeyTransportStore) ModernUserAPIKeyExchangeEnabled() bool { return true }

func (s modernAPIKeyTransportStore) Token(ctx context.Context, c oauth.TokenCommand) (oauth.TokenResult, error) {
	s.calls++
	if _, ok := ctx.Deadline(); !ok || c.Request.Network != "198.51.100.7" || !c.Client.APIKeyExchange || c.Client.Workload != nil || c.Client.HumanCodeExchange {
		return oauth.TokenResult{}, oauth.ErrInvalidRequest
	}
	if s.mode == "unknown" {
		return oauth.TokenResult{Outcome: identity.CommitOutcomeUnknown}, nil
	}
	token, err := oauth.NewToken()
	return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: token, Resource: c.Client.Resource,
		Scopes: c.Request.Scopes, ExpiresAt: s.clock.Now().Add(30 * time.Second), IssuedTokenType: oauth.AccessTokenType}, err
}

type unusedAPIKeySessionReader struct{}

func (unusedAPIKeySessionReader) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	return session.SessionObservation{}, session.ErrUnauthenticated
}

func modernAPIKeyHTTPFixture(t *testing.T, legacy bool) (FeatureConfig, *wireStore, string) {
	t.Helper()
	c, store, _ := featureFixture(t)
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read", "identity:write"})
	const testSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	secret, err := password.NewSecret([]byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier("key-client", 1, secret)
	secret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(unusedAPIKeySessionReader{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque,
		Audience: "identity-service", Clock: store.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	config := oauth.Config{Issuer: issuer, Environment: "test", Resource: "https://resource.example", Scopes: scopes,
		Clients: []oauth.Client{{ID: "key-client", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Redirects: []string{"https://client.example/cb"},
			Scopes: scopes.Scopes(), Resource: "https://resource.example", APIKeyExchange: true}}, ClientSecrets: []oauth.ClientSecretVerifier{verifier},
		APIKeyExchange: &oauth.APIKeyExchangePolicy{LegacySHA256: legacy}, OwningClientIntrospection: true,
		Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke", IntrospectionEndpoint: issuer.String() + "/oauth2/introspect"},
		Clock:     store.clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour}
	c.Service, err = oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: modernAPIKeyTransportStore{store}})
	if err != nil {
		t.Fatal(err)
	}
	return c, store, "Basic " + base64.StdEncoding.EncodeToString([]byte("key-client:"+testSecret))
}

func TestModernUserAPIKeyHTTPExchangeAndNarrowedDescendant(t *testing.T) {
	c, store, basic := modernAPIKeyHTTPFixture(t, false)
	base, err := oauthserverbase.NewFeatureWithModernUserAPIKeyExchange(t.Context(), baseConfig(c))
	if err != nil {
		t.Fatal("modern key-only issuer required unrelated workload discovery", err)
	}
	facade, err := NewFeatureWithModernUserAPIKeyExchange(t.Context(), c)
	if err != nil || !bytes.Equal(baseTokenOperation(t, base).Wire.Definition, baseTokenOperation(t, facade).Wire.Definition) {
		t.Fatal("base and facade selected different modern USER contracts", err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{base}})
	if err != nil {
		t.Fatal(err)
	}
	h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Modern USER access exchange", Version: "1"}}, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {"idk_" + strings.Repeat("A", 43)},
		"subject_token_type": {oauth.APIKeyTokenType}, "resource": {"https://resource.example"}, "scope": {"identity:read identity:write"}}
	for _, sourceType := range []string{oauth.APIKeyTokenType, oauth.AccessTokenType} {
		input := make(map[string]string, len(form))
		for name := range form {
			input[name] = form.Get(name)
		}
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		deviceWireInstance(t, baseTokenOperation(t, base).Wire, []string{"requestBody", "content", "application/x-www-form-urlencoded", "schema"}, body, validate.DirectionRequest, true)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, wireRequest("token", form.Encode(), basic))
		var out map[string]json.RawMessage
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != http.StatusOK || len(out) != 5 ||
			string(out["issued_token_type"]) != `"`+oauth.AccessTokenType+`"` || string(out["scope"]) != `"`+form.Get("scope")+`"` || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("modern key or narrowed descendant did not return the exact access-only response", sourceType, w.Code)
		}
		assertDocumentedResponse(t, document, "token", w)
		var access string
		if json.Unmarshal(out["access_token"], &access) != nil || len(access) != 43 {
			t.Fatal("ordinary exchange did not return opaque access custody")
		}
		form.Set("subject_token", access)
		form.Set("subject_token_type", oauth.AccessTokenType)
		form.Set("scope", "identity:read")
	}
	if store.calls != 2 {
		t.Fatal("ordinary exchange did not use the native token owner")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, wireRequest("token", "grant_type=client_credentials&scope=identity%3Aread", basic))
	if w.Code != http.StatusBadRequest || store.calls != 2 {
		t.Fatal("modern USER constructor selected a different issuance grant", w.Code)
	}
	store.mode = "unknown"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, wireRequest("token", form.Encode(), basic))
	if w.Code != http.StatusServiceUnavailable || bytes.Contains(w.Body.Bytes(), []byte("access_token")) {
		t.Fatal("unconfirmed native exchange disclosed custody", w.Code)
	}
	assertDocumentedResponse(t, document, "token", w)
}

func TestModernUserAPIKeyHTTPRequiresExactStartupSelection(t *testing.T) {
	withoutPolicy, _, _ := featureFixture(t)
	legacy, _, _ := modernAPIKeyHTTPFixture(t, true)
	modern, _, _ := modernAPIKeyHTTPFixture(t, false)
	disabled := modern
	disabled.Token = false
	for _, config := range []FeatureConfig{withoutPolicy, legacy, disabled} {
		if _, err := oauthserverbase.NewFeatureWithModernUserAPIKeyExchange(t.Context(), baseConfig(config)); err == nil {
			t.Fatal("modern USER transport accepted an unselected native or token profile")
		}
	}
	c, store, basic := featureFixture(t, func(config *oauth.Config) {
		config.WorkloadExchange = &oauth.WorkloadExchangePolicy{}
	})
	selected, err := NewFeatureWithWorkloadExchange(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {"idk_" + strings.Repeat("A", 43)},
		"subject_token_type": {oauth.APIKeyTokenType}, "resource": {"https://resource.example"}, "scope": {"identity:read"}}
	w := httptest.NewRecorder()
	baseTokenOperation(t, selected).Handler.ServeHTTP(w, wireRequest("token", form.Encode(), basic))
	if w.Code != http.StatusBadRequest || store.calls != 0 {
		t.Fatal("existing workload selection began dispatching modern USER keys", w.Code)
	}
}
