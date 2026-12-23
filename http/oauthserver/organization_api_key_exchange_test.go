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

// Native organization consumers prove persistence and source authority. This
// organization-only seam exercises real Service admission and HTTP dispatch.
type modernOrganizationAPIKeyHTTPStore struct {
	*wireStore
	expectedKey identity.IdempotencyKey
	requests    []oauth.TokenRequest
}

func (modernOrganizationAPIKeyHTTPStore) ModernOrganizationAPIKeyExchangeEnabled() bool {
	return true
}

func (s modernOrganizationAPIKeyHTTPStore) ModernOrganizationAPIKeyExchangeRecoveryEnabled() bool {
	return s.mode != "recovery-disabled"
}

func (modernOrganizationAPIKeyHTTPStore) Token(context.Context, oauth.TokenCommand) (oauth.TokenResult, error) {
	return oauth.TokenResult{}, oauth.ErrInvalidRequest
}

func (s *modernOrganizationAPIKeyHTTPStore) ExchangeModernOrganizationAPIKeyAccessKeyed(ctx context.Context, c oauth.TokenCommand, key identity.IdempotencyKey) (oauth.TokenResult, error) {
	s.calls++
	gotDigest, err := key.Digest([32]byte{1})
	wantDigest, expectedErr := s.expectedKey.Digest([32]byte{1})
	if err != nil || expectedErr != nil || gotDigest != wantDigest {
		return oauth.TokenResult{}, oauth.ErrInvalidRequest
	}
	if _, ok := ctx.Deadline(); !ok || c.Request.CommandID != "" || c.Request.Network != "198.51.100.7" ||
		!c.Client.APIKeyExchange || c.Client.Workload != nil || c.Client.HumanCodeExchange {
		return oauth.TokenResult{}, oauth.ErrInvalidRequest
	}
	s.requests = append(s.requests, c.Request)
	switch s.mode {
	case "unknown":
		return oauth.TokenResult{Outcome: identity.CommitOutcomeUnknown}, nil
	case "replayed":
		return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, Replayed: true}, nil
	case "changed-intent":
		return oauth.TokenResult{}, oauth.ErrInvalidRequest
	}
	token, err := oauth.NewToken()
	return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: token, Resource: c.Client.Resource,
		Scopes: c.Request.Scopes, ExpiresAt: s.clock.Now().Add(30 * time.Second), IssuedTokenType: oauth.AccessTokenType}, err
}

func modernOrganizationAPIKeyHTTPRequest(form, basic, key string) *http.Request {
	r := wireRequest("token", form, basic)
	r.Header.Set("Idempotency-Key", key)
	return r
}

func modernOrganizationAPIKeyHTTPFixture(t *testing.T, legacy bool) (FeatureConfig, *modernOrganizationAPIKeyHTTPStore, string) {
	t.Helper()
	c, wire, _ := featureFixture(t)
	store := &modernOrganizationAPIKeyHTTPStore{wireStore: wire}
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read", "identity:write"})
	const testSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	secret, err := password.NewSecret([]byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier("organization-key-client", 1, secret)
	secret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	lookupKey, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(unusedAPIKeySessionReader{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque,
		Audience: "identity-service", Clock: store.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookupKey}})
	if err != nil {
		t.Fatal(err)
	}
	config := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "test", Resource: "https://resource.example", Scopes: scopes,
		Clients: []oauth.Client{{ID: "organization-key-client", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Redirects: []string{"https://client.example/cb"},
			Scopes: scopes.Scopes(), Resource: "https://resource.example", APIKeyExchange: true}}, ClientSecrets: []oauth.ClientSecretVerifier{verifier},
		APIKeyExchange: &oauth.APIKeyExchangePolicy{LegacySHA256: legacy}, OwningClientIntrospection: true,
		Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke", IntrospectionEndpoint: issuer.String() + "/oauth2/introspect"},
		Clock:     store.clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour}
	c.Service, err = oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	return c, store, "Basic " + base64.StdEncoding.EncodeToString([]byte("organization-key-client:"+testSecret))
}

func TestModernOrganizationAPIKeyHTTPExchangeAndNarrowedDescendant(t *testing.T) {
	c, store, basic := modernOrganizationAPIKeyHTTPFixture(t, false)
	base, err := oauthserverbase.NewFeatureWithModernOrganizationAPIKeyExchange(t.Context(), baseConfig(c))
	if err != nil {
		t.Fatal("organization-only issuer required unrelated USER or workload selection", err)
	}
	facade, err := NewFeatureWithModernOrganizationAPIKeyExchange(t.Context(), c)
	if err != nil || !bytes.Equal(baseTokenOperation(t, base).Wire.Definition, baseTokenOperation(t, facade).Wire.Definition) {
		t.Fatal("base and facade selected different organization exchange contracts", err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{base}})
	if err != nil {
		t.Fatal(err)
	}
	h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Modern organization access exchange", Version: "1"}}, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {"idk_" + strings.Repeat("A", 43)},
		"subject_token_type": {oauth.APIKeyTokenType}, "resource": {"https://resource.example"}, "scope": {"identity:read identity:write"}}
	for _, operationKey := range []string{"original-organization-root", "original-organization-child"} {
		store.expectedKey, err = identity.NewIdempotencyKey([]byte(operationKey))
		if err != nil {
			t.Fatal(err)
		}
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
		h.ServeHTTP(w, modernOrganizationAPIKeyHTTPRequest(form.Encode(), basic, operationKey))
		var out map[string]json.RawMessage
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != http.StatusOK || len(out) != 5 ||
			string(out["issued_token_type"]) != `"`+oauth.AccessTokenType+`"` || string(out["scope"]) != `"`+form.Get("scope")+`"` || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("organization key or narrowed descendant did not return access-only custody", w.Code)
		}
		assertDocumentedResponse(t, document, "token", w)
		request := store.requests[len(store.requests)-1]
		if request.SubjectToken != form.Get("subject_token") || request.SubjectTokenType != form.Get("subject_token_type") ||
			request.Resource != form.Get("resource") || !slices.Equal(request.Scopes, strings.Fields(form.Get("scope"))) {
			t.Fatal("organization dispatch changed the original source or narrowed intent")
		}
		var access string
		if json.Unmarshal(out["access_token"], &access) != nil || len(access) != 43 {
			t.Fatal("organization exchange did not return opaque access custody")
		}
		if form.Get("subject_token_type") == oauth.APIKeyTokenType {
			form.Set("subject_token", access)
			form.Set("subject_token_type", oauth.AccessTokenType)
			form.Set("scope", "identity:read")
		}
	}
	if store.calls != 2 {
		t.Fatal("organization root and child did not reach their keyed native owner")
	}
	for _, outcome := range []struct {
		mode, code string
		status     int
	}{
		{"unknown", "temporarily_unavailable", http.StatusServiceUnavailable},
		{"replayed", "invalid_grant", http.StatusBadRequest},
		{"changed-intent", "invalid_request", http.StatusBadRequest},
	} {
		store.mode = outcome.mode
		w := httptest.NewRecorder()
		h.ServeHTTP(w, modernOrganizationAPIKeyHTTPRequest(form.Encode(), basic, "original-organization-child"))
		var denial map[string]string
		if json.Unmarshal(w.Body.Bytes(), &denial) != nil || w.Code != outcome.status || len(denial) != 1 || denial["error"] != outcome.code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("organization recovery outcome disclosed custody or changed protocol identity", outcome.mode, w.Code)
		}
		assertDocumentedResponse(t, document, "token", w)
	}
}

func TestModernOrganizationAPIKeyHTTPRequiresExactKeyAndGrant(t *testing.T) {
	c, store, basic := modernOrganizationAPIKeyHTTPFixture(t, false)
	f, err := NewFeatureWithModernOrganizationAPIKeyExchange(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {"idk_" + strings.Repeat("A", 43)},
		"subject_token_type": {oauth.APIKeyTokenType}, "resource": {"https://resource.example"}, "scope": {"identity:read"}}
	for _, test := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"missing", func(r *http.Request) { r.Header.Del("Idempotency-Key") }},
		{"duplicate", func(r *http.Request) { r.Header.Add("Idempotency-Key", "original-organization-root") }},
		{"over-limit", func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("a", 257)) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := modernOrganizationAPIKeyHTTPRequest(form.Encode(), basic, "original-organization-root")
			test.change(r)
			w := httptest.NewRecorder()
			baseTokenOperation(t, f).Handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || store.calls != 0 || w.Body.String() != `{"error":"invalid_request"}` {
				t.Fatal("invalid organization operation key reached native issuance", w.Code)
			}
		})
	}
	w := httptest.NewRecorder()
	baseTokenOperation(t, f).Handler.ServeHTTP(w, modernOrganizationAPIKeyHTTPRequest("grant_type=client_credentials&scope=identity%3Aread", basic, "original-organization-root"))
	if w.Code != http.StatusBadRequest || store.calls != 0 || w.Body.String() != `{"error":"unsupported_grant_type"}` {
		t.Fatal("organization exchange selected client credentials", w.Code)
	}
	for _, op := range f.Operations() {
		if op.Record.OperationID == "identity.oauth-server.token" {
			continue
		}
		action := strings.TrimPrefix(op.Record.OperationID, "identity.oauth-server.")
		w := httptest.NewRecorder()
		r := wireRequest(action, "token="+strings.Repeat("A", 43), basic)
		r.Header.Set("Idempotency-Key", "original-organization-root")
		op.Handler.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatal("non-issuance route accepted organization issuance key", action, w.Code)
		}
	}
}

func TestModernOrganizationAPIKeyHTTPRequiresSeparateNativeSelection(t *testing.T) {
	withoutPolicy, _, _ := featureFixture(t)
	user, _, _ := modernAPIKeyHTTPFixture(t, false)
	legacy, _, _ := modernOrganizationAPIKeyHTTPFixture(t, true)
	organization, _, _ := modernOrganizationAPIKeyHTTPFixture(t, false)
	withoutRecovery, recoveryStore, _ := modernOrganizationAPIKeyHTTPFixture(t, false)
	recoveryStore.mode = "recovery-disabled"
	disabled := organization
	disabled.Token = false
	for _, config := range []FeatureConfig{withoutPolicy, user, legacy, withoutRecovery, disabled} {
		if _, err := oauthserverbase.NewFeatureWithModernOrganizationAPIKeyExchange(t.Context(), baseConfig(config)); err == nil {
			t.Fatal("organization exchange accepted USER, legacy or an unselected keyed native owner")
		}
	}
	if _, err := NewFeatureWithModernUserAPIKeyExchange(t.Context(), organization); err == nil {
		t.Fatal("USER exchange selected an organization-only owner")
	}
	c, store, basic := featureFixture(t, func(config *oauth.Config) {
		config.WorkloadExchange = &oauth.WorkloadExchangePolicy{}
	})
	form := url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {"idk_" + strings.Repeat("A", 43)},
		"subject_token_type": {oauth.APIKeyTokenType}, "resource": {"https://resource.example"}, "scope": {"identity:read"}}
	for _, constructor := range []func(context.Context, FeatureConfig) (identityhttp.Feature, error){NewFeature, NewFeatureWithWorkloadExchange} {
		selected, err := constructor(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		baseTokenOperation(t, selected).Handler.ServeHTTP(w, wireRequest("token", form.Encode(), basic))
		if w.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatal("default or workload profile dispatched organization API-key custody", w.Code)
		}
	}
}
