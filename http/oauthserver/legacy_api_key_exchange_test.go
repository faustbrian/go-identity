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

// The native PostgreSQL consumer owns durable source authority and lineage.
// This seam checks real Service admission, HTTP custody and OpenAPI projection.
type legacyUserAPIKeyHTTPStore struct {
	*wireStore
	expectedKey   identity.IdempotencyKey
	requests      []oauth.TokenRequest
	ordinaryCalls int
}

func (s *legacyUserAPIKeyHTTPStore) LegacyUserAPIKeyExchangeEnabled() bool {
	return s.mode != "source-disabled"
}

func (s *legacyUserAPIKeyHTTPStore) LegacyUserAPIKeyExchangeRecoveryEnabled() bool {
	return s.mode != "recovery-disabled"
}

func (s *legacyUserAPIKeyHTTPStore) Token(context.Context, oauth.TokenCommand) (oauth.TokenResult, error) {
	s.ordinaryCalls++
	return oauth.TokenResult{}, oauth.ErrInvalidRequest
}

func (s *legacyUserAPIKeyHTTPStore) ExchangeLegacyUserAPIKeyAccessKeyed(ctx context.Context, c oauth.TokenCommand, key identity.IdempotencyKey) (oauth.TokenResult, error) {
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

func legacyUserAPIKeyHTTPFixture(t *testing.T) (FeatureConfig, *legacyUserAPIKeyHTTPStore, string) {
	t.Helper()
	c, wire, _ := featureFixture(t)
	store := &legacyUserAPIKeyHTTPStore{wireStore: wire}
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read", "identity:write"})
	const testSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	secret, err := password.NewSecret([]byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier("legacy-key-client", 1, secret)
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
		Clients: []oauth.Client{{ID: "legacy-key-client", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Redirects: []string{"https://client.example/cb"},
			Scopes: scopes.Scopes(), Resource: "https://resource.example", APIKeyExchange: true}}, ClientSecrets: []oauth.ClientSecretVerifier{verifier},
		APIKeyExchange: &oauth.APIKeyExchangePolicy{LegacySHA256: true}, OwningClientIntrospection: true,
		Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke", IntrospectionEndpoint: issuer.String() + "/oauth2/introspect"},
		Clock:     store.clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour}
	c.Service, err = oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	return c, store, "Basic " + base64.StdEncoding.EncodeToString([]byte("legacy-key-client:"+testSecret))
}

func legacyUserAPIKeyHTTPRequest(form, basic, operationKey string) *http.Request {
	r := wireRequest("token", form, basic)
	r.Header.Set("Idempotency-Key", operationKey)
	return r
}

func legacyUserAPIKeyHTTPForm(subject, sourceType string) url.Values {
	return url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {subject},
		"subject_token_type": {sourceType}, "resource": {"https://resource.example"}, "scope": {"identity:read identity:write"}}
}

func legacyUserAPIKeyWireRequest(t *testing.T, wire *identityhttp.WireOperation, form url.Values, valid bool) {
	t.Helper()
	input := make(map[string]string, len(form))
	for name := range form {
		input[name] = form.Get(name)
	}
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	deviceWireInstance(t, wire, []string{"requestBody", "content", "application/x-www-form-urlencoded", "schema"}, body, validate.DirectionRequest, valid)
}

func TestLegacyUserAPIKeyHTTPPreservesBareBytesAndNarrowedOpaqueDescendant(t *testing.T) {
	c, store, basic := legacyUserAPIKeyHTTPFixture(t)
	base, err := oauthserverbase.NewFeatureWithLegacyUserAPIKeyExchange(t.Context(), baseConfig(c))
	if err != nil {
		t.Fatal("legacy USER-only issuer required an unrelated grant profile", err)
	}
	facade, err := NewFeatureWithLegacyUserAPIKeyExchange(t.Context(), c)
	if err != nil || !bytes.Equal(baseTokenOperation(t, base).Wire.Definition, baseTokenOperation(t, facade).Wire.Definition) {
		t.Fatal("base and facade selected different legacy USER exchange contracts", err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{base}})
	if err != nil {
		t.Fatal(err)
	}
	h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Legacy USER access exchange", Version: "1"}}, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The native legacy parser's 4096-byte ceiling is not a Unicode character
	// count. URL form escaping must not normalize the historical source bytes.
	bare := strings.Repeat("é+%&= ", 585) + "x"
	if len(bare) != 4096 {
		t.Fatal("legacy fixture does not exercise the native byte ceiling")
	}
	form := legacyUserAPIKeyHTTPForm(bare, oauth.APIKeyTokenType)
	for _, operationKey := range []string{"legacy.USER+%&root", "legacy.USER+%&child"} {
		store.expectedKey, err = identity.NewIdempotencyKey([]byte(operationKey))
		if err != nil {
			t.Fatal(err)
		}
		legacyUserAPIKeyWireRequest(t, baseTokenOperation(t, base).Wire, form, true)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, legacyUserAPIKeyHTTPRequest(form.Encode(), basic, operationKey))
		var out map[string]json.RawMessage
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != http.StatusOK || len(out) != 5 ||
			string(out["issued_token_type"]) != `"`+oauth.AccessTokenType+`"` || string(out["scope"]) != `"`+form.Get("scope")+`"` ||
			string(out["token_type"]) != `"Bearer"` || string(out["expires_in"]) != "30" ||
			w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
			t.Fatal("legacy root or descendant did not return exact access-only custody", w.Code)
		}
		assertDocumentedResponse(t, document, "token", w)
		request := store.requests[len(store.requests)-1]
		if request.SubjectToken != form.Get("subject_token") || request.SubjectTokenType != form.Get("subject_token_type") ||
			request.Resource != form.Get("resource") || !slices.Equal(request.Scopes, strings.Fields(form.Get("scope"))) {
			t.Fatal("legacy dispatch changed source bytes, source type or narrowed intent")
		}
		var access string
		if json.Unmarshal(out["access_token"], &access) != nil || len(access) != 43 {
			t.Fatal("legacy exchange did not return opaque access custody")
		}
		if form.Get("subject_token_type") == oauth.APIKeyTokenType {
			form.Set("subject_token", access)
			form.Set("subject_token_type", oauth.AccessTokenType)
			form.Set("scope", "identity:read")
		}
	}
	if store.calls != 2 || store.ordinaryCalls != 0 {
		t.Fatal("legacy root and child did not exclusively use the keyed native owner")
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
		h.ServeHTTP(w, legacyUserAPIKeyHTTPRequest(form.Encode(), basic, "legacy.USER+%&child"))
		var denial map[string]string
		if json.Unmarshal(w.Body.Bytes(), &denial) != nil || w.Code != outcome.status || len(denial) != 1 || denial["error"] != outcome.code ||
			w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
			t.Fatal("legacy recovery outcome disclosed custody or changed protocol identity", outcome.mode, w.Code)
		}
		assertDocumentedResponse(t, document, "token", w)
	}
	if store.calls != 5 || store.ordinaryCalls != 0 {
		t.Fatal("legacy recovery outcomes bypassed their keyed native owner")
	}
}

func TestLegacyUserAPIKeyHTTPRequiresOriginalKeyAndTypeSpecificSubjectBounds(t *testing.T) {
	c, store, basic := legacyUserAPIKeyHTTPFixture(t)
	f, err := NewFeatureWithLegacyUserAPIKeyExchange(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	form := legacyUserAPIKeyHTTPForm("unchanged historical USER key", oauth.APIKeyTokenType)
	for _, test := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"missing", func(r *http.Request) { r.Header.Del("Idempotency-Key") }},
		{"duplicate", func(r *http.Request) { r.Header.Add("Idempotency-Key", "original-legacy-root") }},
		{"over-limit", func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("a", 257)) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := legacyUserAPIKeyHTTPRequest(form.Encode(), basic, "original-legacy-root")
			test.change(r)
			w := httptest.NewRecorder()
			baseTokenOperation(t, f).Handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || store.calls != 0 || store.ordinaryCalls != 0 || w.Body.String() != `{"error":"invalid_request"}` {
				t.Fatal("invalid legacy operation key reached native issuance", w.Code)
			}
		})
	}
	for _, test := range []struct{ name, subject, kind string }{
		{"empty legacy", "", oauth.APIKeyTokenType},
		{"legacy byte overflow", strings.Repeat("é", 2049), oauth.APIKeyTokenType},
		{"legacy ASCII overflow", strings.Repeat("a", 4097), oauth.APIKeyTokenType},
		{"bare is not an access descendant", "unchanged historical USER key", oauth.AccessTokenType},
		{"modern key is not an access descendant", "idk_" + strings.Repeat("A", 43), oauth.AccessTokenType},
		{"noncanonical access descendant", strings.Repeat("A", 42) + "B", oauth.AccessTokenType},
		{"padded access descendant", strings.Repeat("A", 43) + "=", oauth.AccessTokenType},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := legacyUserAPIKeyHTTPForm(test.subject, test.kind)
			w := httptest.NewRecorder()
			baseTokenOperation(t, f).Handler.ServeHTTP(w, legacyUserAPIKeyHTTPRequest(input.Encode(), basic, "original-legacy-root"))
			if w.Code != http.StatusBadRequest || store.calls != 0 || store.ordinaryCalls != 0 || w.Body.String() != `{"error":"invalid_request"}` {
				t.Fatal("invalid source bounds or opaque syntax reached native issuance", w.Code)
			}
		})
	}
	for _, op := range f.Operations() {
		if op.Record.OperationID == "identity.oauth-server.token" {
			continue
		}
		action := strings.TrimPrefix(op.Record.OperationID, "identity.oauth-server.")
		r := wireRequest(action, "token="+strings.Repeat("A", 43), basic)
		r.Header.Set("Idempotency-Key", "original-legacy-root")
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || store.calls != 0 || store.ordinaryCalls != 0 {
			t.Fatal("non-issuance route accepted legacy issuance key", action, w.Code)
		}
	}
}

func TestLegacyUserAPIKeyHTTPRequiresSeparateNativeAndTransportSelection(t *testing.T) {
	withoutPolicy, ordinaryStore, ordinaryBasic := featureFixture(t)
	modern, _, _ := modernAPIKeyHTTPFixture(t, false)
	legacyPolicyWithoutOwner, _, _ := modernAPIKeyHTTPFixture(t, true)
	withoutSource, sourceStore, _ := legacyUserAPIKeyHTTPFixture(t)
	sourceStore.mode = "source-disabled"
	withoutRecovery, recoveryStore, _ := legacyUserAPIKeyHTTPFixture(t)
	recoveryStore.mode = "recovery-disabled"
	disabled, _, _ := legacyUserAPIKeyHTTPFixture(t)
	disabled.Token = false
	for _, config := range []FeatureConfig{withoutPolicy, modern, legacyPolicyWithoutOwner, withoutSource, withoutRecovery, disabled} {
		if _, err := oauthserverbase.NewFeatureWithLegacyUserAPIKeyExchange(t.Context(), baseConfig(config)); err == nil {
			t.Fatal("legacy transport accepted an unselected source, policy, keyed owner or token route")
		}
		if _, err := NewFeatureWithLegacyUserAPIKeyExchange(t.Context(), config); err == nil {
			t.Fatal("legacy facade accepted an unselected native or token profile")
		}
	}
	c, store, basic := legacyUserAPIKeyHTTPFixture(t)
	if _, err := NewFeatureWithModernUserAPIKeyExchange(t.Context(), c); err == nil {
		t.Fatal("modern USER transport selected a legacy-only native owner")
	}
	if _, err := NewFeature(t.Context(), c); err == nil {
		t.Fatal("legacy-only issuer unexpectedly supplied the default credentials grant")
	}
	ordinary, err := NewFeature(t.Context(), withoutPolicy)
	if err != nil {
		t.Fatal(err)
	}
	form := legacyUserAPIKeyHTTPForm("unchanged historical USER key", oauth.APIKeyTokenType)
	w := httptest.NewRecorder()
	baseTokenOperation(t, ordinary).Handler.ServeHTTP(w, wireRequest("token", form.Encode(), ordinaryBasic))
	if w.Code != http.StatusBadRequest || ordinaryStore.calls != 0 || store.calls != 0 || store.ordinaryCalls != 0 {
		t.Fatal("default token profile dispatched legacy API-key custody", w.Code)
	}
	selected, err := NewFeatureWithLegacyUserAPIKeyExchange(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	for _, grant := range []string{string(oauth.ClientCredentialsGrant), "urn:golib:params:oauth:grant-type:session-jwt"} {
		w = httptest.NewRecorder()
		baseTokenOperation(t, selected).Handler.ServeHTTP(w, legacyUserAPIKeyHTTPRequest(url.Values{"grant_type": {grant}, "scope": {"identity:read"}}.Encode(), basic, "original-legacy-root"))
		if w.Code != http.StatusBadRequest || store.calls != 0 || store.ordinaryCalls != 0 {
			t.Fatal("legacy USER selection enabled another grant", w.Code)
		}
	}
}

func TestLegacyUserAPIKeyHTTPOpenAPIKeepsSourceTypesAndModernProfileDistinct(t *testing.T) {
	c, _, _ := legacyUserAPIKeyHTTPFixture(t)
	legacy, err := NewFeatureWithLegacyUserAPIKeyExchange(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	modernConfig, _, _ := modernAPIKeyHTTPFixture(t, false)
	modern, err := NewFeatureWithModernUserAPIKeyExchange(t.Context(), modernConfig)
	if err != nil {
		t.Fatal(err)
	}
	legacyOperation, modernOperation := baseTokenOperation(t, legacy), baseTokenOperation(t, modern)
	if legacyOperation.Record.Path != modernOperation.Record.Path || legacyOperation.Record.OperationID != modernOperation.Record.OperationID ||
		bytes.Equal(legacyOperation.Wire.Definition, modernOperation.Wire.Definition) {
		t.Fatal("legacy profile changed the token endpoint or reused modern-only wire metadata")
	}
	var definition struct {
		Description string `json:"description"`
	}
	if json.Unmarshal(legacyOperation.Wire.Definition, &definition) != nil || !strings.Contains(definition.Description, "4096") || !strings.Contains(strings.ToLower(definition.Description), "byte") {
		t.Fatal("legacy OpenAPI does not explain the native byte bound")
	}
	bare := legacyUserAPIKeyHTTPForm("unchanged historical USER key", oauth.APIKeyTokenType)
	legacyUserAPIKeyWireRequest(t, legacyOperation.Wire, bare, true)
	legacyUserAPIKeyWireRequest(t, modernOperation.Wire, bare, false)
	for _, source := range []struct {
		value, kind string
		valid       bool
	}{
		{strings.Repeat("a", 4096), oauth.APIKeyTokenType, true},
		{strings.Repeat("a", 4097), oauth.APIKeyTokenType, false},
		{strings.Repeat("A", 43), oauth.AccessTokenType, true},
		{strings.Repeat("A", 42) + "B", oauth.AccessTokenType, false},
		{"unchanged historical USER key", oauth.AccessTokenType, false},
	} {
		legacyUserAPIKeyWireRequest(t, legacyOperation.Wire, legacyUserAPIKeyHTTPForm(source.value, source.kind), source.valid)
	}
	private := legacyUserAPIKeyHTTPForm("unchanged historical USER key", oauth.APIKeyTokenType)
	private.Set("grant_type", "urn:golib:params:oauth:grant-type:session-jwt")
	legacyUserAPIKeyWireRequest(t, legacyOperation.Wire, private, false)
}
