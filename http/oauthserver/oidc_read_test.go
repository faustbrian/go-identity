package oauthserverhttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	password "github.com/faustbrian/go-password/v2"
)

// The storage boundaries below isolate HTTP from PostgreSQL; the real core,
// OIDC projection, signing crypto, canonical router, decoder and rate primitive
// remain in use. Native integration owns durable key and token authority proof.
type oidcReadStore struct {
	*wireStore
	source oauth.OIDCClaimsInput
	input  oauth.UserInfoBearerRequest
	reads  int
	err    error
}

func (s *oidcReadStore) UserInfoByBearer(ctx context.Context, in oauth.UserInfoBearerRequest) (oauth.OIDCClaimsInput, error) {
	s.reads++
	s.input = in
	if _, bounded := ctx.Deadline(); !bounded {
		return oauth.OIDCClaimsInput{}, oauth.ErrUnavailable
	}
	if s.err != nil {
		return oauth.OIDCClaimsInput{}, s.err
	}
	return s.source, nil
}

type oidcReadSigning struct {
	oauth.SigningLifecycle
	keys         []oauth.PublicSigningKey
	publications int
	err          error
}

func (s *oidcReadSigning) RegisterSigningKey(_ context.Context, key oauth.PublicSigningKey) error {
	s.keys = append(s.keys, key)
	return nil
}
func (s *oidcReadSigning) PublishSigningKeys(context.Context) ([]oauth.PublicSigningKey, error) {
	s.publications++
	return slices.Clone(s.keys), s.err
}
func (*oidcReadSigning) ActivateSigningKey(context.Context, string) error           { return nil }
func (*oidcReadSigning) ReserveSigningKey(context.Context, string, time.Time) error { return nil }

func oidcReadFixture(t *testing.T, changes ...func(*oidc.Config)) (OIDCReadFeatureConfig, *oidcReadStore, *oidcReadSigning, string) {
	t.Helper()
	return oidcReadFixtureWithScopes(t, []string{"openid"}, changes...)
}

func oidcReadFixtureWithScopes(t *testing.T, selectedScopes []string, changes ...func(*oidc.Config)) (OIDCReadFeatureConfig, *oidcReadStore, *oidcReadSigning, string) {
	t.Helper()
	return oidcReadFixtureForProfile(t, selectedScopes, transport.ConfidentialCodeGrantProfile, changes...)
}

func oidcReadFixtureForProfile(t *testing.T, selectedScopes []string, profile transport.TokenGrantProfile, changes ...func(*oidc.Config)) (OIDCReadFeatureConfig, *oidcReadStore, *oidcReadSigning, string) {
	t.Helper()
	c, wire, _ := featureFixture(t)
	c.Network.PublicHosts = nil
	c.Network.TenantHosts = []identityhttp.TenantHost{{Host: "issuer.example", TenantID: "tenant"}}
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read"})
	openid, err := oauth.NewOIDCScopeCatalog(selectedScopes)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := password.NewSecret([]byte(strings.Repeat("A", 43)))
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
	sessions, err := session.NewSessionService(unusedAPIKeySessionReader{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: wire.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	native := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "test", Resource: "https://resource.example", Scopes: scopes, OIDCScopes: openid,
		Clients: []oauth.Client{{ID: "web-client", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Redirects: []string{"https://client.example/cb"}, Scopes: slices.Clone(selectedScopes), Resource: "https://resource.example"}}, ClientSecrets: []oauth.ClientSecretVerifier{verifier}, OwningClientIntrospection: true,
		Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke", IntrospectionEndpoint: issuer.String() + "/oauth2/introspect"},
		Clock:     wire.clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour}
	if profile == transport.PublicCodeGrantProfile {
		native.Clients = append(native.Clients, oauth.Client{
			ID: "public-client", Owner: owner, Version: 1, Public: true, AuthenticationMethod: "none",
			Redirects: []string{"https://client.example/cb"}, Scopes: []string{"openid"}, Resource: native.Resource,
		})
		native.OwningClientIntrospection, native.Discovery.IntrospectionEndpoint, c.Introspect = false, "", false
	}
	store := &oidcReadStore{wireStore: wire}
	core, err := oauth.NewService(native, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := oauth.NewSigningAuthority(wire.clock, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := &oidcReadSigning{}
	signing, err := oauth.NewSigningService(authority, lifecycle)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.Install(t.Context(), "current", private); err != nil {
		t.Fatal(err)
	}
	childConfig := oidc.Config{Issuer: issuer, JWKSURI: issuer.String() + "/.well-known/jwks.json", UserInfoEndpoint: issuer.String() + "/oauth2/userinfo", Signing: signing, SubjectKey: [32]byte{1}, Clock: wire.clock, MaximumDuration: time.Second}
	for _, change := range changes {
		change(&childConfig)
	}
	child, err := oidc.NewService(childConfig, core)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := child.JWKS(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := signing.Activate(t.Context(), "current"); err != nil {
		t.Fatal(err)
	}
	source := oauth.OIDCClaimsInput{Issuer: issuer, Environment: native.Environment, TenantID: "tenant", UserID: "user", ClientID: "web-client", Scopes: []string{"openid"}, IssuedAt: wire.clock.Now(), ExpiresAt: wire.clock.Now().Add(time.Minute), AuthenticatedAt: wire.clock.Now().Add(-time.Minute), AuthorityExpiresAt: wire.clock.Now().Add(20 * time.Second)}
	claims, err := child.Claims(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	source.UserInfo, source.ExpectedSubject = true, claims.Subject
	store.source = source
	c.Service, err = core.WithOIDC(child)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	build := NewFeatureWithHumanAuthorization
	if profile == transport.PublicCodeGrantProfile {
		build = NewFeatureWithPublicHumanAuthorization
	}
	protocol, err := build(t.Context(), c, HumanAuthorizationConfig{SessionCookie: cookie})
	if err != nil {
		t.Fatal(err)
	}
	safe, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: c.Rate.Shared, Namespace: "oidc-safe", Now: wire.clock.Now, MaximumDuration: time.Second, EmergencyMaximumKeys: 32, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = safe.Close() })
	token, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return OIDCReadFeatureConfig{Service: child, ProtocolFeatures: []identityhttp.Feature{protocol}, Network: c.Network, SafeRate: safe, Rate: c.Rate, MaximumDuration: c.MaximumDuration}, store, lifecycle, bearer
}

func TestPublicOIDCReadPublishesOnlyMountedAuthenticationMethods(t *testing.T) {
	c, _, _, _ := oidcReadFixtureForProfile(t, []string{"openid"}, transport.PublicCodeGrantProfile)
	if _, err := NewOIDCReadFeature(t.Context(), c); err == nil {
		t.Fatal("Basic-only selection accepted the mixed issuer")
	}
	feature, err := NewPublicOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	if len(feature.Operations()) != 3 {
		t.Fatal("mixed issuer did not select exactly the three public OIDC read routes")
	}
	if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}); err == nil {
		t.Fatal("mixed OIDC read feature lost its selected protocol dependency")
	}
	for _, op := range feature.Operations() {
		if op.Record.OperationID != "identity.oauth-server.discovery-oidc" {
			continue
		}
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, oidcReadRequest("discovery-oidc", ""))
		var metadata oidc.Discovery
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &metadata) != nil ||
			!slices.Equal(metadata.TokenEndpointAuthMethodsSupported, []string{"client_secret_basic", "none"}) ||
			!slices.Equal(metadata.RevocationEndpointAuthMethodsSupported, metadata.TokenEndpointAuthMethodsSupported) ||
			metadata.IntrospectionEndpoint != "" || metadata.EndSessionEndpoint != "" {
			t.Fatal("discovery did not preserve the exact mounted authentication methods and endpoints", w.Code)
		}
		return
	}
	t.Fatal("public discovery route was not selected")
}

func oidcReadRequest(action, bearer string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, oidcReadPath(action), nil)
	r.Host, r.TLS, r.RemoteAddr = "issuer.example", &tls.ConnectionState{}, "198.51.100.7:1234"
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	return r
}

func oidcReadOperation(t *testing.T, c OIDCReadFeatureConfig, action string) identityhttp.OperationDescriptor {
	t.Helper()
	feature, err := NewOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range feature.Operations() {
		if op.Record.OperationID == "identity.oauth-server."+action {
			return op
		}
	}
	t.Fatal("selected OIDC read operation missing")
	return identityhttp.OperationDescriptor{}
}

func TestOIDCReadRequiresNativeAndBothAdmissionOwners(t *testing.T) {
	if feature, err := NewOIDCReadFeature(context.Background(), OIDCReadFeatureConfig{}); err == nil || feature.ID() != identityhttp.ModuleID("") {
		t.Fatal("incomplete native OIDC read selection returned a partial feature")
	}
	c, _, _, _ := oidcReadFixture(t)
	for _, change := range []func(*OIDCReadFeatureConfig){
		func(c *OIDCReadFeatureConfig) { c.Service = nil },
		func(c *OIDCReadFeatureConfig) { c.SafeRate = nil },
		func(c *OIDCReadFeatureConfig) { c.Rate.Shared = nil },
		func(c *OIDCReadFeatureConfig) { c.ProtocolFeatures = nil },
		func(c *OIDCReadFeatureConfig) { c.MaximumDuration = 0 },
	} {
		invalid := c
		change(&invalid)
		if feature, err := NewOIDCReadFeature(t.Context(), invalid); err == nil || feature.ID() != "" {
			t.Fatal("incomplete selection returned a partial feature")
		}
	}
}

func TestOIDCReadNativeMetadataBearerAndWireFidelity(t *testing.T) {
	c, store, keys, bearer := oidcReadFixture(t)
	before := keys.publications
	feature, err := NewOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	if keys.publications != before {
		t.Fatal("construction published signing keys")
	}
	features := append(slices.Clone(c.ProtocolFeatures), feature)
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: features})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "OIDC", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("real OIDC routing and OpenAPI did not compose", err)
	}
	if keys.publications != before {
		t.Fatal("router construction published signing keys")
	}
	metadata, err := c.Service.Discovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantMetadata, _ := json.Marshal(metadata)
	wantKeys, _ := json.Marshal(oidc.JWKS{Keys: keys.keys})
	wantSubject, _ := json.Marshal(oidc.UserInfo{Subject: store.source.ExpectedSubject})
	for i, action := range []string{"discovery-oidc", "jwks", "userinfo"} {
		w := httptest.NewRecorder()
		token := ""
		if action == "userinfo" {
			token = bearer
		}
		handler.ServeHTTP(w, oidcReadRequest(action, token))
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), [][]byte{wantMetadata, wantKeys, wantSubject}[i]) {
			t.Fatal("wire changed the exact native projection", action, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("OIDC read changed cache or session policy")
		}
		deviceWireResponse(t, oidcReadOperation(t, c, action).Wire, w)
	}
	if keys.publications != before+1 {
		t.Fatal("admitted JWKS did not preserve the sole native publication")
	}
	if store.reads != 1 || store.input.AccessToken != bearer {
		t.Fatal("UserInfo did not use only its exact bearer at the native owner")
	}
	if bytes.Contains(document.JSON(), []byte(`"/.well-known/oauth-authorization-server"`)) || bytes.Contains(document.JSON(), []byte(`"/oauth2/end-session"`)) {
		t.Fatal("unselected protocol routes were advertised")
	}
}

func TestOIDCReadRequiresEveryAdvertisedSibling(t *testing.T) {
	c, _, _, _ := oidcReadFixture(t)
	for _, action := range []string{"authorize", "token", "revoke", "introspect"} {
		t.Run(action, func(t *testing.T) {
			ops := c.ProtocolFeatures[0].Operations()
			ops = slices.DeleteFunc(ops, func(op identityhttp.OperationDescriptor) bool {
				return op.Record.OperationID == "identity.oauth-server."+action
			})
			sibling, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.ProtocolFeatures[0].ID(), Operations: ops})
			if err != nil {
				t.Fatal(err)
			}
			incomplete := c
			incomplete.ProtocolFeatures = []identityhttp.Feature{sibling}
			if _, err := NewOIDCReadFeature(t.Context(), incomplete); err == nil {
				t.Fatal("discovery advertised an unmounted sibling")
			}
		})
	}
	metadata, err := c.Service.Discovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	mixed := metadata
	mixed.TokenEndpointAuthMethodsSupported = []string{"client_secret_basic", "none"}
	mixed.RevocationEndpointAuthMethodsSupported = []string{"client_secret_basic", "none"}
	if _, err := oidcReadDependencies(c.ProtocolFeatures, mixed); err == nil {
		t.Fatal("mixed-method discovery accepted Basic-only token and revocation routes")
	}
	metadata.EndSessionEndpoint = metadata.Issuer + "/oauth2/end-session"
	if _, err := oidcReadDependencies(c.ProtocolFeatures, metadata); err == nil {
		t.Fatal("optional native logout metadata bypassed route selection")
	}
	for _, change := range []func(*oidc.Config){func(c *oidc.Config) { c.JWKSURI = c.Issuer.String() + "/other-keys" }, func(c *oidc.Config) { c.UserInfoEndpoint = c.Issuer.String() + "/other-info" }} {
		invalid, _, _, _ := oidcReadFixture(t, change)
		if _, err := NewOIDCReadFeature(t.Context(), invalid); err == nil {
			t.Fatal("native noncanonical read URI was silently rewritten")
		}
	}
}

func TestOIDCReadBearerAndOrdinaryRequestDenials(t *testing.T) {
	for _, boundary := range []struct {
		name   string
		status int
		edit   func(*http.Request)
	}{
		{"missing", 401, func(r *http.Request) { r.Header.Del("Authorization") }},
		{"cookie-only", 401, func(r *http.Request) {
			r.Header.Del("Authorization")
			r.Header.Set("Cookie", "__Host-session=not-access-authority")
		}},
		{"basic", 400, func(r *http.Request) { r.Header.Set("Authorization", "Basic not-a-bearer") }},
		{"duplicate", 400, func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) }},
		{"query", 400, func(r *http.Request) { r.URL.RawQuery = "client_id=web-client" }},
		{"body", 400, func(r *http.Request) { r.Body = http.NoBody; r.ContentLength = 1 }},
		{"retry-key", 400, func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-accepted") }},
		{"destination", 421, func(r *http.Request) { r.Host = "elsewhere.example" }},
		{"method", 405, func(r *http.Request) { r.Method = http.MethodPost }},
	} {
		t.Run(boundary.name, func(t *testing.T) {
			c, store, _, bearer := oidcReadFixture(t)
			op := oidcReadOperation(t, c, "userinfo")
			r := oidcReadRequest("userinfo", bearer)
			boundary.edit(r)
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, r)
			if w.Code != boundary.status || store.reads != 0 || bytes.Contains(w.Body.Bytes(), []byte(bearer)) {
				t.Fatal("ordinary invalid request reached native authority or leaked bearer", w.Code)
			}
			if w.Code == 401 && w.Header().Get("WWW-Authenticate") != `Bearer realm="oauth2"` {
				t.Fatal("missing custody had no standard bearer challenge")
			}
			if w.Code == 405 && w.Header().Get("Allow") != "GET" {
				t.Fatal("read route advertised another method")
			}
			deviceWireResponse(t, op.Wire, w)
		})
	}
}

func TestOIDCReadNativeDenialAndAdmissionDoNotReturnClaims(t *testing.T) {
	for _, failure := range []struct {
		native error
		status int
		code   string
	}{{oauth.ErrAccessDenied, 401, "invalid_token"}, {oauth.ErrUnavailable, 503, "temporarily_unavailable"}} {
		c, store, _, bearer := oidcReadFixture(t)
		store.err = failure.native
		op := oidcReadOperation(t, c, "userinfo")
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
		if w.Code != failure.status || !bytes.Contains(w.Body.Bytes(), []byte(failure.code)) || bytes.Contains(w.Body.Bytes(), []byte(`"sub"`)) {
			t.Fatal("native denial returned partial claims or wrong semantics", w.Code)
		}
		deviceWireResponse(t, op.Wire, w)
	}
	c, store, keys, bearer := oidcReadFixture(t)
	backend := c.Rate.Shared.(*rateBackend)
	backend.err = errors.New("unavailable backend detail")
	w := httptest.NewRecorder()
	oidcReadOperation(t, c, "userinfo").Handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
	if w.Code != 503 || store.reads != 0 {
		t.Fatal("protocol admission outage reached token authority", w.Code)
	}
	backend.err = nil
	keys.err = oauth.ErrAccessDenied
	w = httptest.NewRecorder()
	oidcReadOperation(t, c, "jwks").Handler.ServeHTTP(w, oidcReadRequest("jwks", ""))
	if w.Code != 503 || w.Header().Get("WWW-Authenticate") != "" || bytes.Contains(w.Body.Bytes(), []byte(`"keys"`)) {
		t.Fatal("failed public native projection asked for credentials or returned keys", w.Code)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w = httptest.NewRecorder()
	oidcReadOperation(t, c, "userinfo").Handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer).WithContext(ctx))
	if w.Code != 503 || store.reads != 0 {
		t.Fatal("canceled read reached native authority", w.Code)
	}
}

func TestOIDCReadConsumesExistingSharedAdmissionBudgets(t *testing.T) {
	c, store, keys, bearer := oidcReadFixture(t)
	facts := rateFacts(t, "198.51.100.7", "tenant")
	protocol, err := transport.NewRate(transport.RateConfig(c.Rate), "https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	info := oidcReadOperation(t, c, "userinfo")
	w := httptest.NewRecorder()
	info.Handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
	if w.Code != 200 {
		t.Fatal("first UserInfo read failed", w.Code)
	}
	for range 239 {
		if _, err := protocol.AdmitIP(t.Context(), facts, "introspect"); err != nil {
			t.Fatal("UserInfo changed the existing protocol IP capacity", err)
		}
	}
	w = httptest.NewRecorder()
	info.Handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
	if w.Code != 429 || store.reads != 1 || w.Header().Get("Retry-After") == "" {
		t.Fatal("UserInfo bypassed another protocol route's shared exhausted budget", w.Code)
	}
	deviceWireResponse(t, info.Wire, w)
	for range 99 {
		if _, err := c.SafeRate.Admit(t.Context(), facts, "identity.openapi.document", ""); err != nil {
			t.Fatal("safe owner budget was unexpectedly consumed by UserInfo", err)
		}
	}
	before := keys.publications
	w = httptest.NewRecorder()
	oidcReadOperation(t, c, "jwks").Handler.ServeHTTP(w, oidcReadRequest("jwks", ""))
	if w.Code != 200 || keys.publications != before+1 {
		t.Fatal("admitted JWKS omitted native publication", w.Code)
	}
	w = httptest.NewRecorder()
	op := oidcReadOperation(t, c, "discovery-oidc")
	op.Handler.ServeHTTP(w, oidcReadRequest("discovery-oidc", ""))
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal("discovery did not share the existing safe-read budget", w.Code)
	}
	deviceWireResponse(t, op.Wire, w)
}
