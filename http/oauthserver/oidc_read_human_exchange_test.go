package oauthserverhttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	password "github.com/faustbrian/go-password/v2"
)

// Reuse the ordinary confidential human issuer and real native OIDC child.
// Storage remains the existing small HTTP fixture, not a durable exchange proof.
func oidcReadHumanExchangeFixture(t *testing.T) (OIDCReadFeatureConfig, *oidcReadStore, string) {
	t.Helper()
	c, wire, _ := featureFixture(t)
	c.Network.PublicHosts = nil
	c.Network.TenantHosts = []identityhttp.TenantHost{{Host: "issuer.example", TenantID: "tenant"}}
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read"})
	openid, _ := oauth.NewOIDCScopeCatalog([]string{"openid"})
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
	sessions, err := session.NewSessionService(unusedAPIKeySessionReader{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque,
		Audience: "identity-service", Clock: wire.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	native := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "test", Resource: "https://resource.example", Scopes: scopes, OIDCScopes: openid,
		Clients: []oauth.Client{{ID: "web-client", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Redirects: []string{"https://client.example/cb"},
			Scopes: []string{"openid"}, Resource: "https://resource.example", HumanCodeExchange: true}}, ClientSecrets: []oauth.ClientSecretVerifier{verifier}, OwningClientIntrospection: true,
		HumanCodeExchange: &oauth.HumanCodeExchangePolicy{MaximumDepth: 4, ClockUncertainty: time.Second},
		Discovery:         oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke", IntrospectionEndpoint: issuer.String() + "/oauth2/introspect"},
		Clock:             wire.clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour}
	store := &oidcReadStore{wireStore: wire}
	core, err := oauth.NewService(native, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := oauth.NewSigningAuthority(store.clock, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := oauth.NewSigningService(authority, &oidcReadSigning{})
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
	child, err := oidc.NewService(oidc.Config{Issuer: issuer, JWKSURI: issuer.String() + "/.well-known/jwks.json",
		UserInfoEndpoint: issuer.String() + "/oauth2/userinfo", Signing: signing, SubjectKey: [32]byte{1}, Clock: store.clock, MaximumDuration: time.Second}, core)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := child.JWKS(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := signing.Activate(t.Context(), "current"); err != nil {
		t.Fatal(err)
	}
	source := oauth.OIDCClaimsInput{Issuer: issuer, Environment: native.Environment, TenantID: "tenant", UserID: "user", ClientID: "web-client", Scopes: []string{"openid"},
		IssuedAt: wire.clock.Now(), ExpiresAt: wire.clock.Now().Add(time.Minute), AuthenticatedAt: wire.clock.Now().Add(-time.Minute), AuthorityExpiresAt: wire.clock.Now().Add(20 * time.Second)}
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
	protocol, err := NewFeatureWithHumanAuthorizationAndExchange(t.Context(), c, HumanAuthorizationConfig{SessionCookie: cookie})
	if err != nil {
		t.Fatal(err)
	}
	safe, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: c.Rate.Shared, Namespace: "oidc-exchange-safe", Now: store.clock.Now,
		MaximumDuration: time.Second, EmergencyMaximumKeys: 32, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }})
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
	return OIDCReadFeatureConfig{Service: child, ProtocolFeatures: []identityhttp.Feature{protocol}, Network: c.Network, SafeRate: safe, Rate: c.Rate, MaximumDuration: c.MaximumDuration}, store, bearer
}

func TestHumanExchangeOIDCReadPreservesNativeDiscovery(t *testing.T) {
	c, _, _ := oidcReadHumanExchangeFixture(t)
	native, err := c.Service.Discovery(t.Context())
	if err != nil || !slices.Equal(native.GrantTypesSupported, []string{"authorization_code", "refresh_token", string(oauth.TokenExchangeGrant)}) {
		t.Fatal("native child did not preserve the selected human exchange grants", err)
	}
	feature, err := NewHumanExchangeOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal("matching confidential human exchange issuer rejected", err)
	}
	features := append(slices.Clone(c.ProtocolFeatures), feature)
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: features})
	if err != nil {
		t.Fatal("matching protocol/read composition rejected", err)
	}
	handler, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Human exchange OIDC", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("matching issuer router and OpenAPI rejected", err)
	}
	for _, op := range feature.Operations() {
		if op.Record.OperationID != "identity.oauth-server.discovery-oidc" {
			continue
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, oidcReadRequest("discovery-oidc", ""))
		var got oidc.Discovery
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, native) {
			t.Fatal("selected discovery did not return exact native metadata", w.Code)
		}
		deviceWireResponse(t, op.Wire, w)
		return
	}
	t.Fatal("discovery missing")
}

func TestHumanExchangeOIDCReadRequiresCorrespondingTokenSibling(t *testing.T) {
	c, _, _ := oidcReadHumanExchangeFixture(t)
	ordinary, _, _, _ := oidcReadFixture(t)
	genericConfig, _, _ := featureFixture(t)
	generic, err := NewFeature(t.Context(), genericConfig)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		name  string
		token identityhttp.OperationDescriptor
	}{
		{"code-refresh", baseTokenOperation(t, ordinary.ProtocolFeatures[0])},
		{"generic", baseTokenOperation(t, generic)},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			operations := c.ProtocolFeatures[0].Operations()
			for i, operation := range operations {
				if operation.Record.OperationID == "identity.oauth-server.token" {
					operations[i] = candidate.token
				}
			}
			sibling, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.ProtocolFeatures[0].ID(), Operations: operations})
			if err != nil {
				t.Fatal(err)
			}
			incompatible := c
			incompatible.ProtocolFeatures = []identityhttp.Feature{sibling}
			if feature, err := NewHumanExchangeOIDCReadFeature(t.Context(), incompatible); err == nil || feature.ID() != "" {
				t.Fatal("human exchange discovery accepted an incompatible token sibling")
			}
		})
	}
}

func TestHumanExchangeOIDCReadRequiresAllAdvertisedSiblings(t *testing.T) {
	c, _, _ := oidcReadHumanExchangeFixture(t)
	for _, action := range []string{"authorize", "token", "revoke", "introspect"} {
		t.Run(action, func(t *testing.T) {
			operations := c.ProtocolFeatures[0].Operations()
			operations = slices.DeleteFunc(operations, func(op identityhttp.OperationDescriptor) bool {
				return op.Record.OperationID == "identity.oauth-server."+action
			})
			sibling, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.ProtocolFeatures[0].ID(), Operations: operations})
			if err != nil {
				t.Fatal(err)
			}
			incomplete := c
			incomplete.ProtocolFeatures = []identityhttp.Feature{sibling}
			if feature, err := NewHumanExchangeOIDCReadFeature(t.Context(), incomplete); err == nil || feature.ID() != "" {
				t.Fatal("human exchange discovery advertised an unmounted sibling")
			}
		})
	}
}

func TestHumanExchangeOIDCReadDoesNotBroadenExistingSelectors(t *testing.T) {
	c, _, _ := oidcReadHumanExchangeFixture(t)
	for _, constructor := range []func(context.Context, OIDCReadFeatureConfig) (identityhttp.Feature, error){
		NewOIDCReadFeature, NewPublicOIDCReadFeature, NewPairwiseOIDCReadFeature,
		NewEmailOIDCReadFeature, NewProfileOIDCReadFeature, NewPublicEmailOIDCReadFeature, NewPublicProfileOIDCReadFeature,
	} {
		if _, err := constructor(t.Context(), c); err == nil {
			t.Fatal("existing selector accepted exchange grants")
		}
	}
	ordinary, _, _, _ := oidcReadFixture(t)
	if _, err := NewHumanExchangeOIDCReadFeature(t.Context(), ordinary); err == nil {
		t.Fatal("exchange selector accepted an ordinary code/refresh issuer")
	}
}

func TestHumanExchangeOIDCReadUsesNativeJWKSAndBearerUserInfo(t *testing.T) {
	c, store, bearer := oidcReadHumanExchangeFixture(t)
	feature, err := NewHumanExchangeOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	nativeKeys, err := c.Service.JWKS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range feature.Operations() {
		switch op.Record.OperationID {
		case "identity.oauth-server.jwks":
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, oidcReadRequest("jwks", ""))
			var got oidc.JWKS
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, nativeKeys) {
				t.Fatal("selected JWKS differs from native publication", w.Code)
			}
		case "identity.oauth-server.userinfo":
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
			var got map[string]any
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != 1 || got["sub"] != store.source.ExpectedSubject || store.input.AccessToken != bearer {
				t.Fatal("selected UserInfo lost original bearer or native default subject", w.Code)
			}
		}
	}
}
