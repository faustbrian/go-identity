package oauthserverhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

type jwksClock func() time.Time

func (c jwksClock) Now() time.Time { return c() }

type jwksLifecycle struct {
	oauth.SigningLifecycle
	keys []oauth.PublicSigningKey
	fail bool
}

func (l jwksLifecycle) PublishSigningKeys(context.Context) ([]oauth.PublicSigningKey, error) {
	if l.fail {
		return nil, oauth.ErrUnavailable
	}
	return append([]oauth.PublicSigningKey(nil), l.keys...), nil
}

func jwtFeatureFixture(t *testing.T) FeatureConfig {
	t.Helper()
	c, _, _ := featureFixture(t, func(config *oauth.Config) {
		config.AccessFormat = oauth.AccessFormatJWT
		config.Discovery.JWKSURI = config.Issuer.String() + oauthJWKSPath
	})
	return c
}

func oauthJWKSConfig(t *testing.T, c FeatureConfig, lifecycle jwksLifecycle) OAuthJWKSConfig {
	t.Helper()
	authority, err := oauth.NewSigningAuthority(jwksClock(c.Now), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := oauth.NewSigningService(authority, lifecycle)
	if err != nil {
		t.Fatal(err)
	}
	d := oauthDiscoveryConfig(t, c)
	return OAuthJWKSConfig{Service: c.Service, Signing: signing, Network: d.Network, SafeRate: d.SafeRate, MaximumDuration: d.MaximumDuration}
}

func oauthJWKSRequest(method, target string) *http.Request {
	r := oauthDiscoveryRequest(method)
	r.URL.Path, r.RequestURI = oauthJWKSPath, target
	if target != oauthJWKSPath {
		r = httptest.NewRequestWithContext(context.Background(), method, target, nil)
		r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", oauthDiscoveryRequest(method).TLS
	}
	return r
}

var jwksTestKeys = []oauth.PublicSigningKey{
	{Kty: "EC", Crv: "P-256", Use: "sig", Alg: "ES256", Kid: "active", X: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", Y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
	{Kty: "EC", Crv: "P-256", Use: "sig", Alg: "ES256", Kid: "retired", X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4", Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"},
}

// The OAuth-only route serves the root JWKS projection byte for byte, the
// document the OIDC child serves for the same published keys.
func TestOAuthJWKSServesTheRootProjection(t *testing.T) {
	c := jwtFeatureFixture(t)
	base, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	config := oauthJWKSConfig(t, c, jwksLifecycle{keys: jwksTestKeys})
	feature, err := NewFeatureWithOAuthJWKS(t.Context(), base, config)
	if err != nil {
		t.Fatal(err)
	}
	var mounted *identityhttp.OperationDescriptor
	for _, op := range feature.Operations() {
		if op.Record.OperationID == oauthJWKSOperation {
			mounted = &op
		}
	}
	if mounted == nil || mounted.Route.Method != http.MethodGet || mounted.Route.Path != oauthJWKSPath || mounted.Wire == nil ||
		string(mounted.Wire.Definition) != string(oidcReadWire("jwks", oidc.Discovery{}, oidcSubjectOnly).Definition) {
		t.Fatal("OAuth JWKS route or wire differs from the OIDC JWKS contract")
	}
	want, err := config.Signing.JWKS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(want)
	w := httptest.NewRecorder()
	oauthDiscoveryRouter(t, c, feature).ServeHTTP(w, oauthJWKSRequest(http.MethodGet, oauthJWKSPath))
	if w.Code != http.StatusOK || w.Body.String() != string(wire)+"\n" && w.Body.String() != string(wire) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("OAuth JWKS did not serve the root projection", w.Code, w.Body.String())
	}
	for name, r := range map[string]*http.Request{
		"post":  oauthJWKSRequest(http.MethodPost, oauthJWKSPath),
		"query": oauthJWKSRequest(http.MethodGet, oauthJWKSPath+"?x=1"),
	} {
		w := httptest.NewRecorder()
		oauthDiscoveryRouter(t, c, feature).ServeHTTP(w, r)
		if w.Code < 400 {
			t.Fatal("malformed JWKS request served", name, w.Code)
		}
	}
	failing, err := NewFeatureWithOAuthJWKS(t.Context(), base, oauthJWKSConfig(t, c, jwksLifecycle{fail: true}))
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	oauthDiscoveryRouter(t, c, failing).ServeHTTP(w, oauthJWKSRequest(http.MethodGet, oauthJWKSPath))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("failed key publication was not unavailable", w.Code, w.Body.String())
	}
}

// The route exists only for a JWT issuer advertising the canonical jwks_uri,
// and only once.
func TestOAuthJWKSRefusesOpaqueAndDuplicateSelections(t *testing.T) {
	jwt := jwtFeatureFixture(t)
	base, err := NewFeature(t.Context(), jwt)
	if err != nil {
		t.Fatal(err)
	}
	config := oauthJWKSConfig(t, jwt, jwksLifecycle{keys: jwksTestKeys})
	once, err := NewFeatureWithOAuthJWKS(t.Context(), base, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewFeatureWithOAuthJWKS(t.Context(), once, config); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("second JWKS mount accepted", err)
	}
	slow := config
	slow.MaximumDuration = 5*time.Second + time.Millisecond
	if _, err := NewFeatureWithOAuthJWKS(t.Context(), base, slow); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("JWKS bound above the OIDC 5s bound accepted", err)
	}
	noSigning := config
	noSigning.Signing = nil
	if _, err := NewFeatureWithOAuthJWKS(t.Context(), base, noSigning); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("JWKS without a signing service accepted", err)
	}
	opaque, _, _ := featureFixture(t)
	opaqueBase, err := NewFeature(t.Context(), opaque)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewFeatureWithOAuthJWKS(t.Context(), opaqueBase, oauthJWKSConfig(t, opaque, jwksLifecycle{keys: jwksTestKeys})); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("JWKS mounted for an opaque-access issuer", err)
	}
}
