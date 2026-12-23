package oauthserverhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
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

// RFC 8414 discovery for a JWT issuer serves jwks_uri, and any composition
// selecting it must also select the JWKS route: in the issuer feature, or in
// the OIDC read feature beside it. A composition without it is refused.
func TestOAuthDiscoveryRequiresAndServesTheJWKSRoute(t *testing.T) {
	c := jwtFeatureFixture(t)
	base, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	discovery := oauthDiscoveryConfig(t, c)
	alone, err := NewFeatureWithOAuthDiscovery(t.Context(), base, discovery)
	if err != nil {
		t.Fatal("JWT discovery feature", err)
	}
	if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{alone}}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("selection accepted jwks_uri without a JWKS route", err)
	}
	var discoveryOp identityhttp.OperationDescriptor
	for _, op := range alone.Operations() {
		if op.Record.OperationID == oauthDiscoveryOperation {
			discoveryOp = op
		}
	}
	if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "OAuth discovery", Version: "1"}}, []identityhttp.OperationDescriptor{discoveryOp}, nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("router accepted jwks_uri without a JWKS route", err)
	}
	withJWKS, err := NewFeatureWithOAuthJWKS(t.Context(), base, oauthJWKSConfig(t, c, jwksLifecycle{keys: jwksTestKeys}))
	if err != nil {
		t.Fatal(err)
	}
	feature, err := NewFeatureWithOAuthDiscovery(t.Context(), withJWKS, discovery)
	if err != nil {
		t.Fatal("discovery refused a mounted JWKS route", err)
	}
	w := httptest.NewRecorder()
	oauthDiscoveryRouter(t, c, feature).ServeHTTP(w, oauthDiscoveryRequest(http.MethodGet))
	var got oauth.DiscoveryOauthDocument
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.JWKSURI != "https://issuer.example"+oauthJWKSPath {
		t.Fatal("discovery did not serve jwks_uri", w.Code, w.Body.String())
	}
	oidcJWKS, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server/oidc", OperationID: oauthJWKSOperation, Handler: jwksOperation(t, withJWKS).Handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
	if err != nil {
		t.Fatal(err)
	}
	oidcFeature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server/oidc", Operations: []identityhttp.OperationDescriptor{oidcJWKS}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{alone, oidcFeature}}); err != nil {
		t.Fatal("selection refused JWT discovery beside the OIDC child JWKS", err)
	}
	// A sibling that is selected but carries no JWKS route does not satisfy it.
	otherOp, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.discovery-oidc", Handler: jwksOperation(t, withJWKS).Handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
	if err != nil {
		t.Fatal(err)
	}
	otherOp.Wire = oidcReadWire("jwks", oidc.Discovery{}, oidcSubjectOnly)
	noJWKS, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server/oidc", Operations: []identityhttp.OperationDescriptor{otherOp}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{alone, noJWKS}}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a sibling without the JWKS route satisfied jwks_uri", err)
	}
}

// The opaque RFC 8414 response and its wire const are byte-identical to the
// metadata-only document served before jwks_uri existed.
func TestOAuthDiscoveryOpaqueBytesUnchanged(t *testing.T) {
	c, _, _ := featureFixture(t)
	base, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	feature, err := NewFeatureWithOAuthDiscovery(t.Context(), base, oauthDiscoveryConfig(t, c))
	if err != nil {
		t.Fatal(err)
	}
	want, err := c.Service.DiscoveryOauth(t.Context(), oauth.DiscoveryOauthRequest{})
	if err != nil {
		t.Fatal(err)
	}
	golden, _ := json.Marshal(want.Metadata)
	w := httptest.NewRecorder()
	oauthDiscoveryRouter(t, c, feature).ServeHTTP(w, oauthDiscoveryRequest(http.MethodGet))
	if w.Code != http.StatusOK || strings.TrimSuffix(w.Body.String(), "\n") != string(golden) {
		t.Fatal("opaque discovery bytes changed", w.Body.String(), string(golden))
	}
	var op identityhttp.OperationDescriptor
	for _, candidate := range feature.Operations() {
		if candidate.Record.OperationID == oauthDiscoveryOperation {
			op = candidate
		}
	}
	var wire struct {
		Responses map[string]struct {
			Content map[string]struct {
				Schema struct {
					Const json.RawMessage `json:"const"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"responses"`
	}
	if op.Wire == nil || json.Unmarshal(op.Wire.Definition, &wire) != nil || string(wire.Responses["200"].Content["application/json"].Schema.Const) != string(golden) || len(op.RequiredRoutes) != 0 {
		t.Fatal("opaque discovery wire const changed or requires a route")
	}
}

func jwksOperation(t *testing.T, f identityhttp.Feature) identityhttp.OperationDescriptor {
	t.Helper()
	for _, op := range f.Operations() {
		if op.Record.OperationID == oauthJWKSOperation {
			return op
		}
	}
	t.Fatal("no JWKS operation")
	return identityhttp.OperationDescriptor{}
}
