package oauthserverhttp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

func publicSilentAuthorizationFixture(t *testing.T) (FeatureConfig, HumanAuthorizationConfig, *humanAuthorizationStore) {
	t.Helper()
	var native oauth.Config
	c, wire, _ := featureFixture(t, func(config *oauth.Config) { native = *config })
	c.Introspect = false
	c.Network.PublicHosts = nil
	c.Network.TenantHosts = []identityhttp.TenantHost{{Host: "issuer.example", TenantID: "tenant"}}
	openid, err := oauth.NewOIDCScopeCatalog([]string{"openid"})
	if err != nil {
		t.Fatal(err)
	}
	native.OIDCScopes = openid
	native.Clients[0].Workload = nil
	native.Clients[0].Redirects = []string{"https://client.example/cb"}
	native.Clients[0].Scopes = openid.Scopes()
	native.Clients = append(native.Clients, oauth.Client{
		ID: "public-client", Owner: native.Clients[0].Owner, Version: 1,
		Public: true, AuthenticationMethod: "none", Redirects: []string{"https://client.example/cb"},
		Scopes: openid.Scopes(), Resource: native.Resource,
	})
	native.OwningClientIntrospection = false
	native.Discovery.IntrospectionEndpoint = ""
	native.Discovery.AuthorizationEndpoint = native.Issuer.String() + "/oauth2/authorize"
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
	store := &humanAuthorizationStore{wireStore: wire}
	core, err := oauth.NewService(native, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := oauth.NewSigningAuthority(wire.clock, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := oauth.NewSigningService(authority, &oidcReadSigning{})
	if err != nil {
		t.Fatal(err)
	}
	child, err := oidc.NewService(oidc.Config{
		Issuer: native.Issuer, JWKSURI: native.Issuer.String() + "/.well-known/jwks.json",
		UserInfoEndpoint: native.Issuer.String() + "/oauth2/userinfo", Signing: signing,
		SubjectKey: [32]byte{1}, Clock: wire.clock, MaximumDuration: time.Second,
	}, core)
	if err != nil {
		t.Fatal(err)
	}
	c.Service, err = core.WithOIDC(child)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	return c, HumanAuthorizationConfig{SessionCookie: cookie}, store
}

func TestPublicSilentAuthorizationHTTPMissingSessionRedirectsWithoutInteraction(t *testing.T) {
	c, selected, store := publicSilentAuthorizationFixture(t)
	feature, err := NewFeatureWithPublicSilentAuthorization(t.Context(), c, selected)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Public silent authorization", Version: "1"},
	}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := humanAuthorizationRequest("")
	query := request.URL.Query()
	query.Set("client_id", "public-client")
	query.Set("scope", "openid")
	query.Set("prompt", "none")
	request.URL.RawQuery = query.Encode()
	request.RequestURI = request.URL.RequestURI()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)

	wantLocation := "https://client.example/cb?" + url.Values{
		"error": {"login_required"}, "state": {"original-state"}, "iss": {"https://issuer.example"},
	}.Encode()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != wantLocation {
		t.Fatalf("missing-session silent request must return its native login_required redirect: status=%d location=%q", w.Code, w.Header().Get("Location"))
	}
	if w.Body.Len() != 0 || w.Header().Get("Content-Type") != "" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("silent login_required must not render a body, expose a continuation or create a session")
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
		t.Fatal("silent authorization redirect must not be cached")
	}
	if store.authorizations != 0 || store.continuations != 0 {
		t.Fatal("missing-session silent request must not create or continue an authorization interaction")
	}
}
