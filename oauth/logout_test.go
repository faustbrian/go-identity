package oauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	oauth "github.com/faustbrian/go-identity/oauth"
)

const (
	logoutEndpoint = "https://issuer.example/logout"
	logoutReturn   = "https://application.example/signed-out"
)

func logoutProvider(t *testing.T, endpoint string, redirects ...string) (*oauth.OIDCProvider, error) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := providerConfig(t, "https://issuer.example/token", nil, key)
	c.EndSessionEndpoint = endpoint
	c.PostLogoutRedirectURIs = redirects
	p, err := oauth.NewOIDCProvider(c)
	if err == nil {
		t.Cleanup(p.Close)
	}
	return p, err
}

// The logout profile is explicit HTTPS configuration with an exact, unique,
// bounded redirect allowlist that cannot exist without an endpoint.
func TestOIDCLogoutProfileConfiguration(t *testing.T) {
	for name, c := range map[string]struct {
		endpoint  string
		redirects []string
	}{
		"http endpoint":         {"http://issuer.example/logout", nil},
		"endpoint with query":   {logoutEndpoint + "?x=1", nil},
		"redirects without end": {"", []string{logoutReturn}},
		"http redirect":         {logoutEndpoint, []string{"http://application.example/out"}},
		"redirect fragment":     {logoutEndpoint, []string{logoutReturn + "#x"}},
		"duplicate redirect":    {logoutEndpoint, []string{logoutReturn, logoutReturn}},
		"too many redirects": {logoutEndpoint, []string{
			logoutReturn + "1", logoutReturn + "2", logoutReturn + "3", logoutReturn + "4", logoutReturn + "5",
			logoutReturn + "6", logoutReturn + "7", logoutReturn + "8", logoutReturn + "9"}},
	} {
		if p, err := logoutProvider(t, c.endpoint, c.redirects...); err == nil || p != nil {
			t.Fatal("invalid logout profile accepted", name)
		}
	}
	p, err := logoutProvider(t, logoutEndpoint, logoutReturn)
	if err != nil {
		t.Fatal(err)
	}
	profile := p.Profile()
	if profile.EndSessionEndpoint != logoutEndpoint || !slices.Equal(profile.PostLogoutRedirectURIs, []string{logoutReturn}) || profile.ValidateQueryCallback() != nil {
		t.Fatal("profile does not carry the logout selection", profile.EndSessionEndpoint)
	}
	profile.PostLogoutRedirectURIs[0] = "https://attacker.example/"
	if p.Profile().PostLogoutRedirectURIs[0] != logoutReturn {
		t.Fatal("profile allowlist is shared mutable storage")
	}
	// A profile without logout keeps its existing canonical bytes.
	plain, err := logoutProvider(t, "")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(plain.Profile())
	if err != nil || strings.Contains(string(encoded), "EndSession") || strings.Contains(string(encoded), "PostLogout") {
		t.Fatal("absent logout profile changed canonical profile bytes", string(encoded))
	}
	tampered := p.Profile()
	tampered.PostLogoutRedirectURIs = []string{"http://application.example/out"}
	if tampered.ValidateQueryCallback() == nil {
		t.Fatal("a stored profile with an invalid logout allowlist validated")
	}
}

// The logout redirect goes only to the provider's end_session_endpoint, and
// its post_logout_redirect_uri only to an allowlisted value byte for byte.
func TestOIDCLogoutRedirectsOnlyToTheExactAllowlist(t *testing.T) {
	p, err := logoutProvider(t, logoutEndpoint, logoutReturn)
	if err != nil {
		t.Fatal(err)
	}
	profile := p.Profile()
	state := strings.Repeat("A", 43)
	request, err := oauth.OIDCLogout(context.Background(), profile, state, logoutReturn)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(request.URL())
	if err != nil || u.Scheme+"://"+u.Host+u.Path != logoutEndpoint {
		t.Fatal("logout redirect is not the configured endpoint", err)
	}
	if q := u.Query(); len(q) != 3 || q.Get("client_id") != profile.ClientID || q.Get("state") != state || q.Get("post_logout_redirect_uri") != logoutReturn || q.Has("id_token_hint") {
		t.Fatal("logout redirect parameters", q)
	}
	bare, err := oauth.OIDCLogout(context.Background(), profile, state, "")
	if err != nil || strings.Contains(bare.URL(), "post_logout_redirect_uri") {
		t.Fatal("logout without a redirect", err)
	}
	for _, unregistered := range []string{
		logoutReturn + "/", "HTTPS://application.example/signed-out", logoutReturn + "?next=x",
		"https://application.example/signed-out#x", "https://attacker.example/signed-out", "//attacker.example", "javascript:alert(1)",
	} {
		if request, err := oauth.OIDCLogout(context.Background(), profile, state, unregistered); requireKind(err) != oauth.InvalidInput || request.URL() != "" {
			t.Fatal("unregistered post-logout redirect accepted", unregistered, err)
		}
	}
	if request, err := oauth.OIDCLogout(context.Background(), profile, "short", logoutReturn); requireKind(err) != oauth.InvalidInput || request.URL() != "" {
		t.Fatal("non-canonical state accepted", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := oauth.OIDCLogout(cancelled, profile, state, logoutReturn); requireKind(err) != oauth.Unavailable {
		t.Fatal("cancellation not reported", err)
	}
	// A provider without an end_session_endpoint has no provider logout.
	plain, err := logoutProvider(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if request, err := oauth.OIDCLogout(context.Background(), plain.Profile(), state, ""); requireKind(err) != oauth.Refused || request.URL() != "" {
		t.Fatal("logout without an end-session endpoint was not refused", err)
	}
	if request, err := oauth.OIDCLogout(context.Background(), plain.Profile(), state, logoutReturn); requireKind(err) != oauth.InvalidInput || request.URL() != "" {
		t.Fatal("a redirect for a provider without logout was accepted", err)
	}
	// A tampered stored profile renders nothing.
	for name, tamper := range map[string]func(*oauth.ProviderProfile){
		"endpoint with query":    func(p *oauth.ProviderProfile) { p.EndSessionEndpoint = logoutEndpoint + "?x=1" },
		"http endpoint":          func(p *oauth.ProviderProfile) { p.EndSessionEndpoint = "http://issuer.example/logout" },
		"endpoint with userinfo": func(p *oauth.ProviderProfile) { p.EndSessionEndpoint = "https://user@issuer.example/logout" },
		"invalid profile":        func(p *oauth.ProviderProfile) { p.Version = 0 },
	} {
		tampered := p.Profile()
		tamper(&tampered)
		if request, err := oauth.OIDCLogout(context.Background(), tampered, state, logoutReturn); requireKind(err) != oauth.InvalidInput || request.URL() != "" {
			t.Fatal("tampered profile rendered a logout redirect", name, err)
		}
	}
	if p, err := logoutProvider(t, "https://user@issuer.example/logout"); err == nil || p != nil {
		t.Fatal("end-session endpoint with userinfo accepted")
	}
	if s := fmt.Sprintf("%v", request); s != "oauth.LogoutRequest(redacted)" {
		t.Fatal("logout request formatting not redacted", s)
	}
	if _, err := json.Marshal(request); err == nil {
		t.Fatal("logout request serialized")
	}
}

func requireKind(err error) oauth.ErrorKind {
	var failure *oauth.Error
	if !errors.As(err, &failure) {
		return ""
	}
	return failure.Kind()
}

// A client_id with URL metacharacters reaches the provider as one value.
func TestOIDCLogoutEncodesTheClientID(t *testing.T) {
	p, err := logoutProvider(t, logoutEndpoint, logoutReturn)
	if err != nil {
		t.Fatal(err)
	}
	profile := p.Profile()
	profile.ClientID = "a&b=c#d"
	request, err := oauth.OIDCLogout(context.Background(), profile, strings.Repeat("A", 43), logoutReturn)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(request.URL())
	if err != nil || u.Fragment != "" || len(u.Query()) != 3 || u.Query().Get("client_id") != "a&b=c#d" {
		t.Fatal("client_id did not round-trip as one value", request.URL(), err)
	}
}
