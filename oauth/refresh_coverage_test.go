package oauth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-identity/oauth"
)

// refreshCoverageFixture builds an ordinary refresh provider whose config
// the caller may adjust before construction.
func refreshCoverageFixture(t *testing.T, handler http.HandlerFunc, edit func(*oauth.OAuth2UserInfoConfig)) (*oauth.OAuth2UserInfoProvider, *oauth.OAuth2RefreshProvider, *atomic.Int64) {
	t.Helper()
	calls := new(atomic.Int64)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	c := oauth.OAuth2UserInfoConfig{
		ID: "ordinary", Version: 3, Issuer: server.URL, AuthorizationEndpoint: server.URL + "/authorize",
		TokenEndpoint: server.URL + "/token", UserInfoEndpoint: server.URL + "/userinfo", RedirectURI: "https://app.example/callback",
		ClientID: "registered-client", ClientSecret: []byte("fixture-client-secret"), ClientAuthentication: oauth.ClientSecretPost,
		Scopes: []string{"read", "write"}, SubjectClaim: "id", SubjectEncoding: oauth.OAuth2PositiveIntegerSubject,
		HTTPClient: server.Client(), Clock: oauth2Clock{testNow}, Timeout: time.Second, MaxResponseBytes: 1024,
	}
	if edit != nil {
		edit(&c)
	}
	p, err := oauth.NewOAuth2UserInfoProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	adapter, err := oauth.NewOAuth2RefreshProvider(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, adapter, calls
}

func refreshTokenResponse(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"access_token":"next-access","refresh_token":"next-refresh","token_type":"Bearer","expires_in":60,"scope":"read"}`)
}

// An oversized response, a clock without a receipt time and a fault after
// the attempt are all Unknown: the refresh token may have been consumed.
func TestOAuth2RefreshAmbiguousOutcomesAreUnknown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		edit    func(*oauth.OAuth2UserInfoConfig)
		calls   int64
	}{
		{"oversized response", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, strings.Repeat("x", 1025))
		}, nil, 1},
		{"zero receipt time", refreshTokenResponse, func(c *oauth.OAuth2UserInfoConfig) { c.Clock = oauth2Clock{} }, 1},
		{"fault after the attempt", refreshTokenResponse, func(c *oauth.OAuth2UserInfoConfig) {
			transport := c.HTTPClient.Transport.(*http.Transport).Clone()
			transport.Proxy = func(*http.Request) (*url.URL, error) { panic("controlled proxy fault") }
			c.HTTPClient = &http.Client{Transport: transport}
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, adapter, calls := refreshCoverageFixture(t, tc.handler, tc.edit)
			out, err := adapter.Refresh(t.Context(), storedRefresh(t, p))
			defer out.Tokens.Destroy()
			refreshKind(t, err, oauth.Unknown)
			if calls.Load() != tc.calls {
				t.Fatal("the refresh was retried or not attempted", calls.Load())
			}
		})
	}
}

// A fault after a revocation was attempted is Unknown: the provider may
// already have revoked the token.
func TestOAuth2RefreshRevocationFaultAfterAttemptIsUnknown(t *testing.T) {
	p, _, calls := refreshCoverageFixture(t, refreshTokenResponse, func(c *oauth.OAuth2UserInfoConfig) {
		transport := c.HTTPClient.Transport.(*http.Transport).Clone()
		transport.Proxy = func(*http.Request) (*url.URL, error) { panic("controlled proxy fault") }
		c.HTTPClient = &http.Client{Transport: transport}
	})
	revoker, err := oauth.NewOAuth2RefreshRevocationProvider(p, p.Profile().Issuer+"/revoke")
	if err != nil {
		t.Fatal(err)
	}
	refreshKind(t, revoker.Revoke(t.Context(), storedRefresh(t, p)), oauth.Unknown)
	if calls.Load() != 0 {
		t.Fatal("the revocation reached the server", calls.Load())
	}
}
