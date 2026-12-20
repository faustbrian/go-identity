package oauthhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
)

func genericOAuth2QueryProfile(t *testing.T) (oauth.ProviderProfile, *oauth.OAuth2UserInfoDetails) {
	t.Helper()
	provider, err := oauth.NewOAuth2UserInfoProvider(oauth.OAuth2UserInfoConfig{
		ID: "configured", Version: 1, Issuer: "https://issuer.example",
		AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", UserInfoEndpoint: "https://issuer.example/user",
		RedirectURI: "https://app.example/v1/oauth/callback", ClientID: "oauth2-client", ClientSecret: []byte("synthetic-oauth2-client-secret"),
		ClientAuthentication: oauth.ClientSecretPost, Scopes: []string{"profile"}, SubjectClaim: "id", SubjectEncoding: oauth.OAuth2PositiveIntegerSubject,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	details := provider.OAuth2Profile().Details
	return provider.Profile(), &details
}

func TestGenericOAuth2QueryCallbackBindsExplicitFactsAndRejectsIssuerInjection(t *testing.T) {
	for _, operation := range []string{"link-only", "identity.account.link-start", "identity.oauth.signin-start"} {
		t.Run(operation, func(t *testing.T) {
			c, routing, signin, link, request, _ := sharedCallbackFixture(t, operation)
			c.Provider, c.OAuth2 = genericOAuth2QueryProfile(t)
			if operation == "link-only" {
				c.Signin = nil
			}
			handler, err := oauthhttp.NewCallbackHandler(c)
			if err != nil {
				t.Fatal("explicit generic OAuth2 query profile must mount", err)
			}
			originalFacts := *c.OAuth2
			c.OAuth2.UserInfoEndpoint = "https://changed-after-construction.example/user"
			query := request.URL.Query()
			query.Del("iss")
			request.URL.RawQuery = query.Encode()
			request.RequestURI = request.URL.RequestURI()
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusServiceUnavailable {
				t.Fatal("native attribution did not receive generic OAuth2 callback", response.Code)
			}
			parsed := link.last
			if operation == "identity.oauth.signin-start" {
				parsed = signin.last.Callback
				if signin.sources != 1 || signin.callbacks != 1 || link.sources != 0 {
					t.Fatal("native original operation did not select signin")
				}
			} else if link.sources != 1 || operation == "link-only" && routing.calls != 0 {
				t.Fatal("native original operation did not select linking")
			}
			details, ok := parsed.OAuth2Details()
			if !ok || details != originalFacts || parsed.OAuth2TokenPolicy() != "" {
				t.Fatal("transport dropped strict immutable generic profile binding")
			}
			query.Set("iss", c.Provider.Issuer)
			request.URL.RawQuery = query.Encode()
			request.RequestURI = request.URL.RequestURI()
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != 400 || signin.sources+link.sources != 1 {
				t.Fatal("unexpected issuer reached native owner", response.Code)
			}
			c.OAuth2 = nil
			if _, err := oauthhttp.NewCallbackHandler(c); err == nil {
				t.Fatal("base profile silently inferred OAuth2")
			}
		})
	}
}

func TestGenericOAuth2SigninStartAcceptsOnlyNonceFreeS256Projection(t *testing.T) {
	c, probe, _, cookie, _ := signinStartFixture(t)
	c.Provider, c.OAuth2 = genericOAuth2QueryProfile(t)
	query := probe.result.RedirectURI.Query()
	query.Del("nonce")
	query.Set("client_id", c.Provider.ClientID)
	query.Set("scope", "profile")
	query.Set("redirect_uri", c.Provider.RedirectURI)
	redirect, err := url.Parse(c.Provider.AuthorizationEndpoint + "?" + query.Encode())
	if err != nil {
		t.Fatal("parse configured authorization endpoint", err)
	}
	probe.result.RedirectURI = *redirect
	body := strings.ReplaceAll(signinStartBody, `["openid"]`, `["profile"]`)
	response := serveSigninStart(t, c, signinStartRequest(body, cookie))
	if response.Code != 200 || probe.calls != 1 {
		t.Fatal("native nonce-free OAuth2 projection rejected", response.Code)
	}
	var output map[string]any
	if json.Unmarshal(response.Body.Bytes(), &output) != nil || output["redirectURI"] == nil {
		t.Fatal("missing bounded redirect")
	}
	query.Set("nonce", strings.Repeat("A", 43))
	probe.result.RedirectURI.RawQuery = query.Encode()
	response = serveSigninStart(t, c, signinStartRequest(body, cookie))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Set-Cookie") != "" {
		t.Fatal("generic OAuth2 accepted unexpected OIDC nonce", response.Code)
	}
	c.OAuth2 = nil
	if _, err := oauthhttp.NewSigninStartHandler(c); err == nil {
		t.Fatal("signin inferred OAuth2")
	}
}

func TestGenericOAuth2LinkStartRequiresSameOriginUserInfoFacts(t *testing.T) {
	c, _, _, _, _, _ := sharedCallbackFixture(t, "identity.account.link-start")
	c.Provider, c.OAuth2 = genericOAuth2QueryProfile(t)
	c.Start, c.Sessions, c.PolicyRevision = startProbe{}, sessionProbe{}, 1
	if _, err := oauthhttp.NewLinkStartHandler(c); err != nil {
		t.Fatal("explicit generic OAuth2 link start must mount", err)
	}
	c.OAuth2.UserInfoEndpoint = "https://foreign.example/user"
	if _, err := oauthhttp.NewLinkStartHandler(c); err == nil {
		t.Fatal("foreign UserInfo authority accepted")
	}
}
