package oauth_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
)

func TestSharedOAuth2BasicAuthenticationUsesOnlyEncodedHeader(t *testing.T) {
	for _, denied := range []bool{false, true} {
		t.Run(map[bool]string{false: "identity", true: "invalid client"}[denied], func(t *testing.T) {
			const clientID = "client:with+space &=value"
			const secret = "fixture:secret+with spaces &=value"
			var posts, identities atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/token":
					posts.Add(1)
					user, password, ok := r.BasicAuth()
					if !ok || user != url.QueryEscape(clientID) || password != url.QueryEscape(secret) ||
						r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.User != nil || r.ParseForm() != nil ||
						r.PostForm.Has("client_id") || r.PostForm.Has("client_secret") || len(r.PostForm) != 4 ||
						r.PostForm.Get("code") != "original-code" || r.PostForm.Get("code_verifier") != strings.Repeat("v", 64) {
						t.Error("Basic request lost exact header-only credential or original code/PKCE binding")
					}
					if denied {
						w.WriteHeader(http.StatusUnauthorized)
						_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"fixture:secret+with spaces &=value"}`)
						return
					}
					_, _ = io.WriteString(w, `{"access_token":"fixture-basic-access","token_type":"Bearer","expires_in":60}`)
				case "/userinfo":
					identities.Add(1)
					if r.Header.Get("Authorization") != "Bearer fixture-basic-access" {
						t.Error("identity request lost token binding")
					}
					_, _ = io.WriteString(w, `{"sub":"basic-linked-subject"}`)
				default:
					t.Error("unexpected provider endpoint")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)
			config := sharedOAuth2UserInfoConfig(server, oauth2Clock{time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)})
			config.ClientID, config.ClientSecret, config.ClientAuthentication = clientID, []byte(secret), oauth.ClientSecretBasic
			provider, err := oauth.NewSharedOAuth2UserInfoProvider(config, nil)
			if err != nil {
				t.Fatal("explicit shared Basic profile rejected", err)
			}
			t.Cleanup(provider.Close)
			verifier := sharedOAuth2UserInfoVerifier(t)
			t.Cleanup(verifier.Destroy)
			original := sharedOAuth2UserInfoParameters(verifier)
			postProfile := provider.Profile()
			postProfile.ClientAuthentication = oauth.ClientSecretPost
			foreign := sharedOAuth2UserInfoCallback(t, postProfile, original.State)
			rejected, mismatch := provider.Exchange(t.Context(), foreign, verifier, original)
			rejected.Tokens.Destroy()
			if failure, ok := errors.AsType[*oauth.Error](mismatch); !ok || failure.Kind() != oauth.InvalidInput || posts.Load() != 0 || identities.Load() != 0 {
				t.Fatal("callback from a differently authenticated profile reached the provider", mismatch)
			}
			callback, err := oauth.ParseSharedOAuth2QueryCallback(t.Context(), url.Values{
				"code": {"original-code"}, "state": {original.State}, "iss": {config.Issuer},
			}.Encode(), config.RedirectURI, provider.Profile())
			if err != nil {
				t.Fatal("exact Basic callback rejected", err)
			}
			t.Cleanup(callback.Destroy)
			result, err := provider.Exchange(t.Context(), callback, verifier, original)
			defer result.Tokens.Destroy()
			if denied {
				failure, ok := errors.AsType[*oauth.Error](err)
				if !ok || failure.Kind() != oauth.Refused || identities.Load() != 0 || strings.Contains(err.Error(), secret) {
					t.Fatal("invalid client did not fail closed without identity or credential disclosure", err)
				}
			} else if err != nil || result.Identity.Subject() != "basic-linked-subject" || identities.Load() != 1 {
				t.Fatal("Basic did not authenticate the configured stable identity", err)
			}
			if posts.Load() != 1 {
				t.Fatal("Basic failure retried or fell back to another authentication method")
			}
		})
	}
}

func TestSharedOAuth2BasicProfileCannotDowngradeToDistinctSocial(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("profile validation made I/O") }))
	t.Cleanup(server.Close)
	config := sharedOAuth2UserInfoConfig(server, oauth2Clock{time.Now()})
	config.ClientAuthentication = oauth.ClientSecretBasic
	config.SubjectEncoding = oauth.OAuth2PositiveIntegerSubject
	if provider, err := oauth.NewOAuth2UserInfoProvider(config); err == nil || provider != nil {
		t.Fatal("shared Basic selection changed the distinct/social contract")
	}
	config.ClientAuthentication = "unsupported"
	if provider, err := oauth.NewSharedOAuth2UserInfoProvider(config, nil); err == nil || provider != nil {
		t.Fatal("unknown authentication method accepted")
	}
}
