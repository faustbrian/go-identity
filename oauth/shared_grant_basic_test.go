package oauth_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-identity/oauth"
)

func TestSharedBasicRefreshAndRevocationPreserveHeaderOnlyAuthentication(t *testing.T) {
	for _, operation := range []string{"refresh", "revoke"} {
		for _, outcome := range []string{"success", "unknown", "refused"} {
			t.Run(operation+"/"+outcome, func(t *testing.T) {
				const clientID = "client:with+space &=value"
				const secret = "fixture:secret+with spaces &=value"
				var calls atomic.Int32
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					client, password, ok := r.BasicAuth()
					if !ok || client != url.QueryEscape(clientID) || password != url.QueryEscape(secret) || r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.User != nil || r.Header.Get("Cookie") != "" || r.ParseForm() != nil || r.PostForm.Has("client_id") || r.PostForm.Has("client_secret") {
						t.Error("shared Basic grant request did not keep exact encoded credentials only in the header")
					}
					if operation == "refresh" {
						if r.URL.Path != "/token" || len(r.PostForm) != 3 || r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != "shared-original +/=: refresh" || r.PostForm.Get("scope") != "profile" {
							t.Error("refresh changed original token/scopes or endpoint")
						}
					} else if r.URL.Path != "/revoke" || len(r.PostForm) != 2 || r.PostForm.Get("token") != "shared-original +/=: refresh" || r.PostForm.Get("token_type_hint") != "refresh_token" {
						t.Error("revocation changed original token or endpoint")
					}
					w.Header().Set("Content-Type", "application/json")
					if outcome == "unknown" {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					if outcome == "refused" {
						w.WriteHeader(http.StatusBadRequest)
						if operation == "revoke" {
							_, _ = io.WriteString(w, `{"error":"unsupported_token_type"}`)
						} else {
							_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
						}
						return
					}
					_, _ = io.WriteString(w, `{"access_token":"shared-basic-new-access","refresh_token":"shared-basic-rotated-refresh","token_type":"Bearer","expires_in":60}`)
				}))
				t.Cleanup(server.Close)
				config := sharedOAuth2UserInfoConfig(server, oauth2Clock{testNow})
				config.ClientID, config.ClientSecret, config.ClientAuthentication = clientID, []byte(secret), oauth.ClientSecretBasic
				provider, err := oauth.NewSharedOAuth2UserInfoProvider(config, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(provider.Close)
				refresh, err := oauth.NewSharedOAuth2RefreshProvider(provider)
				if err != nil {
					t.Fatal(err)
				}
				revoke, err := oauth.NewSharedOAuth2RefreshRevocationProvider(provider, server.URL+"/revoke")
				if err != nil {
					t.Fatal(err)
				}
				foreign := provider.Profile()
				foreign.ClientAuthentication = oauth.ClientSecretPost
				wrong := sharedStoredRefresh(t, foreign, []string{"profile"})
				if operation == "refresh" {
					result, err := refresh.RefreshWithExplicitScope(t.Context(), wrong)
					result.Tokens.Destroy()
					if failure, ok := errors.AsType[*oauth.Error](err); !ok || failure.Kind() != oauth.InvalidInput || calls.Load() != 0 {
						t.Fatal("wrong installed method reached refresh", err)
					}
				} else {
					err := revoke.Revoke(t.Context(), wrong)
					if failure, ok := errors.AsType[*oauth.Error](err); !ok || failure.Kind() != oauth.InvalidInput || calls.Load() != 0 {
						t.Fatal("wrong installed method reached revocation", err)
					}
				}
				original, err := oauth.NewSharedOAuth2RefreshToken([]byte("shared-original +/=: refresh"), provider.Profile(), []string{"profile"})
				if err != nil {
					t.Fatal("explicit shared Basic custody rejected", err)
				}
				t.Cleanup(original.Destroy)
				if operation == "refresh" {
					result, refreshErr := refresh.RefreshWithExplicitScope(t.Context(), original)
					result.Tokens.Destroy()
					err = refreshErr
				} else {
					err = revoke.Revoke(t.Context(), original)
				}
				if outcome == "success" {
					if err != nil {
						t.Fatal("exact shared Basic grant request failed", err)
					}
				} else {
					failure, ok := errors.AsType[*oauth.Error](err)
					want := oauth.Unknown
					if outcome == "refused" {
						want = oauth.Refused
						if operation == "refresh" {
							want = oauth.RefreshGrantRejected
						}
					}
					if !ok || failure.Kind() != want {
						t.Fatal("Basic grant request lost original closed outcome", err)
					}
				}
				if calls.Load() != 1 {
					t.Fatal("Basic grant request retried or fell back")
				}
			})
		}
	}
}

func TestSharedBasicRefreshCustodyDoesNotBroadenOrdinaryProfile(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("custody validation performed network I/O") }))
	t.Cleanup(server.Close)
	config := sharedOAuth2UserInfoConfig(server, oauth2Clock{testNow})
	config.ClientAuthentication = oauth.ClientSecretBasic
	provider, err := oauth.NewSharedOAuth2UserInfoProvider(config, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	if original, err := oauth.NewRefreshToken([]byte("stored-refresh"), provider.Profile(), []string{"profile"}); err == nil {
		original.Destroy()
		t.Fatal("ordinary Post-only custody inferred shared Basic support")
	}
	shared, err := oauth.NewSharedOAuth2RefreshToken([]byte("stored-refresh"), provider.Profile(), []string{"profile"})
	if err != nil {
		t.Fatal("explicit shared Basic custody rejected", err)
	}
	shared.Destroy()
	foreign := provider.Profile()
	foreign.ClientAuthentication = oauth.PublicClient
	if value, err := oauth.NewSharedOAuth2RefreshToken([]byte("stored-refresh"), foreign, []string{"profile"}); err == nil {
		value.Destroy()
		t.Fatal("shared custody admitted an unsupported method")
	}
	if value, err := oauth.NewSharedOAuth2RefreshToken([]byte("stored-refresh"), provider.Profile(), []string{"outside-original-grant"}); err == nil {
		value.Destroy()
		t.Fatal("shared custody widened original scopes")
	}
}
